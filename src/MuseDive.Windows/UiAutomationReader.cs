// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows.Automation;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Fast, low-priority Windows UI Automation reader and non-focus-stealing pattern invoker.
/// Uses CacheRequest batching, short-TTL per-hwnd caching with invalidation, stable element_ref
/// (RuntimeId-validated), scoped FindAll searches, expanded UIA patterns (Invoke, Toggle,
/// SelectionItem, ExpandCollapse, RangeValue, Scroll, ScrollItem, Value, Text), and built-in
/// oleacc.dll (Accessibility.IAccessible) fallback without raw COM vtable interop.
/// </summary>
public sealed class UiAutomationReader(
    WindowManager windows,
    MonitorManager monitors,
    Func<UserPolicyConfig> getPolicy)
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan RefLookupTtl = TimeSpan.FromSeconds(60);
    private static readonly Guid IidIAccessible = new("618736E0-3C3D-11CF-810C-00AA00389B71");

    private sealed record CachedElement(AutomationElement Element, UiElementInfo Info, int[]? RuntimeId);

    private sealed record CachedWindowTree(
        DateTimeOffset CapturedUtc,
        ScreenTreeResult FullResult,
        IReadOnlyList<CachedElement> Elements,
        Dictionary<string, CachedElement> ByRef);

    private readonly ConcurrentDictionary<long, CachedWindowTree> _cache = new();

    public void InvalidateWindow(long hwnd) => _cache.TryRemove(hwnd, out _);

    public async Task<ScreenTreeResult> ReadTreeAsync(
        long? requestedHwnd,
        int maxNodes,
        ScreenQueryOptions? query,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2500));
        var token = timeoutCts.Token;

        return await LowPriorityWork.RunAsync(
            () => ReadTreeSync(requestedHwnd, Math.Clamp(maxNodes, 10, 1000), query ?? new ScreenQueryOptions(), token),
            token).ConfigureAwait(false);
    }

    public async Task<ActionExecutionResult> InvokeElementAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string action,
        string? textValue,
        double? rangeValue,
        int? deltaY,
        int? deltaX,
        CancellationToken ct)
    {
        if (windows.IsSelfWindow(hwnd))
            return ActionExecutionResult.Failure("self_window_protected", background: true, targetHwnd: hwnd);

        Win32.GetWindowThreadProcessId((IntPtr)hwnd, out var pid);
        if (pid != 0 && Win32.IsProcessElevated(pid))
            return ActionExecutionResult.Failure("elevated_window_requires_user", background: true, targetHwnd: hwnd);

        var resolved = ResolveCachedElement(hwnd, elementIndex, elementRef);
        if (resolved is null)
        {
            return ActionExecutionResult.Failure(
                "element_cache_stale_call_pc_screen_first",
                code: "element_cache_stale",
                background: true,
                targetHwnd: hwnd);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2000));

        return await LowPriorityWork.RunAsync(
            () => ExecutePatternOnElement(hwnd, resolved.Element, resolved.Info, resolved.RuntimeId, action, textValue, rangeValue, deltaY, deltaX),
            timeoutCts.Token).ConfigureAwait(false);
    }

    public ActionExecutionResult? TryInvokeElementAtPointSync(
        long hwnd,
        int physX,
        int physY,
        string? preferredAction,
        double? rangeValue)
    {
        try
        {
            if (windows.IsSelfWindow(hwnd)) return null;
            var cached = ResolveElementAtPointFromCache(hwnd, physX, physY);
            if (cached is null &&
                (!_cache.TryGetValue(hwnd, out var existing) || (DateTimeOffset.UtcNow - existing.CapturedUtc) > CacheTtl))
            {
                // Populate UIA cache once so occluded/unfocused Chrome coordinate clicks hit UIA instead of PostMessage.
                ReadTreeSync(hwnd, maxNodes: 350, new ScreenQueryOptions(), CancellationToken.None);
                cached = ResolveElementAtPointFromCache(hwnd, physX, physY);
            }
            if (cached is not null)
            {
                var res = ExecutePatternOnElement(hwnd, cached.Element, cached.Info, cached.RuntimeId,
                    preferredAction ?? "invoke", null, rangeValue, null, null);
                if (res.Ok) return res;
            }

            // Only call AutomationElement.FromPoint if the target window is visible at that point.
            var pt = new Win32.POINT { X = physX, Y = physY };
            var hit = Win32.WindowFromPoint(pt);
            if (hit == IntPtr.Zero) return null;
            var hitRoot = Win32.GetAncestor(hit, Win32.GA_ROOT);
            if (hitRoot.ToInt64() != hwnd) return null;

            var el = AutomationElement.FromPoint(new System.Windows.Point(physX, physY));
            if (el is null) return null;
            var info = ExtractElementInfo(el, 0, fromCache: false);
            if (info is null) return null;
            var r = ExecutePatternOnElement(hwnd, el, info, SafeGet(() => el.GetRuntimeId()),
                preferredAction ?? "invoke", null, rangeValue, null, null);
            return r.Ok ? r : null;
        }
        catch
        {
            return null;
        }
    }

    public bool TryGetElementBounds(long hwnd, string elementRef, out RectPx bounds)
    {
        bounds = new RectPx(0, 0, 0, 0);
        if (!_cache.TryGetValue(hwnd, out var cached)) return false;
        if (!cached.ByRef.TryGetValue(elementRef, out var entry)) return false;

        try
        {
            var r = entry.Element.Current.BoundingRectangle;
            if (!r.IsEmpty && !double.IsNaN(r.Left) && !double.IsInfinity(r.Left) && r.Width > 0 && r.Height > 0)
            {
                bounds = new RectPx((int)Math.Round(r.Left), (int)Math.Round(r.Top), (int)Math.Round(r.Right), (int)Math.Round(r.Bottom));
                return true;
            }
        }
        catch
        {
            // Fall back to last cached bounds.
        }
        bounds = entry.Info.BoundsPx;
        return bounds.Width > 0 && bounds.Height > 0;
    }

    public bool TryGetElementNativeHwnd(long hwnd, int? elementIndex, string? elementRef, out IntPtr nativeHwnd, out RectPx bounds)
    {
        nativeHwnd = IntPtr.Zero;
        bounds = new RectPx(0, 0, 0, 0);
        var entry = ResolveCachedElement(hwnd, elementIndex, elementRef);
        if (entry is null) return false;

        bounds = entry.Info.BoundsPx;
        if (entry.Info.NativeHwnd is { } h && h != 0)
        {
            nativeHwnd = (IntPtr)h;
            return true;
        }
        try
        {
            var nh = entry.Element.Current.NativeWindowHandle;
            if (nh != 0)
            {
                nativeHwnd = (IntPtr)nh;
                return true;
            }
        }
        catch
        {
            // Some UIA elements are windowless (e.g., Chromium/WPF internals).
        }
        return false;
    }

    public string? TryReadElementSignature(long hwnd, int? elementIndex, string? elementRef)
    {
        var entry = ResolveCachedElement(hwnd, elementIndex, elementRef);
        if (entry is null) return null;
        return ReadLiveElementSignature(entry.Element);
    }

    internal static string? ReadLiveElementSignature(AutomationElement el)
    {
        try
        {
            var cur = el.Current;
            var isPw = cur.IsPassword;
            var name = isPw ? "[pw]" : (cur.Name ?? "");
            var val = "";
            if (!isPw && el.TryGetCurrentPattern(ValuePattern.Pattern, out var vo) && vo is ValuePattern vp)
                val = SafeGet(() => vp.Current.Value) ?? "";
            else if (!isPw && el.TryGetCurrentPattern(TextPattern.Pattern, out var to) && to is TextPattern tp)
                val = SafeGet(() => tp.DocumentRange.GetText(256)) ?? "";

            var tog = el.TryGetCurrentPattern(TogglePattern.Pattern, out var tgo) && tgo is TogglePattern tgp
                ? SafeGet(() => tgp.Current.ToggleState).ToString()
                : "";
            var sel = el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var so) && so is SelectionItemPattern sp
                ? SafeGet(() => sp.Current.IsSelected).ToString()
                : "";
            var exp = el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var eo) && eo is ExpandCollapsePattern ep
                ? SafeGet(() => ep.Current.ExpandCollapseState).ToString()
                : "";
            var rng = el.TryGetCurrentPattern(RangeValuePattern.Pattern, out var ro) && ro is RangeValuePattern rp
                ? SafeGet(() => rp.Current.Value).ToString("G")
                : "";

            return $"{name}|{val}|{tog}|{sel}|{exp}|{rng}|{cur.IsEnabled}";
        }
        catch
        {
            return null;
        }
    }

    internal AutomationElement? TryResolveAutomationElement(long hwnd, string? elementRef)
    {
        if (string.IsNullOrEmpty(elementRef)) return null;
        var entry = ResolveCachedElement(hwnd, null, elementRef);
        return entry?.Element;
    }

    private ScreenTreeResult ReadTreeSync(long? requestedHwnd, int maxNodes, ScreenQueryOptions query, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var monList = monitors.GetMonitors();
        var virtualBounds = CoordinateMath.ComputeVirtualBounds(monList);

        var targetHwnd = requestedHwnd.HasValue ? (IntPtr)requestedHwnd.Value : Win32.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32.IsWindow(targetHwnd))
            return new ScreenTreeResult(null, "", "", false, virtualBounds, Array.Empty<UiElementInfo>(), false, false, sw.ElapsedMilliseconds);

        var hwndLong = targetHwnd.ToInt64();
        if (windows.IsSelfWindow(hwndLong))
            return new ScreenTreeResult(hwndLong, "[protected]", "musedive", false, virtualBounds, Array.Empty<UiElementInfo>(), false, false, sw.ElapsedMilliseconds);

        Win32.GetWindowThreadProcessId(targetHwnd, out var pid);
        var procName = GetProcessName(pid);
        var elevated = pid != 0 && Win32.IsProcessElevated(pid);
        if (getPolicy().IsBlockedProcess(procName))
            return new ScreenTreeResult(hwndLong, "[protected]", procName, elevated, virtualBounds, Array.Empty<UiElementInfo>(), false, false, sw.ElapsedMilliseconds);

        var hasScopedNativeSearch = !string.IsNullOrEmpty(query.AutomationId) || !string.IsNullOrEmpty(query.ControlType);
        var hasPostFilter = !string.IsNullOrEmpty(query.Query) || query.InteractiveOnly || hasScopedNativeSearch;

        // Serve from short-TTL cache when possible (instant <1 ms lookup).
        if (!query.ForceRefresh && string.IsNullOrEmpty(query.RootRef) && query.MaxDepth is null &&
            _cache.TryGetValue(hwndLong, out var existing) &&
            (DateTimeOffset.UtcNow - existing.CapturedUtc) <= CacheTtl)
        {
            var filtered = ApplyFilters(existing.FullResult.Elements, query, maxNodes);
            return existing.FullResult with
            {
                Elements = filtered,
                Truncated = existing.FullResult.Truncated || filtered.Count >= maxNodes,
                FromCache = true,
                WalkMs = sw.ElapsedMilliseconds,
            };
        }

        var cacheReq = BuildCacheRequest();
        AutomationElement root;
        try
        {
            using (cacheReq.Activate())
            {
                if (!string.IsNullOrEmpty(query.RootRef) &&
                    _cache.TryGetValue(hwndLong, out var cachedForRoot) &&
                    cachedForRoot.ByRef.TryGetValue(query.RootRef, out var subRoot))
                {
                    root = subRoot.Element;
                }
                else
                {
                    root = AutomationElement.FromHandle(targetHwnd);
                }
            }
        }
        catch
        {
            return new ScreenTreeResult(hwndLong, "", procName, elevated, virtualBounds, Array.Empty<UiElementInfo>(), false, false, sw.ElapsedMilliseconds);
        }

        var title = Win32.GetWindowTitle(targetHwnd);
        if (string.IsNullOrEmpty(title)) title = SafeGet(() => root.Current.Name) ?? "";

        var collected = new List<CachedElement>(Math.Min(maxNodes, 128));
        var truncated = false;

        if (hasScopedNativeSearch && query.MaxDepth is null)
        {
            // Fast native FindAll scoped search inside a single CacheRequest activation.
            var cond = BuildNativeCondition(query);
            try
            {
                using (cacheReq.Activate())
                {
                    var found = root.FindAll(TreeScope.Descendants, cond);
                    for (var i = 0; i < found.Count; i++)
                    {
                        if (ct.IsCancellationRequested || collected.Count >= maxNodes)
                        {
                            truncated = i < found.Count;
                            break;
                        }
                        var el = found[i];
                        var info = ExtractElementInfo(el, collected.Count, fromCache: true);
                        if (info is null || !MatchesFilter(info, query)) continue;
                        collected.Add(new CachedElement(el, info, SafeGetRuntimeId(el, fromCache: true)));
                    }
                }
            }
            catch
            {
                // Fall back to bounded BFS if provider rejects FindAll.
                truncated = WalkBfs(root, cacheReq, maxNodes, query, collected, ct);
            }
        }
        else
        {
            truncated = WalkBfs(root, cacheReq, maxNodes, query, collected, ct);
        }

        var infos = collected.Select(c => c.Info).ToList();
        var result = new ScreenTreeResult(hwndLong, title, procName, elevated, virtualBounds, infos, truncated, FromCache: false, WalkMs: sw.ElapsedMilliseconds);

        // Cache full (unfiltered) window snapshots and merge scoped refs into existing ref table so element_ref works right away.
        MergeOrStoreCache(hwndLong, result, collected, isFullSnapshot: !hasPostFilter && string.IsNullOrEmpty(query.RootRef) && query.MaxDepth is null);
        return result;
    }

    private static bool WalkBfs(
        AutomationElement root,
        CacheRequest cacheReq,
        int maxNodes,
        ScreenQueryOptions query,
        List<CachedElement> collected,
        CancellationToken ct)
    {
        var walker = TreeWalker.ControlViewWalker;
        var queue = new Queue<(AutomationElement Node, int Depth)>();
        queue.Enqueue((root, 0));

        var visited = 0;
        var maxVisited = maxNodes * 4;
        var maxDepth = query.MaxDepth ?? 20;

        while (queue.Count > 0)
        {
            if (ct.IsCancellationRequested || collected.Count >= maxNodes || visited >= maxVisited)
                return true;

            var (node, depth) = queue.Dequeue();
            visited++;

            try
            {
                var info = ExtractElementInfo(node, collected.Count, fromCache: depth > 0);
                if (info is not null && MatchesFilter(info, query))
                {
                    collected.Add(new CachedElement(node, info, SafeGetRuntimeId(node, fromCache: depth > 0)));
                }

                if (depth < maxDepth)
                {
                    var child = walker.GetFirstChild(node, cacheReq);
                    var siblingGuard = 0;
                    while (child is not null && siblingGuard++ < 250)
                    {
                        if (ct.IsCancellationRequested) return true;
                        queue.Enqueue((child, depth + 1));
                        child = walker.GetNextSibling(child, cacheReq);
                    }
                }
            }
            catch (ElementNotAvailableException)
            {
                // UI mutated during traversal; continue smoothly.
            }
            catch
            {
                // Skip unreadable custom control.
            }
        }

        return false;
    }

    private static CacheRequest BuildCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.Full,
        };
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        req.Add(AutomationElement.IsOffscreenProperty);
        req.Add(AutomationElement.IsPasswordProperty);
        req.Add(AutomationElement.HasKeyboardFocusProperty);
        req.Add(AutomationElement.NativeWindowHandleProperty);
        req.Add(AutomationElement.RuntimeIdProperty);
        req.Add(InvokePattern.Pattern);
        req.Add(TogglePattern.Pattern);
        req.Add(TogglePattern.ToggleStateProperty);
        req.Add(SelectionItemPattern.Pattern);
        req.Add(SelectionItemPattern.IsSelectedProperty);
        req.Add(ExpandCollapsePattern.Pattern);
        req.Add(ExpandCollapsePattern.ExpandCollapseStateProperty);
        req.Add(RangeValuePattern.Pattern);
        req.Add(RangeValuePattern.ValueProperty);
        req.Add(RangeValuePattern.MinimumProperty);
        req.Add(RangeValuePattern.MaximumProperty);
        req.Add(ScrollPattern.Pattern);
        req.Add(ScrollItemPattern.Pattern);
        req.Add(ValuePattern.Pattern);
        req.Add(ValuePattern.ValueProperty);
        req.Add(TextPattern.Pattern);
        return req;
    }

    private static Condition BuildNativeCondition(ScreenQueryOptions query)
    {
        var conds = new List<Condition>();
        if (!string.IsNullOrEmpty(query.AutomationId))
            conds.Add(new PropertyCondition(AutomationElement.AutomationIdProperty, query.AutomationId));
        if (!string.IsNullOrEmpty(query.ControlType) && TryResolveControlType(query.ControlType, out var ct))
            conds.Add(new PropertyCondition(AutomationElement.ControlTypeProperty, ct));
        return conds.Count switch
        {
            0 => Condition.TrueCondition,
            1 => conds[0],
            _ => new AndCondition(conds.ToArray()),
        };
    }

    private static UiElementInfo? ExtractElementInfo(AutomationElement node, int index, bool fromCache)
    {
        var isOffscreen = GetProp(node, AutomationElement.IsOffscreenProperty, fromCache, defaultVal: false);
        if (isOffscreen) return null;

        var rect = GetProp(node, AutomationElement.BoundingRectangleProperty, fromCache, System.Windows.Rect.Empty);
        if (rect.IsEmpty || double.IsNaN(rect.Left) || double.IsInfinity(rect.Left) ||
            double.IsNaN(rect.Width) || double.IsInfinity(rect.Width) ||
            rect.Width <= 1 || rect.Height <= 1)
        {
            return null;
        }

        var ctObj = GetProp<ControlType?>(node, AutomationElement.ControlTypeProperty, fromCache, null);
        var controlType = ctObj?.ProgrammaticName ?? "Control";
        if (controlType.StartsWith("ControlType.", StringComparison.Ordinal))
            controlType = controlType["ControlType.".Length..];

        var isPassword = GetProp(node, AutomationElement.IsPasswordProperty, fromCache, false);
        var name = isPassword ? "[password]" : (GetProp(node, AutomationElement.NameProperty, fromCache, "") ?? "").Trim();
        var autoId = GetProp(node, AutomationElement.AutomationIdProperty, fromCache, "") ?? "";
        var enabled = GetProp(node, AutomationElement.IsEnabledProperty, fromCache, true);
        var focused = GetProp(node, AutomationElement.HasKeyboardFocusProperty, fromCache, false);
        var nativeHwndInt = GetProp(node, AutomationElement.NativeWindowHandleProperty, fromCache, 0);
        long? nativeHwnd = nativeHwndInt != 0 ? nativeHwndInt : null;

        var patterns = new List<string>();
        string? value = null;
        bool? isChecked = null;
        bool? isSelected = null;
        double? rangeMin = null, rangeMax = null, rangeVal = null;

        if (TryGetPattern<InvokePattern>(node, InvokePattern.Pattern, fromCache, out _))
            patterns.Add("invoke");

        if (TryGetPattern<TogglePattern>(node, TogglePattern.Pattern, fromCache, out var tog))
        {
            patterns.Add("toggle");
            var state = fromCache
                ? SafeGet(() => tog!.Cached.ToggleState)
                : SafeGet(() => tog!.Current.ToggleState);
            isChecked = state == ToggleState.On;
        }

        if (TryGetPattern<SelectionItemPattern>(node, SelectionItemPattern.Pattern, fromCache, out var sel))
        {
            patterns.Add("select");
            isSelected = fromCache
                ? SafeGet(() => sel!.Cached.IsSelected)
                : SafeGet(() => sel!.Current.IsSelected);
        }

        if (TryGetPattern<ExpandCollapsePattern>(node, ExpandCollapsePattern.Pattern, fromCache, out _))
            patterns.Add("expand");

        if (TryGetPattern<RangeValuePattern>(node, RangeValuePattern.Pattern, fromCache, out var rng))
        {
            patterns.Add("range");
            rangeVal = fromCache ? SafeGet(() => rng!.Cached.Value) : SafeGet(() => rng!.Current.Value);
            rangeMin = fromCache ? SafeGet(() => rng!.Cached.Minimum) : SafeGet(() => rng!.Current.Minimum);
            rangeMax = fromCache ? SafeGet(() => rng!.Cached.Maximum) : SafeGet(() => rng!.Current.Maximum);
        }

        if (TryGetPattern<ScrollPattern>(node, ScrollPattern.Pattern, fromCache, out _))
            patterns.Add("scroll");

        if (TryGetPattern<ScrollItemPattern>(node, ScrollItemPattern.Pattern, fromCache, out _))
            patterns.Add("scroll_item");

        if (TryGetPattern<ValuePattern>(node, ValuePattern.Pattern, fromCache, out var vp))
        {
            patterns.Add("value");
            if (!isPassword)
            {
                var rawVal = fromCache ? SafeGet(() => vp!.Cached.Value) : SafeGet(() => vp!.Current.Value);
                if (!string.IsNullOrEmpty(rawVal))
                    value = rawVal.Length > 200 ? rawVal[..200] + "…" : rawVal;
            }
        }

        if (TryGetPattern<TextPattern>(node, TextPattern.Pattern, fromCache, out var tp))
        {
            patterns.Add("text");
            if (!isPassword && string.IsNullOrEmpty(value))
            {
                var rawTxt = SafeGet(() => tp!.DocumentRange.GetText(200))?.Trim();
                if (!string.IsNullOrEmpty(rawTxt))
                    value = rawTxt.Length > 200 ? rawTxt[..200] + "…" : rawTxt;
            }
        }

        if (string.IsNullOrEmpty(name) && string.IsNullOrEmpty(autoId) && string.IsNullOrEmpty(value) && patterns.Count == 0 &&
            controlType is "Pane" or "Group" or "Custom" or "Image")
        {
            return null;
        }

        var runtimeId = SafeGetRuntimeId(node, fromCache);
        var stableRef = runtimeId is { Length: > 0 }
            ? "r:" + string.Join(".", runtimeId)
            : $"s:{controlType}:{autoId}:{nativeHwndInt}:{index}";

        var bounds = new RectPx(
            (int)Math.Round(rect.Left),
            (int)Math.Round(rect.Top),
            (int)Math.Round(rect.Right),
            (int)Math.Round(rect.Bottom));

        return new UiElementInfo(
            Index: index,
            Name: name.Length > 160 ? name[..160] + "…" : name,
            ControlType: controlType,
            AutomationId: autoId.Length > 80 ? autoId[..80] : autoId,
            BoundsPx: bounds,
            Enabled: enabled,
            Focused: focused,
            IsPassword: isPassword,
            Value: isPassword ? null : value,
            Checked: isChecked,
            Selected: isSelected,
            Patterns: patterns,
            RangeMin: rangeMin,
            RangeMax: rangeMax,
            RangeValue: rangeVal,
            NativeHwnd: nativeHwnd,
            Ref: stableRef);
    }

    private ActionExecutionResult ExecutePatternOnElement(
        long hwnd,
        AutomationElement el,
        UiElementInfo info,
        int[]? expectedRuntimeId,
        string action,
        string? textValue,
        double? rangeValue,
        int? deltaY,
        int? deltaX)
    {
        try
        {
            // Verify the cached control was not recycled into a different UI element.
            if (expectedRuntimeId is { Length: > 0 })
            {
                var liveId = SafeGet(() => el.GetRuntimeId());
                if (liveId is { Length: > 0 } && !liveId.SequenceEqual(expectedRuntimeId))
                {
                    InvalidateWindow(hwnd);
                    return ActionExecutionResult.Failure("element_cache_stale_call_pc_screen_first",
                        code: "element_cache_stale", background: true, targetHwnd: hwnd);
                }
            }

            if (!el.Current.IsEnabled)
                return ActionExecutionResult.Failure("element_disabled", "uia", background: true, targetHwnd: hwnd);

            var act = action.Trim().ToLowerInvariant();
            switch (act)
            {
                case "set_value":
                    if (el.Current.IsPassword)
                        return ActionExecutionResult.Failure("password_field_protected", "uia", background: true, targetHwnd: hwnd);
                    if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var valObj) && valObj is ValuePattern vp)
                    {
                        if (vp.Current.IsReadOnly)
                            return ActionExecutionResult.UnsupportedInBackground("element_read_only", targetHwnd: hwnd);
                        vp.SetValue(textValue ?? "");
                        return ActionExecutionResult.Success("uia_value", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    if (TryLegacySetValue(hwnd, el, info, textValue ?? ""))
                    {
                        return ActionExecutionResult.Success("uia_legacy_value", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("value_pattern_unsupported", targetHwnd: hwnd);

                case "toggle":
                    if (el.TryGetCurrentPattern(TogglePattern.Pattern, out var tObj) && tObj is TogglePattern tp)
                    {
                        tp.Toggle();
                        return ActionExecutionResult.Success("uia_toggle", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("toggle_pattern_unsupported", targetHwnd: hwnd);

                case "select":
                    if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var sObj) && sObj is SelectionItemPattern sp)
                    {
                        sp.Select();
                        return ActionExecutionResult.Success("uia_select", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("selection_item_pattern_unsupported", targetHwnd: hwnd);

                case "expand":
                    if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var eObj) && eObj is ExpandCollapsePattern ep)
                    {
                        ep.Expand();
                        return ActionExecutionResult.Success("uia_expand", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("expand_collapse_unsupported", targetHwnd: hwnd);

                case "collapse":
                    if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var cObj) && cObj is ExpandCollapsePattern cp)
                    {
                        cp.Collapse();
                        return ActionExecutionResult.Success("uia_collapse", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("expand_collapse_unsupported", targetHwnd: hwnd);

                case "scroll_into_view":
                    if (el.TryGetCurrentPattern(ScrollItemPattern.Pattern, out var siObj) && siObj is ScrollItemPattern sip)
                    {
                        sip.ScrollIntoView();
                        return ActionExecutionResult.Success("uia_scroll_item", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("scroll_item_unsupported", targetHwnd: hwnd);

                case "range_set":
                    if (rangeValue is null)
                        return ActionExecutionResult.Failure("range_value_required", "uia", background: true, targetHwnd: hwnd);
                    if (el.TryGetCurrentPattern(RangeValuePattern.Pattern, out var rObj) && rObj is RangeValuePattern rvp)
                    {
                        if (rvp.Current.IsReadOnly)
                            return ActionExecutionResult.UnsupportedInBackground("range_read_only", targetHwnd: hwnd);
                        var clamped = Math.Clamp(rangeValue.Value, rvp.Current.Minimum, rvp.Current.Maximum);
                        rvp.SetValue(clamped);
                        return ActionExecutionResult.Success("uia_range", background: true, focusTouched: false, cursorTouched: false, verified: true, detail: clamped.ToString("G"), targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("range_pattern_unsupported", targetHwnd: hwnd);

                case "scroll":
                    if (el.TryGetCurrentPattern(ScrollPattern.Pattern, out var scObj) && scObj is ScrollPattern scp)
                    {
                        var vAmt = ToScrollAmount(deltaY ?? 0, invertForVertical: true);
                        var hAmt = ToScrollAmount(deltaX ?? 0, invertForVertical: false);
                        if (vAmt != ScrollAmount.NoAmount && !scp.Current.VerticallyScrollable) vAmt = ScrollAmount.NoAmount;
                        if (hAmt != ScrollAmount.NoAmount && !scp.Current.HorizontallyScrollable) hAmt = ScrollAmount.NoAmount;
                        if (vAmt == ScrollAmount.NoAmount && hAmt == ScrollAmount.NoAmount)
                            return ActionExecutionResult.UnsupportedInBackground("not_scrollable_in_requested_axis", targetHwnd: hwnd);

                        var steps = Math.Clamp(Math.Max(Math.Abs(deltaY ?? 0), Math.Abs(deltaX ?? 0)), 1, 10);
                        for (var i = 0; i < steps; i++) scp.Scroll(hAmt, vAmt);
                        return ActionExecutionResult.Success("uia_scroll", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("scroll_pattern_unsupported", targetHwnd: hwnd);

                case "legacy_default":
                    if (TryLegacyDefaultAction(hwnd, el, info))
                        return ActionExecutionResult.Success("uia_legacy_action", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    return ActionExecutionResult.UnsupportedInBackground("legacy_default_action_unsupported", targetHwnd: hwnd);

                default: // "invoke"
                    if (el.TryGetCurrentPattern(InvokePattern.Pattern, out var invObj) && invObj is InvokePattern inv)
                    {
                        inv.Invoke();
                        return ActionExecutionResult.Success("uia_invoke", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    if (el.TryGetCurrentPattern(TogglePattern.Pattern, out var togObj) && togObj is TogglePattern tog)
                    {
                        tog.Toggle();
                        return ActionExecutionResult.Success("uia_toggle", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var selObj) && selObj is SelectionItemPattern sel)
                    {
                        sel.Select();
                        return ActionExecutionResult.Success("uia_select", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var expObj) && expObj is ExpandCollapsePattern exp)
                    {
                        if (exp.Current.ExpandCollapseState == ExpandCollapseState.Collapsed) exp.Expand();
                        else exp.Collapse();
                        return ActionExecutionResult.Success("uia_expand_collapse", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    if (TryLegacyDefaultAction(hwnd, el, info))
                    {
                        return ActionExecutionResult.Success("uia_legacy_action", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd);
                    }
                    return ActionExecutionResult.UnsupportedInBackground("no_invokable_uia_pattern", targetHwnd: hwnd);
            }
        }
        catch (ElementNotAvailableException)
        {
            InvalidateWindow(hwnd);
            return ActionExecutionResult.Failure("element_no_longer_available", "uia", background: true, code: "element_cache_stale", targetHwnd: hwnd);
        }
        catch (Exception ex)
        {
            return ActionExecutionResult.UnsupportedInBackground($"uia_error:{ex.Message}", targetHwnd: hwnd);
        }
    }

    private static bool TryLegacyDefaultAction(long targetHwnd, AutomationElement el, UiElementInfo info)
    {
        var acc = ResolveLegacyAccessible(targetHwnd, el, info, out var childId);
        if (acc is null) return false;
        try
        {
            var defAction = acc.get_accDefaultAction(childId);
            if (string.IsNullOrWhiteSpace(defAction)) return false;
            acc.accDoDefaultAction(childId);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            try { Marshal.ReleaseComObject(acc); } catch { }
        }
    }

    private static bool TryLegacySetValue(long targetHwnd, AutomationElement el, UiElementInfo info, string value)
    {
        var acc = ResolveLegacyAccessible(targetHwnd, el, info, out var childId);
        if (acc is null) return false;
        try
        {
            acc.set_accValue(childId, value);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            try { Marshal.ReleaseComObject(acc); } catch { }
        }
    }

    private static Accessibility.IAccessible? ResolveLegacyAccessible(long targetHwnd, AutomationElement el, UiElementInfo info, out object childId)
    {
        childId = 0;
        try
        {
            // Prefer AccessibleObjectFromWindow on the control's own NativeWindowHandle so occluded windows work cleanly.
            var native = info.NativeHwnd ?? SafeGet(() => el.Current.NativeWindowHandle);
            if (native != 0 && native != targetHwnd)
            {
                var iid = IidIAccessible;
                if (Win32.AccessibleObjectFromWindow((IntPtr)native, Win32.OBJID_CLIENT, ref iid, out var obj) == 0 &&
                    obj is Accessibility.IAccessible acc)
                {
                    return acc;
                }
            }

            // Only use AccessibleObjectFromPoint if the target window is actually visible at that screen point
            // so we NEVER accidentally interact with an overlapping foreground window.
            var pt = new Win32.POINT { X = info.BoundsPx.CenterX, Y = info.BoundsPx.CenterY };
            var hit = Win32.WindowFromPoint(pt);
            if (hit != IntPtr.Zero && Win32.GetAncestor(hit, Win32.GA_ROOT).ToInt64() == targetHwnd)
            {
                if (Win32.AccessibleObjectFromPoint(pt, out var ptAcc, out var varChild) == 0 && ptAcc is not null)
                {
                    childId = varChild ?? 0;
                    return ptAcc;
                }
            }
        }
        catch
        {
            // Legacy MSAA unavailable for this control.
        }
        return null;
    }

    private CachedElement? ResolveCachedElement(long hwnd, int? elementIndex, string? elementRef)
    {
        if (!_cache.TryGetValue(hwnd, out var cached)) return null;
        if ((DateTimeOffset.UtcNow - cached.CapturedUtc) > RefLookupTtl) return null;

        if (!string.IsNullOrEmpty(elementRef) && cached.ByRef.TryGetValue(elementRef, out var byRef))
            return byRef;

        if (elementIndex is { } idx && idx >= 0 && idx < cached.Elements.Count)
            return cached.Elements[idx];

        return null;
    }

    private CachedElement? ResolveElementAtPointFromCache(long hwnd, int physX, int physY)
    {
        if (!_cache.TryGetValue(hwnd, out var cached)) return null;
        if ((DateTimeOffset.UtcNow - cached.CapturedUtc) > RefLookupTtl) return null;

        // Pick the smallest (most specific) actionable cached element enclosing (physX, physY).
        CachedElement? best = null;
        long bestArea = long.MaxValue;
        foreach (var item in cached.Elements)
        {
            var b = item.Info.BoundsPx;
            if (physX < b.Left || physX > b.Right || physY < b.Top || physY > b.Bottom) continue;
            if (item.Info.Patterns.Count == 0) continue;
            var area = (long)b.Width * b.Height;
            if (area < bestArea)
            {
                bestArea = area;
                best = item;
            }
        }
        return best;
    }

    private void MergeOrStoreCache(long hwnd, ScreenTreeResult result, List<CachedElement> collected, bool isFullSnapshot)
    {
        PruneOldCache();
        if (isFullSnapshot || !_cache.TryGetValue(hwnd, out var existing))
        {
            var byRef = new Dictionary<string, CachedElement>(collected.Count, StringComparer.Ordinal);
            foreach (var c in collected)
            {
                if (!string.IsNullOrEmpty(c.Info.Ref)) byRef[c.Info.Ref] = c;
            }
            _cache[hwnd] = new CachedWindowTree(DateTimeOffset.UtcNow, result, collected, byRef);
            return;
        }

        // Preserve existing full snapshot while registering newly discovered scoped refs for immediate invoke.
        var mergedRefs = new Dictionary<string, CachedElement>(existing.ByRef, StringComparer.Ordinal);
        foreach (var c in collected)
        {
            if (!string.IsNullOrEmpty(c.Info.Ref)) mergedRefs[c.Info.Ref] = c;
        }
        _cache[hwnd] = existing with { ByRef = mergedRefs };
    }

    private void PruneOldCache()
    {
        var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(2);
        foreach (var kv in _cache)
        {
            if (kv.Value.CapturedUtc < cutoff) _cache.TryRemove(kv.Key, out _);
        }
    }

    private static IReadOnlyList<UiElementInfo> ApplyFilters(IReadOnlyList<UiElementInfo> source, ScreenQueryOptions query, int maxNodes)
    {
        var list = new List<UiElementInfo>(Math.Min(source.Count, maxNodes));
        foreach (var el in source)
        {
            if (MatchesFilter(el, query))
            {
                list.Add(el);
                if (list.Count >= maxNodes) break;
            }
        }
        return list;
    }

    private static bool MatchesFilter(UiElementInfo el, ScreenQueryOptions query)
    {
        if (query.InteractiveOnly && el.Patterns.Count == 0)
            return false;
        if (!string.IsNullOrEmpty(query.AutomationId) &&
            !el.AutomationId.Equals(query.AutomationId, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(query.ControlType) &&
            !el.ControlType.Equals(query.ControlType, StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(query.Query))
        {
            var q = query.Query.Trim();
            var matched =
                el.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                el.AutomationId.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                (!el.IsPassword && (el.Value?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false));
            if (!matched) return false;
        }
        return true;
    }

    private static ScrollAmount ToScrollAmount(int delta, bool invertForVertical)
    {
        if (delta == 0) return ScrollAmount.NoAmount;
        var mag = Math.Abs(delta);
        var forward = invertForVertical ? delta < 0 : delta > 0;
        if (mag >= 4) return forward ? ScrollAmount.LargeIncrement : ScrollAmount.LargeDecrement;
        return forward ? ScrollAmount.SmallIncrement : ScrollAmount.SmallDecrement;
    }

    private static bool TryResolveControlType(string name, out ControlType controlType)
    {
        var n = name.Trim().ToLowerInvariant();
        controlType = n switch
        {
            "button" => ControlType.Button,
            "edit" => ControlType.Edit,
            "document" => ControlType.Document,
            "text" => ControlType.Text,
            "hyperlink" => ControlType.Hyperlink,
            "checkbox" => ControlType.CheckBox,
            "radiobutton" => ControlType.RadioButton,
            "combobox" => ControlType.ComboBox,
            "listitem" => ControlType.ListItem,
            "list" => ControlType.List,
            "tabitem" => ControlType.TabItem,
            "tab" => ControlType.Tab,
            "menuitem" => ControlType.MenuItem,
            "menu" => ControlType.Menu,
            "treeitem" => ControlType.TreeItem,
            "slider" => ControlType.Slider,
            "scrollbar" => ControlType.ScrollBar,
            "window" => ControlType.Window,
            "pane" => ControlType.Pane,
            "toolbar" => ControlType.ToolBar,
            _ => ControlType.Custom,
        };
        return controlType != ControlType.Custom || n == "custom";
    }

    private static T GetProp<T>(AutomationElement node, AutomationProperty prop, bool fromCache, T defaultVal)
    {
        try
        {
            var raw = fromCache
                ? node.GetCachedPropertyValue(prop, ignoreDefaultValue: false)
                : node.GetCurrentPropertyValue(prop, ignoreDefaultValue: false);
            if (raw is T typed) return typed;
        }
        catch
        {
            if (fromCache)
            {
                try
                {
                    var raw = node.GetCurrentPropertyValue(prop, ignoreDefaultValue: false);
                    if (raw is T typed) return typed;
                }
                catch { }
            }
        }
        return defaultVal;
    }

    private static bool TryGetPattern<T>(AutomationElement node, AutomationPattern pattern, bool fromCache, out T? result) where T : class
    {
        result = null;
        try
        {
            if (fromCache && node.TryGetCachedPattern(pattern, out var cachedObj) && cachedObj is T tc)
            {
                result = tc;
                return true;
            }
            if (!fromCache && node.TryGetCurrentPattern(pattern, out var curObj) && curObj is T t)
            {
                result = t;
                return true;
            }
        }
        catch
        {
            // Pattern not cached or unavailable.
        }
        return false;
    }

    private static int[]? SafeGetRuntimeId(AutomationElement node, bool fromCache)
    {
        try
        {
            if (fromCache)
            {
                var raw = node.GetCachedPropertyValue(AutomationElement.RuntimeIdProperty, ignoreDefaultValue: true);
                if (raw is int[] arr && arr.Length > 0) return arr;
            }
            return node.GetRuntimeId();
        }
        catch
        {
            return null;
        }
    }

    private static string GetProcessName(uint pid)
    {
        if (pid == 0) return "";
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName;
        }
        catch
        {
            return $"pid-{pid}";
        }
    }

    private static T? SafeGet<T>(Func<T> getter)
    {
        try { return getter(); }
        catch { return default; }
    }
}
