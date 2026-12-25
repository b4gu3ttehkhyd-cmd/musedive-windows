// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Windows.Automation;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Reads Windows UI Automation trees on a background MTA thread with strict timeout, node cap,
/// password redaction, and non-focus-stealing pattern invocation (Invoke/Toggle/Select/Value).
/// </summary>
public sealed class UiAutomationReader(
    WindowManager windows,
    MonitorManager monitors,
    Func<UserPolicyConfig> getPolicy)
{
    private sealed record CachedTree(DateTimeOffset CapturedUtc, IReadOnlyList<AutomationElement> Elements);
    private readonly ConcurrentDictionary<long, CachedTree> _cache = new();

    public async Task<ScreenTreeResult> ReadTreeAsync(long? requestedHwnd, int maxNodes, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2500));
        var token = timeoutCts.Token;

        return await Task.Run(() => ReadTreeSync(requestedHwnd, Math.Clamp(maxNodes, 10, 1000), token), token)
            .ConfigureAwait(false);
    }

    public async Task<(bool Ok, string Method, string? Error)> InvokeElementAsync(
        long hwnd,
        int elementIndex,
        string action,
        string? textValue,
        CancellationToken ct)
    {
        if (windows.IsSelfWindow(hwnd)) return (false, "none", "self_window_protected");

        Win32.GetWindowThreadProcessId((IntPtr)hwnd, out var pid);
        if (pid != 0 && Win32.IsProcessElevated(pid))
            return (false, "none", "elevated_window_requires_user");

        if (!_cache.TryGetValue(hwnd, out var cached) ||
            (DateTimeOffset.UtcNow - cached.CapturedUtc) > TimeSpan.FromSeconds(60) ||
            elementIndex < 0 || elementIndex >= cached.Elements.Count)
        {
            return (false, "none", "element_cache_stale_call_pc_screen_first");
        }

        var element = cached.Elements[elementIndex];
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2000));

        return await Task.Run(() => InvokeSync(element, action, textValue), timeoutCts.Token).ConfigureAwait(false);
    }

    private ScreenTreeResult ReadTreeSync(long? requestedHwnd, int maxNodes, CancellationToken ct)
    {
        var monList = monitors.GetMonitors();
        var virtualBounds = CoordinateMath.ComputeVirtualBounds(monList);

        var targetHwnd = requestedHwnd.HasValue ? (IntPtr)requestedHwnd.Value : Win32.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32.IsWindow(targetHwnd))
            return new ScreenTreeResult(null, "", "", false, virtualBounds, Array.Empty<UiElementInfo>(), false);

        if (windows.IsSelfWindow(targetHwnd.ToInt64()))
            return new ScreenTreeResult(targetHwnd.ToInt64(), "[protected]", "musedive", false, virtualBounds, Array.Empty<UiElementInfo>(), false);

        Win32.GetWindowThreadProcessId(targetHwnd, out var pid);
        var procName = GetProcessName(pid);
        var elevated = pid != 0 && Win32.IsProcessElevated(pid);
        if (getPolicy().IsBlockedProcess(procName))
            return new ScreenTreeResult(targetHwnd.ToInt64(), "[protected]", procName, elevated, virtualBounds, Array.Empty<UiElementInfo>(), false);

        AutomationElement root;
        try
        {
            root = AutomationElement.FromHandle(targetHwnd);
        }
        catch
        {
            return new ScreenTreeResult(targetHwnd.ToInt64(), "", procName, elevated, virtualBounds, Array.Empty<UiElementInfo>(), false);
        }

        var title = SafeGet(() => root.Current.Name) ?? "";
        var walker = TreeWalker.ControlViewWalker;
        var queue = new Queue<AutomationElement>();
        queue.Enqueue(root);

        var infos = new List<UiElementInfo>(Math.Min(maxNodes, 128));
        var rawElements = new List<AutomationElement>(Math.Min(maxNodes, 128));
        var truncated = false;
        var visited = 0;
        var maxVisited = maxNodes * 4;

        while (queue.Count > 0)
        {
            if (ct.IsCancellationRequested)
            {
                truncated = true;
                break;
            }
            if (infos.Count >= maxNodes || visited >= maxVisited)
            {
                truncated = true;
                break;
            }

            var node = queue.Dequeue();
            visited++;

            try
            {
                var info = ExtractElementInfo(node, infos.Count);
                if (info is not null)
                {
                    infos.Add(info);
                    rawElements.Add(node);
                }

                var child = walker.GetFirstChild(node);
                var siblingGuard = 0;
                while (child is not null && siblingGuard++ < 250)
                {
                    if (ct.IsCancellationRequested) break;
                    queue.Enqueue(child);
                    child = walker.GetNextSibling(child);
                }
            }
            catch (ElementNotAvailableException)
            {
                // Window UI mutated during traversal; skip smoothly.
            }
            catch
            {
                // Skip unreadable custom controls.
            }
        }

        PruneOldCache();
        _cache[targetHwnd.ToInt64()] = new CachedTree(DateTimeOffset.UtcNow, rawElements);
        return new ScreenTreeResult(targetHwnd.ToInt64(), title, procName, elevated, virtualBounds, infos, truncated);
    }

    private static UiElementInfo? ExtractElementInfo(AutomationElement node, int index)
    {
        var cur = node.Current;
        if (cur.IsOffscreen) return null;

        var rect = cur.BoundingRectangle;
        if (rect.IsEmpty || double.IsNaN(rect.Left) || double.IsInfinity(rect.Left) ||
            double.IsNaN(rect.Width) || double.IsInfinity(rect.Width) ||
            rect.Width <= 1 || rect.Height <= 1)
        {
            return null;
        }

        var controlType = cur.ControlType?.ProgrammaticName ?? "Control";
        if (controlType.StartsWith("ControlType.", StringComparison.Ordinal))
            controlType = controlType["ControlType.".Length..];

        var isPassword = cur.IsPassword;
        var name = isPassword ? "[password]" : (cur.Name ?? "").Trim();
        var autoId = cur.AutomationId ?? "";

        var patterns = new List<string>();
        string? value = null;
        bool? isChecked = null;
        bool? isSelected = null;

        if (node.TryGetCurrentPattern(InvokePattern.Pattern, out _)) patterns.Add("invoke");
        if (node.TryGetCurrentPattern(TogglePattern.Pattern, out var togObj) && togObj is TogglePattern tog)
        {
            patterns.Add("toggle");
            isChecked = SafeGet(() => tog.Current.ToggleState) == ToggleState.On;
        }
        if (node.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var selObj) && selObj is SelectionItemPattern sel)
        {
            patterns.Add("select");
            isSelected = SafeGet(() => sel.Current.IsSelected);
        }
        if (node.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out _)) patterns.Add("expand");
        if (node.TryGetCurrentPattern(ScrollPattern.Pattern, out _)) patterns.Add("scroll");
        if (node.TryGetCurrentPattern(ValuePattern.Pattern, out var valObj) && valObj is ValuePattern vp)
        {
            patterns.Add("value");
            if (!isPassword)
            {
                var rawVal = SafeGet(() => vp.Current.Value);
                if (!string.IsNullOrEmpty(rawVal))
                    value = rawVal.Length > 200 ? rawVal[..200] + "…" : rawVal;
            }
        }

        // Skip anonymous purely decorative containers with no label, id, value, or interactive pattern.
        if (string.IsNullOrEmpty(name) && string.IsNullOrEmpty(autoId) && string.IsNullOrEmpty(value) && patterns.Count == 0 &&
            controlType is "Pane" or "Group" or "Custom" or "Image")
        {
            return null;
        }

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
            Enabled: cur.IsEnabled,
            Focused: cur.HasKeyboardFocus,
            IsPassword: isPassword,
            Value: isPassword ? null : value,
            Checked: isChecked,
            Selected: isSelected,
            Patterns: patterns);
    }

    private static (bool Ok, string Method, string? Error) InvokeSync(AutomationElement el, string action, string? textValue)
    {
        try
        {
            if (!el.Current.IsEnabled)
                return (false, "uia", "element_disabled");

            if (action == "set_value")
            {
                if (el.Current.IsPassword)
                    return (false, "uia", "password_field_protected");
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var valObj) && valObj is ValuePattern vp)
                {
                    if (vp.Current.IsReadOnly) return (false, "uia", "element_read_only");
                    vp.SetValue(textValue ?? "");
                    return (true, "uia_value", null);
                }
                return (false, "uia", "value_pattern_unsupported");
            }

            if (el.TryGetCurrentPattern(InvokePattern.Pattern, out var invObj) && invObj is InvokePattern inv)
            {
                inv.Invoke();
                return (true, "uia_invoke", null);
            }
            if (el.TryGetCurrentPattern(TogglePattern.Pattern, out var togObj) && togObj is TogglePattern tog)
            {
                tog.Toggle();
                return (true, "uia_toggle", null);
            }
            if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var selObj) && selObj is SelectionItemPattern sel)
            {
                sel.Select();
                return (true, "uia_select", null);
            }
            if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out var expObj) && expObj is ExpandCollapsePattern exp)
            {
                if (exp.Current.ExpandCollapseState == ExpandCollapseState.Collapsed) exp.Expand();
                else exp.Collapse();
                return (true, "uia_expand_collapse", null);
            }

            return (false, "uia", "no_invokable_pattern");
        }
        catch (ElementNotAvailableException)
        {
            return (false, "uia", "element_no_longer_available");
        }
        catch (Exception ex)
        {
            return (false, "uia", ex.Message);
        }
    }

    private void PruneOldCache()
    {
        var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(2);
        foreach (var kv in _cache)
        {
            if (kv.Value.CapturedUtc < cutoff) _cache.TryRemove(kv.Key, out _);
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
