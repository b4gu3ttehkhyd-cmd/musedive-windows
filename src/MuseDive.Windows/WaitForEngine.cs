// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Windows.Automation;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Event-driven local wait primitives (pc.wait_for) for windows, UI elements, and text/values
/// so Tofu avoids slow screenshot/screen polling round trips. Scopes UIA event handlers strictly
/// to the target hwnd, runs at BelowNormal priority, and guarantees cleanup on timeout/cancel.
/// </summary>
public sealed class WaitForEngine(
    WindowManager windows,
    UiAutomationReader uia,
    Func<UserPolicyConfig> getPolicy)
{
    private static readonly int[] AdaptiveFallbackMs = [40, 80, 140, 200];

    public Task<WaitForResult> WaitForAsync(WaitForRequest req, CancellationToken ct) =>
        req.Kind switch
        {
            "window" => WaitForWindowAsync(req, ct),
            "element" => WaitForElementOrValueAsync(req, isValueWait: false, ct),
            "value" or "text" => WaitForElementOrValueAsync(req, isValueWait: true, ct),
            _ => Task.FromResult(new WaitForResult(false, false, 0, "none", Error: $"unsupported wait_for kind: {req.Kind}")),
        };

    private async Task<WaitForResult> WaitForWindowAsync(WaitForRequest req, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var deadline = Environment.TickCount64 + Math.Clamp(req.TimeoutMs, 250, 20_000);

        // Immediate check before subscribing to WinEvents.
        if (TryMatchWindow(req, out var firstMatch))
        {
            return new WaitForResult(true, true, sw.ElapsedMilliseconds, "win_event_immediate",
                Hwnd: firstMatch?.Hwnd, Title: firstMatch?.Title, ProcessName: firstMatch?.ProcessName);
        }

        using var wakeup = new ManualResetEventSlim(false);
        uint pumpThreadId = 0;
        var stopPump = false;
        Win32.WinEventDelegate winEventProc = (_, _, _, _, _, _, _) => wakeup.Set();

        var pumpThread = new Thread(() =>
        {
            pumpThreadId = Win32.GetCurrentThreadId();
            var hShow = Win32.SetWinEventHook(Win32.EVENT_OBJECT_SHOW, Win32.EVENT_OBJECT_NAMECHANGE, IntPtr.Zero, winEventProc, 0, 0,
                Win32.WINEVENT_OUTOFCONTEXT | Win32.WINEVENT_SKIPOWNPROCESS);
            var hFg = Win32.SetWinEventHook(Win32.EVENT_SYSTEM_FOREGROUND, Win32.EVENT_SYSTEM_FOREGROUND, IntPtr.Zero, winEventProc, 0, 0,
                Win32.WINEVENT_OUTOFCONTEXT | Win32.WINEVENT_SKIPOWNPROCESS);
            try
            {
                while (!stopPump && Win32.GetMessageW(out _, IntPtr.Zero, 0, 0) > 0) { }
            }
            finally
            {
                if (hShow != IntPtr.Zero) Win32.UnhookWinEvent(hShow);
                if (hFg != IntPtr.Zero) Win32.UnhookWinEvent(hFg);
            }
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = "MuseDive-WaitWindow",
        };
        pumpThread.Start();

        try
        {
            return await LowPriorityWork.RunAsync(() =>
            {
                while (Environment.TickCount64 < deadline)
                {
                    ct.ThrowIfCancellationRequested();
                    var remaining = (int)Math.Clamp(deadline - Environment.TickCount64, 10, 150);
                    wakeup.Wait(remaining, ct);
                    wakeup.Reset();

                    if (TryMatchWindow(req, out var matched))
                    {
                        return new WaitForResult(true, true, sw.ElapsedMilliseconds, "win_event",
                            Hwnd: matched?.Hwnd, Title: matched?.Title, ProcessName: matched?.ProcessName);
                    }
                }
                return new WaitForResult(true, false, sw.ElapsedMilliseconds, "win_event", TimedOut: true);
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            stopPump = true;
            if (pumpThreadId != 0) Win32.PostThreadMessageW(pumpThreadId, Win32.WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
            try { pumpThread.Join(300); } catch { }
            GC.KeepAlive(winEventProc);
        }
    }

    private async Task<WaitForResult> WaitForElementOrValueAsync(WaitForRequest req, bool isValueWait, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        if (req.Hwnd is null)
            return new WaitForResult(false, false, 0, "none", Error: "hwnd is required");

        var targetHwnd = (IntPtr)req.Hwnd.Value;
        if (targetHwnd == IntPtr.Zero || !Win32.IsWindow(targetHwnd))
            return new WaitForResult(false, false, sw.ElapsedMilliseconds, "uia_event", Error: "window_not_found");
        if (windows.IsSelfWindow(req.Hwnd.Value))
            return new WaitForResult(false, false, sw.ElapsedMilliseconds, "uia_event", Error: "self_window_protected");

        var deadline = Environment.TickCount64 + Math.Clamp(req.TimeoutMs, 250, 20_000);

        // Fast immediate check.
        var initial = await CheckElementOrValueAsync(req, isValueWait, forceRefresh: false, ct).ConfigureAwait(false);
        if (initial is not null)
            return initial with { ElapsedMs = sw.ElapsedMilliseconds, Route = "uia_immediate" };

        return await LowPriorityWork.RunAsync(() =>
        {
            using var uiaSignal = new ManualResetEventSlim(false);
            AutomationElement? rootEl = null;
            StructureChangedEventHandler? structHandler = null;
            AutomationPropertyChangedEventHandler? propHandler = null;

            try
            {
                rootEl = AutomationElement.FromHandle(targetHwnd);
                structHandler = (_, _) => uiaSignal.Set();
                Automation.AddStructureChangedEventHandler(rootEl, TreeScope.Subtree, structHandler);

                if (isValueWait)
                {
                    propHandler = (_, _) => uiaSignal.Set();
                    Automation.AddAutomationPropertyChangedEventHandler(
                        rootEl,
                        TreeScope.Subtree,
                        propHandler,
                        ValuePattern.ValueProperty,
                        AutomationElement.NameProperty,
                        TogglePattern.ToggleStateProperty);
                }
            }
            catch
            {
                rootEl = null;
            }

            try
            {
                var step = 0;
                while (Environment.TickCount64 < deadline)
                {
                    ct.ThrowIfCancellationRequested();
                    var backoff = AdaptiveFallbackMs[Math.Min(step++, AdaptiveFallbackMs.Length - 1)];
                    var remaining = (int)Math.Clamp(deadline - Environment.TickCount64, 10, backoff);
                    var signaled = uiaSignal.Wait(remaining, ct);
                    uiaSignal.Reset();

                    if (!Win32.IsWindow(targetHwnd))
                    {
                        if (req.Absent)
                            return new WaitForResult(true, true, sw.ElapsedMilliseconds, "uia_event", Hwnd: req.Hwnd);
                        return new WaitForResult(false, false, sw.ElapsedMilliseconds, "uia_event", Error: "window_closed");
                    }

                    uia.InvalidateWindow(req.Hwnd.Value);
                    var found = CheckElementOrValueAsync(req, isValueWait, forceRefresh: true, ct).GetAwaiter().GetResult();
                    if (found is not null)
                    {
                        return found with
                        {
                            ElapsedMs = sw.ElapsedMilliseconds,
                            Route = signaled ? "uia_event" : "uia_adaptive",
                        };
                    }
                }
                return new WaitForResult(true, false, sw.ElapsedMilliseconds, "uia_event", TimedOut: true, Hwnd: req.Hwnd);
            }
            finally
            {
                if (rootEl is not null)
                {
                    if (structHandler is not null)
                    {
                        try { Automation.RemoveStructureChangedEventHandler(rootEl, structHandler); } catch { }
                    }
                    if (propHandler is not null)
                    {
                        try { Automation.RemoveAutomationPropertyChangedEventHandler(rootEl, propHandler); } catch { }
                    }
                }
            }
        }, ct).ConfigureAwait(false);
    }

    private bool TryMatchWindow(WaitForRequest req, out WindowInfo? matchedWindow)
    {
        matchedWindow = null;
        var policy = getPolicy();
        var all = windows.GetTopLevelWindows();

        foreach (var w in all)
        {
            if (windows.IsSelfWindow(w.Hwnd) || policy.IsBlockedProcess(w.ProcessName)) continue;
            if (req.Hwnd is not null && w.Hwnd != req.Hwnd.Value) continue;
            if (!string.IsNullOrEmpty(req.Process) &&
                !UserPolicyConfig.NormalizeProcessName(w.ProcessName).Contains(UserPolicyConfig.NormalizeProcessName(req.Process), StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.IsNullOrEmpty(req.TitleContains) &&
                !w.Title.Contains(req.TitleContains, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.IsNullOrEmpty(req.State) &&
                !w.State.Equals(req.State, StringComparison.OrdinalIgnoreCase))
                continue;

            matchedWindow = w;
            break;
        }

        return req.Absent ? matchedWindow is null : matchedWindow is not null;
    }

    private async Task<WaitForResult?> CheckElementOrValueAsync(WaitForRequest req, bool isValueWait, bool forceRefresh, CancellationToken ct)
    {
        if (isValueWait && !string.IsNullOrEmpty(req.ElementRef))
        {
            var el = uia.TryResolveAutomationElement(req.Hwnd!.Value, req.ElementRef);
            if (el is not null)
            {
                try
                {
                    var cur = el.Current;
                    var textVal = cur.IsPassword ? "[password]" : ReadElementText(el, cur.Name ?? "");
                    if (MatchesValueCondition(req, textVal))
                        return new WaitForResult(true, true, 0, "uia_event", Hwnd: req.Hwnd, Value: textVal);
                    return null;
                }
                catch
                {
                    // Fall through to fresh tree search.
                }
            }
        }

        var query = new ScreenQueryOptions(
            Query: req.NameContains,
            AutomationId: req.AutomationId,
            ControlType: req.ControlType,
            ForceRefresh: forceRefresh);
        var tree = await uia.ReadTreeAsync(req.Hwnd, maxNodes: 250, query, ct).ConfigureAwait(false);
        if (getPolicy().IsBlockedProcess(tree.ProcessName))
            return new WaitForResult(false, false, 0, "uia_event", Code: "blocked_app", Error: "blocked_app");

        UiElementInfo? match = null;
        foreach (var el in tree.Elements)
        {
            if (!string.IsNullOrEmpty(req.ElementRef) && !string.Equals(el.Ref, req.ElementRef, StringComparison.Ordinal))
                continue;
            if (!string.IsNullOrEmpty(req.NameContains) && !el.Name.Contains(req.NameContains, StringComparison.OrdinalIgnoreCase))
                continue;

            if (isValueWait)
            {
                var candidate = el.IsPassword ? "[password]" : (el.Value ?? el.Name);
                if (!MatchesValueCondition(req, candidate)) continue;
            }

            match = el;
            break;
        }

        if (req.Absent)
            return match is null ? new WaitForResult(true, true, 0, "uia_event", Hwnd: req.Hwnd) : null;

        if (match is null) return null;
        return new WaitForResult(true, true, 0, "uia_event", Hwnd: req.Hwnd, Element: match,
            Value: match.IsPassword ? "[password]" : (match.Value ?? match.Name));
    }

    private static bool MatchesValueCondition(WaitForRequest req, string currentValue)
    {
        if (!string.IsNullOrEmpty(req.Contains) &&
            !currentValue.Contains(req.Contains, StringComparison.OrdinalIgnoreCase))
            return false;
        if (req.ChangedFrom is not null &&
            string.Equals(currentValue, req.ChangedFrom, StringComparison.Ordinal))
            return false;
        return true;
    }

    private static string ReadElementText(AutomationElement el, string fallbackName)
    {
        if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var vo) && vo is ValuePattern vp)
            return vp.Current.Value ?? "";
        if (el.TryGetCurrentPattern(TextPattern.Pattern, out var to) && to is TextPattern tp)
            return tp.DocumentRange.GetText(512) ?? "";
        return fallbackName;
    }
}
