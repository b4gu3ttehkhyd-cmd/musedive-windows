// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows.Automation;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Background-first window-targeted action engine:
/// 1) Prefers UI Automation patterns (Invoke, Toggle, SelectionItem, ExpandCollapse, RangeValue,
///    Scroll, ScrollItem, Value) and built-in oleacc.dll LegacyIAccessible fallback.
/// 2) Falls back to safe window-targeted posted messages (mouse, wheel, WM_CHAR without clipboard,
///    simple non-modifier keys) ONLY with adaptive early-return verification (15 -> 30 -> 50 -> 80 ms,
///    waking immediately on UIA property/structure events).
/// 3) Never moves the real cursor, never steals foreground focus, and never touches the shared clipboard.
/// </summary>
public sealed class BackgroundInputController(
    WindowManager windows,
    UiAutomationReader uia,
    ScreenCapturer capturer)
{
    private static readonly int[] VerifyIntervalsMs = [15, 30, 50, 80];

    public async Task<ActionExecutionResult> ClickAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? physX,
        int? physY,
        string button,
        int clicks,
        string? explicitAction,
        double? rangeValue,
        CancellationToken ct)
    {
        if (!ValidateTargetWindow(hwnd, out var rootHwnd, out var errRes))
            return errRes!;

        // 1. Direct UIA pattern invocation when element_ref / element_index is supplied.
        if ((!string.IsNullOrEmpty(elementRef) || elementIndex is not null) && button == "left" && clicks == 1)
        {
            var uiaRes = await uia.InvokeElementAsync(
                hwnd, elementIndex, elementRef, explicitAction ?? "invoke",
                textValue: null, rangeValue: rangeValue, deltaY: null, deltaX: null, ct).ConfigureAwait(false);
            if (uiaRes.Ok) return uiaRes;
            if (!string.IsNullOrEmpty(explicitAction)) return uiaRes;
            if (uiaRes.Code == "element_cache_stale") return uiaRes;
        }

        // Resolve screen coordinates from explicit (x, y) or cached element bounds.
        IntPtr targetChild = IntPtr.Zero;
        if (physX is null || physY is null)
        {
            if (uia.TryGetElementNativeHwnd(hwnd, elementIndex, elementRef, out var nh, out var b) && b.Width > 0 && b.Height > 0)
            {
                targetChild = nh;
                physX = b.CenterX;
                physY = b.CenterY;
            }
            else if (!string.IsNullOrEmpty(elementRef) && uia.TryGetElementBounds(hwnd, elementRef, out var rb))
            {
                physX = rb.CenterX;
                physY = rb.CenterY;
            }
        }

        if (physX is null || physY is null)
        {
            return ActionExecutionResult.UnsupportedInBackground("missing_target_element_or_coordinates",
                "Could not resolve target element or coordinates inside target window.", hwnd);
        }

        // 2. Even for coordinate-based left clicks, try UIA control at (physX, physY) first!
        if (button == "left" && clicks == 1 && string.IsNullOrEmpty(elementRef) && elementIndex is null)
        {
            var ptUia = await LowPriorityWork.RunAsync(
                () => uia.TryInvokeElementAtPointSync(hwnd, physX.Value, physY.Value, explicitAction, rangeValue),
                ct).ConfigureAwait(false);
            if (ptUia is { Ok: true }) return ptUia;
        }

        // 3. Safe window-targeted PostMessageW to the resolved child control + adaptive early-return verification.
        if (targetChild == IntPtr.Zero)
            targetChild = Win32.ResolveDeepestChildAtScreenPoint(rootHwnd, physX.Value, physY.Value);

        var clientPt = new Win32.POINT { X = physX.Value, Y = physY.Value };
        if (!Win32.ScreenToClient(targetChild, ref clientPt))
            return ActionExecutionResult.UnsupportedInBackground("screen_to_client_failed", targetHwnd: hwnd);

        var (downMsg, upMsg, dblMsg, wParamDown) = button switch
        {
            "right" => ((uint)Win32.WM_RBUTTONDOWN, (uint)Win32.WM_RBUTTONUP, (uint)Win32.WM_RBUTTONDBLCLK, (IntPtr)Win32.MK_RBUTTON),
            "middle" => ((uint)Win32.WM_MBUTTONDOWN, (uint)Win32.WM_MBUTTONUP, (uint)Win32.WM_MBUTTONDBLCLK, (IntPtr)Win32.MK_MBUTTON),
            _ => ((uint)Win32.WM_LBUTTONDOWN, (uint)Win32.WM_LBUTTONUP, (uint)Win32.WM_LBUTTONDBLCLK, (IntPtr)Win32.MK_LBUTTON),
        };
        var lParam = Win32.MakeLParam(clientPt.X, clientPt.Y);

        return await PostAndVerifyAsync(
            rootHwnd,
            hwnd,
            elementIndex,
            elementRef,
            physX,
            physY,
            postAction: () =>
            {
                Win32.PostMessageW(targetChild, Win32.WM_MOUSEMOVE, IntPtr.Zero, lParam);
                for (var i = 0; i < clicks; i++)
                {
                    if (i == 1)
                        Win32.PostMessageW(targetChild, dblMsg, wParamDown, lParam);
                    else
                        Win32.PostMessageW(targetChild, downMsg, wParamDown, lParam);
                    Win32.PostMessageW(targetChild, upMsg, IntPtr.Zero, lParam);
                }
            },
            ct).ConfigureAwait(false);
    }

    public async Task<ActionExecutionResult> TypeAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string text,
        bool pressEnter,
        bool clearFirst,
        CancellationToken ct)
    {
        if (!ValidateTargetWindow(hwnd, out var rootHwnd, out var errRes))
            return errRes!;

        // 1. Prefer UIA ValuePattern / LegacyIAccessible (never touches shared clipboard; naturally replaces text).
        if (!string.IsNullOrEmpty(elementRef) || elementIndex is not null)
        {
            var uiaRes = await uia.InvokeElementAsync(
                hwnd, elementIndex, elementRef, "set_value", textValue: text, rangeValue: null, deltaY: null, deltaX: null, ct).ConfigureAwait(false);
            if (uiaRes.Ok)
            {
                if (pressEnter)
                {
                    var enterTarget = uia.TryGetElementNativeHwnd(hwnd, elementIndex, elementRef, out var nh, out _) && nh != IntPtr.Zero
                        ? nh
                        : (Win32.ResolveWindowFocusChild(rootHwnd) is var fh && fh != IntPtr.Zero ? fh : rootHwnd);
                    Win32.PostMessageW(enterTarget, Win32.WM_KEYDOWN, (IntPtr)0x0D, Win32.MakeKeyLParam(0x0D, keyUp: false));
                    Win32.PostMessageW(enterTarget, Win32.WM_KEYUP, (IntPtr)0x0D, Win32.MakeKeyLParam(0x0D, keyUp: true));
                }
                return uiaRes;
            }
            if (uiaRes.Code == "element_cache_stale" || uiaRes.Error == "password_field_protected")
                return uiaRes;
        }

        if (IsWindowsTerminal(rootHwnd))
        {
            return ActionExecutionResult.UnsupportedInBackground(
                "windows_terminal_ignores_unfocused_input",
                "Windows Terminal (XAML Islands) drops unfocused posted typing. Use a classic cmd.exe/powershell.exe console, pc.exec allowlist, or foreground mode when idle.",
                hwnd);
        }

        if (clearFirst)
        {
            // Cannot safely send Ctrl+A via PostMessage (requires synchronous modifier state).
            return ActionExecutionResult.UnsupportedInBackground("clear_without_uia_value_requires_foreground",
                "Clearing text in a control without UIA ValuePattern requires foreground input; pass an element_ref supporting ValuePattern or use foreground mode when idle.", hwnd);
        }

        // 2. Safe WM_CHAR directly to the window's focused/child control (ZERO clipboard usage) + adaptive verification.
        IntPtr targetChild = IntPtr.Zero;
        int? cx = null, cy = null;
        if (uia.TryGetElementNativeHwnd(hwnd, elementIndex, elementRef, out var nativeChild, out var bounds))
        {
            if (nativeChild != IntPtr.Zero) targetChild = nativeChild;
            if (bounds.Width > 0 && bounds.Height > 0) { cx = bounds.CenterX; cy = bounds.CenterY; }
        }
        if (targetChild == IntPtr.Zero)
            targetChild = Win32.ResolveWindowFocusChild(rootHwnd);
        if (Win32.GetWindowRect(rootHwnd, out var wr))
        {
            cx ??= (wr.Left + wr.Right) / 2;
            cy ??= (wr.Top + wr.Bottom) / 2;
            if (targetChild == IntPtr.Zero)
                targetChild = Win32.ResolveDeepestChildAtScreenPoint(rootHwnd, cx.Value, cy.Value);
        }
        if (targetChild == IntPtr.Zero) targetChild = rootHwnd;

        var enterDown = Win32.MakeKeyLParam(0x0D, keyUp: false);
        var enterUp = Win32.MakeKeyLParam(0x0D, keyUp: true);

        return await PostAndVerifyAsync(
            rootHwnd,
            hwnd,
            elementIndex,
            elementRef,
            cx,
            cy,
            postAction: () =>
            {
                for (var i = 0; i < text.Length; i++)
                {
                    if ((i & 7) == 0) ct.ThrowIfCancellationRequested();
                    var ch = text[i];
                    if (ch == '\r')
                    {
                        if (i + 1 < text.Length && text[i + 1] == '\n') continue;
                        Win32.PostMessageW(targetChild, Win32.WM_KEYDOWN, (IntPtr)0x0D, enterDown);
                        Win32.PostMessageW(targetChild, Win32.WM_KEYUP, (IntPtr)0x0D, enterUp);
                    }
                    else if (ch == '\n')
                    {
                        Win32.PostMessageW(targetChild, Win32.WM_KEYDOWN, (IntPtr)0x0D, enterDown);
                        Win32.PostMessageW(targetChild, Win32.WM_KEYUP, (IntPtr)0x0D, enterUp);
                    }
                    else
                    {
                        Win32.PostMessageW(targetChild, Win32.WM_CHAR, (IntPtr)ch, Win32.MakeCharLParam(ch));
                    }
                }
                if (pressEnter)
                {
                    Win32.PostMessageW(targetChild, Win32.WM_KEYDOWN, (IntPtr)0x0D, enterDown);
                    Win32.PostMessageW(targetChild, Win32.WM_KEYUP, (IntPtr)0x0D, enterUp);
                }
            },
            ct).ConfigureAwait(false);
    }

    public async Task<ActionExecutionResult> KeyAsync(long hwnd, string keySpec, CancellationToken ct)
    {
        if (!ValidateTargetWindow(hwnd, out var rootHwnd, out var errRes))
            return errRes!;

        if (IsWindowsTerminal(rootHwnd))
        {
            return ActionExecutionResult.UnsupportedInBackground(
                "windows_terminal_ignores_unfocused_input",
                "Windows Terminal (XAML Islands) drops unfocused posted keys. Use a classic cmd.exe/powershell.exe console, pc.exec allowlist, or foreground mode when idle.",
                hwnd);
        }

        // Modifier chords (Ctrl+C, Alt+Tab, Win+D, etc.) cannot be spoofed safely via PostMessage.
        if (keySpec.Contains('+', StringComparison.Ordinal))
        {
            return ActionExecutionResult.UnsupportedInBackground("modifier_chords_require_foreground",
                $"Hotkey chord '{keySpec}' requires synchronous modifier state and cannot run in background mode.", hwnd);
        }

        if (!TryMapSafeBackgroundKey(keySpec, out var vk))
        {
            return ActionExecutionResult.UnsupportedInBackground("key_requires_foreground",
                $"Key '{keySpec}' is not in the safe non-modifier background key set.", hwnd);
        }

        int? cx = null, cy = null;
        var targetChild = Win32.ResolveWindowFocusChild(rootHwnd);
        if (Win32.GetWindowRect(rootHwnd, out var wr))
        {
            cx = (wr.Left + wr.Right) / 2;
            cy = (wr.Top + wr.Bottom) / 2;
            if (targetChild == IntPtr.Zero)
                targetChild = Win32.ResolveDeepestChildAtScreenPoint(rootHwnd, cx.Value, cy.Value);
        }
        if (targetChild == IntPtr.Zero) targetChild = rootHwnd;

        var lParamDown = Win32.MakeKeyLParam(vk, keyUp: false);
        var lParamUp = Win32.MakeKeyLParam(vk, keyUp: true);

        return await PostAndVerifyAsync(
            rootHwnd,
            hwnd,
            elementIndex: null,
            elementRef: null,
            cx,
            cy,
            postAction: () =>
            {
                Win32.PostMessageW(targetChild, Win32.WM_KEYDOWN, (IntPtr)vk, lParamDown);
                Win32.PostMessageW(targetChild, Win32.WM_KEYUP, (IntPtr)vk, lParamUp);
            },
            ct).ConfigureAwait(false);
    }

    private static bool IsWindowsTerminal(IntPtr rootHwnd) =>
        Win32.GetWindowClassName(rootHwnd).Equals("CASCADIA_HOSTING_WINDOW_CLASS", StringComparison.OrdinalIgnoreCase);

    public async Task<ActionExecutionResult> ScrollAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? physX,
        int? physY,
        int deltaY,
        int deltaX,
        CancellationToken ct)
    {
        if (!ValidateTargetWindow(hwnd, out var rootHwnd, out var errRes))
            return errRes!;

        // 1. Prefer UIA ScrollPattern when an element_ref/element_index is supplied.
        if (!string.IsNullOrEmpty(elementRef) || elementIndex is not null)
        {
            var uiaRes = await uia.InvokeElementAsync(
                hwnd, elementIndex, elementRef, "scroll", textValue: null, rangeValue: null, deltaY: deltaY, deltaX: deltaX, ct).ConfigureAwait(false);
            if (uiaRes.Ok) return uiaRes;
        }

        // 2. Window-targeted WM_MOUSEWHEEL / WM_MOUSEHWHEEL (note: lParam uses SCREEN coordinates!).
        if (physX is null || physY is null)
        {
            if (Win32.GetWindowRect(rootHwnd, out var wr))
            {
                physX = (wr.Left + wr.Right) / 2;
                physY = (wr.Top + wr.Bottom) / 2;
            }
            else
            {
                return ActionExecutionResult.UnsupportedInBackground("window_rect_unavailable", targetHwnd: hwnd);
            }
        }

        var targetChild = Win32.ResolveDeepestChildAtScreenPoint(rootHwnd, physX.Value, physY.Value);
        var screenLParam = Win32.MakeLParam(physX.Value, physY.Value);

        return await PostAndVerifyAsync(
            rootHwnd,
            hwnd,
            elementIndex,
            elementRef,
            physX,
            physY,
            postAction: () =>
            {
                if (deltaY != 0)
                {
                    var wParam = Win32.MakeWParam(0, deltaY * 120);
                    Win32.PostMessageW(targetChild, Win32.WM_MOUSEWHEEL, wParam, screenLParam);
                }
                if (deltaX != 0)
                {
                    var wParam = Win32.MakeWParam(0, deltaX * 120);
                    Win32.PostMessageW(targetChild, Win32.WM_MOUSEHWHEEL, wParam, screenLParam);
                }
            },
            ct).ConfigureAwait(false);
    }

    private async Task<ActionExecutionResult> PostAndVerifyAsync(
        IntPtr rootHwnd,
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? centerX,
        int? centerY,
        Action postAction,
        CancellationToken ct)
    {
        return await LowPriorityWork.RunAsync(() =>
        {
            ct.ThrowIfCancellationRequested();
            var titleBefore = Win32.GetWindowTitle(rootHwnd);
            var sigBefore = uia.TryReadElementSignature(hwnd, elementIndex, elementRef);
            var hashBefore = sigBefore is null ? capturer.ComputeWindowCropHash(rootHwnd, centerX, centerY) : null;

            using var uiaSignal = new ManualResetEventSlim(false);
            AutomationElement? rootEl = null;
            StructureChangedEventHandler? structHandler = null;
            AutomationPropertyChangedEventHandler? propHandler = null;

            try
            {
                rootEl = AutomationElement.FromHandle(rootHwnd);
                structHandler = (_, _) => uiaSignal.Set();
                propHandler = (_, _) => uiaSignal.Set();
                Automation.AddStructureChangedEventHandler(rootEl, TreeScope.Subtree, structHandler);
                Automation.AddAutomationPropertyChangedEventHandler(
                    rootEl,
                    TreeScope.Subtree,
                    propHandler,
                    ValuePattern.ValueProperty,
                    AutomationElement.NameProperty,
                    TogglePattern.ToggleStateProperty,
                    SelectionItemPattern.IsSelectedProperty,
                    ExpandCollapsePattern.ExpandCollapseStateProperty);
            }
            catch
            {
                // Some Win32 apps do not emit UIA events; fallback state/crop verification still runs cleanly.
                rootEl = null;
            }

            try
            {
                postAction();
                var sw = Stopwatch.StartNew();

                foreach (var waitMs in VerifyIntervalsMs)
                {
                    ct.ThrowIfCancellationRequested();
                    if (uiaSignal.Wait(waitMs, ct))
                    {
                        return ActionExecutionResult.Success(
                            route: "post_message_verified",
                            background: true,
                            focusTouched: false,
                            cursorTouched: false,
                            verified: true,
                            detail: "uia_event",
                            targetHwnd: hwnd,
                            verifyMs: sw.ElapsedMilliseconds);
                    }

                    // Check observable state changes early so responsive apps return in ~15-45 ms.
                    var titleNow = Win32.GetWindowTitle(rootHwnd);
                    if (!string.Equals(titleNow, titleBefore, StringComparison.Ordinal))
                    {
                        return ActionExecutionResult.Success(
                            route: "post_message_verified",
                            background: true,
                            focusTouched: false,
                            cursorTouched: false,
                            verified: true,
                            detail: "window_title_changed",
                            targetHwnd: hwnd,
                            verifyMs: sw.ElapsedMilliseconds);
                    }

                    if (sigBefore is not null)
                    {
                        var sigNow = uia.TryReadElementSignature(hwnd, elementIndex, elementRef);
                        if (sigNow is not null && !string.Equals(sigNow, sigBefore, StringComparison.Ordinal))
                        {
                            return ActionExecutionResult.Success(
                                route: "post_message_verified",
                                background: true,
                                focusTouched: false,
                                cursorTouched: false,
                                verified: true,
                                detail: "uia_state_changed",
                                targetHwnd: hwnd,
                                verifyMs: sw.ElapsedMilliseconds);
                        }
                    }

                    if (hashBefore is not null)
                    {
                        var hashNow = capturer.ComputeWindowCropHash(rootHwnd, centerX, centerY);
                        if (hashNow is not null && !string.Equals(hashNow, hashBefore, StringComparison.Ordinal))
                        {
                            return ActionExecutionResult.Success(
                                route: "post_message_verified",
                                background: true,
                                focusTouched: false,
                                cursorTouched: false,
                                verified: true,
                                detail: "visual_crop_changed",
                                targetHwnd: hwnd,
                                verifyMs: sw.ElapsedMilliseconds);
                        }
                    }
                }

                return ActionExecutionResult.UnsupportedInBackground(
                    "post_message_ignored_by_app",
                    "Target app ignored background posted input (no UIA, title, or visual change observed).",
                    hwnd,
                    verifyMs: sw.ElapsedMilliseconds);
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

    private bool ValidateTargetWindow(long hwnd, out IntPtr rootHwnd, out ActionExecutionResult? errorResult)
    {
        rootHwnd = (IntPtr)hwnd;
        errorResult = null;
        if (rootHwnd == IntPtr.Zero || !Win32.IsWindow(rootHwnd))
        {
            errorResult = ActionExecutionResult.Failure("window_not_found", background: true, targetHwnd: hwnd);
            return false;
        }
        if (windows.IsSelfWindow(hwnd))
        {
            errorResult = ActionExecutionResult.Failure("self_window_protected", background: true, targetHwnd: hwnd);
            return false;
        }
        Win32.GetWindowThreadProcessId(rootHwnd, out var pid);
        if (pid != 0 && Win32.IsProcessElevated(pid))
        {
            errorResult = ActionExecutionResult.Failure("elevated_window_requires_user", background: true, targetHwnd: hwnd);
            return false;
        }
        var placement = new Win32.WINDOWPLACEMENT { length = Marshal.SizeOf<Win32.WINDOWPLACEMENT>() };
        if (Win32.GetWindowPlacement(rootHwnd, ref placement) && placement.showCmd == Win32.SW_SHOWMINIMIZED)
        {
            errorResult = ActionExecutionResult.UnsupportedInBackground("window_minimized",
                "Target window is minimized; call pc.window action=restore_background first.", hwnd);
            return false;
        }
        return true;
    }

    private static bool TryMapSafeBackgroundKey(string raw, out ushort vk)
    {
        vk = raw.Trim().ToLowerInvariant() switch
        {
            "enter" or "return" => 0x0D,
            "tab" => 0x09,
            "esc" or "escape" => 0x1B,
            "backspace" or "bs" => 0x08,
            "delete" or "del" => 0x2E,
            "space" or "spacebar" => 0x20,
            "left" => 0x25,
            "up" => 0x26,
            "right" => 0x27,
            "down" => 0x28,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" or "pgup" => 0x21,
            "pagedown" or "pgdn" => 0x22,
            _ => 0,
        };
        return vk != 0;
    }
}
