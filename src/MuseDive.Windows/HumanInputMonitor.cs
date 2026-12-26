// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Low-level WH_MOUSE_LL, WH_KEYBOARD_LL, and EVENT_SYSTEM_FOREGROUND hook thread that:
/// 1) Tracks global genuine human activity for foreground SendInput auto-pause (ignoring injected/InputTag events).
/// 2) Tracks per-window and per-app genuine human activity + focus switches so background actions yield
///    immediately whenever Jeffrey starts using the same window or app Tofu is targeting, while letting
///    him freely use any other window without pausing Tofu.
/// 3) Fires the global Emergency Stop hotkey immediately.
/// 4) Records LastGenuineHumanInputTickMs for confirmation dialog anti-spoofing.
/// </summary>
public sealed class HumanInputMonitor : IDisposable
{
    private sealed class ActiveBackgroundTarget(
        long hwnd,
        string normProc,
        bool yieldOnSameApp,
        CancellationTokenSource cts)
    {
        public long Hwnd { get; } = hwnd;
        public string NormProc { get; } = normProc;
        public bool YieldOnSameApp { get; } = yieldOnSameApp;
        public CancellationTokenSource Cts { get; } = cts;
    }

    private sealed class TargetRegistration(HumanInputMonitor owner, ActiveBackgroundTarget target) : IDisposable
    {
        private int _disposed;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                owner.UnregisterBackgroundTarget(target);
        }
    }

    private readonly UIntPtr _ignoreTag;
    private readonly Func<UserPolicyConfig> _getPolicy;
    private readonly Win32.LowLevelHookProc _mouseProc;
    private readonly Win32.LowLevelHookProc _keyProc;
    private readonly Win32.WinEventDelegate _fgEventProc;
    private readonly Thread _hookThread;

    private readonly ConcurrentDictionary<long, long> _humanHwndTicks = new();
    private readonly ConcurrentDictionary<string, long> _humanProcTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _targetsLock = new();
    private readonly List<ActiveBackgroundTarget> _activeTargets = [];

    private uint _hookThreadId;
    private IntPtr _mouseHook;
    private IntPtr _keyHook;
    private IntPtr _fgEventHook;
    private volatile bool _disposed;

    private long _lastHumanActivityTickMs;
    private long _lastGenuineClickOrKeyTickMs;
    private int _anchorX = int.MinValue;
    private int _anchorY = int.MinValue;
    private long _lastEmergencyFireTickMs;

    public event Action? EmergencyStopTriggered;
    public event Action? HumanActivityDetected;

    public HumanInputMonitor(UIntPtr ignoreTag, Func<UserPolicyConfig> getPolicy)
    {
        _ignoreTag = ignoreTag;
        _getPolicy = getPolicy;
        _mouseProc = MouseHookCallback;
        _keyProc = KeyboardHookCallback;
        _fgEventProc = ForegroundChangedCallback;

        _hookThread = new Thread(RunMessageLoop)
        {
            IsBackground = true,
            Name = "MuseDive-InputHooks",
        };
        _hookThread.Start();
    }

    public long LastGenuineHumanInputTickMs => Volatile.Read(ref _lastGenuineClickOrKeyTickMs);

    public bool IsHumanActivityPaused(out int remainingMs)
    {
        var policy = _getPolicy();
        if (!policy.AutoPauseOnHumanInput)
        {
            remainingMs = 0;
            return false;
        }
        var last = Volatile.Read(ref _lastHumanActivityTickMs);
        if (last == 0)
        {
            remainingMs = 0;
            return false;
        }
        var elapsed = Environment.TickCount64 - last;
        var cooldown = Math.Clamp(policy.HumanInputPauseCooldownMs, 500, 60_000);
        if (elapsed < cooldown)
        {
            remainingMs = (int)(cooldown - elapsed);
            return true;
        }
        remainingMs = 0;
        return false;
    }

    public WindowConflictInfo CheckWindowConflict(long targetHwnd, string? targetProc, bool yieldOnSameApp)
    {
        var policy = _getPolicy();
        var cooldown = Math.Clamp(policy.HumanInputPauseCooldownMs, 500, 60_000);
        var now = Environment.TickCount64;
        var normTargetProc = string.IsNullOrWhiteSpace(targetProc)
            ? GetNormalizedProcessForHwnd((IntPtr)targetHwnd)
            : UserPolicyConfig.NormalizeProcessName(targetProc);

        // Yield ONLY when genuine human input recently interacted with this exact window
        // (never fail just because a window happens to sit in the foreground while the owner is idle).
        if (_humanHwndTicks.TryGetValue(targetHwnd, out var lastHwndTick))
        {
            var elapsed = now - lastHwndTick;
            if (elapsed < cooldown)
                return new WindowConflictInfo(true, "same_window", (int)(cooldown - elapsed), normTargetProc);
        }

        // Optional same-app yielding (opt-in via Settings).
        if (yieldOnSameApp && !string.IsNullOrEmpty(normTargetProc) &&
            _humanProcTicks.TryGetValue(normTargetProc, out var lastProcTick))
        {
            var elapsed = now - lastProcTick;
            if (elapsed < cooldown)
                return new WindowConflictInfo(true, "same_app", (int)(cooldown - elapsed), normTargetProc);
        }

        return WindowConflictInfo.None;
    }

    /// <summary>
    /// Same-tab yielding for Browser CDP:
    /// Background tabs in the same browser window (or any tab in a minimized browser window) have
    /// isVisibleTab == false and never conflict, even while the owner actively types or clicks in another tab.
    /// Only when the target tab is visible AND genuine human input recently touched a browser window showing it
    /// does MuseDive yield with scope "same_tab".
    /// </summary>
    public WindowConflictInfo CheckBrowserTabConflict(string browserProcess, string? tabTitle, bool isVisibleTab)
    {
        if (!isVisibleTab) return WindowConflictInfo.None;

        var policy = _getPolicy();
        var cooldown = Math.Clamp(policy.HumanInputPauseCooldownMs, 500, 60_000);
        var now = Environment.TickCount64;
        var normProc = UserPolicyConfig.NormalizeProcessName(browserProcess);
        var titleNeedle = string.IsNullOrWhiteSpace(tabTitle) ? null : tabTitle.Trim();
        if (titleNeedle is { Length: > 40 }) titleNeedle = titleNeedle[..40];

        foreach (var (hwndLong, tick) in _humanHwndTicks)
        {
            var elapsed = now - tick;
            if (elapsed >= cooldown) continue;
            var h = (IntPtr)hwndLong;
            if (!Win32.IsWindow(h)) continue;
            var proc = GetNormalizedProcessForHwnd(h);
            if (!string.IsNullOrEmpty(normProc) && !proc.Equals(normProc, StringComparison.OrdinalIgnoreCase))
                continue;

            if (!string.IsNullOrEmpty(titleNeedle))
            {
                var winTitle = GetWindowTitle(h);
                if (!string.IsNullOrWhiteSpace(winTitle) &&
                    !winTitle.Contains(titleNeedle, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            return new WindowConflictInfo(true, "same_tab", (int)(cooldown - elapsed), normProc);
        }

        return WindowConflictInfo.None;
    }

    private static string GetWindowTitle(IntPtr hwnd)
    {
        var len = Win32.GetWindowTextLengthW(hwnd);
        if (len <= 0) return "";
        var sb = new System.Text.StringBuilder(len + 1);
        Win32.GetWindowTextW(hwnd, sb, sb.Capacity);
        return sb.ToString();
    }

    public IDisposable BeginBackgroundTarget(
        long hwnd,
        string? processName,
        bool yieldOnSameApp,
        CancellationTokenSource cancelOnConflict)
    {
        var normProc = string.IsNullOrWhiteSpace(processName)
            ? GetNormalizedProcessForHwnd((IntPtr)hwnd)
            : UserPolicyConfig.NormalizeProcessName(processName);
        var target = new ActiveBackgroundTarget(hwnd, normProc, yieldOnSameApp, cancelOnConflict);
        lock (_targetsLock) _activeTargets.Add(target);
        return new TargetRegistration(this, target);
    }

    private void UnregisterBackgroundTarget(ActiveBackgroundTarget target)
    {
        lock (_targetsLock) _activeTargets.Remove(target);
    }

    public bool HadGenuineHumanClickOrKeyWithin(int windowMs)
    {
        var last = Volatile.Read(ref _lastGenuineClickOrKeyTickMs);
        return last > 0 && (Environment.TickCount64 - last) <= windowMs;
    }

    public void ClearPause() => Volatile.Write(ref _lastHumanActivityTickMs, 0);

    private void RunMessageLoop()
    {
        _hookThreadId = Win32.GetCurrentThreadId();
        _mouseHook = Win32.SetWindowsHookExW(Win32.WH_MOUSE_LL, _mouseProc, IntPtr.Zero, 0);
        _keyHook = Win32.SetWindowsHookExW(Win32.WH_KEYBOARD_LL, _keyProc, IntPtr.Zero, 0);
        _fgEventHook = Win32.SetWinEventHook(
            Win32.EVENT_SYSTEM_FOREGROUND,
            Win32.EVENT_SYSTEM_FOREGROUND,
            IntPtr.Zero,
            _fgEventProc,
            0,
            0,
            Win32.WINEVENT_OUTOFCONTEXT | Win32.WINEVENT_SKIPOWNPROCESS);

        while (!_disposed && Win32.GetMessageW(out _, IntPtr.Zero, 0, 0) > 0)
        {
            // Message pump keeps low-level hooks and WinEventHook responsive.
        }

        if (_fgEventHook != IntPtr.Zero) { Win32.UnhookWinEvent(_fgEventHook); _fgEventHook = IntPtr.Zero; }
        if (_mouseHook != IntPtr.Zero) { Win32.UnhookWindowsHookEx(_mouseHook); _mouseHook = IntPtr.Zero; }
        if (_keyHook != IntPtr.Zero) { Win32.UnhookWindowsHookEx(_keyHook); _keyHook = IntPtr.Zero; }
    }

    private void ForegroundChangedCallback(
        IntPtr hWinEventHook,
        uint eventType,
        IntPtr hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        // Only treat a foreground switch as owner-initiated when backed by recent physical click/key input,
        // so app self-activation or Tofu launching a window never falsely marks it as human-used.
        if (_disposed || hwnd == IntPtr.Zero || !HadGenuineHumanClickOrKeyWithin(600)) return;
        var root = Win32.GetAncestor(hwnd, Win32.GA_ROOT);
        var effective = root != IntPtr.Zero ? root : hwnd;
        RecordHumanWindowTouchAsync(effective);
    }

    private IntPtr MouseHookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            var info = Marshal.PtrToStructure<Win32.MSLLHOOKSTRUCT>(lParam);
            var isInjected = (info.flags & (Win32.LLMHF_INJECTED | Win32.LLMHF_LOWER_IL_INJECTED)) != 0 ||
                             info.dwExtraInfo == _ignoreTag;
            if (!isInjected)
            {
                var msg = wParam.ToInt32();
                if (msg is Win32.WM_LBUTTONDOWN or Win32.WM_RBUTTONDOWN or Win32.WM_MBUTTONDOWN or Win32.WM_MOUSEWHEEL or Win32.WM_MOUSEHWHEEL)
                {
                    _anchorX = info.pt.X;
                    _anchorY = info.pt.Y;
                    MarkHumanActivity(isClickOrKey: true);
                    var pt = info.pt;
                    ThreadPool.QueueUserWorkItem(_ => RecordHumanClickOrScrollWindow(pt));
                }
                else if (msg == Win32.WM_MOUSEMOVE)
                {
                    if (_anchorX == int.MinValue)
                    {
                        _anchorX = info.pt.X;
                        _anchorY = info.pt.Y;
                    }
                    else
                    {
                        var deadzone = Math.Clamp(_getPolicy().HumanMouseDeadzonePx, 2, 200);
                        var dx = info.pt.X - _anchorX;
                        var dy = info.pt.Y - _anchorY;
                        if (dx * dx + dy * dy >= deadzone * deadzone)
                        {
                            _anchorX = info.pt.X;
                            _anchorY = info.pt.Y;
                            MarkHumanActivity(isClickOrKey: false);
                        }
                    }
                }
            }
        }
        return Win32.CallNextHookEx(_mouseHook, nCode, wParam, lParam);
    }

    private IntPtr KeyboardHookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            var msg = wParam.ToInt32();
            if (msg is Win32.WM_KEYDOWN or Win32.WM_SYSKEYDOWN)
            {
                var info = Marshal.PtrToStructure<Win32.KBDLLHOOKSTRUCT>(lParam);
                var isInjected = (info.flags & Win32.LLKHF_INJECTED) != 0 || info.dwExtraInfo == _ignoreTag;
                if (!isInjected)
                {
                    MarkHumanActivity(isClickOrKey: true);
                    var fg = Win32.GetForegroundWindow();
                    if (fg != IntPtr.Zero) RecordHumanWindowTouchAsync(fg);

                    if (MatchesEmergencyHotkey((ushort)info.vkCode, _getPolicy().EmergencyStopHotkey))
                    {
                        var now = Environment.TickCount64;
                        if (now - Volatile.Read(ref _lastEmergencyFireTickMs) > 400)
                        {
                            Volatile.Write(ref _lastEmergencyFireTickMs, now);
                            ThreadPool.QueueUserWorkItem(_ => EmergencyStopTriggered?.Invoke());
                        }
                    }
                }
            }
        }
        return Win32.CallNextHookEx(_keyHook, nCode, wParam, lParam);
    }

    private void RecordHumanClickOrScrollWindow(Win32.POINT pt)
    {
        var hit = Win32.WindowFromPoint(pt);
        if (hit != IntPtr.Zero)
        {
            var root = Win32.GetAncestor(hit, Win32.GA_ROOT);
            RecordHumanWindowTouch(root != IntPtr.Zero ? root : hit);
        }
        var fg = Win32.GetForegroundWindow();
        if (fg != IntPtr.Zero) RecordHumanWindowTouch(fg);
    }

    private void RecordHumanWindowTouchAsync(IntPtr hwnd) =>
        ThreadPool.QueueUserWorkItem(_ => RecordHumanWindowTouch(hwnd));

    private void RecordHumanWindowTouch(IntPtr hwnd)
    {
        var now = Environment.TickCount64;
        var hwndLong = hwnd.ToInt64();
        _humanHwndTicks[hwndLong] = now;
        var normProc = GetNormalizedProcessForHwnd(hwnd);
        if (!string.IsNullOrEmpty(normProc))
            _humanProcTicks[normProc] = now;

        // Cancel any in-flight background action targeting this exact window or same app immediately!
        List<CancellationTokenSource>? toCancel = null;
        lock (_targetsLock)
        {
            foreach (var t in _activeTargets)
            {
                var matchesWindow = t.Hwnd == hwndLong;
                var matchesApp = t.YieldOnSameApp && !string.IsNullOrEmpty(t.NormProc) &&
                                 t.NormProc.Equals(normProc, StringComparison.OrdinalIgnoreCase);
                if (matchesWindow || matchesApp)
                {
                    toCancel ??= [];
                    toCancel.Add(t.Cts);
                }
            }
        }
        if (toCancel is not null)
        {
            foreach (var cts in toCancel)
            {
                try { cts.Cancel(); } catch { }
            }
        }
    }

    private void MarkHumanActivity(bool isClickOrKey)
    {
        var now = Environment.TickCount64;
        var prev = Volatile.Read(ref _lastHumanActivityTickMs);
        Volatile.Write(ref _lastHumanActivityTickMs, now);
        if (isClickOrKey) Volatile.Write(ref _lastGenuineClickOrKeyTickMs, now);
        if (now - prev > 500)
            ThreadPool.QueueUserWorkItem(_ => HumanActivityDetected?.Invoke());
    }

    private static string GetNormalizedProcessForHwnd(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return "";
        Win32.GetWindowThreadProcessId(hwnd, out var pid);
        if (pid == 0) return "";
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return UserPolicyConfig.NormalizeProcessName(p.ProcessName);
        }
        catch
        {
            return "";
        }
    }

    private static bool MatchesEmergencyHotkey(ushort pressedVk, string hotkeySpec)
    {
        if (string.IsNullOrWhiteSpace(hotkeySpec)) return false;
        var parts = hotkeySpec.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return false;

        if (!InputController.TryMapKey(parts[^1], out var mainVk) || pressedVk != mainVk)
            return false;

        var needCtrl = false;
        var needAlt = false;
        var needShift = false;
        var needWin = false;
        for (var i = 0; i < parts.Length - 1; i++)
        {
            switch (parts[i].ToLowerInvariant())
            {
                case "ctrl" or "control": needCtrl = true; break;
                case "alt" or "menu": needAlt = true; break;
                case "shift": needShift = true; break;
                case "win" or "meta" or "super": needWin = true; break;
            }
        }

        static bool Down(int vk) => (Win32.GetAsyncKeyState(vk) & 0x8000) != 0;
        var ctrlDown = Down(0x11) || Down(0xA2) || Down(0xA3);
        var altDown = Down(0x12) || Down(0xA4) || Down(0xA5);
        var shiftDown = Down(0x10) || Down(0xA0) || Down(0xA1);
        var winDown = Down(0x5B) || Down(0x5C);

        return (!needCtrl || ctrlDown) &&
               (!needAlt || altDown) &&
               (!needShift || shiftDown) &&
               (!needWin || winDown);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_hookThreadId != 0)
            Win32.PostThreadMessageW(_hookThreadId, Win32.WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
        try { _hookThread.Join(1000); } catch { }
    }
}
