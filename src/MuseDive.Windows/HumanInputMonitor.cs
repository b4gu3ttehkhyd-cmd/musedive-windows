// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Low-level WH_MOUSE_LL and WH_KEYBOARD_LL hook thread that:
/// 1) Detects genuine human typing/mouse input (strictly ignoring injected / MuseDive-tagged events)
///    to auto-pause remote commands while Jeffrey is actively using his laptop.
/// 2) Fires the global Emergency Stop hotkey immediately even while a command is running.
/// 3) Tracks LastGenuineHumanClickTickMs so local confirmation dialogs reject spoofed clicks.
/// </summary>
public sealed class HumanInputMonitor : IDisposable
{
    private readonly UIntPtr _ignoreTag;
    private readonly Func<UserPolicyConfig> _getPolicy;
    private readonly Win32.LowLevelHookProc _mouseProc;
    private readonly Win32.LowLevelHookProc _keyProc;
    private readonly Thread _hookThread;
    private uint _hookThreadId;
    private IntPtr _mouseHook;
    private IntPtr _keyHook;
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

        while (!_disposed && Win32.GetMessageW(out _, IntPtr.Zero, 0, 0) > 0)
        {
            // Message pump keeps low-level hooks responsive.
        }

        if (_mouseHook != IntPtr.Zero) { Win32.UnhookWindowsHookEx(_mouseHook); _mouseHook = IntPtr.Zero; }
        if (_keyHook != IntPtr.Zero) { Win32.UnhookWindowsHookEx(_keyHook); _keyHook = IntPtr.Zero; }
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
                if (msg is Win32.WM_LBUTTONDOWN or Win32.WM_RBUTTONDOWN or Win32.WM_MBUTTONDOWN or Win32.WM_MOUSEWHEEL)
                {
                    _anchorX = info.pt.X;
                    _anchorY = info.pt.Y;
                    MarkHumanActivity(isClickOrKey: true);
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

    private void MarkHumanActivity(bool isClickOrKey)
    {
        var now = Environment.TickCount64;
        var prev = Volatile.Read(ref _lastHumanActivityTickMs);
        Volatile.Write(ref _lastHumanActivityTickMs, now);
        if (isClickOrKey) Volatile.Write(ref _lastGenuineClickOrKeyTickMs, now);
        if (now - prev > 500)
            ThreadPool.QueueUserWorkItem(_ => HumanActivityDetected?.Invoke());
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
