// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Sends multi-monitor virtual-desktop pointer and Unicode/hotkey keyboard input via Win32 SendInput.
/// Tags every event with a per-session random dwExtraInfo so HumanInputMonitor never self-triggers,
/// tracks held keys/buttons so Emergency Stop releases everything immediately, and notifies the cursor overlay.
/// </summary>
public sealed class InputController(MonitorManager monitors, Func<bool> isHumanActivityPaused)
{
    private readonly object _heldLock = new();
    private readonly HashSet<ushort> _heldKeys = [];
    private readonly HashSet<string> _heldButtons = [];

    public UIntPtr InputTag { get; } = GenerateTag();

    /// <summary>Fired on pointer actions (x, y, kind: click|right_click|drag|scroll|zoom) for the fading cursor overlay.</summary>
    public event Action<int, int, string>? PointerVisual;

    public async Task<(bool Ok, string? Error)> ClickAsync(
        int x,
        int y,
        string button,
        int clicks,
        IReadOnlyList<string> modifiers,
        CancellationToken ct)
    {
        var modVks = new List<ushort>();
        foreach (var m in modifiers)
        {
            if (!TryMapKey(m, out var vk)) return (false, $"unknown_modifier:{m}");
            modVks.Add(vk);
        }

        var (downFlag, upFlag) = ButtonFlags(button);
        var vBounds = CoordinateMath.ComputeVirtualBounds(monitors.GetMonitors());
        var (absX, absY) = CoordinateMath.ToSendInputVirtualAbsolute(x, y, vBounds);

        PointerVisual?.Invoke(x, y, button == "right" ? "right_click" : "click");

        try
        {
            foreach (var vk in modVks) KeyDown(vk);
            SendMouse(absX, absY, 0, Win32.MOUSEEVENTF_MOVE | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);

            for (var i = 0; i < clicks; i++)
            {
                ct.ThrowIfCancellationRequested();
                MouseButtonDown(button, absX, absY, downFlag);
                await Task.Delay(25, ct).ConfigureAwait(false);
                MouseButtonUp(button, absX, absY, upFlag);
                if (i + 1 < clicks) await Task.Delay(45, ct).ConfigureAwait(false);
            }

            return (true, null);
        }
        finally
        {
            for (var i = modVks.Count - 1; i >= 0; i--) KeyUp(modVks[i]);
        }
    }

    public async Task<(bool Ok, string? Error)> DragAsync(
        int fromX,
        int fromY,
        int toX,
        int toY,
        string button,
        int durationMs,
        CancellationToken ct)
    {
        var (downFlag, upFlag) = ButtonFlags(button);
        var vBounds = CoordinateMath.ComputeVirtualBounds(monitors.GetMonitors());
        var (startAx, startAy) = CoordinateMath.ToSendInputVirtualAbsolute(fromX, fromY, vBounds);
        var (endAx, endAy) = CoordinateMath.ToSendInputVirtualAbsolute(toX, toY, vBounds);

        var steps = Math.Clamp(durationMs / 16, 8, 120);
        var stepDelay = Math.Max(4, durationMs / steps);

        PointerVisual?.Invoke(fromX, fromY, "drag");
        try
        {
            SendMouse(startAx, startAy, 0, Win32.MOUSEEVENTF_MOVE | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
            await Task.Delay(20, ct).ConfigureAwait(false);
            MouseButtonDown(button, startAx, startAy, downFlag);

            for (var i = 1; i <= steps; i++)
            {
                ct.ThrowIfCancellationRequested();
                if (isHumanActivityPaused())
                    return (false, "user_active_paused");

                var t = (double)i / steps;
                var curX = (int)Math.Round(fromX + (toX - fromX) * t);
                var curY = (int)Math.Round(fromY + (toY - fromY) * t);
                var (ax, ay) = CoordinateMath.ToSendInputVirtualAbsolute(curX, curY, vBounds);
                SendMouse(ax, ay, 0, Win32.MOUSEEVENTF_MOVE | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
                if (i == steps) PointerVisual?.Invoke(curX, curY, "drag");
                await Task.Delay(stepDelay, ct).ConfigureAwait(false);
            }

            MouseButtonUp(button, endAx, endAy, upFlag);
            return (true, null);
        }
        finally
        {
            ReleaseMouseButtonIfHeld(button, upFlag);
        }
    }

    public async Task<(bool Ok, string? Error)> ScrollAsync(int? x, int? y, int deltaY, int deltaX, CancellationToken ct)
    {
        if (x is not null && y is not null)
        {
            var vBounds = CoordinateMath.ComputeVirtualBounds(monitors.GetMonitors());
            var (ax, ay) = CoordinateMath.ToSendInputVirtualAbsolute(x.Value, y.Value, vBounds);
            SendMouse(ax, ay, 0, Win32.MOUSEEVENTF_MOVE | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
            PointerVisual?.Invoke(x.Value, y.Value, "scroll");
            await Task.Delay(15, ct).ConfigureAwait(false);
        }

        if (deltaY != 0)
            SendMouse(0, 0, deltaY * 120, Win32.MOUSEEVENTF_WHEEL);
        if (deltaX != 0)
            SendMouse(0, 0, deltaX * 120, Win32.MOUSEEVENTF_HWHEEL);

        return (true, null);
    }

    public async Task<(bool Ok, string? Error)> ZoomAsync(int? x, int? y, int steps, CancellationToken ct)
    {
        if (x is not null && y is not null)
        {
            var vBounds = CoordinateMath.ComputeVirtualBounds(monitors.GetMonitors());
            var (ax, ay) = CoordinateMath.ToSendInputVirtualAbsolute(x.Value, y.Value, vBounds);
            SendMouse(ax, ay, 0, Win32.MOUSEEVENTF_MOVE | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
            PointerVisual?.Invoke(x.Value, y.Value, "zoom");
            await Task.Delay(15, ct).ConfigureAwait(false);
        }

        const ushort vkControl = 0x11;
        try
        {
            KeyDown(vkControl);
            await Task.Delay(15, ct).ConfigureAwait(false);
            var sign = steps > 0 ? 1 : -1;
            for (var i = 0; i < Math.Abs(steps); i++)
            {
                ct.ThrowIfCancellationRequested();
                SendMouse(0, 0, sign * 120, Win32.MOUSEEVENTF_WHEEL);
                await Task.Delay(25, ct).ConfigureAwait(false);
            }
            return (true, null);
        }
        finally
        {
            KeyUp(vkControl);
        }
    }

    public async Task<(bool Ok, string? Error)> TypeTextAsync(string text, bool pressEnter, bool clearFirst, CancellationToken ct)
    {
        if (clearFirst)
        {
            await SendKeyChordAsync("ctrl+a", ct).ConfigureAwait(false);
            await Task.Delay(20, ct).ConfigureAwait(false);
            TapVirtualKey(0x08); // Backspace
            await Task.Delay(20, ct).ConfigureAwait(false);
        }

        var batch = new List<Win32.INPUT>(64);
        for (var i = 0; i < text.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            if (isHumanActivityPaused()) return (false, "user_active_paused");

            var ch = text[i];
            if (ch == '\r')
            {
                if (i + 1 < text.Length && text[i + 1] == '\n') continue;
                AddVirtualKeyTap(batch, 0x0D);
            }
            else if (ch == '\n')
            {
                AddVirtualKeyTap(batch, 0x0D);
            }
            else if (ch == '\t')
            {
                AddVirtualKeyTap(batch, 0x09);
            }
            else
            {
                batch.Add(MakeUnicodeInput(ch, keyUp: false));
                batch.Add(MakeUnicodeInput(ch, keyUp: true));
            }

            if (batch.Count >= 60)
            {
                FlushInputs(batch);
                await Task.Delay(8, ct).ConfigureAwait(false);
            }
        }

        if (batch.Count > 0) FlushInputs(batch);

        if (pressEnter)
        {
            await Task.Delay(20, ct).ConfigureAwait(false);
            TapVirtualKey(0x0D);
        }
        return (true, null);
    }

    public async Task<(bool Ok, string? Error)> SendKeyChordAsync(string keySpec, CancellationToken ct)
    {
        var parts = keySpec.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return (false, "empty_key");

        var vks = new List<ushort>(parts.Length);
        foreach (var part in parts)
        {
            if (!TryMapKey(part, out var vk)) return (false, $"unknown_key:{part}");
            vks.Add(vk);
        }

        var modifiers = vks.Take(vks.Count - 1).ToList();
        var mainKey = vks[^1];

        try
        {
            foreach (var mod in modifiers) KeyDown(mod);
            if (modifiers.Count > 0) await Task.Delay(15, ct).ConfigureAwait(false);
            KeyDown(mainKey);
            await Task.Delay(20, ct).ConfigureAwait(false);
            KeyUp(mainKey);
            return (true, null);
        }
        finally
        {
            for (var i = modifiers.Count - 1; i >= 0; i--) KeyUp(modifiers[i]);
        }
    }

    public void ReleaseAllHeldInput()
    {
        ushort[] keys;
        string[] buttons;
        lock (_heldLock)
        {
            keys = _heldKeys.ToArray();
            buttons = _heldButtons.ToArray();
            _heldKeys.Clear();
            _heldButtons.Clear();
        }

        foreach (var btn in buttons)
        {
            var (_, upFlag) = ButtonFlags(btn);
            SendMouse(0, 0, 0, upFlag);
        }
        foreach (var vk in keys)
        {
            SendKeyEvent(vk, keyUp: true);
        }
    }

    private void MouseButtonDown(string button, int absX, int absY, uint downFlag)
    {
        lock (_heldLock) _heldButtons.Add(button);
        SendMouse(absX, absY, 0, downFlag | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
    }

    private void MouseButtonUp(string button, int absX, int absY, uint upFlag)
    {
        lock (_heldLock) _heldButtons.Remove(button);
        SendMouse(absX, absY, 0, upFlag | Win32.MOUSEEVENTF_ABSOLUTE | Win32.MOUSEEVENTF_VIRTUALDESK);
    }

    private void ReleaseMouseButtonIfHeld(string button, uint upFlag)
    {
        bool wasHeld;
        lock (_heldLock) wasHeld = _heldButtons.Remove(button);
        if (wasHeld) SendMouse(0, 0, 0, upFlag);
    }

    private void KeyDown(ushort vk)
    {
        lock (_heldLock) _heldKeys.Add(vk);
        SendKeyEvent(vk, keyUp: false);
    }

    private void KeyUp(ushort vk)
    {
        lock (_heldLock) _heldKeys.Remove(vk);
        SendKeyEvent(vk, keyUp: true);
    }

    private void TapVirtualKey(ushort vk)
    {
        var arr = new[] { MakeVirtualKeyInput(vk, keyUp: false), MakeVirtualKeyInput(vk, keyUp: true) };
        Win32.SendInput((uint)arr.Length, arr, Marshal.SizeOf<Win32.INPUT>());
    }

    private void AddVirtualKeyTap(List<Win32.INPUT> batch, ushort vk)
    {
        batch.Add(MakeVirtualKeyInput(vk, keyUp: false));
        batch.Add(MakeVirtualKeyInput(vk, keyUp: true));
    }

    private void SendKeyEvent(ushort vk, bool keyUp)
    {
        var arr = new[] { MakeVirtualKeyInput(vk, keyUp) };
        Win32.SendInput(1, arr, Marshal.SizeOf<Win32.INPUT>());
    }

    private void SendMouse(int dx, int dy, int mouseData, uint flags)
    {
        var arr = new[]
        {
            new Win32.INPUT
            {
                type = Win32.INPUT_MOUSE,
                U = new Win32.INPUTUNION
                {
                    mi = new Win32.MOUSEINPUT
                    {
                        dx = dx,
                        dy = dy,
                        mouseData = mouseData,
                        dwFlags = flags,
                        dwExtraInfo = InputTag,
                    },
                },
            },
        };
        Win32.SendInput(1, arr, Marshal.SizeOf<Win32.INPUT>());
    }

    private void FlushInputs(List<Win32.INPUT> batch)
    {
        var arr = batch.ToArray();
        batch.Clear();
        Win32.SendInput((uint)arr.Length, arr, Marshal.SizeOf<Win32.INPUT>());
    }

    private Win32.INPUT MakeVirtualKeyInput(ushort vk, bool keyUp)
    {
        var flags = (keyUp ? Win32.KEYEVENTF_KEYUP : 0u) | (IsExtendedKey(vk) ? Win32.KEYEVENTF_EXTENDEDKEY : 0u);
        var scan = (ushort)Win32.MapVirtualKeyW(vk, 0);
        return new Win32.INPUT
        {
            type = Win32.INPUT_KEYBOARD,
            U = new Win32.INPUTUNION
            {
                ki = new Win32.KEYBDINPUT
                {
                    wVk = vk,
                    wScan = scan,
                    dwFlags = flags,
                    dwExtraInfo = InputTag,
                },
            },
        };
    }

    private Win32.INPUT MakeUnicodeInput(char ch, bool keyUp) => new()
    {
        type = Win32.INPUT_KEYBOARD,
        U = new Win32.INPUTUNION
        {
            ki = new Win32.KEYBDINPUT
            {
                wVk = 0,
                wScan = ch,
                dwFlags = Win32.KEYEVENTF_UNICODE | (keyUp ? Win32.KEYEVENTF_KEYUP : 0u),
                dwExtraInfo = InputTag,
            },
        },
    };

    private static (uint Down, uint Up) ButtonFlags(string button) => button switch
    {
        "right" => (Win32.MOUSEEVENTF_RIGHTDOWN, Win32.MOUSEEVENTF_RIGHTUP),
        "middle" => (Win32.MOUSEEVENTF_MIDDLEDOWN, Win32.MOUSEEVENTF_MIDDLEUP),
        _ => (Win32.MOUSEEVENTF_LEFTDOWN, Win32.MOUSEEVENTF_LEFTUP),
    };

    private static bool IsExtendedKey(ushort vk) => vk is
        0x21 or 0x22 or 0x23 or 0x24 or 0x25 or 0x26 or 0x27 or 0x28 or // PgUp/Dn/End/Home/Arrows
        0x2D or 0x2E or // Insert/Delete
        0x5B or 0x5C or 0x5D or // LWin/RWin/Apps
        0xA3 or 0xA5 or // RCtrl/RAlt
        0xAD or 0xAE or 0xAF or 0xB0 or 0xB1 or 0xB2 or 0xB3; // Media keys

    public static bool TryMapKey(string raw, out ushort vk)
    {
        var k = raw.Trim().ToLowerInvariant();
        if (k.Length == 1)
        {
            var c = k[0];
            if (c is >= 'a' and <= 'z') { vk = (ushort)(0x41 + (c - 'a')); return true; }
            if (c is >= '0' and <= '9') { vk = (ushort)(0x30 + (c - '0')); return true; }
            vk = c switch
            {
                '-' => 0xBD, '=' => 0xBB, '[' => 0xDB, ']' => 0xDD, '\\' => 0xDC,
                ';' => 0xBA, '\'' => 0xDE, ',' => 0xBC, '.' => 0xBE, '/' => 0xBF, '`' => 0xC0,
                ' ' => 0x20,
                _ => 0,
            };
            if (vk != 0) return true;
        }

        if (k.StartsWith('f') && int.TryParse(k[1..], out var fn) && fn is >= 1 and <= 24)
        {
            vk = (ushort)(0x70 + fn - 1);
            return true;
        }

        vk = k switch
        {
            "ctrl" or "control" or "lctrl" => 0x11,
            "rctrl" => 0xA3,
            "shift" or "lshift" => 0x10,
            "rshift" => 0xA1,
            "alt" or "menu" or "lalt" => 0x12,
            "ralt" => 0xA5,
            "win" or "lwin" or "meta" or "super" => 0x5B,
            "rwin" => 0x5C,
            "apps" or "context" => 0x5D,
            "enter" or "return" => 0x0D,
            "esc" or "escape" => 0x1B,
            "tab" => 0x09,
            "space" or "spacebar" => 0x20,
            "backspace" or "bs" => 0x08,
            "delete" or "del" => 0x2E,
            "insert" or "ins" => 0x2D,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" or "pgup" => 0x21,
            "pagedown" or "pgdn" => 0x22,
            "left" => 0x25,
            "up" => 0x26,
            "right" => 0x27,
            "down" => 0x28,
            "capslock" => 0x14,
            "printscreen" or "prtsc" => 0x2C,
            "pause" => 0x13,
            "mute" or "volume_mute" => 0xAD,
            "volume_down" or "voldown" => 0xAE,
            "volume_up" or "volup" => 0xAF,
            "next_track" or "media_next" => 0xB0,
            "prev_track" or "previous_track" or "media_prev" => 0xB1,
            "stop" or "media_stop" => 0xB2,
            "play_pause" or "media_play_pause" => 0xB3,
            "browser_back" => 0xA6,
            "browser_forward" => 0xA7,
            "browser_refresh" => 0xA8,
            _ => 0,
        };
        return vk != 0;
    }

    private static UIntPtr GenerateTag()
    {
        var buf = RandomNumberGenerator.GetBytes(8);
        var val = BitConverter.ToUInt64(buf) & 0x7FFF_FFFF_FFFF_FFFFUL;
        if (val == 0) val = 0x4D55_5345;
        return new UIntPtr(val);
    }
}
