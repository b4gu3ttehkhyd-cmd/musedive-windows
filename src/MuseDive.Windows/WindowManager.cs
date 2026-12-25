// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

public sealed class WindowManager(MonitorManager monitors)
{
    private readonly ConcurrentDictionary<long, byte> _selfWindows = new();
    private readonly int _selfPid = Environment.ProcessId;

    public void RegisterSelfWindow(IntPtr hwnd)
    {
        if (hwnd != IntPtr.Zero) _selfWindows[hwnd.ToInt64()] = 1;
    }

    public void UnregisterSelfWindow(IntPtr hwnd) => _selfWindows.TryRemove(hwnd.ToInt64(), out _);

    public bool IsSelfWindow(long hwnd)
    {
        if (_selfWindows.ContainsKey(hwnd)) return true;
        if (hwnd == 0) return false;
        Win32.GetWindowThreadProcessId((IntPtr)hwnd, out var pid);
        return pid == (uint)_selfPid;
    }

    public WindowInfo? GetForegroundWindow()
    {
        var hwnd = Win32.GetForegroundWindow();
        if (hwnd == IntPtr.Zero) return null;
        return BuildInfo(hwnd, hwnd, monitors.GetMonitors());
    }

    public WindowInfo? GetWindowByHandle(long hwndLong)
    {
        var hwnd = (IntPtr)hwndLong;
        if (hwnd == IntPtr.Zero || !Win32.IsWindow(hwnd)) return null;
        var fg = Win32.GetForegroundWindow();
        return BuildInfo(hwnd, fg, monitors.GetMonitors());
    }

    public IReadOnlyList<WindowInfo> GetTopLevelWindows()
    {
        var monList = monitors.GetMonitors();
        var fg = Win32.GetForegroundWindow();
        var results = new List<WindowInfo>();

        Win32.EnumWindows((hwnd, _) =>
        {
            if (!Win32.IsWindowVisible(hwnd)) return true;
            if (IsCloaked(hwnd)) return true;
            var titleLen = Win32.GetWindowTextLengthW(hwnd);
            if (titleLen <= 0) return true;
            var info = BuildInfo(hwnd, fg, monList);
            if (info is not null && info.BoundsPx.Width > 0 && info.BoundsPx.Height > 0)
                results.Add(info);
            return true;
        }, IntPtr.Zero);

        return results;
    }

    public (bool Ok, string? Error) ControlWindow(long hwndLong, string action, int? x, int? y, int? width, int? height)
    {
        var hwnd = (IntPtr)hwndLong;
        if (hwnd == IntPtr.Zero || !Win32.IsWindow(hwnd)) return (false, "window_not_found");
        if (IsSelfWindow(hwndLong)) return (false, "self_window_protected");

        Win32.GetWindowThreadProcessId(hwnd, out var pid);
        if (Win32.IsProcessElevated(pid))
            return (false, "elevated_window_requires_user");

        switch (action)
        {
            case "focus":
                return (FocusWindow(hwnd), null);
            case "restore_background":
                // Unminimize / restore cleanly WITHOUT stealing foreground focus from the owner.
                Win32.ShowWindow(hwnd, Win32.SW_SHOWNOACTIVATE);
                Win32.SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0,
                    Win32.SWP_NOMOVE | Win32.SWP_NOSIZE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
                return (true, null);
            case "minimize":
                Win32.ShowWindow(hwnd, Win32.SW_SHOWMINNOACTIVE);
                return (true, null);
            case "maximize":
                Win32.ShowWindow(hwnd, Win32.SW_SHOWMAXIMIZED);
                return (true, null);
            case "restore":
                Win32.ShowWindow(hwnd, Win32.SW_SHOWNOACTIVATE);
                return (true, null);
            case "close":
                Win32.PostMessageW(hwnd, Win32.WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                return (true, null);
            case "move":
                if (x is null || y is null) return (false, "x and y are required for move");
                Win32.ShowWindow(hwnd, Win32.SW_SHOWNOACTIVATE);
                return (Win32.SetWindowPos(hwnd, IntPtr.Zero, x.Value, y.Value, 0, 0,
                    Win32.SWP_NOSIZE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE), null);
            case "resize":
                if (width is null || height is null || width <= 0 || height <= 0) return (false, "positive width and height required for resize");
                Win32.ShowWindow(hwnd, Win32.SW_SHOWNOACTIVATE);
                return (Win32.SetWindowPos(hwnd, IntPtr.Zero, 0, 0, width.Value, height.Value,
                    Win32.SWP_NOMOVE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE), null);
            default:
                return (false, $"unsupported_action:{action}");
        }
    }

    public bool AnyBlockedWindowIntersects(RectPx captureRegion, UserPolicyConfig policy)
    {
        var fg = Win32.GetForegroundWindow();
        var monList = monitors.GetMonitors();
        var blocked = false;
        Win32.EnumWindows((hwnd, _) =>
        {
            if (!Win32.IsWindowVisible(hwnd) || IsCloaked(hwnd)) return true;
            var info = BuildInfo(hwnd, fg, monList);
            if (info is null || info.State == "minimized") return true;
            if (!IsSelfWindow(info.Hwnd) && policy.IsBlockedProcess(info.ProcessName) && info.BoundsPx.Intersects(captureRegion))
            {
                blocked = true;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return blocked;
    }

    private static bool FocusWindow(IntPtr target)
    {
        var placement = new Win32.WINDOWPLACEMENT { length = Marshal.SizeOf<Win32.WINDOWPLACEMENT>() };
        if (Win32.GetWindowPlacement(target, ref placement) && placement.showCmd == Win32.SW_SHOWMINIMIZED)
            Win32.ShowWindow(target, Win32.SW_RESTORE);

        if (Win32.SetForegroundWindow(target)) return true;

        var fg = Win32.GetForegroundWindow();
        var fgThread = fg != IntPtr.Zero ? Win32.GetWindowThreadProcessId(fg, out _) : 0;
        var targetThread = Win32.GetWindowThreadProcessId(target, out _);
        var curThread = Win32.GetCurrentThreadId();
        var attachedFg = false;
        var attachedTarget = false;
        try
        {
            if (fgThread != 0 && fgThread != curThread) attachedFg = Win32.AttachThreadInput(curThread, fgThread, true);
            if (targetThread != 0 && targetThread != curThread) attachedTarget = Win32.AttachThreadInput(curThread, targetThread, true);
            return Win32.SetForegroundWindow(target);
        }
        finally
        {
            if (attachedTarget) Win32.AttachThreadInput(curThread, targetThread, false);
            if (attachedFg) Win32.AttachThreadInput(curThread, fgThread, false);
        }
    }

    private WindowInfo? BuildInfo(IntPtr hwnd, IntPtr fg, IReadOnlyList<MonitorInfo> monList)
    {
        var len = Win32.GetWindowTextLengthW(hwnd);
        var sb = new StringBuilder(Math.Max(1, len + 1));
        if (len > 0) Win32.GetWindowTextW(hwnd, sb, sb.Capacity);
        var title = sb.ToString();

        Win32.GetWindowThreadProcessId(hwnd, out var pid);
        if (pid == 0) return null;

        var procName = "";
        try
        {
            using var p = Process.GetProcessById((int)pid);
            procName = p.ProcessName;
        }
        catch
        {
            procName = $"pid-{pid}";
        }

        if (Win32.DwmGetWindowAttribute(hwnd, Win32.DWMWA_EXTENDED_FRAME_BOUNDS, out Win32.RECT rect, Marshal.SizeOf<Win32.RECT>()) != 0)
        {
            if (!Win32.GetWindowRect(hwnd, out rect)) return null;
        }

        var bounds = new RectPx(rect.Left, rect.Top, rect.Right, rect.Bottom);
        var placement = new Win32.WINDOWPLACEMENT { length = Marshal.SizeOf<Win32.WINDOWPLACEMENT>() };
        var state = "normal";
        if (Win32.GetWindowPlacement(hwnd, ref placement))
        {
            state = placement.showCmd switch
            {
                Win32.SW_SHOWMINIMIZED => "minimized",
                Win32.SW_SHOWMAXIMIZED => "maximized",
                _ => "normal",
            };
        }
        var monId = monitors.FindMonitorId(bounds, monList);
        var elevated = Win32.IsProcessElevated(pid);
        return new WindowInfo(hwnd.ToInt64(), title, procName, (int)pid, bounds, monId, state, hwnd == fg, elevated);
    }

    private static bool IsCloaked(IntPtr hwnd) =>
        Win32.DwmGetWindowAttribute(hwnd, Win32.DWMWA_CLOAKED, out int cloaked, sizeof(int)) == 0 && cloaked != 0;
}
