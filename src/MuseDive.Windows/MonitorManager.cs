// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

public sealed class MonitorManager
{
    public IReadOnlyList<MonitorInfo> GetMonitors()
    {
        var list = new List<MonitorInfo>();
        var idx = 0;
        Win32.EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, (IntPtr hMon, IntPtr _, ref Win32.RECT _, IntPtr _) =>
        {
            var info = new Win32.MONITORINFOEX { cbSize = Marshal.SizeOf<Win32.MONITORINFOEX>() };
            if (!Win32.GetMonitorInfoW(hMon, ref info)) return true;

            uint dpiX = 96, dpiY = 96;
            try
            {
                if (Win32.GetDpiForMonitor(hMon, Win32.MDT_EFFECTIVE_DPI, out var x, out var y) == 0 && x > 0 && y > 0)
                {
                    dpiX = x;
                    dpiY = y;
                }
            }
            catch
            {
                // Fallback to 96 DPI if shcore call fails.
            }

            var bounds = new RectPx(info.rcMonitor.Left, info.rcMonitor.Top, info.rcMonitor.Right, info.rcMonitor.Bottom);
            var work = new RectPx(info.rcWork.Left, info.rcWork.Top, info.rcWork.Right, info.rcWork.Bottom);
            var primary = (info.dwFlags & Win32.MONITORINFOF_PRIMARY) != 0;
            list.Add(new MonitorInfo($"mon{idx++}", info.szDevice, primary, bounds, work, (int)dpiX, (int)dpiY));
            return true;
        }, IntPtr.Zero);

        if (list.Count == 0)
        {
            var x = Win32.GetSystemMetrics(Win32.SM_XVIRTUALSCREEN);
            var y = Win32.GetSystemMetrics(Win32.SM_YVIRTUALSCREEN);
            var w = Math.Max(1, Win32.GetSystemMetrics(Win32.SM_CXVIRTUALSCREEN));
            var h = Math.Max(1, Win32.GetSystemMetrics(Win32.SM_CYVIRTUALSCREEN));
            var r = new RectPx(x, y, x + w, y + h);
            list.Add(new MonitorInfo("mon0", "DISPLAY", true, r, r, 96, 96));
        }

        return list;
    }

    public string FindMonitorId(RectPx rect, IReadOnlyList<MonitorInfo> monitors)
    {
        var cx = rect.CenterX;
        var cy = rect.CenterY;
        var exact = monitors.FirstOrDefault(m =>
            cx >= m.BoundsPx.Left && cx < m.BoundsPx.Right &&
            cy >= m.BoundsPx.Top && cy < m.BoundsPx.Bottom);
        return exact?.Id ?? monitors.FirstOrDefault(m => m.Primary)?.Id ?? "mon0";
    }
}
