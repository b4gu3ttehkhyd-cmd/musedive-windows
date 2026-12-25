// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

/// <summary>
/// Multi-monitor and Per-Monitor DPI v2 coordinate math, including negative left/top monitor origins
/// and exact Win32 SendInput MOUSEEVENTF_VIRTUALDESK normalization (0..65535).
/// </summary>
public static class CoordinateMath
{
    public static RectPx ComputeVirtualBounds(IReadOnlyList<MonitorInfo> monitors)
    {
        if (monitors.Count == 0) return new RectPx(0, 0, 1920, 1080);
        return new RectPx(
            Left: monitors.Min(m => m.BoundsPx.Left),
            Top: monitors.Min(m => m.BoundsPx.Top),
            Right: monitors.Max(m => m.BoundsPx.Right),
            Bottom: monitors.Max(m => m.BoundsPx.Bottom));
    }

    /// <summary>
    /// Converts a virtual-desktop physical pixel point (x, y) to Win32 SendInput absolute coordinates
    /// in [0, 65535] when paired with MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK.
    /// </summary>
    public static (int AbsX, int AbsY) ToSendInputVirtualAbsolute(int x, int y, RectPx virtualBounds)
    {
        var width = Math.Max(2, virtualBounds.Width);
        var height = Math.Max(2, virtualBounds.Height);
        var clampedX = Math.Clamp(x, virtualBounds.Left, virtualBounds.Right - 1);
        var clampedY = Math.Clamp(y, virtualBounds.Top, virtualBounds.Bottom - 1);

        var normX = (long)(clampedX - virtualBounds.Left) * 65535L / (width - 1);
        var normY = (long)(clampedY - virtualBounds.Top) * 65535L / (height - 1);
        return ((int)Math.Clamp(normX, 0, 65535), (int)Math.Clamp(normY, 0, 65535));
    }

    /// <summary>
    /// Resolves (x, y) given optional monitorId (monitor-local physical px or logical dp when useDip=true).
    /// </summary>
    public static (int X, int Y)? ResolvePoint(
        double x,
        double y,
        string? monitorId,
        bool useDip,
        IReadOnlyList<MonitorInfo> monitors)
    {
        if (string.IsNullOrWhiteSpace(monitorId))
        {
            if (useDip)
            {
                var primary = monitors.FirstOrDefault(m => m.Primary) ?? monitors.FirstOrDefault();
                var scale = primary?.Scale ?? 1.0;
                return ((int)Math.Round(x * scale), (int)Math.Round(y * scale));
            }
            return ((int)Math.Round(x), (int)Math.Round(y));
        }

        var mon = monitors.FirstOrDefault(m => m.Id.Equals(monitorId, StringComparison.OrdinalIgnoreCase));
        if (mon is null) return null;
        var factor = useDip ? mon.Scale : 1.0;
        return (mon.BoundsPx.Left + (int)Math.Round(x * factor), mon.BoundsPx.Top + (int)Math.Round(y * factor));
    }

    public static RectPx? ClampRegion(RectPx requested, RectPx virtualBounds)
    {
        var left = Math.Max(requested.Left, virtualBounds.Left);
        var top = Math.Max(requested.Top, virtualBounds.Top);
        var right = Math.Min(requested.Right, virtualBounds.Right);
        var bottom = Math.Min(requested.Bottom, virtualBounds.Bottom);
        if (right <= left || bottom <= top) return null;
        return new RectPx(left, top, right, bottom);
    }
}
