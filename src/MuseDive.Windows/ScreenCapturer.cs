// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// On-demand screenshot capturer supporting full virtual desktop, individual monitor, single window
/// (via PrintWindow without stealing focus when supported), and arbitrary virtual-desktop region.
/// Never runs passively; always refuses secure desktop or blocked-app intersections.
/// </summary>
public sealed class ScreenCapturer(
    MonitorManager monitors,
    WindowManager windows,
    Func<UserPolicyConfig> getPolicy)
{
    public Task<ScreenshotResult> CaptureAsync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent,
        CancellationToken ct) =>
        Task.Run(() => CaptureSync(mode, monitorId, hwnd, region, maxSide, qualityPercent), ct);

    private ScreenshotResult CaptureSync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent)
    {
        var emptyRect = new RectPx(0, 0, 0, 0);
        if (Win32.IsSecureDesktopActive())
            return new ScreenshotResult(false, null, 0, 0, emptyRect, "secure_desktop_active");

        var monList = monitors.GetMonitors();
        var virtualBounds = CoordinateMath.ComputeVirtualBounds(monList);
        var policy = getPolicy();

        if (mode == "window")
        {
            var target = hwnd.HasValue ? (IntPtr)hwnd.Value : Win32.GetForegroundWindow();
            if (target == IntPtr.Zero || !Win32.IsWindow(target))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_not_found");
            if (windows.IsSelfWindow(target.ToInt64()))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "self_window_protected");

            Win32.GetWindowThreadProcessId(target, out var pid);
            var procName = GetProcessName(pid);
            if (policy.IsBlockedProcess(procName))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "blocked_app");

            var placement = new Win32.WINDOWPLACEMENT { length = Marshal.SizeOf<Win32.WINDOWPLACEMENT>() };
            if (Win32.GetWindowPlacement(target, ref placement) && placement.showCmd == Win32.SW_SHOWMINIMIZED)
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_minimized");

            if (!Win32.GetWindowRect(target, out var rect))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_rect_unavailable");

            var wBounds = new RectPx(rect.Left, rect.Top, rect.Right, rect.Bottom);
            if (wBounds.Width <= 0 || wBounds.Height <= 0)
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_empty");

            using var winBmp = new Bitmap(wBounds.Width, wBounds.Height, PixelFormat.Format32bppArgb);
            var printed = false;
            using (var g = Graphics.FromImage(winBmp))
            {
                var hdc = g.GetHdc();
                try
                {
                    printed = Win32.PrintWindow(target, hdc, Win32.PW_RENDERFULLCONTENT);
                }
                finally
                {
                    g.ReleaseHdc(hdc);
                }
            }

            if (!printed)
            {
                var clamped = CoordinateMath.ClampRegion(wBounds, virtualBounds);
                if (clamped is null)
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_offscreen");
                if (windows.AnyBlockedWindowIntersects(clamped, policy))
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "blocked_app_visible");
                return CaptureScreenRect(clamped, maxSide, qualityPercent);
            }

            return EncodeBitmap(winBmp, wBounds, maxSide, qualityPercent);
        }

        RectPx targetRect;
        switch (mode)
        {
            case "monitor":
                var mon = string.IsNullOrWhiteSpace(monitorId)
                    ? monList.FirstOrDefault(m => m.Primary) ?? monList[0]
                    : monList.FirstOrDefault(m => m.Id.Equals(monitorId, StringComparison.OrdinalIgnoreCase));
                if (mon is null)
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, $"unknown_monitor:{monitorId}");
                targetRect = mon.BoundsPx;
                break;

            case "region":
                if (region is null)
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "missing_region");
                var clampedRegion = CoordinateMath.ClampRegion(region, virtualBounds);
                if (clampedRegion is null)
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "region_out_of_bounds");
                targetRect = clampedRegion;
                break;

            default:
                targetRect = virtualBounds;
                break;
        }

        if (windows.AnyBlockedWindowIntersects(targetRect, policy))
            return new ScreenshotResult(false, null, 0, 0, emptyRect, "blocked_app_visible");

        return CaptureScreenRect(targetRect, maxSide, qualityPercent);
    }

    private static ScreenshotResult CaptureScreenRect(RectPx rect, int maxSide, int qualityPercent)
    {
        if (rect.Width <= 0 || rect.Height <= 0)
            return new ScreenshotResult(false, null, 0, 0, rect, "empty_capture_rect");

        using var bmp = new Bitmap(rect.Width, rect.Height, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.CopyFromScreen(rect.Left, rect.Top, 0, 0, new Size(rect.Width, rect.Height), CopyPixelOperation.SourceCopy);
        }
        return EncodeBitmap(bmp, rect, maxSide, qualityPercent);
    }

    private static ScreenshotResult EncodeBitmap(Bitmap source, RectPx capturedBounds, int maxSide, int qualityPercent)
    {
        var longest = Math.Max(source.Width, source.Height);
        Bitmap toEncode = source;
        Bitmap? resized = null;
        try
        {
            if (longest > maxSide)
            {
                var scale = (double)maxSide / longest;
                var newW = Math.Max(1, (int)Math.Round(source.Width * scale));
                var newH = Math.Max(1, (int)Math.Round(source.Height * scale));
                resized = new Bitmap(newW, newH, PixelFormat.Format24bppRgb);
                using var g = Graphics.FromImage(resized);
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.DrawImage(source, 0, 0, newW, newH);
                toEncode = resized;
            }

            var codec = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
            using var encParams = new EncoderParameters(1);
            encParams.Param[0] = new EncoderParameter(Encoder.Quality, Math.Clamp(qualityPercent, 30, 85));
            using var ms = new MemoryStream();
            toEncode.Save(ms, codec, encParams);
            return new ScreenshotResult(true, ms.ToArray(), toEncode.Width, toEncode.Height, capturedBounds);
        }
        finally
        {
            resized?.Dispose();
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
}
