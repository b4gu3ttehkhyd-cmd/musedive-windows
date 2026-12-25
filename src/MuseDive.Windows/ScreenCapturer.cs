// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// On-demand low-priority screenshot capturer supporting full desktop, monitor, background PrintWindow
/// (with blank-frame detection), region, window-local crop / around_ref crop, and fast if_changed
/// frame hashing that skips JPEG encoding and upload when unchanged.
/// </summary>
public sealed class ScreenCapturer(
    MonitorManager monitors,
    WindowManager windows,
    UiAutomationReader uia,
    Func<UserPolicyConfig> getPolicy)
{
    public Task<ScreenshotResult> CaptureAsync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions? options,
        CancellationToken ct) =>
        LowPriorityWork.RunAsync(
            () => CaptureSync(mode, monitorId, hwnd, region, maxSide, qualityPercent, options ?? new ScreenshotOptions()),
            ct);

    /// <summary>
    /// Fast 64x64 PrintWindow crop hash around a target point for adaptive background PostMessage verification.
    /// </summary>
    public string? ComputeWindowCropHash(IntPtr hwnd, int? centerScreenX, int? centerScreenY)
    {
        try
        {
            if (hwnd == IntPtr.Zero || !Win32.IsWindow(hwnd)) return null;
            if (!Win32.GetWindowRect(hwnd, out var rect)) return null;
            var w = rect.Right - rect.Left;
            var h = rect.Bottom - rect.Top;
            if (w <= 0 || h <= 0) return null;

            using var winBmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
            var printed = false;
            using (var g = Graphics.FromImage(winBmp))
            {
                var hdc = g.GetHdc();
                try { printed = Win32.PrintWindow(hwnd, hdc, Win32.PW_RENDERFULLCONTENT); }
                finally { g.ReleaseHdc(hdc); }
            }
            if (!printed || IsAllBlackFrame(winBmp)) return null;

            if (centerScreenX is not null && centerScreenY is not null)
            {
                var lx = Math.Clamp(centerScreenX.Value - rect.Left - 48, 0, Math.Max(0, w - 1));
                var ly = Math.Clamp(centerScreenY.Value - rect.Top - 48, 0, Math.Max(0, h - 1));
                var cw = Math.Min(96, w - lx);
                var ch = Math.Min(96, h - ly);
                if (cw > 4 && ch > 4)
                {
                    using var crop = winBmp.Clone(new Rectangle(lx, ly, cw, ch), PixelFormat.Format24bppRgb);
                    return ComputeThumbnailHash(crop, thumbSize: 48);
                }
            }
            return ComputeThumbnailHash(winBmp, thumbSize: 96);
        }
        catch
        {
            return null;
        }
    }

    private ScreenshotResult CaptureSync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions options)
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
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_not_found", Route: "print_window", Background: true);
            if (windows.IsSelfWindow(target.ToInt64()))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "self_window_protected", Route: "print_window", Background: true);

            Win32.GetWindowThreadProcessId(target, out var pid);
            var procName = GetProcessName(pid);
            if (policy.IsBlockedProcess(procName))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "blocked_app", Route: "print_window", Background: true);

            var placement = new Win32.WINDOWPLACEMENT { length = Marshal.SizeOf<Win32.WINDOWPLACEMENT>() };
            if (Win32.GetWindowPlacement(target, ref placement) && placement.showCmd == Win32.SW_SHOWMINIMIZED)
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_minimized_use_restore_background", Route: "print_window", Background: true);

            if (!Win32.GetWindowRect(target, out var rect))
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_rect_unavailable", Route: "print_window", Background: true);

            var wBounds = new RectPx(rect.Left, rect.Top, rect.Right, rect.Bottom);
            if (wBounds.Width <= 0 || wBounds.Height <= 0)
                return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_empty", Route: "print_window", Background: true);

            using var winBmp = new Bitmap(wBounds.Width, wBounds.Height, PixelFormat.Format32bppArgb);
            var printed = false;
            using (var g = Graphics.FromImage(winBmp))
            {
                var hdc = g.GetHdc();
                try { printed = Win32.PrintWindow(target, hdc, Win32.PW_RENDERFULLCONTENT); }
                finally { g.ReleaseHdc(hdc); }
            }

            if (!printed || IsAllBlackFrame(winBmp))
            {
                // Do not silently steal focus or capture an overlapping unrelated foreground window.
                var fg = Win32.GetForegroundWindow();
                if (fg != target)
                {
                    return new ScreenshotResult(false, null, 0, 0, emptyRect,
                        "print_window_blank_gpu_or_drm", Route: "print_window", Background: true);
                }

                var clamped = CoordinateMath.ClampRegion(wBounds, virtualBounds);
                if (clamped is null)
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "window_offscreen", Route: "copy_from_screen", Background: false);
                if (windows.AnyBlockedWindowIntersects(clamped, policy))
                    return new ScreenshotResult(false, null, 0, 0, emptyRect, "blocked_app_visible", Route: "copy_from_screen", Background: false);
                return CaptureScreenRect(clamped, maxSide, qualityPercent, options, route: "copy_from_screen", background: false);
            }

            // Optional window-local crop or around_ref crop for ultra-fast compact captures.
            Bitmap toProcess = winBmp;
            Bitmap? cropped = null;
            var effectiveBounds = wBounds;
            try
            {
                var cropLocal = ResolveWindowLocalCrop(target.ToInt64(), wBounds, options);
                if (cropLocal is not null)
                {
                    cropped = winBmp.Clone(new Rectangle(cropLocal.Left, cropLocal.Top, cropLocal.Width, cropLocal.Height), PixelFormat.Format24bppRgb);
                    toProcess = cropped;
                    effectiveBounds = new RectPx(
                        wBounds.Left + cropLocal.Left,
                        wBounds.Top + cropLocal.Top,
                        wBounds.Left + cropLocal.Right,
                        wBounds.Top + cropLocal.Bottom);
                }

                return FinalizeCapture(toProcess, effectiveBounds, maxSide, qualityPercent, options, route: "print_window", background: true);
            }
            finally
            {
                cropped?.Dispose();
            }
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

        return CaptureScreenRect(targetRect, maxSide, qualityPercent, options, route: "copy_from_screen", background: false);
    }

    private RectPx? ResolveWindowLocalCrop(long hwnd, RectPx windowBounds, ScreenshotOptions options)
    {
        RectPx? local = null;
        if (!string.IsNullOrEmpty(options.AroundRef) && uia.TryGetElementBounds(hwnd, options.AroundRef, out var elBounds))
        {
            var pad = options.AroundPaddingPx;
            local = new RectPx(
                elBounds.Left - windowBounds.Left - pad,
                elBounds.Top - windowBounds.Top - pad,
                elBounds.Right - windowBounds.Left + pad,
                elBounds.Bottom - windowBounds.Top + pad);
        }
        else if (options.WindowCrop is not null)
        {
            local = options.WindowCrop;
        }

        if (local is null) return null;
        var left = Math.Clamp(local.Left, 0, Math.Max(0, windowBounds.Width - 1));
        var top = Math.Clamp(local.Top, 0, Math.Max(0, windowBounds.Height - 1));
        var right = Math.Clamp(local.Right, left + 1, windowBounds.Width);
        var bottom = Math.Clamp(local.Bottom, top + 1, windowBounds.Height);
        if (right - left < 8 || bottom - top < 8) return null;
        return new RectPx(left, top, right, bottom);
    }

    private static ScreenshotResult CaptureScreenRect(
        RectPx rect,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions options,
        string route,
        bool background)
    {
        if (rect.Width <= 0 || rect.Height <= 0)
            return new ScreenshotResult(false, null, 0, 0, rect, "empty_capture_rect", Route: route, Background: background);

        using var bmp = new Bitmap(rect.Width, rect.Height, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.CopyFromScreen(rect.Left, rect.Top, 0, 0, new Size(rect.Width, rect.Height), CopyPixelOperation.SourceCopy);
        }
        return FinalizeCapture(bmp, rect, maxSide, qualityPercent, options, route, background);
    }

    private static ScreenshotResult FinalizeCapture(
        Bitmap source,
        RectPx capturedBounds,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions options,
        string route,
        bool background)
    {
        var hash = ComputeThumbnailHash(source, thumbSize: 160);
        if (options.IfChanged && !string.IsNullOrEmpty(options.SinceHash) &&
            hash.Equals(options.SinceHash, StringComparison.OrdinalIgnoreCase))
        {
            return new ScreenshotResult(
                Ok: true,
                JpegBytes: null,
                Width: source.Width,
                Height: source.Height,
                CapturedBoundsPx: capturedBounds,
                Route: route,
                Background: background,
                FocusTouched: false,
                CursorTouched: false,
                Hash: hash,
                Unchanged: true);
        }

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
            return new ScreenshotResult(
                Ok: true,
                JpegBytes: ms.ToArray(),
                Width: toEncode.Width,
                Height: toEncode.Height,
                CapturedBoundsPx: capturedBounds,
                Route: route,
                Background: background,
                FocusTouched: false,
                CursorTouched: false,
                Hash: hash,
                Unchanged: false);
        }
        finally
        {
            resized?.Dispose();
        }
    }

    private static bool IsAllBlackFrame(Bitmap bmp)
    {
        var w = bmp.Width;
        var h = bmp.Height;
        if (w <= 0 || h <= 0) return true;
        var stepX = Math.Max(1, w / 16);
        var stepY = Math.Max(1, h / 16);
        for (var y = stepY / 2; y < h; y += stepY)
        {
            for (var x = stepX / 2; x < w; x += stepX)
            {
                var px = bmp.GetPixel(x, y);
                if (px.R != 0 || px.G != 0 || px.B != 0)
                    return false;
            }
        }
        return true;
    }

    private static string ComputeThumbnailHash(Bitmap source, int thumbSize)
    {
        var w = Math.Min(thumbSize, Math.Max(1, source.Width));
        var h = Math.Min(thumbSize, Math.Max(1, source.Height));
        using var thumb = new Bitmap(w, h, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(thumb))
        {
            g.InterpolationMode = InterpolationMode.Bilinear;
            g.DrawImage(source, 0, 0, w, h);
        }

        var rect = new Rectangle(0, 0, w, h);
        var data = thumb.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
        try
        {
            var byteCount = Math.Abs(data.Stride) * h;
            var buf = new byte[byteCount];
            Marshal.Copy(data.Scan0, buf, 0, byteCount);
            return Convert.ToHexString(SHA256.HashData(buf)).ToLowerInvariant()[..24];
        }
        finally
        {
            thumb.UnlockBits(data);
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
