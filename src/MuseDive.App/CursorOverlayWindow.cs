// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using MuseDive.Windows;
using WpfBrushes = System.Windows.Media.Brushes;
using WpfColor = System.Windows.Media.Color;
using WpfPoint = System.Windows.Point;
using WpfPolygon = System.Windows.Shapes.Polygon;

namespace MuseDive.App;

/// <summary>
/// Small, black, click-through, capture-excluded pointer indicator that flashes at remote click/scroll
/// locations and fades out quickly on a wall-clock timer so it never lingers on screen.
/// </summary>
public sealed class CursorOverlayWindow : Window
{
    private const int GWL_EXSTYLE = -20;
    private const int WS_EX_TRANSPARENT = 0x00000020;
    private const int WS_EX_TOOLWINDOW = 0x00000080;
    private const int WS_EX_LAYERED = 0x00080000;
    private const int WS_EX_NOACTIVATE = 0x08000000;
    private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;
    private const uint SWP_NOSIZE = 0x0001;
    private const uint SWP_NOACTIVATE = 0x0010;
    private static readonly IntPtr HWND_TOPMOST = new(-1);

    private const double HoldMs = 150.0;
    private const double FadeMs = 240.0;
    private const double HardDeadlineMs = 460.0;

    private readonly WindowManager _windowManager;
    private readonly Ellipse _tapRing;
    private readonly DispatcherTimer _timer;
    private readonly Stopwatch _stopwatch = new();
    private IntPtr _hwnd;

    [DllImport("user32.dll")]
    private static extern int GetWindowLongW(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern int SetWindowLongW(IntPtr hWnd, int nIndex, int dwNewLong);

    [DllImport("user32.dll")]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    public CursorOverlayWindow(WindowManager windowManager)
    {
        _windowManager = windowManager;
        WindowStyle = WindowStyle.None;
        AllowsTransparency = true;
        Background = WpfBrushes.Transparent;
        Topmost = true;
        ShowInTaskbar = false;
        ShowActivated = false;
        Focusable = false;
        IsHitTestVisible = false;
        ResizeMode = ResizeMode.NoResize;
        Width = 42;
        Height = 42;
        Opacity = 0;

        var canvas = new Canvas { Width = 42, Height = 42, IsHitTestVisible = false };

        // Subtle crisp tap ring around hotspot (12, 12)
        _tapRing = new Ellipse
        {
            Width = 18,
            Height = 18,
            Stroke = new SolidColorBrush(WpfColor.FromArgb(190, 17, 17, 17)),
            StrokeThickness = 1.6,
            Fill = new SolidColorBrush(WpfColor.FromArgb(40, 17, 17, 17)),
            IsHitTestVisible = false,
        };
        Canvas.SetLeft(_tapRing, 3);
        Canvas.SetTop(_tapRing, 3);
        canvas.Children.Add(_tapRing);

        // Small black pointer arrow (tip at 12,12) with thin white outline for visibility on dark & light apps.
        var arrow = new WpfPolygon
        {
            Fill = new SolidColorBrush(WpfColor.FromRgb(17, 17, 17)),
            Stroke = WpfBrushes.White,
            StrokeThickness = 1.25,
            StrokeLineJoin = PenLineJoin.Round,
            IsHitTestVisible = false,
            Points = new PointCollection
            {
                new WpfPoint(12, 12),
                new WpfPoint(12, 27),
                new WpfPoint(16.2, 23.2),
                new WpfPoint(19.0, 29.0),
                new WpfPoint(21.2, 27.9),
                new WpfPoint(18.5, 22.1),
                new WpfPoint(23.5, 22.1),
            },
        };
        canvas.Children.Add(arrow);
        Content = canvas;

        _timer = new DispatcherTimer(DispatcherPriority.Render)
        {
            Interval = TimeSpan.FromMilliseconds(16),
        };
        _timer.Tick += OnTick;

        SourceInitialized += (_, _) =>
        {
            _hwnd = new WindowInteropHelper(this).Handle;
            var exStyle = GetWindowLongW(_hwnd, GWL_EXSTYLE);
            SetWindowLongW(_hwnd, GWL_EXSTYLE, exStyle | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
            SetWindowDisplayAffinity(_hwnd, WDA_EXCLUDEFROMCAPTURE);
            _windowManager.RegisterSelfWindow(_hwnd);
        };

        Closed += (_, _) =>
        {
            _timer.Stop();
            if (_hwnd != IntPtr.Zero) _windowManager.UnregisterSelfWindow(_hwnd);
        };
    }

    public void FlashAtPhysicalPoint(int physX, int physY, string kind)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(() => FlashAtPhysicalPoint(physX, physY, kind));
            return;
        }

        _tapRing.Visibility = kind is "click" or "right_click" ? Visibility.Visible : Visibility.Collapsed;
        Opacity = 1.0;

        if (!IsVisible) Show();
        if (_hwnd == IntPtr.Zero) _hwnd = new WindowInteropHelper(this).Handle;

        // Position in physical virtual-desktop pixels via SetWindowPos so mixed-DPI monitors
        // and negative left/top coordinates align cleanly with SendInput coordinates.
        var dpiScale = VisualTreeHelper.GetDpi(this);
        var hotspotOffsetX = (int)Math.Round(12.0 * dpiScale.DpiScaleX);
        var hotspotOffsetY = (int)Math.Round(12.0 * dpiScale.DpiScaleY);
        if (_hwnd != IntPtr.Zero)
            SetWindowPos(_hwnd, HWND_TOPMOST, physX - hotspotOffsetX, physY - hotspotOffsetY, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);

        _stopwatch.Restart();
        if (!_timer.IsEnabled) _timer.Start();
    }

    public void HideImmediately()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(HideImmediately);
            return;
        }
        _timer.Stop();
        Opacity = 0;
        if (IsVisible) Hide();
    }

    private void OnTick(object? sender, EventArgs e)
    {
        var elapsed = _stopwatch.Elapsed.TotalMilliseconds;
        if (elapsed >= HoldMs + FadeMs || elapsed >= HardDeadlineMs)
        {
            _timer.Stop();
            Opacity = 0;
            Hide();
            return;
        }

        if (elapsed > HoldMs)
        {
            var t = (elapsed - HoldMs) / FadeMs;
            Opacity = Math.Clamp(1.0 - t, 0.0, 1.0);
        }
    }
}
