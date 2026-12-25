// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using MuseDive.Core;

namespace MuseDive.App;

public enum TrayLampState
{
    Stopped,
    Connecting,
    Connected,
    Paused,
}

/// <summary>
/// System tray icon with live color status lamp, quick Input Mode switcher, Start/Stop/Pause/Emergency-Stop menu,
/// and rate-limited Windows notifications.
/// </summary>
public sealed class TrayIconController : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _startStopItem;
    private readonly ToolStripMenuItem _pauseItem;
    private readonly ToolStripMenuItem _modeBgFirstItem;
    private readonly ToolStripMenuItem _modeBgOnlyItem;
    private readonly ToolStripMenuItem _modeFgAllowedItem;
    private readonly Dictionary<TrayLampState, Icon> _icons = new();
    private long _lastNotifyTickMs;
    private bool _disposed;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public TrayIconController(
        Action onOpen,
        Action onStartStop,
        Action onTogglePause,
        Action onEmergencyStop,
        Action<InputModePolicy> onSetInputMode,
        Action onOpenPairing,
        Action onOpenSettings,
        Action onExit)
    {
        _icons[TrayLampState.Stopped] = CreateLampIcon(Color.FromArgb(140, 140, 146));
        _icons[TrayLampState.Connecting] = CreateLampIcon(Color.FromArgb(245, 166, 35));
        _icons[TrayLampState.Connected] = CreateLampIcon(Color.FromArgb(46, 204, 113));
        _icons[TrayLampState.Paused] = CreateLampIcon(Color.FromArgb(240, 58, 46));

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open MuseDive PC", null, (_, _) => onOpen());
        menu.Items.Add(new ToolStripSeparator());

        _startStopItem = new ToolStripMenuItem("Start", null, (_, _) => onStartStop());
        _pauseItem = new ToolStripMenuItem("Pause", null, (_, _) => onTogglePause());
        menu.Items.Add(_startStopItem);
        menu.Items.Add(_pauseItem);
        menu.Items.Add("Emergency Stop", null, (_, _) => onEmergencyStop());

        var modeMenu = new ToolStripMenuItem("Input Mode");
        _modeBgFirstItem = new ToolStripMenuItem("Background-first (Auto)", null, (_, _) => onSetInputMode(InputModePolicy.BackgroundFirst));
        _modeBgOnlyItem = new ToolStripMenuItem("Background only (Strict)", null, (_, _) => onSetInputMode(InputModePolicy.BackgroundOnly));
        _modeFgAllowedItem = new ToolStripMenuItem("Foreground allowed", null, (_, _) => onSetInputMode(InputModePolicy.ForegroundAllowed));
        modeMenu.DropDownItems.AddRange([_modeBgFirstItem, _modeBgOnlyItem, _modeFgAllowedItem]);
        menu.Items.Add(modeMenu);

        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Pair with Muse…", null, (_, _) => onOpenPairing());
        menu.Items.Add("Settings && Audit Log…", null, (_, _) => onOpenSettings());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit MuseDive PC", null, (_, _) => onExit());

        _notifyIcon = new NotifyIcon
        {
            Icon = _icons[TrayLampState.Stopped],
            Text = "MuseDive PC — Stopped",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => onOpen();
    }

    public void UpdateStatus(TrayLampState state, string statusLine, bool isRunning, bool isPaused, InputModePolicy inputMode)
    {
        if (_disposed) return;
        _notifyIcon.Icon = _icons[state];
        var tip = $"MuseDive PC — {statusLine}";
        _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;
        _startStopItem.Text = isRunning ? "Stop" : "Start";
        _pauseItem.Text = isPaused ? "Resume" : "Pause";
        _pauseItem.Enabled = isRunning;

        _modeBgFirstItem.Checked = inputMode == InputModePolicy.BackgroundFirst;
        _modeBgOnlyItem.Checked = inputMode == InputModePolicy.BackgroundOnly;
        _modeFgAllowedItem.Checked = inputMode == InputModePolicy.ForegroundAllowed;
    }

    public void ShowNotification(string title, string message, ToolTipIcon icon = ToolTipIcon.Info, bool bypassRateLimit = false)
    {
        if (_disposed) return;
        var now = Environment.TickCount64;
        if (!bypassRateLimit && (now - Interlocked.Read(ref _lastNotifyTickMs)) < 3500) return;
        Interlocked.Exchange(ref _lastNotifyTickMs, now);
        try
        {
            _notifyIcon.ShowBalloonTip(2500, title, message, icon);
        }
        catch
        {
            // Ignore tray balloon errors on restricted shells.
        }
    }

    private static Icon CreateLampIcon(Color lampColor)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var bgBrush = new SolidBrush(Color.FromArgb(24, 24, 28));
            using var bgPath = RoundedRect(new Rectangle(2, 2, 28, 28), 7);
            g.FillPath(bgBrush, bgPath);

            using var ringPen = new Pen(Color.FromArgb(235, 235, 232), 2.2f);
            g.DrawEllipse(ringPen, 7, 7, 18, 18);

            using var dotBrush = new SolidBrush(lampColor);
            g.FillEllipse(dotBrush, 11, 11, 10, 10);
        }

        var hIcon = bmp.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(hIcon).Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        var d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        foreach (var icon in _icons.Values) icon.Dispose();
        _icons.Clear();
    }
}
