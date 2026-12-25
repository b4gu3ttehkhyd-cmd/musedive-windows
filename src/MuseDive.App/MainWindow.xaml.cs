// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using MuseDive.Core;
using WpfColor = System.Windows.Media.Color;

namespace MuseDive.App;

public partial class MainWindow : Window
{
    private readonly ControllerHost _host;
    private readonly DispatcherTimer _uiRefreshTimer;
    private IntPtr _hwnd;
    private bool _allowRealClose;
    private bool _suppressModeChange;

    public MainWindow(ControllerHost host)
    {
        InitializeComponent();
        _host = host;
        VersionText.Text = $"v{_host.AppVersion}";

        _host.StatusChanged += snap => Dispatcher.BeginInvoke(() => ApplySnapshot(snap));

        // Keeps human-activity / conflict-yield banner fresh while visible.
        _uiRefreshTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _uiRefreshTimer.Tick += (_, _) =>
        {
            if (IsVisible) ApplySnapshot(_host.GetSnapshot());
        };
        _uiRefreshTimer.Start();

        SourceInitialized += (_, _) =>
        {
            _hwnd = new WindowInteropHelper(this).Handle;
            _host.Backend.Windows.RegisterSelfWindow(_hwnd);
        };

        Closed += (_, _) =>
        {
            _uiRefreshTimer.Stop();
            if (_hwnd != IntPtr.Zero) _host.Backend.Windows.UnregisterSelfWindow(_hwnd);
        };

        ApplySnapshot(_host.GetSnapshot());
    }

    public void AllowCloseAndExit()
    {
        _allowRealClose = true;
        Close();
    }

    public void ShowAndBringToFront()
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
        ApplySnapshot(_host.GetSnapshot());
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            // Keep running cleanly in the system tray when the window X button is clicked.
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    private void ApplySnapshot(HostStatusSnapshot snap)
    {
        StatusBadgeText.Text = snap.StatusText;
        StatusLamp.Fill = new SolidColorBrush(snap.Lamp switch
        {
            TrayLampState.Connected => WpfColor.FromRgb(46, 204, 113),
            TrayLampState.Connecting => WpfColor.FromRgb(245, 166, 35),
            TrayLampState.Paused => WpfColor.FromRgb(240, 58, 46),
            _ => WpfColor.FromRgb(140, 140, 146),
        });

        PairingSummaryText.Text = snap.IsPaired
            ? $"Paired · {snap.NodeId}"
            : "Not paired with Muse yet";
        PairButton.Content = snap.IsPaired ? "Re-Pair…" : "Pair…";

        _suppressModeChange = true;
        try
        {
            var tag = snap.InputMode.ToString();
            foreach (ComboBoxItem item in InputModeCombo.Items)
            {
                if (string.Equals(item.Tag as string, tag, StringComparison.Ordinal))
                {
                    if (!ReferenceEquals(InputModeCombo.SelectedItem, item))
                        InputModeCombo.SelectedItem = item;
                    break;
                }
            }
        }
        finally
        {
            _suppressModeChange = false;
        }

        ModeHintText.Text = snap.InputMode switch
        {
            InputModePolicy.BackgroundOnly => "Strict: never touches mouse/focus/clipboard",
            InputModePolicy.ForegroundAllowed => "Foreground allowed when you're idle",
            _ => "Background first · yields if you use same app",
        };

        StartStopButton.Content = snap.IsRunning ? "Stop" : "Start";
        StartStopButton.Background = new SolidColorBrush(
            snap.IsRunning ? WpfColor.FromRgb(240, 58, 46) : WpfColor.FromRgb(255, 91, 20));

        RunningControlsRow.Visibility = snap.IsRunning ? Visibility.Visible : Visibility.Collapsed;
        PauseButton.Content = snap.IsPausedByUser ? "Resume" : "Pause";

        LastActivityText.Text = snap.LastActivityText;
        LatencySummaryText.Text = snap.LatencySummary;
        var hotkey = _host.ConfigStore.Current.EmergencyStopHotkey;
        HotkeyHintText.Text = $"Emergency Stop: {hotkey} · Background work runs while you use other apps";
    }

    private void OnInputModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressModeChange) return;
        if (InputModeCombo.SelectedItem is ComboBoxItem item &&
            item.Tag is string tag &&
            Enum.TryParse<InputModePolicy>(tag, out var parsed))
        {
            _host.SetInputMode(parsed);
        }
    }

    private void OnStartStopClick(object sender, RoutedEventArgs e)
    {
        if (!_host.PairingStore.IsPaired)
        {
            OpenPairingDialog();
            if (!_host.PairingStore.IsPaired) return;
        }
        _host.ToggleStartStop();
    }

    private void OnPauseClick(object sender, RoutedEventArgs e) => _host.TogglePause();

    private void OnEmergencyStopClick(object sender, RoutedEventArgs e) => _host.EmergencyStop();

    private void OnPairClick(object sender, RoutedEventArgs e) => OpenPairingDialog();

    private void OpenPairingDialog()
    {
        var win = new PairingWindow(_host) { Owner = this };
        win.ShowDialog();
        ApplySnapshot(_host.GetSnapshot());
    }

    private void OnSettingsClick(object sender, RoutedEventArgs e)
    {
        var win = new SettingsAuditWindow(_host) { Owner = this };
        win.ShowDialog();
        ApplySnapshot(_host.GetSnapshot());
    }

    private void OnHideToTrayClick(object sender, RoutedEventArgs e) => Hide();
}
