// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using MuseDive.Core;
using MuseDive.Windows;

namespace MuseDive.App;

/// <summary>
/// Local human-only confirmation dialog for pc.power and Ask-gated commands.
/// Registered as a protected self-window, auto-denies on timeout, and verifies genuine physical
/// mouse/keyboard input via HumanInputMonitor before accepting Allow.
/// </summary>
public partial class ConfirmationDialog : Window
{
    private readonly WindowManager _windowManager;
    private readonly HumanInputMonitor _humanInput;
    private readonly DispatcherTimer _timer;
    private int _remainingSeconds;
    private IntPtr _hwnd;

    public bool Approved { get; private set; }

    public ConfirmationDialog(
        PowerConfirmRequest request,
        WindowManager windowManager,
        HumanInputMonitor humanInput)
    {
        InitializeComponent();
        _windowManager = windowManager;
        _humanInput = humanInput;
        _remainingSeconds = Math.Clamp(request.TimeoutSeconds, 5, 120);

        TitleText.Text = $"Confirm: {request.Action}";
        DescriptionText.Text = request.Description;
        CountdownText.Text = $"Auto-denying in {_remainingSeconds}s";

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) =>
        {
            _remainingSeconds--;
            if (_remainingSeconds <= 0)
            {
                Approved = false;
                _timer.Stop();
                DialogResult = false;
                Close();
                return;
            }
            CountdownText.Text = $"Auto-denying in {_remainingSeconds}s";
        };

        SourceInitialized += (_, _) =>
        {
            _hwnd = new WindowInteropHelper(this).Handle;
            _windowManager.RegisterSelfWindow(_hwnd);
        };

        Closed += (_, _) =>
        {
            _timer.Stop();
            if (_hwnd != IntPtr.Zero) _windowManager.UnregisterSelfWindow(_hwnd);
        };

        _timer.Start();
    }

    private void OnAllowClick(object sender, RoutedEventArgs e)
    {
        // Reject spoofed/injected clicks: require genuine physical mouse click or keypress within 800 ms.
        if (!_humanInput.HadGenuineHumanClickOrKeyWithin(800))
        {
            WarningText.Text = "Blocked non-human input. Please physically click 'Allow Once' yourself.";
            return;
        }

        Approved = true;
        _timer.Stop();
        DialogResult = true;
        Close();
    }

    private void OnDenyClick(object sender, RoutedEventArgs e)
    {
        Approved = false;
        _timer.Stop();
        DialogResult = false;
        Close();
    }
}
