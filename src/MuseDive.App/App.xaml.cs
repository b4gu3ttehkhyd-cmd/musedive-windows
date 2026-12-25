// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Windows;
using System.Windows.Threading;
using MuseDive.Core;
using MuseDive.Windows;
using WpfApplication = System.Windows.Application;

namespace MuseDive.App;

public partial class App : WpfApplication
{
    private Mutex? _instanceMutex;
    private EventWaitHandle? _showEvent;
    private EventWaitHandle? _exitEvent;
    private CancellationTokenSource? _signalCts;
    private ControllerHost? _host;
    private MainWindow? _mainWindow;
    private bool _exitingCleanly;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _instanceMutex = new Mutex(initiallyOwned: true, ControllerHost.SingleInstanceMutexName, out var isFirstInstance);
        if (!isFirstInstance)
        {
            try
            {
                using var ev = EventWaitHandle.OpenExisting(ControllerHost.ShowWindowEventName);
                ev.Set();
            }
            catch
            {
                // Existing instance may be starting up or shutting down.
            }
            Shutdown(0);
            return;
        }

        AutoStartAndRecovery.RegisterWindowsCrashRestart();

        var appDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MuseDive");

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (!_exitingCleanly && args.ExceptionObject is Exception ex)
                AutoStartAndRecovery.LogCrashAndMaybeRestart(appDataDir, ex, allowRestart: true);
        };

        DispatcherUnhandledException += (_, args) =>
        {
            if (!_exitingCleanly)
                AutoStartAndRecovery.LogCrashAndMaybeRestart(appDataDir, args.Exception, allowRestart: true);
        };

        _host = new ControllerHost(ShowLocalConfirmationAsync);
        _mainWindow = new MainWindow(_host);
        MainWindow = _mainWindow;

        _host.Tray = new TrayIconController(
            onOpen: () => Dispatcher.BeginInvoke(() => _mainWindow.ShowAndBringToFront()),
            onStartStop: () => Dispatcher.BeginInvoke(() =>
            {
                if (!_host.PairingStore.IsPaired) _mainWindow.ShowAndBringToFront();
                else _host.ToggleStartStop();
            }),
            onTogglePause: () => Dispatcher.BeginInvoke(() => _host.TogglePause()),
            onEmergencyStop: () => _host.EmergencyStop(),
            onSetInputMode: mode => Dispatcher.BeginInvoke(() => _host.SetInputMode(mode)),
            onOpenPairing: () => Dispatcher.BeginInvoke(() =>
            {
                _mainWindow.ShowAndBringToFront();
                var dlg = new PairingWindow(_host) { Owner = _mainWindow };
                dlg.ShowDialog();
            }),
            onOpenSettings: () => Dispatcher.BeginInvoke(() =>
            {
                _mainWindow.ShowAndBringToFront();
                var dlg = new SettingsAuditWindow(_host) { Owner = _mainWindow };
                dlg.ShowDialog();
            }),
            onExit: () => Dispatcher.BeginInvoke(ShutdownGracefully));

        _host.RaiseStatusChanged();
        StartIpcSignalWatchers();

        var minimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
        if (minimized)
        {
            if (_host.PairingStore.IsPaired) _host.Start();
        }
        else
        {
            _mainWindow.Show();
        }
    }

    private Task<bool> ShowLocalConfirmationAsync(PowerConfirmRequest request, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Dispatcher.BeginInvoke(() =>
        {
            if (_host is null || ct.IsCancellationRequested)
            {
                tcs.TrySetResult(false);
                return;
            }
            var dlg = new ConfirmationDialog(request, _host.Backend.Windows, _host.Backend.HumanInput);
            using var reg = ct.Register(() => Dispatcher.BeginInvoke(() =>
            {
                try { if (dlg.IsVisible) dlg.Close(); } catch { }
            }));
            dlg.ShowDialog();
            tcs.TrySetResult(dlg.Approved);
        });
        return tcs.Task;
    }

    private void StartIpcSignalWatchers()
    {
        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ControllerHost.ShowWindowEventName);
        _exitEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ControllerHost.GracefulExitEventName);
        _signalCts = new CancellationTokenSource();
        var ct = _signalCts.Token;

        _ = Task.Run(() =>
        {
            var handles = new WaitHandle[] { _showEvent, _exitEvent, ct.WaitHandle };
            while (!ct.IsCancellationRequested)
            {
                var idx = WaitHandle.WaitAny(handles);
                if (idx == 0)
                {
                    Dispatcher.BeginInvoke(() => _mainWindow?.ShowAndBringToFront());
                }
                else if (idx == 1)
                {
                    Dispatcher.BeginInvoke(ShutdownGracefully);
                    break;
                }
                else
                {
                    break;
                }
            }
        }, ct);
    }

    private void ShutdownGracefully()
    {
        if (_exitingCleanly) return;
        _exitingCleanly = true;
        try { _signalCts?.Cancel(); } catch { }
        try { _mainWindow?.AllowCloseAndExit(); } catch { }
        try { _host?.Dispose(); } catch { }
        try { _showEvent?.Dispose(); } catch { }
        try { _exitEvent?.Dispose(); } catch { }
        try { _instanceMutex?.ReleaseMutex(); _instanceMutex?.Dispose(); } catch { }
        Shutdown(0);
    }
}
