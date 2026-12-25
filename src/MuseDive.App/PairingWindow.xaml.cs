// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Windows;
using System.Windows.Interop;
using MuseDive.Protocol;
using MuseDive.Windows;
using WpfOpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace MuseDive.App;

public partial class PairingWindow : Window
{
    private readonly ControllerHost _host;
    private readonly WindowsBlePairingServer _bleServer;
    private IntPtr _hwnd;
    private string? _lastImportedFile;

    public bool PairedNow { get; private set; }

    public PairingWindow(ControllerHost host)
    {
        InitializeComponent();
        _host = host;
        _bleServer = new WindowsBlePairingServer(_host.PairingStore, _host.Http, _host.AppVersion);
        _bleServer.StatusChanged += msg => Dispatcher.BeginInvoke(() => BleStatusText.Text = msg);
        _bleServer.PairingFailed += err => Dispatcher.BeginInvoke(() =>
        {
            BleStatusText.Text = $"Pairing failed: {err}";
            BleToggleButton.Content = "Start BLE Pairing";
        });
        _bleServer.PairingSucceeded += rec => Dispatcher.BeginInvoke(() =>
        {
            PairedNow = true;
            BleStatusText.Text = $"Paired successfully! Device ID: {rec.NodeId}. You can now click Start.";
            BleToggleButton.Content = "Start BLE Pairing";
            _host.NotifyPairingUpdated();
        });

        SourceInitialized += (_, _) =>
        {
            _hwnd = new WindowInteropHelper(this).Handle;
            _host.Backend.Windows.RegisterSelfWindow(_hwnd);
        };

        Loaded += async (_, _) =>
        {
            var (supported, reason) = await WindowsBlePairingServer.CheckBluetoothPeripheralSupportAsync();
            BleSupportText.Text = reason;
            BleToggleButton.IsEnabled = supported;
        };

        Closed += async (_, _) =>
        {
            if (_hwnd != IntPtr.Zero) _host.Backend.Windows.UnregisterSelfWindow(_hwnd);
            await _bleServer.DisposeAsync();
        };
    }

    private async void OnBleToggleClick(object sender, RoutedEventArgs e)
    {
        if (_bleServer.IsAdvertising)
        {
            await _bleServer.StopAsync();
            BleToggleButton.Content = "Start BLE Pairing";
            BleStatusText.Text = "BLE advertising stopped.";
            return;
        }

        var token = SdkTokenBox.Password.Trim();
        BleToggleButton.IsEnabled = false;
        try
        {
            var (started, msg) = await _bleServer.StartAsync(token);
            BleStatusText.Text = msg;
            BleToggleButton.Content = started ? "Stop BLE Pairing" : "Start BLE Pairing";
        }
        finally
        {
            BleToggleButton.IsEnabled = true;
        }
    }

    private async void OnBrowseFileClick(object sender, RoutedEventArgs e)
    {
        var dlg = new WpfOpenFileDialog
        {
            Title = "Select muse-pairing.json",
            Filter = "Muse pairing JSON (*.json)|*.json|All files (*.*)|*.*",
            CheckFileExists = true,
        };
        if (dlg.ShowDialog(this) != true) return;

        BrowseButton.IsEnabled = false;
        ImportStatusText.Text = "Validating and verifying credentials with Muse…";
        try
        {
            var (ok, _, msg) = await _bleServer.ImportPairingFileAsync(dlg.FileName, CancellationToken.None);
            ImportStatusText.Text = msg;
            if (ok)
            {
                PairedNow = true;
                _lastImportedFile = dlg.FileName;
                DeleteSourceButton.Visibility = Visibility.Visible;
                _host.NotifyPairingUpdated();
            }
        }
        finally
        {
            BrowseButton.IsEnabled = true;
        }
    }

    private void OnDeleteSourceClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_lastImportedFile)) return;
        try
        {
            if (File.Exists(_lastImportedFile)) File.Delete(_lastImportedFile);
            ImportStatusText.Text = "Plaintext JSON file deleted securely. Encrypted credentials remain saved in Windows DPAPI.";
            DeleteSourceButton.Visibility = Visibility.Collapsed;
            _lastImportedFile = null;
        }
        catch (Exception ex)
        {
            ImportStatusText.Text = $"Could not delete file: {ex.Message}";
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
