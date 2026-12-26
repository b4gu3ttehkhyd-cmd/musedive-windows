// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Interop;
using MuseDive.Core;
using MuseDive.Windows;
using WpfMessageBox = System.Windows.MessageBox;
using WpfOpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace MuseDive.App;

public partial class SettingsAuditWindow : Window
{
    public sealed record AuditRow(
        string Time,
        string Command,
        string Route,
        string ActiveApp,
        string Outcome,
        long DurationMs,
        string Stages,
        string Params);

    private readonly ControllerHost _host;
    private readonly ObservableCollection<AuditRow> _auditRows = [];
    private IntPtr _hwnd;

    public SettingsAuditWindow(ControllerHost host)
    {
        InitializeComponent();
        _host = host;

        DefaultInputModeBox.ItemsSource = Enum.GetValues<InputModePolicy>();
        var decisions = Enum.GetValues<CapabilityDecision>();
        ClipboardReadBox.ItemsSource = decisions;
        FileOpenBox.ItemsSource = decisions;
        DownloadsBox.ItemsSource = decisions;
        TerminalExecBox.ItemsSource = decisions;
        AuditGrid.ItemsSource = _auditRows;

        LoadAllFromState();

        _host.AuditLog.EntryAdded += OnAuditEntryAdded;

        SourceInitialized += (_, _) =>
        {
            _hwnd = new WindowInteropHelper(this).Handle;
            _host.Backend.Windows.RegisterSelfWindow(_hwnd);
        };

        Closed += (_, _) =>
        {
            _host.AuditLog.EntryAdded -= OnAuditEntryAdded;
            if (_hwnd != IntPtr.Zero) _host.Backend.Windows.UnregisterSelfWindow(_hwnd);
        };
    }

    private void LoadAllFromState()
    {
        var cfg = _host.ConfigStore.Current;
        DefaultInputModeBox.SelectedItem = cfg.DefaultInputMode;
        YieldOnSameAppCheck.IsChecked = cfg.YieldOnSameApp;
        BrowserCdpEnabledCheck.IsChecked = cfg.BrowserCdpEnabled;
        IsolatedBrowserPortBox.Text = cfg.IsolatedBrowserPort.ToString();
        BlockedDomainsBox.Text = string.Join(Environment.NewLine, cfg.BlockedBrowserDomains);
        ClipboardReadBox.SelectedItem = cfg.ClipboardReadPolicy;
        FileOpenBox.SelectedItem = cfg.FileOpenPolicy;
        DownloadsBox.SelectedItem = cfg.DownloadsPolicy;
        TerminalExecBox.SelectedItem = cfg.TerminalExecPolicy;

        AutoPauseCheck.IsChecked = cfg.AutoPauseOnHumanInput;
        CooldownBox.Text = cfg.HumanInputPauseCooldownMs.ToString();
        DeadzoneBox.Text = cfg.HumanMouseDeadzonePx.ToString();
        CursorOverlayCheck.IsChecked = cfg.ShowCursorIndicator;
        NotificationsCheck.IsChecked = cfg.ShowActionNotifications;
        StartWithWindowsCheck.IsChecked = cfg.StartWithWindows;
        EmergencyHotkeyBox.Text = cfg.EmergencyStopHotkey;
        AllowedRootsBox.Text = string.Join(Environment.NewLine, cfg.AllowedFileRoots);

        RefreshBlockedApps();
        RefreshTemplates();
        RefreshAuditLog();
        RefreshPairingInfo();
    }

    private void RefreshBlockedApps()
    {
        BlockedAppsList.ItemsSource = null;
        BlockedAppsList.ItemsSource = _host.ConfigStore.Current.BlockedProcesses.OrderBy(x => x).ToList();
    }

    private void RefreshTemplates()
    {
        TemplatesList.ItemsSource = null;
        TemplatesList.ItemsSource = _host.ConfigStore.Current.TerminalAllowlist
            .Select(t => $"{t.Id}  |  {t.ExecutablePath} {string.Join(" ", t.FixedArgs)}  |  {(t.ConfirmEachTime ? "Confirm" : "Auto")}  —  {t.Description}")
            .ToList();
    }

    private void RefreshAuditLog()
    {
        _auditRows.Clear();
        foreach (var e in _host.AuditLog.Recent(200))
            _auditRows.Add(ToRow(e));
    }

    private void RefreshPairingInfo()
    {
        var rec = _host.PairingStore.Load();
        if (rec is null)
        {
            PairingInfoText.Text = "Not paired. Click 'Pair / Re-Pair…' to link this PC with Tofu in the Muse app.";
            UnpairButton.IsEnabled = false;
        }
        else
        {
            PairingInfoText.Text =
                $"Node ID:      {rec.NodeId}\n" +
                $"Username:     {(string.IsNullOrEmpty(rec.Username) ? "(unspecified)" : rec.Username)}\n" +
                $"API Host:     {rec.ApiUrlV2}\n" +
                $"Noise Host:   {rec.NoiseHost}\n" +
                $"Preferred VM: {(string.IsNullOrEmpty(rec.PreferredVmId) ? "(default)" : rec.PreferredVmId)}\n" +
                $"Storage:      Windows DPAPI (CurrentUser) in {_host.AppDataDirectory}";
            UnpairButton.IsEnabled = true;
        }

        ElevationInfoText.Text = _host.Backend.IsRunningElevated
            ? "WARNING: MuseDive PC is currently running as Administrator. Please restart as a normal standard user so UAC boundaries remain enforced."
            : "Running at Medium Integrity (Standard User). UAC prompts, elevated Administrator apps, and the Windows lock screen remain protected and require your direct approval.";
    }

    private void OnAuditEntryAdded(AuditEntry entry)
    {
        Dispatcher.BeginInvoke(() =>
        {
            _auditRows.Insert(0, ToRow(entry));
            while (_auditRows.Count > 250) _auditRows.RemoveAt(_auditRows.Count - 1);
        });
    }

    private static AuditRow ToRow(AuditEntry e)
    {
        var modeTag = e.Background == true ? "bg:" : e.Background == false ? "fg:" : "";
        var route = string.IsNullOrEmpty(e.Route) ? "-" : $"{modeTag}{e.Route}";
        var stages = $"{e.GateMs}/{e.ExecMs}/{e.VerifyMs}/{e.UploadMs}";
        return new AuditRow(
            Time: e.TimestampUtc.ToLocalTime().ToString("HH:mm:ss"),
            Command: e.Command,
            Route: route,
            ActiveApp: e.TargetProcess,
            Outcome: string.IsNullOrEmpty(e.Detail) ? e.Outcome : $"{e.Outcome}: {e.Detail}",
            DurationMs: e.DurationMs,
            Stages: stages,
            Params: e.SanitizedParams);
    }

    private void OnLaunchIsolatedBrowserClick(object sender, RoutedEventArgs e)
    {
        var port = int.TryParse(IsolatedBrowserPortBox.Text.Trim(), out var cp) ? Math.Clamp(cp, 1024, 65535) : 9222;
        _host.ConfigStore.Update(cfg => cfg.IsolatedBrowserPort = port);
        var (ok, msg) = _host.Backend.Browser.LaunchIsolatedBrowser();
        BrowserCdpStatusText.Text = msg;
        BrowserCdpStatusText.Foreground = ok
            ? System.Windows.Media.Brushes.ForestGreen
            : System.Windows.Media.Brushes.Firebrick;
    }

    private void OnSaveGeneralClick(object sender, RoutedEventArgs e)
    {
        var cooldown = int.TryParse(CooldownBox.Text.Trim(), out var cd) ? Math.Clamp(cd, 500, 60_000) : 4000;
        var deadzone = int.TryParse(DeadzoneBox.Text.Trim(), out var dz) ? Math.Clamp(dz, 2, 200) : 12;
        var cdpPort = int.TryParse(IsolatedBrowserPortBox.Text.Trim(), out var cp) ? Math.Clamp(cp, 1024, 65535) : 9222;
        var blockedDomains = BlockedDomainsBox.Text
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(BrowserSafety.NormalizeDomain)
            .Where(d => d.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var roots = AllowedRootsBox.Text
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        var startWin = StartWithWindowsCheck.IsChecked == true;

        _host.ConfigStore.Update(cfg =>
        {
            if (DefaultInputModeBox.SelectedItem is InputModePolicy mode) cfg.DefaultInputMode = mode;
            cfg.YieldOnSameApp = YieldOnSameAppCheck.IsChecked == true;
            cfg.BrowserCdpEnabled = BrowserCdpEnabledCheck.IsChecked == true;
            cfg.IsolatedBrowserPort = cdpPort;
            cfg.BlockedBrowserDomains = blockedDomains;

            if (ClipboardReadBox.SelectedItem is CapabilityDecision c1) cfg.ClipboardReadPolicy = c1;
            if (FileOpenBox.SelectedItem is CapabilityDecision c2) cfg.FileOpenPolicy = c2;
            if (DownloadsBox.SelectedItem is CapabilityDecision c3) cfg.DownloadsPolicy = c3;
            if (TerminalExecBox.SelectedItem is CapabilityDecision c4) cfg.TerminalExecPolicy = c4;

            cfg.AutoPauseOnHumanInput = AutoPauseCheck.IsChecked == true;
            cfg.HumanInputPauseCooldownMs = cooldown;
            cfg.HumanMouseDeadzonePx = deadzone;
            cfg.ShowCursorIndicator = CursorOverlayCheck.IsChecked == true;
            cfg.ShowActionNotifications = NotificationsCheck.IsChecked == true;
            cfg.StartWithWindows = startWin;
            cfg.EmergencyStopHotkey = string.IsNullOrWhiteSpace(EmergencyHotkeyBox.Text)
                ? "Ctrl+Alt+Shift+Esc"
                : EmergencyHotkeyBox.Text.Trim();
            cfg.AllowedFileRoots = roots;
        });

        AutoStartAndRecovery.SetStartWithWindows(startWin);
        GeneralStatusText.Text = "Saved.";
    }

    private void OnAddBlockedAppClick(object sender, RoutedEventArgs e)
    {
        var raw = NewBlockedAppBox.Text.Trim();
        if (string.IsNullOrEmpty(raw)) return;
        var norm = UserPolicyConfig.NormalizeProcessName(raw);
        _host.ConfigStore.Update(cfg =>
        {
            if (!cfg.BlockedProcesses.Any(x => UserPolicyConfig.NormalizeProcessName(x) == norm))
                cfg.BlockedProcesses.Add(norm);
        });
        NewBlockedAppBox.Text = "";
        RefreshBlockedApps();
    }

    private void OnRemoveBlockedAppClick(object sender, RoutedEventArgs e)
    {
        if (BlockedAppsList.SelectedItem is not string selected) return;
        var norm = UserPolicyConfig.NormalizeProcessName(selected);
        if (norm is "musedive" or "musedive.app" or "consent" or "credentialuibroker" or "lockapp")
        {
            WpfMessageBox.Show(this, $"'{selected}' is a mandatory built-in Windows/MuseDive safety protection and cannot be removed.",
                "Protected Entry", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        _host.ConfigStore.Update(cfg => cfg.BlockedProcesses.RemoveAll(x => UserPolicyConfig.NormalizeProcessName(x) == norm));
        RefreshBlockedApps();
    }

    private void OnBrowseExeClick(object sender, RoutedEventArgs e)
    {
        var dlg = new WpfOpenFileDialog
        {
            Title = "Choose Executable for Allowlist Template",
            Filter = "Executables (*.exe)|*.exe",
            CheckFileExists = true,
        };
        if (dlg.ShowDialog(this) == true) TplExeBox.Text = dlg.FileName;
    }

    private void OnAddTemplateClick(object sender, RoutedEventArgs e)
    {
        var id = TplIdBox.Text.Trim();
        var exe = TplExeBox.Text.Trim();
        var desc = TplDescBox.Text.Trim();
        if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(exe))
        {
            WpfMessageBox.Show(this, "Template ID and Executable Path are required.", "Missing Fields", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var fixedArgs = TplArgsBox.Text
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();

        var rules = new List<TerminalArgRule>();
        foreach (var line in TplRulesBox.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = line.IndexOf('=');
            if (eq <= 0 || eq == line.Length - 1)
            {
                WpfMessageBox.Show(this, $"Invalid arg rule '{line}'. Use format: name=regex", "Invalid Rule", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            rules.Add(new TerminalArgRule(line[..eq].Trim(), line[(eq + 1)..].Trim()));
        }

        var tpl = new TerminalCommandTemplate(
            Id: id,
            Description: string.IsNullOrEmpty(desc) ? id : desc,
            ExecutablePath: exe,
            FixedArgs: fixedArgs,
            ArgRules: rules,
            ConfirmEachTime: TplConfirmCheck.IsChecked == true);

        _host.ConfigStore.Update(cfg =>
        {
            cfg.TerminalAllowlist.RemoveAll(t => t.Id.Equals(id, StringComparison.Ordinal));
            cfg.TerminalAllowlist.Add(tpl);
        });

        TplIdBox.Text = "";
        TplDescBox.Text = "";
        TplExeBox.Text = "";
        TplArgsBox.Text = "";
        TplRulesBox.Text = "";
        RefreshTemplates();
    }

    private void OnDeleteTemplateClick(object sender, RoutedEventArgs e)
    {
        var idx = TemplatesList.SelectedIndex;
        if (idx < 0) return;
        _host.ConfigStore.Update(cfg =>
        {
            if (idx < cfg.TerminalAllowlist.Count) cfg.TerminalAllowlist.RemoveAt(idx);
        });
        RefreshTemplates();
    }

    private void OnRefreshAuditClick(object sender, RoutedEventArgs e) => RefreshAuditLog();

    private void OnOpenAuditFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = _host.AuditDirectory, UseShellExecute = true });
        }
        catch
        {
            // Ignore explorer launch errors.
        }
    }

    private void OnOpenPairingClick(object sender, RoutedEventArgs e)
    {
        var win = new PairingWindow(_host) { Owner = this };
        win.ShowDialog();
        RefreshPairingInfo();
    }

    private void OnUnpairClick(object sender, RoutedEventArgs e)
    {
        var res = WpfMessageBox.Show(
            this,
            "Disconnect and delete this PC's encrypted Muse credentials?\n\nYou will need to pair again to reconnect Tofu. Also remove this gadget from your Muse app if you want to revoke it server-side immediately.",
            "Unpair & Revoke MuseDive PC",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (res != MessageBoxResult.Yes) return;

        _host.UnpairLocal();
        RefreshPairingInfo();
    }
}
