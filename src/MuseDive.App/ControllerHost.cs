// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Text.Json.Nodes;
using System.Windows.Forms;
using MuseDive.Core;
using MuseDive.Protocol;
using MuseDive.Windows;
using MuseLinkState = MuseDive.Protocol.LinkState;

namespace MuseDive.App;

public sealed record HostStatusSnapshot(
    bool IsPaired,
    string? NodeId,
    bool IsRunning,
    bool IsConnected,
    bool IsPausedByUser,
    bool IsHumanActivityPaused,
    int HumanCooldownRemainingMs,
    InputModePolicy InputMode,
    string StatusText,
    TrayLampState Lamp,
    string LastActivityText,
    string LatencySummary);

/// <summary>
/// Central application controller owning the encrypted pairing store, policy config, audit log,
/// Windows backend, Muse GadgetConnection lifecycle, cursor overlay, tray icon, and Emergency Stop.
/// </summary>
public sealed class ControllerHost : IDisposable
{
    public const string SingleInstanceMutexName = @"Local\MuseDive-PC-SingleInstance";
    public const string ShowWindowEventName = @"Local\MuseDive-PC-Show";
    public const string GracefulExitEventName = @"Local\MuseDive-PC-Exit";

    private readonly Func<PowerConfirmRequest, CancellationToken, Task<bool>> _confirmUi;
    private readonly ConnectionResilienceMonitor _resilience;
    private readonly CommandGate _gate;
    private readonly PcDispatcher _dispatcher;
    private readonly object _runLock = new();

    private CancellationTokenSource? _runCts;
    private CancellationTokenSource? _activeCommandCts;
    private GadgetConnection? _connection;
    private volatile bool _isRunning;
    private volatile bool _isConnected;
    private volatile bool _isPausedByUser;
    private string _statusText = "Stopped";
    private string _lastActivityText = "No remote commands yet.";
    private string? _yieldBannerText;
    private long _yieldBannerUntilTickMs;
    private bool _disposed;

    public string AppDataDirectory { get; }
    public string AuditDirectory { get; }
    public string AppVersion { get; }
    public DpapiPairingStore PairingStore { get; }
    public JsonConfigStore ConfigStore { get; }
    public JsonlAuditLogger AuditLog { get; }
    public DotNetMuseHttp Http { get; }
    public DotNetWebSocketFactory WebSockets { get; }
    public WindowsPcBackend Backend { get; }
    public CursorOverlayWindow CursorOverlay { get; }
    public TrayIconController? Tray { get; set; }

    public event Action<HostStatusSnapshot>? StatusChanged;

    public ControllerHost(Func<PowerConfirmRequest, CancellationToken, Task<bool>> confirmUi)
    {
        _confirmUi = confirmUi;
        AppVersion = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.2.0";
        AppDataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MuseDive");
        AuditDirectory = Path.Combine(AppDataDirectory, "audit");
        Directory.CreateDirectory(AppDataDirectory);
        Directory.CreateDirectory(AuditDirectory);

        PairingStore = new DpapiPairingStore(AppDataDirectory);
        ConfigStore = new JsonConfigStore(AppDataDirectory);
        AuditLog = new JsonlAuditLogger(AuditDirectory, retentionDays: 30);
        Http = new DotNetMuseHttp();
        WebSockets = new DotNetWebSocketFactory();

        Backend = new WindowsPcBackend(AppDataDirectory, () => ConfigStore.Current, _confirmUi);
        CursorOverlay = new CursorOverlayWindow(Backend.Windows);

        // CursorOverlay only flashes on true foreground SendInput pointer actions (cursor_touched = true).
        Backend.Input.PointerVisual += (x, y, kind) =>
        {
            if (ConfigStore.Current.ShowCursorIndicator)
                CursorOverlay.FlashAtPhysicalPoint(x, y, kind);
        };
        Backend.HumanInput.EmergencyStopTriggered += EmergencyStop;
        Backend.HumanInput.HumanActivityDetected += () => RaiseStatusChanged();

        _gate = new CommandGate(() => ConfigStore.Current, () => _isPausedByUser);
        _dispatcher = new PcDispatcher(
            backend: Backend,
            gate: _gate,
            getPolicy: () => ConfigStore.Current,
            audit: AuditLog,
            isRunning: () => _isRunning,
            isConnected: () => _isConnected,
            isPausedByUser: () => _isPausedByUser,
            uploadFile: UploadToVmAsync,
            appVersion: AppVersion,
            onCommandActivity: OnRemoteCommandStarted,
            onConflictYield: OnConflictYield);

        _resilience = new ConnectionResilienceMonitor(
            onSuspend: () =>
            {
                Backend.ReleaseAllHeldInput();
                _connection?.Suspend();
            },
            onNetworkOrWake: () =>
            {
                if (_isRunning) _connection?.NetworkChanged();
            });

        AuditLog.EntryAdded += entry =>
        {
            var routeTag = string.IsNullOrEmpty(entry.Route) ? "" : $" [{entry.Route}]";
            _lastActivityText = $"{entry.TimestampUtc.ToLocalTime():HH:mm:ss} · {entry.Command}{routeTag} · {entry.Outcome} ({entry.DurationMs} ms)";
            RaiseStatusChanged();
        };

        ConfigStore.ConfigChanged += _ => RaiseStatusChanged();

        // Keep Registry auto-start in sync with persisted config.
        AutoStartAndRecovery.SetStartWithWindows(ConfigStore.Current.StartWithWindows);
    }

    public void SetInputMode(InputModePolicy mode)
    {
        ConfigStore.Update(cfg => cfg.DefaultInputMode = mode);
        RaiseStatusChanged();
    }

    public HostStatusSnapshot GetSnapshot()
    {
        var rec = PairingStore.Load();
        var paired = rec is not null;
        var mode = ConfigStore.Current.DefaultInputMode;
        var humanPaused = Backend.IsHumanActivityPaused(out var remMs);
        var hasYieldBanner = _yieldBannerText is not null && Environment.TickCount64 < Volatile.Read(ref _yieldBannerUntilTickMs);

        // In BackgroundFirst / BackgroundOnly, Jeffrey typing or moving the mouse in another app
        // does NOT pause Tofu's background work, so keep the lamp green!
        var showFgAutoPause = humanPaused && mode == InputModePolicy.ForegroundAllowed;

        TrayLampState lamp;
        if (!paired || !_isRunning) lamp = TrayLampState.Stopped;
        else if (_isPausedByUser) lamp = TrayLampState.Paused;
        else if (!_isConnected || showFgAutoPause) lamp = TrayLampState.Connecting;
        else lamp = TrayLampState.Connected;

        var statusLine = !paired
            ? "Not paired"
            : !_isRunning
                ? "Stopped"
                : _isPausedByUser
                    ? "Paused by you"
                    : hasYieldBanner
                        ? _yieldBannerText!
                        : showFgAutoPause
                            ? $"Auto-paused (you're active · {Math.Ceiling(remMs / 1000.0)}s)"
                            : _statusText;

        var stats = _dispatcher.GetLatencyStats();
        var latencyText = stats.SampleCount == 0
            ? "Latency: waiting for first command"
            : $"Latency ({stats.SampleCount}): p50 {stats.P50Ms} ms · p95 {stats.P95Ms} ms · slowest {stats.SlowestCommand} ({stats.SlowestMs} ms)";

        return new HostStatusSnapshot(
            IsPaired: paired,
            NodeId: rec?.NodeId,
            IsRunning: _isRunning,
            IsConnected: _isConnected,
            IsPausedByUser: _isPausedByUser,
            IsHumanActivityPaused: humanPaused,
            HumanCooldownRemainingMs: remMs,
            InputMode: mode,
            StatusText: statusLine,
            Lamp: lamp,
            LastActivityText: _lastActivityText,
            LatencySummary: latencyText);
    }

    public bool Start()
    {
        var record = PairingStore.Load();
        if (record is null)
        {
            _statusText = "Pair with Muse first";
            RaiseStatusChanged();
            return false;
        }

        lock (_runLock)
        {
            if (_isRunning) return true;
            _isRunning = true;
            _isConnected = false;
            _isPausedByUser = false;
            _statusText = "Connecting to Muse…";
            _runCts = new CancellationTokenSource();
            var ct = _runCts.Token;

            var conn = new GadgetConnection(
                record: record,
                http: Http,
                sockets: WebSockets,
                appVersion: AppVersion,
                displayName: PcIdentity.DisplayName,
                modelId: PcIdentity.ModelId,
                commands: PcTools.Commands,
                guideMarkdown: PcDeviceGuide.Markdown,
                onInvoke: InvokeWithAbortSupportAsync,
                onState: OnLinkStateChanged,
                onRecordChanged: updated => PairingStore.Save(updated));

            _connection = conn;
            _ = Task.Run(() => RunConnectionLoopAsync(conn, ct), ct);
        }

        RaiseStatusChanged();
        return true;
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        GadgetConnection? conn;
        lock (_runLock)
        {
            if (!_isRunning) return;
            _isRunning = false;
            _isConnected = false;
            cts = _runCts;
            _runCts = null;
            conn = _connection;
            _connection = null;
        }

        CancelInFlightCommands();
        Backend.ReleaseAllHeldInput();
        CursorOverlay.HideImmediately();
        try { conn?.Suspend(); } catch { }
        try { cts?.Cancel(); cts?.Dispose(); } catch { }

        _statusText = "Stopped";
        RaiseStatusChanged();
    }

    public void ToggleStartStop()
    {
        if (_isRunning) Stop();
        else Start();
    }

    public void TogglePause()
    {
        if (!_isRunning) return;
        _isPausedByUser = !_isPausedByUser;
        if (_isPausedByUser)
        {
            CancelInFlightCommands();
            Backend.ReleaseAllHeldInput();
            CursorOverlay.HideImmediately();
        }
        else
        {
            Backend.HumanInput.ClearPause();
        }
        RaiseStatusChanged();
    }

    public void EmergencyStop()
    {
        CancelInFlightCommands();
        Backend.ReleaseAllHeldInput();
        CursorOverlay.HideImmediately();
        if (_isRunning)
        {
            _isPausedByUser = true;
            _statusText = "Emergency Stopped (Paused)";
        }
        AuditLog.Record(new AuditEntry(
            DateTimeOffset.UtcNow,
            "local-estop",
            "local.emergency_stop",
            "Owner",
            "musedive",
            "{}",
            "triggered",
            0,
            "Owner pressed Emergency Stop — cancelled active command, released held input, paused controller."));
        Tray?.ShowNotification("MuseDive PC — Emergency Stop", "Remote control paused and held keys/buttons released.", ToolTipIcon.Warning, bypassRateLimit: true);
        RaiseStatusChanged();
    }

    public void UnpairLocal()
    {
        Stop();
        PairingStore.Clear();
        AuditLog.Record(new AuditEntry(
            DateTimeOffset.UtcNow,
            "local-unpair",
            "local.unpair",
            "Owner",
            "musedive",
            "{}",
            "revoked",
            0,
            "Local DPAPI pairing tokens cleared."));
        _statusText = "Unpaired";
        RaiseStatusChanged();
    }

    public void NotifyPairingUpdated() => RaiseStatusChanged();

    private void OnConflictYield(string targetApp)
    {
        _yieldBannerText = $"Yielded on {targetApp} (you're using it)";
        Volatile.Write(ref _yieldBannerUntilTickMs, Environment.TickCount64 + 4_000);
        RaiseStatusChanged();
    }

    private async Task<JsonObject> InvokeWithAbortSupportAsync(string command, JsonObject parameters, CancellationToken sessionCt)
    {
        using var localCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCt);
        var prev = Interlocked.Exchange(ref _activeCommandCts, localCts);
        try
        {
            return await _dispatcher.HandleAsync(command, parameters, localCts.Token).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.CompareExchange(ref _activeCommandCts, null, localCts);
            _ = prev;
        }
    }

    private void CancelInFlightCommands()
    {
        try { _activeCommandCts?.Cancel(); } catch { }
    }

    private async Task<bool> UploadToVmAsync(string remotePath, byte[] data, string filename, string mimeType, CancellationToken ct)
    {
        var session = _connection?.Session;
        if (session is null) return false;
        return await session.UploadFileAsync(remotePath, data, filename, mimeType, ct).ConfigureAwait(false);
    }

    private void OnRemoteCommandStarted(string command)
    {
        if (!ConfigStore.Current.ShowActionNotifications) return;
        if (command is "pc.screenshot" or "pc.exec" or "pc.file_open" or "pc.power")
        {
            Tray?.ShowNotification("MuseDive PC", $"Tofu ran {command}", ToolTipIcon.Info);
        }
    }

    private async Task RunConnectionLoopAsync(GadgetConnection conn, CancellationToken ct)
    {
        try
        {
            var end = await conn.RunAsync(ct).ConfigureAwait(false);
            if (ct.IsCancellationRequested) return;

            lock (_runLock)
            {
                _isRunning = false;
                _isConnected = false;
                _connection = null;
            }

            if (end == LinkEnd.Unpaired)
            {
                PairingStore.Clear();
                _statusText = "Unpaired from Muse app";
                Tray?.ShowNotification("MuseDive PC Unpaired", "This PC was removed from the Muse app. Local credentials were cleared.", ToolTipIcon.Warning, bypassRateLimit: true);
            }
            else if (end == LinkEnd.PairAgain)
            {
                _statusText = "Pairing expired — please pair again";
                Tray?.ShowNotification("MuseDive PC", "Muse token expired. Open MuseDive PC to pair again.", ToolTipIcon.Warning, bypassRateLimit: true);
            }
            else
            {
                _statusText = "Stopped";
            }
            RaiseStatusChanged();
        }
        catch (OperationCanceledException)
        {
            // Normal stop.
        }
        catch (Exception ex)
        {
            lock (_runLock)
            {
                _isRunning = false;
                _isConnected = false;
                _connection = null;
            }
            _statusText = $"Link error: {ex.Message}";
            RaiseStatusChanged();
        }
    }

    private void OnLinkStateChanged(MuseLinkState state)
    {
        switch (state)
        {
            case MuseLinkState.CheckingVm:
                _isConnected = false;
                _statusText = "Checking Muse VM…";
                break;
            case MuseLinkState.RefreshingToken:
                _isConnected = false;
                _statusText = "Refreshing credentials…";
                break;
            case MuseLinkState.Connecting:
                _isConnected = false;
                _statusText = "Connecting (Noise encrypted)…";
                break;
            case MuseLinkState.Connected:
                _isConnected = true;
                _statusText = "Connected to Tofu";
                break;
            case MuseLinkState.Retrying r:
                _isConnected = false;
                _statusText = $"Reconnecting ({r.Reason})…";
                break;
        }
        RaiseStatusChanged();
    }

    public void RaiseStatusChanged()
    {
        if (_disposed) return;
        var snap = GetSnapshot();
        Tray?.UpdateStatus(snap.Lamp, snap.StatusText, snap.IsRunning, snap.IsPausedByUser, snap.InputMode);
        StatusChanged?.Invoke(snap);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _resilience.Dispose();
        Backend.Dispose();
        Http.Dispose();
        Tray?.Dispose();
        try { CursorOverlay.Dispatcher.Invoke(() => CursorOverlay.Close()); } catch { }
    }
}
