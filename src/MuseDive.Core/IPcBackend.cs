// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public interface IPcBackend
{
    string AppDataDirectory { get; }
    string DownloadsDirectory { get; }
    bool IsRunningElevated { get; }
    bool IsSecureDesktopActive { get; }
    bool IsHumanActivityPaused(out int remainingMs);
    WindowInfo? GetForegroundWindow();
    bool IsSelfWindow(long hwnd);

    Task<IReadOnlyList<MonitorInfo>> GetMonitorsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<WindowInfo>> GetWindowsAsync(CancellationToken ct = default);
    Task<(bool Ok, string? Error)> ControlWindowAsync(long hwnd, string action, int? x, int? y, int? width, int? height, CancellationToken ct = default);

    Task<ScreenTreeResult> ReadScreenTreeAsync(long? hwnd, int maxNodes, CancellationToken ct = default);
    Task<(bool Ok, string Method, string? Error)> InvokeUiElementAsync(long hwnd, int elementIndex, string action, string? textValue, CancellationToken ct = default);

    Task<ScreenshotResult> CaptureScreenshotAsync(string mode, string? monitorId, long? hwnd, RectPx? region, int maxSide, int qualityPercent, CancellationToken ct = default);

    Task<(bool Ok, string? Error)> ClickAsync(int x, int y, string button, int clicks, IReadOnlyList<string> modifiers, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> DragAsync(int fromX, int fromY, int toX, int toY, string button, int durationMs, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> ScrollAsync(int? x, int? y, int deltaY, int deltaX, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> ZoomAsync(int? x, int? y, int steps, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> TypeTextAsync(string text, bool pressEnter, bool clearFirst, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> SendKeyChordAsync(string keySpec, CancellationToken ct = default);

    Task<IReadOnlyList<AppEntry>> ListInstalledAppsAsync(string? filter, CancellationToken ct = default);
    Task<(bool Ok, string? Launched, string? Error)> OpenAppAsync(string nameOrPath, CancellationToken ct = default);
    Task<IReadOnlyList<ProcessEntry>> ListProcessesAsync(string? filter, int limit, CancellationToken ct = default);

    Task<ClipboardContent> GetClipboardAsync(CancellationToken ct = default);
    Task<(bool Ok, string? Error)> SetClipboardAsync(string kind, string? text, byte[]? imagePng, IReadOnlyList<string>? files, CancellationToken ct = default);

    Task<AudioState> GetVolumeAsync(CancellationToken ct = default);
    Task<AudioState> SetVolumeAsync(int? percent, bool? mute, CancellationToken ct = default);
    Task<BrightnessState> GetBrightnessAsync(CancellationToken ct = default);
    Task<BrightnessState> SetBrightnessAsync(int percent, CancellationToken ct = default);

    Task<BatteryStatus> GetBatteryStatusAsync(CancellationToken ct = default);
    Task<NetworkStatus> GetNetworkStatusAsync(CancellationToken ct = default);

    Task<(bool Ok, string? Error)> OpenSafeFileOrUrlAsync(string target, bool isUrl, CancellationToken ct = default);
    Task<IReadOnlyList<DownloadFileInfo>> ListDownloadsAsync(int limit, CancellationToken ct = default);
    Task<(bool Ok, string? SavedPath, string? Error)> SaveDownloadFileAsync(string safeFileName, byte[] data, CancellationToken ct = default);
    Task<ExecResult> RunAllowlistedCommandAsync(ResolvedTerminalCommand resolved, CancellationToken ct = default);
    Task<(bool Ok, string? Error)> ExecutePowerActionAsync(string action, CancellationToken ct = default);

    /// <summary>Displays a local human-only modal confirmation dialog (rejecting injected input, auto-denies on timeout).</summary>
    Task<bool> ConfirmActionLocallyAsync(PowerConfirmRequest request, CancellationToken ct = default);

    void ReleaseAllHeldInput();
}
