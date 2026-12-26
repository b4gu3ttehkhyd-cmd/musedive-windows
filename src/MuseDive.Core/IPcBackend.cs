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
    WindowInfo? GetWindowByHandle(long hwnd);
    bool IsSelfWindow(long hwnd);

    /// <summary>Checks whether the owner is currently using or recently touched the target window/app.</summary>
    WindowConflictInfo CheckWindowConflict(long hwnd, string? processName, bool yieldOnSameApp);

    /// <summary>
    /// Tracks an in-flight background target so genuine human input or focus switch onto the same window/app
    /// immediately cancels the CancellationTokenSource instead of fighting the owner.
    /// </summary>
    IDisposable BeginBackgroundTarget(long hwnd, string? processName, bool yieldOnSameApp, CancellationTokenSource cancelOnConflict);

    void InvalidateWindowCache(long hwnd);

    Task<IReadOnlyList<MonitorInfo>> GetMonitorsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<WindowInfo>> GetWindowsAsync(CancellationToken ct = default);
    Task<(bool Ok, string? Error)> ControlWindowAsync(long hwnd, string action, int? x, int? y, int? width, int? height, CancellationToken ct = default);

    Task<ScreenTreeResult> ReadScreenTreeAsync(
        long? hwnd,
        int maxNodes,
        ScreenQueryOptions? query = null,
        CancellationToken ct = default);

    Task<ActionExecutionResult> InvokeUiElementAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string action,
        string? textValue,
        double? rangeValue = null,
        int? deltaY = null,
        int? deltaX = null,
        CancellationToken ct = default);

    Task<ActionExecutionResult> BackgroundClickAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? x,
        int? y,
        string button,
        int clicks,
        string? action = null,
        double? rangeValue = null,
        CancellationToken ct = default);

    Task<ActionExecutionResult> BackgroundTypeAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string text,
        bool pressEnter,
        bool clearFirst,
        CancellationToken ct = default);

    Task<ActionExecutionResult> BackgroundKeyAsync(long hwnd, string keySpec, CancellationToken ct = default);

    Task<ActionExecutionResult> BackgroundScrollAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? x,
        int? y,
        int deltaY,
        int deltaX,
        CancellationToken ct = default);

    Task<ActionExecutionResult> OpenAppBackgroundAsync(string nameOrPath, CancellationToken ct = default);

    Task<WaitForResult> WaitForAsync(WaitForRequest request, CancellationToken ct = default);

    Task<ScreenshotResult> CaptureScreenshotAsync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions? options = null,
        CancellationToken ct = default);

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

    // Browser CDP v1 background tab control (Chrome / Edge localhost DevToolsActivePort or isolated profile).
    Task<BrowserTabsResult> BrowserListTabsAsync(CancellationToken ct = default);
    Task<BrowserReadResult> BrowserReadTabAsync(string targetId, string? selector, string? query, bool interactiveOnly, int maxNodes, CancellationToken ct = default);
    Task<BrowserActionResult> BrowserClickAsync(string targetId, string? selector, string? elementRef, string? text, double? x, double? y, string button, int clicks, CancellationToken ct = default);
    Task<BrowserActionResult> BrowserTypeAsync(string targetId, string? selector, string? elementRef, double? x, double? y, string text, bool enter, bool clear, CancellationToken ct = default);
    Task<BrowserActionResult> BrowserKeyAsync(string targetId, string keySpec, CancellationToken ct = default);
    Task<BrowserActionResult> BrowserScrollAsync(string targetId, string? selector, double? x, double? y, int deltaY, int deltaX, CancellationToken ct = default);
    Task<BrowserActionResult> BrowserNavigateAsync(string targetId, string action, string? url, CancellationToken ct = default);
    Task<BrowserScreenshotResult> BrowserScreenshotAsync(string targetId, string? selector, string? elementRef, int qualityPercent, bool ifChanged, string? sinceHash, CancellationToken ct = default);

    /// <summary>Displays a local human-only modal confirmation dialog (rejecting injected input, auto-denies on timeout).</summary>
    Task<bool> ConfirmActionLocallyAsync(PowerConfirmRequest request, CancellationToken ct = default);

    void ReleaseAllHeldInput();
}
