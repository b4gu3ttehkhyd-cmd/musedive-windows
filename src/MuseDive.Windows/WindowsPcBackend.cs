// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using MuseDive.Core;
using MuseDive.Windows.Native;

namespace MuseDive.Windows;

/// <summary>
/// Composes all Windows native adapters into a single IPcBackend implementation.
/// </summary>
public sealed class WindowsPcBackend : IPcBackend, IDisposable
{
    private readonly Func<PowerConfirmRequest, CancellationToken, Task<bool>> _confirmLocal;

    public string AppDataDirectory { get; }
    public string DownloadsDirectory { get; }
    public MonitorManager Monitors { get; }
    public WindowManager Windows { get; }
    public UiAutomationReader UiAutomation { get; }
    public ScreenCapturer Capturer { get; }
    public BackgroundInputController BackgroundInput { get; }
    public WaitForEngine WaitFor { get; }
    public InputController Input { get; }
    public HumanInputMonitor HumanInput { get; }
    public AppAndProcessManager Apps { get; }
    public ClipboardController Clipboard { get; }
    public SystemControls System { get; }
    public CdpBrowserController Browser { get; }

    public WindowsPcBackend(
        string appDataDirectory,
        Func<UserPolicyConfig> getPolicy,
        Func<PowerConfirmRequest, CancellationToken, Task<bool>> confirmLocal)
    {
        AppDataDirectory = appDataDirectory;
        Directory.CreateDirectory(AppDataDirectory);
        DownloadsDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads");
        _confirmLocal = confirmLocal;

        Monitors = new MonitorManager();
        Windows = new WindowManager(Monitors);
        UiAutomation = new UiAutomationReader(Windows, Monitors, getPolicy);
        Capturer = new ScreenCapturer(Monitors, Windows, UiAutomation, getPolicy);
        BackgroundInput = new BackgroundInputController(Windows, UiAutomation, Capturer);
        WaitFor = new WaitForEngine(Windows, UiAutomation, getPolicy);

        // Wire InputController <-> HumanInputMonitor using the same per-session random InputTag.
        HumanInputMonitor? monitorRef = null;
        Input = new InputController(Monitors, () => monitorRef?.IsHumanActivityPaused(out _) ?? false);
        HumanInput = new HumanInputMonitor(Input.InputTag, getPolicy);
        monitorRef = HumanInput;

        Apps = new AppAndProcessManager(getPolicy);
        Clipboard = new ClipboardController(Windows, getPolicy, AppDataDirectory);
        System = new SystemControls(DownloadsDirectory);
        Browser = new CdpBrowserController(AppDataDirectory, getPolicy, HumanInput, Windows);
    }

    public bool IsRunningElevated => Win32.IsCurrentProcessElevated();
    public bool IsSecureDesktopActive => Win32.IsSecureDesktopActive();
    public bool IsHumanActivityPaused(out int remainingMs) => HumanInput.IsHumanActivityPaused(out remainingMs);
    public WindowInfo? GetForegroundWindow() => Windows.GetForegroundWindow();
    public WindowInfo? GetWindowByHandle(long hwnd) => Windows.GetWindowByHandle(hwnd);
    public bool IsSelfWindow(long hwnd) => Windows.IsSelfWindow(hwnd);

    public WindowConflictInfo CheckWindowConflict(long hwnd, string? processName, bool yieldOnSameApp) =>
        HumanInput.CheckWindowConflict(hwnd, processName, yieldOnSameApp);

    public IDisposable BeginBackgroundTarget(long hwnd, string? processName, bool yieldOnSameApp, CancellationTokenSource cancelOnConflict) =>
        HumanInput.BeginBackgroundTarget(hwnd, processName, yieldOnSameApp, cancelOnConflict);

    public void InvalidateWindowCache(long hwnd) => UiAutomation.InvalidateWindow(hwnd);

    public Task<IReadOnlyList<MonitorInfo>> GetMonitorsAsync(CancellationToken ct = default) =>
        Task.Run(() => Monitors.GetMonitors(), ct);

    public Task<IReadOnlyList<WindowInfo>> GetWindowsAsync(CancellationToken ct = default) =>
        Task.Run(() => Windows.GetTopLevelWindows(), ct);

    public Task<(bool Ok, string? Error)> ControlWindowAsync(long hwnd, string action, int? x, int? y, int? width, int? height, CancellationToken ct = default) =>
        Task.Run(() => Windows.ControlWindow(hwnd, action, x, y, width, height), ct);

    public Task<ScreenTreeResult> ReadScreenTreeAsync(long? hwnd, int maxNodes, ScreenQueryOptions? query = null, CancellationToken ct = default) =>
        UiAutomation.ReadTreeAsync(hwnd, maxNodes, query, ct);

    public Task<ActionExecutionResult> InvokeUiElementAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string action,
        string? textValue,
        double? rangeValue = null,
        int? deltaY = null,
        int? deltaX = null,
        CancellationToken ct = default) =>
        UiAutomation.InvokeElementAsync(hwnd, elementIndex, elementRef, action, textValue, rangeValue, deltaY, deltaX, ct);

    public Task<ActionExecutionResult> BackgroundClickAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? x,
        int? y,
        string button,
        int clicks,
        string? action = null,
        double? rangeValue = null,
        CancellationToken ct = default) =>
        BackgroundInput.ClickAsync(hwnd, elementIndex, elementRef, x, y, button, clicks, action, rangeValue, ct);

    public Task<ActionExecutionResult> BackgroundTypeAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        string text,
        bool pressEnter,
        bool clearFirst,
        CancellationToken ct = default) =>
        BackgroundInput.TypeAsync(hwnd, elementIndex, elementRef, text, pressEnter, clearFirst, ct);

    public Task<ActionExecutionResult> BackgroundKeyAsync(long hwnd, string keySpec, CancellationToken ct = default) =>
        BackgroundInput.KeyAsync(hwnd, keySpec, ct);

    public Task<ActionExecutionResult> BackgroundScrollAsync(
        long hwnd,
        int? elementIndex,
        string? elementRef,
        int? x,
        int? y,
        int deltaY,
        int deltaX,
        CancellationToken ct = default) =>
        BackgroundInput.ScrollAsync(hwnd, elementIndex, elementRef, x, y, deltaY, deltaX, ct);

    public Task<ActionExecutionResult> OpenAppBackgroundAsync(string nameOrPath, CancellationToken ct = default) =>
        Apps.OpenAppBackgroundAsync(nameOrPath, ct);

    public Task<WaitForResult> WaitForAsync(WaitForRequest request, CancellationToken ct = default) =>
        WaitFor.WaitForAsync(request, ct);

    public Task<ScreenshotResult> CaptureScreenshotAsync(
        string mode,
        string? monitorId,
        long? hwnd,
        RectPx? region,
        int maxSide,
        int qualityPercent,
        ScreenshotOptions? options = null,
        CancellationToken ct = default) =>
        Capturer.CaptureAsync(mode, monitorId, hwnd, region, maxSide, qualityPercent, options, ct);

    public Task<(bool Ok, string? Error)> ClickAsync(int x, int y, string button, int clicks, IReadOnlyList<string> modifiers, CancellationToken ct = default) =>
        Input.ClickAsync(x, y, button, clicks, modifiers, ct);

    public Task<(bool Ok, string? Error)> DragAsync(int fromX, int fromY, int toX, int toY, string button, int durationMs, CancellationToken ct = default) =>
        Input.DragAsync(fromX, fromY, toX, toY, button, durationMs, ct);

    public Task<(bool Ok, string? Error)> ScrollAsync(int? x, int? y, int deltaY, int deltaX, CancellationToken ct = default) =>
        Input.ScrollAsync(x, y, deltaY, deltaX, ct);

    public Task<(bool Ok, string? Error)> ZoomAsync(int? x, int? y, int steps, CancellationToken ct = default) =>
        Input.ZoomAsync(x, y, steps, ct);

    public Task<(bool Ok, string? Error)> TypeTextAsync(string text, bool pressEnter, bool clearFirst, CancellationToken ct = default) =>
        Input.TypeTextAsync(text, pressEnter, clearFirst, ct);

    public Task<(bool Ok, string? Error)> SendKeyChordAsync(string keySpec, CancellationToken ct = default) =>
        Input.SendKeyChordAsync(keySpec, ct);

    public Task<IReadOnlyList<AppEntry>> ListInstalledAppsAsync(string? filter, CancellationToken ct = default) =>
        Apps.ListInstalledAppsAsync(filter, ct);

    public Task<(bool Ok, string? Launched, string? Error)> OpenAppAsync(string nameOrPath, CancellationToken ct = default) =>
        Apps.OpenAppAsync(nameOrPath, ct);

    public Task<IReadOnlyList<ProcessEntry>> ListProcessesAsync(string? filter, int limit, CancellationToken ct = default) =>
        Apps.ListProcessesAsync(filter, limit, ct);

    public Task<ClipboardContent> GetClipboardAsync(CancellationToken ct = default) =>
        Clipboard.GetAsync(ct);

    public Task<(bool Ok, string? Error)> SetClipboardAsync(string kind, string? text, byte[]? imagePng, IReadOnlyList<string>? files, CancellationToken ct = default) =>
        Clipboard.SetAsync(kind, text, imagePng, files, ct);

    public Task<AudioState> GetVolumeAsync(CancellationToken ct = default) => System.GetVolumeAsync(ct);
    public Task<AudioState> SetVolumeAsync(int? percent, bool? mute, CancellationToken ct = default) => System.SetVolumeAsync(percent, mute, ct);
    public Task<BrightnessState> GetBrightnessAsync(CancellationToken ct = default) => System.GetBrightnessAsync(ct);
    public Task<BrightnessState> SetBrightnessAsync(int percent, CancellationToken ct = default) => System.SetBrightnessAsync(percent, ct);
    public Task<BatteryStatus> GetBatteryStatusAsync(CancellationToken ct = default) => System.GetBatteryStatusAsync(ct);
    public Task<NetworkStatus> GetNetworkStatusAsync(CancellationToken ct = default) => System.GetNetworkStatusAsync(ct);
    public Task<(bool Ok, string? Error)> OpenSafeFileOrUrlAsync(string target, bool isUrl, CancellationToken ct = default) => System.OpenSafeFileOrUrlAsync(target, isUrl, ct);
    public Task<IReadOnlyList<DownloadFileInfo>> ListDownloadsAsync(int limit, CancellationToken ct = default) => System.ListDownloadsAsync(limit, ct);
    public Task<(bool Ok, string? SavedPath, string? Error)> SaveDownloadFileAsync(string safeFileName, byte[] data, CancellationToken ct = default) => System.SaveDownloadFileAsync(safeFileName, data, ct);
    public Task<ExecResult> RunAllowlistedCommandAsync(ResolvedTerminalCommand resolved, CancellationToken ct = default) => System.RunAllowlistedCommandAsync(resolved, ct);
    public Task<(bool Ok, string? Error)> ExecutePowerActionAsync(string action, CancellationToken ct = default) => System.ExecutePowerActionAsync(action, ct);

    public Task<BrowserTabsResult> BrowserListTabsAsync(CancellationToken ct = default) => Browser.ListTabsAsync(ct);

    public Task<BrowserReadResult> BrowserReadTabAsync(string targetId, string? selector, string? query, bool interactiveOnly, int maxNodes, CancellationToken ct = default) =>
        Browser.ReadTabAsync(targetId, selector, query, interactiveOnly, maxNodes, ct);

    public Task<BrowserActionResult> BrowserClickAsync(string targetId, string? selector, string? elementRef, string? text, double? x, double? y, string button, int clicks, CancellationToken ct = default) =>
        Browser.ClickAsync(targetId, selector, elementRef, text, x, y, button, clicks, ct);

    public Task<BrowserActionResult> BrowserTypeAsync(string targetId, string? selector, string? elementRef, double? x, double? y, string text, bool enter, bool clear, CancellationToken ct = default) =>
        Browser.TypeAsync(targetId, selector, elementRef, x, y, text, enter, clear, ct);

    public Task<BrowserActionResult> BrowserKeyAsync(string targetId, string keySpec, CancellationToken ct = default) =>
        Browser.KeyAsync(targetId, keySpec, ct);

    public Task<BrowserActionResult> BrowserScrollAsync(string targetId, string? selector, double? x, double? y, int deltaY, int deltaX, CancellationToken ct = default) =>
        Browser.ScrollAsync(targetId, selector, x, y, deltaY, deltaX, ct);

    public Task<BrowserActionResult> BrowserNavigateAsync(string targetId, string action, string? url, CancellationToken ct = default) =>
        Browser.NavigateAsync(targetId, action, url, ct);

    public Task<BrowserScreenshotResult> BrowserScreenshotAsync(string targetId, string? selector, string? elementRef, int qualityPercent, bool ifChanged, string? sinceHash, CancellationToken ct = default) =>
        Browser.ScreenshotAsync(targetId, selector, elementRef, qualityPercent, ifChanged, sinceHash, ct);

    public Task<bool> ConfirmActionLocallyAsync(PowerConfirmRequest request, CancellationToken ct = default) =>
        _confirmLocal(request, ct);

    public void ReleaseAllHeldInput() => Input.ReleaseAllHeldInput();

    public void Dispose()
    {
        ReleaseAllHeldInput();
        Browser.Dispose();
        HumanInput.Dispose();
    }
}
