// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public sealed record RectPx(int Left, int Top, int Right, int Bottom)
{
    public int Width => Math.Max(0, Right - Left);
    public int Height => Math.Max(0, Bottom - Top);
    public int CenterX => Left + Width / 2;
    public int CenterY => Top + Height / 2;

    public bool Intersects(RectPx other) =>
        Left < other.Right && Right > other.Left && Top < other.Bottom && Bottom > other.Top;
}

public sealed record MonitorInfo(
    string Id,
    string Name,
    bool Primary,
    RectPx BoundsPx,
    RectPx WorkAreaPx,
    int DpiX,
    int DpiY)
{
    public double Scale => DpiX > 0 ? Math.Round(DpiX / 96.0, 2) : 1.0;
}

public sealed record WindowInfo(
    long Hwnd,
    string Title,
    string ProcessName,
    int Pid,
    RectPx BoundsPx,
    string MonitorId,
    string State,
    bool Focused,
    bool Elevated);

public sealed record WindowConflictInfo(
    bool HasConflict,
    string Scope,
    int RetryAfterMs,
    string ProcessName)
{
    public static readonly WindowConflictInfo None = new(false, "", 0, "");
}

public sealed record ActionExecutionResult(
    bool Ok,
    string Route,
    bool Background,
    bool FocusTouched,
    bool CursorTouched,
    bool Verified,
    string? Code = null,
    string? Reason = null,
    string? Error = null,
    string? Detail = null,
    long? TargetHwnd = null,
    long VerifyMs = 0)
{
    public static ActionExecutionResult Success(
        string route,
        bool background,
        bool focusTouched,
        bool cursorTouched,
        bool verified = true,
        string? detail = null,
        long? targetHwnd = null,
        long verifyMs = 0) =>
        new(true, route, background, focusTouched, cursorTouched, verified, Detail: detail, TargetHwnd: targetHwnd, VerifyMs: verifyMs);

    public static ActionExecutionResult UnsupportedInBackground(string reason, string? error = null, long? targetHwnd = null, long verifyMs = 0) =>
        new(false, "none", Background: true, FocusTouched: false, CursorTouched: false, Verified: false,
            Code: "unsupported_in_background", Reason: reason,
            Error: error ?? $"unsupported_in_background: {reason}", TargetHwnd: targetHwnd, VerifyMs: verifyMs);

    public static ActionExecutionResult Failure(
        string error,
        string route = "none",
        bool background = false,
        bool focusTouched = false,
        bool cursorTouched = false,
        string? code = null,
        string? reason = null,
        long? targetHwnd = null,
        long verifyMs = 0) =>
        new(false, route, background, focusTouched, cursorTouched, false,
            Code: code, Reason: reason, Error: error, TargetHwnd: targetHwnd, VerifyMs: verifyMs);
}

public sealed record ScreenQueryOptions(
    string? Query = null,
    string? AutomationId = null,
    string? ControlType = null,
    bool InteractiveOnly = false,
    string? RootRef = null,
    int? MaxDepth = null,
    bool ForceRefresh = false);

public sealed record UiElementInfo(
    int Index,
    string Name,
    string ControlType,
    string AutomationId,
    RectPx BoundsPx,
    bool Enabled,
    bool Focused,
    bool IsPassword,
    string? Value,
    bool? Checked,
    bool? Selected,
    IReadOnlyList<string> Patterns,
    double? RangeMin = null,
    double? RangeMax = null,
    double? RangeValue = null,
    long? NativeHwnd = null,
    string? Ref = null);

public sealed record ScreenTreeResult(
    long? Hwnd,
    string WindowTitle,
    string ProcessName,
    bool Elevated,
    RectPx VirtualBoundsPx,
    IReadOnlyList<UiElementInfo> Elements,
    bool Truncated,
    bool FromCache = false,
    long WalkMs = 0);

public sealed record ScreenshotOptions(
    RectPx? WindowCrop = null,
    string? AroundRef = null,
    int AroundPaddingPx = 24,
    bool IfChanged = false,
    string? SinceHash = null);

public sealed record ScreenshotResult(
    bool Ok,
    byte[]? JpegBytes,
    int Width,
    int Height,
    RectPx CapturedBoundsPx,
    string? Error = null,
    string Route = "copy_from_screen",
    bool Background = false,
    bool FocusTouched = false,
    bool CursorTouched = false,
    string? Hash = null,
    bool Unchanged = false);

public sealed record WaitForRequest(
    string Kind,
    long? Hwnd = null,
    string? TitleContains = null,
    string? Process = null,
    string? State = null,
    string? NameContains = null,
    string? AutomationId = null,
    string? ControlType = null,
    string? ElementRef = null,
    string? Contains = null,
    string? ChangedFrom = null,
    bool Absent = false,
    int TimeoutMs = 5_000);

public sealed record WaitForResult(
    bool Ok,
    bool Matched,
    long ElapsedMs,
    string Route,
    bool TimedOut = false,
    long? Hwnd = null,
    string? Title = null,
    string? ProcessName = null,
    UiElementInfo? Element = null,
    string? Value = null,
    string? Code = null,
    string? Error = null);

public sealed record LatencyStats(
    int SampleCount,
    long P50Ms,
    long P95Ms,
    string? SlowestCommand,
    long SlowestMs);

public sealed record AppEntry(string Name, string LaunchTarget, string Source);

public sealed record ProcessEntry(int Pid, string Name, string? MainWindowTitle, long WorkingSetMb, bool Elevated);

public sealed record ClipboardContent(
    string Kind,
    string? Text = null,
    byte[]? ImagePng = null,
    IReadOnlyList<string>? Files = null,
    string? BlockedReason = null);

public sealed record AudioState(int VolumePercent, bool Muted);

public sealed record BrightnessState(bool Supported, int Percent, string? Note = null);

public sealed record BatteryStatus(bool HasBattery, int? Percent, bool OnAcPower, bool PowerSaver);

public sealed record NetworkStatus(bool Online, string AdapterType, bool VpnActive, IReadOnlyList<string> ActiveAdapters);

public sealed record DownloadFileInfo(string Name, string FullPath, long SizeBytes, DateTimeOffset ModifiedUtc);

public sealed record ExecResult(bool Ok, int ExitCode, string StdOut, string StdErr, bool TimedOut, string? Error = null);

public sealed record PowerConfirmRequest(string Action, string Description, string Command, int TimeoutSeconds = 30);

public sealed record SystemHealth(
    bool Running,
    bool Connected,
    bool PausedByUser,
    bool UserActivityPaused,
    int UserActivityCooldownRemainingMs,
    bool RunningElevated,
    bool SecureDesktopActive,
    string AppVersion,
    IReadOnlyList<MonitorInfo> Monitors,
    RectPx VirtualBoundsPx,
    BatteryStatus Battery,
    NetworkStatus Network,
    string? ForegroundProcess,
    bool ForegroundElevated);

public sealed record BrowserTabInfo(
    string TargetId,
    string Title,
    string Url,
    bool Active,
    string Browser,
    bool Blocked);

public sealed record BrowserTabsResult(
    bool Ok,
    string Browser,
    string ConnectionKind,
    IReadOnlyList<BrowserTabInfo> Tabs,
    string? Code = null,
    string? Error = null);

public sealed record BrowserElementInfo(
    int Index,
    string Ref,
    string Role,
    string Tag,
    string Name,
    string? Value,
    bool IsPassword,
    bool Enabled,
    bool Editable,
    RectPx BoundsPx,
    string? Selector = null);

public sealed record BrowserReadResult(
    bool Ok,
    string TargetId,
    string Title,
    string Url,
    IReadOnlyList<BrowserElementInfo> Elements,
    bool Truncated,
    string? Code = null,
    string? Error = null);

public sealed record BrowserActionResult(
    bool Ok,
    string Route,
    bool Background,
    bool FocusTouched,
    bool CursorTouched,
    bool Verified,
    string? TargetId = null,
    string? Code = null,
    string? Reason = null,
    string? Error = null,
    string? Detail = null,
    int RetryAfterMs = 0);

public sealed record BrowserScreenshotResult(
    bool Ok,
    byte[]? JpegBytes,
    int Width,
    int Height,
    string? Hash = null,
    bool Unchanged = false,
    string? TargetId = null,
    string? Code = null,
    string? Error = null);
