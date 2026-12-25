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
    IReadOnlyList<string> Patterns);

public sealed record ScreenTreeResult(
    long? Hwnd,
    string WindowTitle,
    string ProcessName,
    bool Elevated,
    RectPx VirtualBoundsPx,
    IReadOnlyList<UiElementInfo> Elements,
    bool Truncated);

public sealed record ScreenshotResult(
    bool Ok,
    byte[]? JpegBytes,
    int Width,
    int Height,
    RectPx CapturedBoundsPx,
    string? Error = null);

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
