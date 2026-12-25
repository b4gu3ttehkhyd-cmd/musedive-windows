// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using MuseDive.Core;
using MuseDive.Protocol;
using Xunit;

namespace MuseDive.Core.Tests;

public sealed class CoreSecurityAndLogicTests
{
    [Fact]
    public void MultiMonitorNegativeOriginsAndMixedDpiNormalizeAccurately()
    {
        var monitors = new List<MonitorInfo>
        {
            new("mon1", "Left 1080p", false, new RectPx(-1920, 0, 0, 1080), new RectPx(-1920, 0, 0, 1040), 96, 96),
            new("mon0", "Laptop 150%", true, new RectPx(0, 0, 2560, 1600), new RectPx(0, 0, 2560, 1528), 144, 144),
        };
        var bounds = CoordinateMath.ComputeVirtualBounds(monitors);
        Assert.Equal(new RectPx(-1920, 0, 2560, 1600), bounds);

        // Far-left corner of left monitor maps to 0.
        var (ax0, ay0) = CoordinateMath.ToSendInputVirtualAbsolute(-1920, 0, bounds);
        Assert.Equal(0, ax0);
        Assert.Equal(0, ay0);

        // Far bottom-right corner maps to 65535.
        var (axMax, ayMax) = CoordinateMath.ToSendInputVirtualAbsolute(2559, 1599, bounds);
        Assert.Equal(65535, axMax);
        Assert.Equal(65535, ayMax);

        // Monitor-local DIP resolution on 150% scaled primary laptop display.
        var resolved = CoordinateMath.ResolvePoint(100, 200, "mon0", useDip: true, monitors);
        Assert.Equal((150, 300), resolved);

        // Monitor-local physical pixel resolution on left monitor with negative X origin.
        var leftPt = CoordinateMath.ResolvePoint(500, 400, "mon1", useDip: false, monitors);
        Assert.Equal((-1420, 400), leftPt);
    }

    [Fact]
    public void TerminalAllowlistRejectsUnapprovedAndShellInjectionArguments()
    {
        var policy = new UserPolicyConfig
        {
            TerminalExecPolicy = CapabilityDecision.Allow,
            TerminalAllowlist =
            [
                new TerminalCommandTemplate(
                    Id: "git_status",
                    Description: "Check git status in a repo",
                    ExecutablePath: @"C:\Program Files\Git\bin\git.exe",
                    FixedArgs: ["-C", "{repo}", "status", "--short"],
                    ArgRules: [new TerminalArgRule("repo", @"[A-Za-z]:\\[A-Za-z0-9_\\.\-]+", Required: true)],
                    ConfirmEachTime: false),
            ],
        };

        var (ok, okErr) = TerminalAllowlist.Resolve(policy, "git_status", new Dictionary<string, string> { ["repo"] = @"C:\Users\Jeffrey\project" });
        Assert.NotNull(ok);
        Assert.Null(okErr);
        Assert.Equal(["-C", @"C:\Users\Jeffrey\project", "status", "--short"], ok!.Arguments);

        // Injection attempt via && or newline fails regex/forbidden-char checks.
        var (bad1, err1) = TerminalAllowlist.Resolve(policy, "git_status", new Dictionary<string, string> { ["repo"] = @"C:\Users\Jeffrey && calc.exe" });
        Assert.Null(bad1);
        Assert.StartsWith("arg_pattern_mismatch", err1);

        var (bad2, err2) = TerminalAllowlist.Resolve(policy, "rm_rf", null);
        Assert.Null(bad2);
        Assert.StartsWith("template_not_allowlisted", err2);
    }

    [Fact]
    public void FileSafetyBlocksExecutablesAndAppDataDirectory()
    {
        var tmp = Path.Combine(Path.GetTempPath(), "musedive-test-" + Guid.NewGuid().ToString("N"));
        var appData = Path.Combine(tmp, "MuseDive");
        var docs = Path.Combine(tmp, "Documents");

        Assert.NotNull(FileSafety.ValidateFileOpenPath(Path.Combine(docs, "script.ps1"), [docs], appData).Error);
        Assert.NotNull(FileSafety.ValidateFileOpenPath(Path.Combine(docs, "setup.exe"), [docs], appData).Error);
        Assert.NotNull(FileSafety.ValidateFileOpenPath(Path.Combine(appData, "pairing.dat"), [tmp], appData).Error);
        Assert.NotNull(FileSafety.ValidateFileOpenPath(Path.Combine(tmp, "Other", "note.txt"), [docs], appData).Error);

        var (okPath, err) = FileSafety.ValidateFileOpenPath(Path.Combine(docs, "report.pdf"), [docs], appData);
        Assert.Null(err);
        Assert.NotNull(okPath);

        Assert.NotNull(FileSafety.SanitizeDownloadFileName("../evil.txt").Error);
        Assert.NotNull(FileSafety.SanitizeDownloadFileName("payload.bat").Error);
        Assert.Equal("notes.txt", FileSafety.SanitizeDownloadFileName("notes.txt").SafeName);
    }

    [Fact]
    public void AuditRedactorScrubsSecretsAndTypedText()
    {
        var p = new JsonObject
        {
            ["text"] = "my secret password",
            ["token"] = "mgst_supersecret123456",
            ["note"] = "Authorization Bearer abcdef.12345",
        };
        var sanitized = AuditRedactor.SanitizeParams("pc.type", p);
        Assert.DoesNotContain("my secret password", sanitized);
        Assert.DoesNotContain("mgst_supersecret123456", sanitized);
        Assert.DoesNotContain("abcdef.12345", sanitized);
        Assert.Contains("<redacted>", sanitized);
    }

    [Fact]
    public async Task DispatcherEnforcesPowerConfirmationBlockedAppsHumanPauseAndUac()
    {
        var policy = new UserPolicyConfig();
        var backend = new FakePcBackend();
        var audit = new MemoryAuditLogger();
        var paused = false;
        var gate = new CommandGate(() => policy, () => paused);
        var dispatcher = new PcDispatcher(
            backend, gate, () => policy, audit,
            isRunning: () => true, isConnected: () => true, isPausedByUser: () => paused,
            uploadFile: (_, _, _, _, _) => Task.FromResult(true),
            appVersion: "0.1.0");

        // 1. Power action MUST ask for local confirmation and deny when user declines.
        backend.NextConfirmResult = false;
        var powerDenied = await dispatcher.HandleAsync("pc.power", new JsonObject { ["action"] = "sleep" }, CancellationToken.None);
        Assert.False(powerDenied.GetBoolStrict("ok"));
        Assert.Equal(1, backend.ConfirmPromptsShown);
        Assert.Equal(0, backend.PowerExecutions);

        // 2. Power action succeeds only when user confirms.
        backend.NextConfirmResult = true;
        var powerOk = await dispatcher.HandleAsync("pc.power", new JsonObject { ["action"] = "sleep" }, CancellationToken.None);
        Assert.True(powerOk.GetBoolStrict("ok"));
        Assert.Equal(1, backend.PowerExecutions);

        // 3. Human typing/mouse activity auto-pauses UI control commands.
        backend.HumanCooldownMs = 3200;
        var clickPaused = await dispatcher.HandleAsync("pc.click", new JsonObject { ["x"] = 100, ["y"] = 100 }, CancellationToken.None);
        Assert.False(clickPaused.GetBoolStrict("ok"));
        Assert.Equal("user_active_paused", clickPaused.GetObjectStrict("payload")?.GetStringStrict("code"));
        backend.HumanCooldownMs = 0;

        // 4. Blocked password manager blocks screen read and clipboard read.
        backend.Foreground = new WindowInfo(42, "1Password", "1password.exe", 999, new RectPx(0, 0, 800, 600), "mon0", "normal", true, false);
        var blockedScreen = await dispatcher.HandleAsync("pc.screen", new JsonObject(), CancellationToken.None);
        Assert.False(blockedScreen.GetBoolStrict("ok"));
        Assert.Equal("blocked_app", blockedScreen.GetObjectStrict("payload")?.GetStringStrict("code"));

        // 5. Elevated admin window refuses click without attempting UAC bypass.
        backend.Foreground = new WindowInfo(43, "Administrator: Windows PowerShell", "powershell.exe", 1000, new RectPx(0, 0, 800, 600), "mon0", "normal", true, Elevated: true);
        var elevatedClick = await dispatcher.HandleAsync("pc.click", new JsonObject { ["x"] = 50, ["y"] = 50 }, CancellationToken.None);
        Assert.False(elevatedClick.GetBoolStrict("ok"));
        Assert.Equal("elevated_window_requires_user", elevatedClick.GetObjectStrict("payload")?.GetStringStrict("code"));

        // 6. Password elements in UIA tree are always redacted.
        backend.Foreground = new WindowInfo(44, "Browser", "chrome.exe", 1001, new RectPx(0, 0, 800, 600), "mon0", "normal", true, false);
        var screenRes = await dispatcher.HandleAsync("pc.screen", new JsonObject(), CancellationToken.None);
        Assert.True(screenRes.GetBoolStrict("ok"));
        var els = screenRes.GetObjectStrict("payload")!.GetArrayStrict("elements")!;
        Assert.Equal("[password]", els[0]!.AsObject().GetStringStrict("name"));
        Assert.Null(els[0]!.AsObject().GetStringStrict("value"));

        // 7. pc.exec is OFF by default.
        var execOff = await dispatcher.HandleAsync("pc.exec", new JsonObject { ["template_id"] = "anything" }, CancellationToken.None);
        Assert.False(execOff.GetBoolStrict("ok"));
        Assert.Equal("capability_disabled", execOff.GetObjectStrict("payload")?.GetStringStrict("code"));

        // 8. Win+L is blocked in pc.key (must go through confirmed pc.power).
        var winL = await dispatcher.HandleAsync("pc.key", new JsonObject { ["key"] = "Win+L" }, CancellationToken.None);
        Assert.False(winL.GetBoolStrict("ok"));
        Assert.Contains("blocked_security_hotkey", winL.GetStringStrict("error"));

        Assert.True(audit.Entries.Count >= 8);
    }

    private sealed class MemoryAuditLogger : IAuditLogger
    {
        public List<AuditEntry> Entries { get; } = [];
        public event Action<AuditEntry>? EntryAdded;
        public void Record(AuditEntry entry) { Entries.Add(entry); EntryAdded?.Invoke(entry); }
        public IReadOnlyList<AuditEntry> Recent(int max = 200) => Entries.TakeLast(max).ToList();
    }

    private sealed class FakePcBackend : IPcBackend
    {
        public string AppDataDirectory => "/tmp/musedive-appdata";
        public string DownloadsDirectory => "/tmp/downloads";
        public bool IsRunningElevated => false;
        public bool IsSecureDesktopActive => false;
        public int HumanCooldownMs { get; set; }
        public bool NextConfirmResult { get; set; }
        public int ConfirmPromptsShown { get; private set; }
        public int PowerExecutions { get; private set; }
        public WindowInfo Foreground { get; set; } = new(1, "Notepad", "notepad.exe", 10, new RectPx(0, 0, 800, 600), "mon0", "normal", true, false);

        public bool IsHumanActivityPaused(out int remainingMs) { remainingMs = HumanCooldownMs; return HumanCooldownMs > 0; }
        public WindowInfo? GetForegroundWindow() => Foreground;
        public bool IsSelfWindow(long hwnd) => hwnd == 9999;

        public Task<IReadOnlyList<MonitorInfo>> GetMonitorsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<MonitorInfo>>([new("mon0", "Primary", true, new RectPx(0, 0, 1920, 1080), new RectPx(0, 0, 1920, 1040), 96, 96)]);
        public Task<IReadOnlyList<WindowInfo>> GetWindowsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<WindowInfo>>([Foreground]);
        public Task<(bool, string?)> ControlWindowAsync(long hwnd, string action, int? x, int? y, int? width, int? height, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<ScreenTreeResult> ReadScreenTreeAsync(long? hwnd, int maxNodes, CancellationToken ct = default) =>
            Task.FromResult(new ScreenTreeResult(Foreground.Hwnd, Foreground.Title, Foreground.ProcessName, Foreground.Elevated, new RectPx(0, 0, 1920, 1080),
                [new UiElementInfo(0, "MyRealPass", "Edit", "pwd", new RectPx(10, 10, 200, 40), true, true, IsPassword: true, Value: "SuperSecret", null, null, ["Value"])], false));
        public Task<(bool, string, string?)> InvokeUiElementAsync(long hwnd, int elementIndex, string action, string? textValue, CancellationToken ct = default) =>
            Task.FromResult<(bool, string, string?)>((true, "uia_invoke", null));
        public Task<ScreenshotResult> CaptureScreenshotAsync(string mode, string? monitorId, long? hwnd, RectPx? region, int maxSide, int qualityPercent, CancellationToken ct = default) =>
            Task.FromResult(new ScreenshotResult(true, [0xFF, 0xD8, 0xFF], 100, 100, new RectPx(0, 0, 100, 100)));
        public Task<(bool, string?)> ClickAsync(int x, int y, string button, int clicks, IReadOnlyList<string> modifiers, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> DragAsync(int fromX, int fromY, int toX, int toY, string button, int durationMs, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> ScrollAsync(int? x, int? y, int deltaY, int deltaX, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> ZoomAsync(int? x, int? y, int steps, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> TypeTextAsync(string text, bool pressEnter, bool clearFirst, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> SendKeyChordAsync(string keySpec, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<IReadOnlyList<AppEntry>> ListInstalledAppsAsync(string? filter, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AppEntry>>([]);
        public Task<(bool, string?, string?)> OpenAppAsync(string nameOrPath, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?, string?)>((true, nameOrPath, null));
        public Task<IReadOnlyList<ProcessEntry>> ListProcessesAsync(string? filter, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ProcessEntry>>([]);
        public Task<ClipboardContent> GetClipboardAsync(CancellationToken ct = default) =>
            Task.FromResult(new ClipboardContent("text", Text: "hello"));
        public Task<(bool, string?)> SetClipboardAsync(string kind, string? text, byte[]? imagePng, IReadOnlyList<string>? files, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));
        public Task<AudioState> GetVolumeAsync(CancellationToken ct = default) => Task.FromResult(new AudioState(50, false));
        public Task<AudioState> SetVolumeAsync(int? percent, bool? mute, CancellationToken ct = default) => Task.FromResult(new AudioState(percent ?? 50, mute ?? false));
        public Task<BrightnessState> GetBrightnessAsync(CancellationToken ct = default) => Task.FromResult(new BrightnessState(true, 70));
        public Task<BrightnessState> SetBrightnessAsync(int percent, CancellationToken ct = default) => Task.FromResult(new BrightnessState(true, percent));
        public Task<BatteryStatus> GetBatteryStatusAsync(CancellationToken ct = default) => Task.FromResult(new BatteryStatus(true, 85, true, false));
        public Task<NetworkStatus> GetNetworkStatusAsync(CancellationToken ct = default) => Task.FromResult(new NetworkStatus(true, "wifi", false, ["Wi-Fi"]));
        public Task<(bool, string?)> OpenSafeFileOrUrlAsync(string target, bool isUrl, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<IReadOnlyList<DownloadFileInfo>> ListDownloadsAsync(int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DownloadFileInfo>>([]);
        public Task<(bool, string?, string?)> SaveDownloadFileAsync(string safeFileName, byte[] data, CancellationToken ct = default) => Task.FromResult<(bool, string?, string?)>((true, "/tmp/downloads/MuseDive/" + safeFileName, null));
        public Task<ExecResult> RunAllowlistedCommandAsync(ResolvedTerminalCommand resolved, CancellationToken ct = default) => Task.FromResult(new ExecResult(true, 0, "ok", "", false));
        public Task<(bool, string?)> ExecutePowerActionAsync(string action, CancellationToken ct = default) { PowerExecutions++; return Task.FromResult<(bool, string?)>((true, null)); }
        public Task<bool> ConfirmActionLocallyAsync(PowerConfirmRequest request, CancellationToken ct = default) { ConfirmPromptsShown++; return Task.FromResult(NextConfirmResult); }
        public void ReleaseAllHeldInput() { }
    }
}
