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

        var (ax0, ay0) = CoordinateMath.ToSendInputVirtualAbsolute(-1920, 0, bounds);
        Assert.Equal(0, ax0);
        Assert.Equal(0, ay0);

        var (axMax, ayMax) = CoordinateMath.ToSendInputVirtualAbsolute(2559, 1599, bounds);
        Assert.Equal(65535, axMax);
        Assert.Equal(65535, ayMax);

        var resolved = CoordinateMath.ResolvePoint(100, 200, "mon0", useDip: true, monitors);
        Assert.Equal((150, 300), resolved);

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
    public void AuditRedactorScrubsSecretsTypedTextAndBatchSteps()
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

        // Verify typed text inside pc.batch steps is also redacted!
        var batchParams = new JsonObject
        {
            ["steps"] = new JsonArray(
                new JsonObject
                {
                    ["command"] = "pc.type",
                    ["params"] = new JsonObject { ["hwnd"] = 200, ["text"] = "top secret journal entry" },
                }),
        };
        var batchSanitized = AuditRedactor.SanitizeParams("pc.batch", batchParams);
        Assert.DoesNotContain("top secret journal entry", batchSanitized);
        Assert.Contains("<text:24 chars>", batchSanitized);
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
            appVersion: "0.2.0");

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

        // 3. Human typing/mouse activity auto-pauses foreground SendInput commands (no hwnd).
        backend.HumanCooldownMs = 3200;
        var clickPaused = await dispatcher.HandleAsync("pc.click", new JsonObject { ["x"] = 100, ["y"] = 100 }, CancellationToken.None);
        Assert.False(clickPaused.GetBoolStrict("ok"));
        Assert.Equal("user_active_paused", clickPaused.GetObjectStrict("payload")?.GetStringStrict("code"));
        Assert.Equal(0, backend.ForegroundClicks);
        backend.HumanCooldownMs = 0;

        // 4. Blocked password manager blocks screen read.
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

    [Fact]
    public async Task BackgroundModeAllowsFreePcUseYieldsOnConflictAndNeverStealsMouseWhileActive()
    {
        var policy = new UserPolicyConfig(); // Default is BackgroundFirst + YieldOnSameApp=true
        var backend = new FakePcBackend();
        var audit = new MemoryAuditLogger();
        var yields = new List<string>();
        var gate = new CommandGate(() => policy, () => false);
        var dispatcher = new PcDispatcher(
            backend, gate, () => policy, audit,
            isRunning: () => true, isConnected: () => true, isPausedByUser: () => false,
            uploadFile: (_, _, _, _, _) => Task.FromResult(true),
            appVersion: "0.2.0",
            onConflictYield: app => yields.Add(app));

        // Jeffrey is actively typing/clicking in Chrome (hwnd 100), while Tofu works in background Notepad (hwnd 200).
        var chromeWin = new WindowInfo(100, "YouTube - Chrome", "chrome", 500, new RectPx(0, 0, 1200, 800), "mon0", "normal", Focused: true, Elevated: false);
        var notepadWin = new WindowInfo(200, "Notes - Notepad", "notepad", 600, new RectPx(50, 50, 700, 500), "mon0", "normal", Focused: false, Elevated: false);
        var notepadWin2 = new WindowInfo(201, "Draft - Notepad", "notepad", 600, new RectPx(100, 100, 700, 500), "mon0", "normal", Focused: false, Elevated: false);
        backend.Foreground = chromeWin;
        backend.WindowsByHwnd[100] = chromeWin;
        backend.WindowsByHwnd[200] = notepadWin;
        backend.WindowsByHwnd[201] = notepadWin2;
        backend.HumanCooldownMs = 3500; // Jeffrey is actively typing/moving mouse!

        // 1. Background click & type on Notepad MUST SUCCEED without pausing or touching cursor/focus/clipboard.
        var bgClick = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 200, ["element_ref"] = "r:1.2.3" }, CancellationToken.None);
        Assert.True(bgClick.GetBoolStrict("ok"));
        var bgClickPayload = bgClick.GetObjectStrict("payload")!;
        Assert.Equal("uia_invoke", bgClickPayload.GetStringStrict("route"));
        Assert.True(bgClickPayload.GetBoolStrict("background"));
        Assert.False(bgClickPayload.GetBoolStrict("focus_touched"));
        Assert.False(bgClickPayload.GetBoolStrict("cursor_touched"));
        Assert.Equal(0, backend.ForegroundClicks);

        var bgType = await dispatcher.HandleAsync("pc.type", new JsonObject { ["hwnd"] = 200, ["element_ref"] = "r:1.2.4", ["text"] = "hello world" }, CancellationToken.None);
        Assert.True(bgType.GetBoolStrict("ok"));
        Assert.False(bgType.GetObjectStrict("payload")!.GetBoolStrict("clipboard_touched"));

        // 2. Auto mode MUST NOT fall back to foreground SendInput while Jeffrey is active!
        backend.NextBackgroundClickResult = ActionExecutionResult.UnsupportedInBackground("post_message_ignored_by_app", targetHwnd: 200);
        var noSteal = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 200, ["x"] = 300, ["y"] = 300 }, CancellationToken.None);
        Assert.False(noSteal.GetBoolStrict("ok"));
        Assert.Equal("user_active_paused", noSteal.GetObjectStrict("payload")?.GetStringStrict("code"));
        Assert.Equal(0, backend.ForegroundClicks);

        // 3. Once Jeffrey becomes idle, auto mode CAN fall back to foreground SendInput cleanly.
        backend.HumanCooldownMs = 0;
        var idleFallback = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 200, ["x"] = 300, ["y"] = 300 }, CancellationToken.None);
        Assert.True(idleFallback.GetBoolStrict("ok"));
        Assert.Equal("send_input", idleFallback.GetObjectStrict("payload")?.GetStringStrict("route"));
        Assert.True(idleFallback.GetObjectStrict("payload")?.GetBoolStrict("cursor_touched"));
        Assert.Equal(1, backend.ForegroundClicks);
        backend.NextBackgroundClickResult = null;

        // 3b. Focused Chrome window while owner is idle MUST succeed in background without moving the cursor!
        var idleFocusedChrome = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 100, ["element_ref"] = "r:1.0.1" }, CancellationToken.None);
        Assert.True(idleFocusedChrome.GetBoolStrict("ok"));
        Assert.True(idleFocusedChrome.GetObjectStrict("payload")?.GetBoolStrict("background"));
        Assert.False(idleFocusedChrome.GetObjectStrict("payload")?.GetBoolStrict("cursor_touched"));
        Assert.Equal(1, backend.ForegroundClicks);

        // 4. Same-window conflict: Jeffrey genuinely touches Notepad (hwnd 200) -> Tofu yields immediately!
        backend.ConflictForHwnd[200] = new WindowConflictInfo(true, "same_window", 3600, "notepad");
        var yielded = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 200, ["element_ref"] = "r:1.2.3" }, CancellationToken.None);
        Assert.False(yielded.GetBoolStrict("ok"));
        Assert.Equal("window_in_use_by_user", yielded.GetObjectStrict("payload")?.GetStringStrict("code"));
        Assert.Equal("same_window", yielded.GetObjectStrict("payload")?.GetStringStrict("conflict_scope"));
        Assert.Contains("notepad", yields);

        // 5. Default YieldOnSameApp=false: unfocused sibling window 201 is NOT blocked by window 200's conflict.
        backend.ConflictForProcess["notepad"] = new WindowConflictInfo(true, "same_app", 2800, "notepad");
        var okOtherWin = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 201, ["element_ref"] = "r:1.2.3" }, CancellationToken.None);
        Assert.True(okOtherWin.GetBoolStrict("ok"));

        // 6. Opt-in YieldOnSameApp=true yields sibling window 201 as same_app.
        policy.YieldOnSameApp = true;
        var yieldedSameApp = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 201, ["element_ref"] = "r:1.2.3" }, CancellationToken.None);
        Assert.False(yieldedSameApp.GetBoolStrict("ok"));
        Assert.Equal("window_in_use_by_user", yieldedSameApp.GetObjectStrict("payload")?.GetStringStrict("code"));
        Assert.Equal("same_app", yieldedSameApp.GetObjectStrict("payload")?.GetStringStrict("conflict_scope"));

        // 7. Once Jeffrey moves away and cooldown clears, Tofu resumes on window 200 automatically.
        policy.YieldOnSameApp = false;
        backend.ConflictForHwnd.Clear();
        backend.ConflictForProcess.Clear();
        var resumed = await dispatcher.HandleAsync("pc.click", new JsonObject { ["hwnd"] = 200, ["element_ref"] = "r:1.2.3" }, CancellationToken.None);
        Assert.True(resumed.GetBoolStrict("ok"));

        // 7b. Mid-flight conflict cancellation: if Jeffrey clicks into Notepad WHILE Tofu is mid-action, cancel immediately and yield.
        backend.CancelMidFlightOnNextType = true;
        var midFlightYield = await dispatcher.HandleAsync("pc.type", new JsonObject { ["hwnd"] = 200, ["element_ref"] = "r:1.2.4", ["text"] = "long paragraph" }, CancellationToken.None);
        Assert.False(midFlightYield.GetBoolStrict("ok"));
        Assert.Equal("window_in_use_by_user", midFlightYield.GetObjectStrict("payload")?.GetStringStrict("code"));
        backend.CancelMidFlightOnNextType = false;

        // 8. Owner setting BackgroundOnly overrides remote mode="foreground", blocks pc.clipboard_set, and blocks pc.window focus / pc.drag.
        policy.DefaultInputMode = InputModePolicy.BackgroundOnly;
        var fgBlocked = await dispatcher.HandleAsync("pc.click", new JsonObject { ["mode"] = "foreground", ["x"] = 10, ["y"] = 10 }, CancellationToken.None);
        Assert.False(fgBlocked.GetBoolStrict("ok"));
        Assert.Equal("background_only_enforced", fgBlocked.GetObjectStrict("payload")?.GetStringStrict("code"));

        var clipBlocked = await dispatcher.HandleAsync("pc.clipboard_set", new JsonObject { ["kind"] = "text", ["text"] = "overwrite" }, CancellationToken.None);
        Assert.False(clipBlocked.GetBoolStrict("ok"));
        Assert.Equal("shared_clipboard_protected_in_background", clipBlocked.GetObjectStrict("payload")?.GetStringStrict("code"));

        var focusBlocked = await dispatcher.HandleAsync("pc.window", new JsonObject { ["hwnd"] = 200, ["action"] = "focus" }, CancellationToken.None);
        Assert.False(focusBlocked.GetBoolStrict("ok"));
        Assert.Equal("unsupported_in_background", focusBlocked.GetObjectStrict("payload")?.GetStringStrict("code"));

        var dragBlocked = await dispatcher.HandleAsync("pc.drag", new JsonObject { ["from_x"] = 0, ["from_y"] = 0, ["to_x"] = 100, ["to_y"] = 100 }, CancellationToken.None);
        Assert.False(dragBlocked.GetBoolStrict("ok"));
        Assert.Equal("unsupported_in_background", dragBlocked.GetObjectStrict("payload")?.GetStringStrict("code"));
    }

    [Fact]
    public async Task BatchWaitForScreenDiffIfChangedScreenshotAndLatencyTelemetryWork()
    {
        var policy = new UserPolicyConfig();
        var backend = new FakePcBackend();
        var audit = new MemoryAuditLogger();
        var uploads = 0;
        var gate = new CommandGate(() => policy, () => false);
        var dispatcher = new PcDispatcher(
            backend, gate, () => policy, audit,
            isRunning: () => true, isConnected: () => true, isPausedByUser: () => false,
            uploadFile: (_, _, _, _, _) => { uploads++; return Task.FromResult(true); },
            appVersion: "0.2.0");

        var targetWin = new WindowInfo(300, "Editor", "code", 700, new RectPx(0, 0, 1000, 700), "mon0", "normal", false, false);
        backend.WindowsByHwnd[300] = targetWin;
        backend.HumanCooldownMs = 3000; // Jeffrey active elsewhere

        // 1. pc.batch executes multi-step background workflow in 1 round trip.
        var batchOk = await dispatcher.HandleAsync("pc.batch", new JsonObject
        {
            ["hwnd"] = 300,
            ["mode"] = "background",
            ["steps"] = new JsonArray(
                new JsonObject { ["command"] = "pc.type", ["params"] = new JsonObject { ["element_ref"] = "r:1", ["text"] = "hello" } },
                new JsonObject { ["command"] = "pc.click", ["params"] = new JsonObject { ["element_ref"] = "r:2" } },
                new JsonObject { ["command"] = "pc.wait_for", ["params"] = new JsonObject { ["kind"] = "element", ["name_contains"] = "Saved" } }),
        }, CancellationToken.None);
        Assert.True(batchOk.GetBoolStrict("ok"));
        var batchPayload = batchOk.GetObjectStrict("payload")!;
        Assert.Equal(3, batchPayload.GetIntStrict("completed_steps"));
        Assert.True(batchPayload.GetBoolStrict("background"));
        Assert.False(batchPayload.GetBoolStrict("cursor_touched"));

        // 2. pc.batch hard-blocks pc.power, pc.exec, and nested pc.batch.
        foreach (var forbidden in new[] { "pc.power", "pc.exec", "pc.batch" })
        {
            var bad = await dispatcher.HandleAsync("pc.batch", new JsonObject
            {
                ["steps"] = new JsonArray(new JsonObject { ["command"] = forbidden, ["params"] = new JsonObject() }),
            }, CancellationToken.None);
            Assert.False(bad.GetBoolStrict("ok"));
            Assert.Equal("batch_command_not_allowed", bad.GetObjectStrict("payload")?.GetStringStrict("code"));
        }

        // 3. pc.batch stops immediately mid-sequence when Jeffrey starts using the target window.
        backend.TriggerConflictOnCallNumber = 2;
        var batchYield = await dispatcher.HandleAsync("pc.batch", new JsonObject
        {
            ["hwnd"] = 300,
            ["mode"] = "background",
            ["steps"] = new JsonArray(
                new JsonObject { ["command"] = "pc.click", ["params"] = new JsonObject { ["element_ref"] = "r:1" } },
                new JsonObject { ["command"] = "pc.click", ["params"] = new JsonObject { ["element_ref"] = "r:2" } },
                new JsonObject { ["command"] = "pc.click", ["params"] = new JsonObject { ["element_ref"] = "r:3" } }),
        }, CancellationToken.None);
        Assert.False(batchYield.GetBoolStrict("ok"));
        Assert.Equal(1, batchYield.GetObjectStrict("payload")?.GetIntStrict("stopped_at_step"));
        Assert.Equal("window_in_use_by_user", batchYield.GetObjectStrict("payload")?.GetStringStrict("code"));
        backend.TriggerConflictOnCallNumber = 0;
        backend.ConflictForHwnd.Clear();

        // 4. Screen diff returns compact added/changed/removed deltas when since_rev matches.
        backend.ScreenElements =
        [
            new UiElementInfo(0, "Save", "Button", "btnSave", new RectPx(10, 10, 80, 40), true, false, false, null, null, null, ["invoke"], Ref: "r:10"),
            new UiElementInfo(1, "Status", "Text", "lblStatus", new RectPx(10, 50, 200, 70), true, false, false, "Idle", null, null, ["value"], Ref: "r:11"),
        ];
        var s1 = await dispatcher.HandleAsync("pc.screen", new JsonObject { ["hwnd"] = 300, ["compact"] = true }, CancellationToken.None);
        Assert.True(s1.GetBoolStrict("ok"));
        var rev1 = (long)s1.GetObjectStrict("payload")!.GetNumberStrict("tree_rev")!.Value;

        backend.ScreenElements =
        [
            new UiElementInfo(0, "Status", "Text", "lblStatus", new RectPx(10, 50, 200, 70), true, false, false, "Done", null, null, ["value"], Ref: "r:11"),
            new UiElementInfo(1, "Close", "Button", "btnClose", new RectPx(90, 10, 160, 40), true, false, false, null, null, null, ["invoke"], Ref: "r:12"),
        ];
        var s2 = await dispatcher.HandleAsync("pc.screen", new JsonObject { ["hwnd"] = 300, ["diff"] = true, ["since_rev"] = rev1, ["compact"] = true }, CancellationToken.None);
        var p2 = s2.GetObjectStrict("payload")!;
        Assert.True(p2.GetBoolStrict("diff"));
        Assert.Single(p2.GetArrayStrict("added")!);
        Assert.Single(p2.GetArrayStrict("changed")!);
        Assert.Single(p2.GetArrayStrict("removed_refs")!);
        Assert.Equal("r:10", p2.GetArrayStrict("removed_refs")![0]!.GetValue<string>());

        // 5. Screenshot if_changed skips JPEG upload when hash matches since_hash.
        backend.NextScreenshotUnchanged = true;
        var shotUnchanged = await dispatcher.HandleAsync("pc.screenshot", new JsonObject
        {
            ["mode"] = "window",
            ["hwnd"] = 300,
            ["if_changed"] = true,
            ["since_hash"] = "abc123",
        }, CancellationToken.None);
        Assert.True(shotUnchanged.GetBoolStrict("ok"));
        Assert.True(shotUnchanged.GetObjectStrict("payload")?.GetBoolStrict("unchanged"));
        Assert.Equal(0, uploads);

        // 6. device.health exposes input_mode, yield_on_same_app, and rolling latency stats.
        var health = await dispatcher.HandleAsync("device.health", new JsonObject(), CancellationToken.None);
        var hp = health.GetObjectStrict("payload")!;
        Assert.Equal("BackgroundFirst", hp.GetStringStrict("input_mode"));
        Assert.False(hp.GetBoolStrict("yield_on_same_app"));
        Assert.False(hp.GetBoolStrict("browser_cdp_enabled"));
        Assert.True(hp.GetObjectStrict("latency")!.GetIntStrict("sample_count") >= 5);
    }

    [Fact]
    public async Task BrowserCdpRespectsOffByDefaultUrlSafetyBatchRedactionAndTabYielding()
    {
        // 1. BrowserSafety strictly enforces localhost-only CDP URLs and blocks sensitive URLs/domains.
        Assert.True(BrowserSafety.IsLocalhostCdpUrl("ws://127.0.0.1:9222/devtools/browser/abc"));
        Assert.True(BrowserSafety.IsLocalhostCdpUrl("http://localhost:9222/json/version"));
        Assert.False(BrowserSafety.IsLocalhostCdpUrl("ws://192.168.1.50:9222/devtools/browser/abc"));
        Assert.False(BrowserSafety.IsLocalhostCdpUrl("wss://evil.example/cdp"));

        var policy = new UserPolicyConfig();
        Assert.False(policy.BrowserCdpEnabled); // OFF by default.
        Assert.True(BrowserSafety.IsBlockedUrl("chrome://settings/passwords", policy.BlockedBrowserDomains, out _));
        Assert.True(BrowserSafety.IsBlockedUrl("chrome-extension://abcdef/popup.html", policy.BlockedBrowserDomains, out _));
        Assert.True(BrowserSafety.IsBlockedUrl("file:///C:/Users/Jeffrey/secret.txt", policy.BlockedBrowserDomains, out _));
        Assert.True(BrowserSafety.IsBlockedUrl("https://vault.bitwarden.com/#/vault", policy.BlockedBrowserDomains, out _));
        Assert.False(BrowserSafety.IsBlockedUrl("https://antigravity.google/chat", policy.BlockedBrowserDomains, out _));

        // 2. Audit redaction scrubs pc.browser_type text both top-level and inside pc.batch.
        var topSanitized = AuditRedactor.SanitizeParams("pc.browser_type", new JsonObject { ["target_id"] = "t1", ["text"] = "private draft message" });
        Assert.DoesNotContain("private draft message", topSanitized);
        Assert.Contains("<text:21 chars>", topSanitized);

        var batchSanitized = AuditRedactor.SanitizeParams("pc.batch", new JsonObject
        {
            ["target_id"] = "t1",
            ["steps"] = new JsonArray(new JsonObject
            {
                ["command"] = "pc.browser_type",
                ["params"] = new JsonObject { ["selector"] = "textarea", ["text"] = "secret chat prompt" },
            }),
        });
        Assert.DoesNotContain("secret chat prompt", batchSanitized);
        Assert.Contains("<text:18 chars>", batchSanitized);

        var backend = new FakePcBackend { HumanCooldownMs = 3500 }; // Owner actively typing elsewhere!
        var audit = new MemoryAuditLogger();
        var yields = new List<string>();
        var gate = new CommandGate(() => policy, () => false);
        var dispatcher = new PcDispatcher(
            backend, gate, () => policy, audit,
            isRunning: () => true, isConnected: () => true, isPausedByUser: () => false,
            uploadFile: (_, _, _, _, _) => Task.FromResult(true),
            appVersion: "0.3.0",
            onConflictYield: app => yields.Add(app));

        // 3. Browser CDP commands are denied while BrowserCdpEnabled == false.
        var denied = await dispatcher.HandleAsync("pc.browser_tabs", new JsonObject(), CancellationToken.None);
        Assert.False(denied.GetBoolStrict("ok"));
        Assert.Equal("capability_disabled", denied.GetObjectStrict("payload")?.GetStringStrict("code"));

        // 4. Enable Browser CDP: works in background even while owner is active elsewhere (HumanCooldownMs > 0).
        policy.BrowserCdpEnabled = true;
        var tabs = await dispatcher.HandleAsync("pc.browser_tabs", new JsonObject(), CancellationToken.None);
        Assert.True(tabs.GetBoolStrict("ok"));
        Assert.Equal("cdp_tabs", tabs.GetObjectStrict("payload")?.GetStringStrict("route"));

        // 5. pc.browser_read redacts password inputs.
        var read = await dispatcher.HandleAsync("pc.browser_read", new JsonObject { ["target_id"] = "tab-bg" }, CancellationToken.None);
        Assert.True(read.GetBoolStrict("ok"));
        var readEls = read.GetObjectStrict("payload")!.GetArrayStrict("elements")!;
        Assert.Equal("[password]", readEls[0]!.AsObject().GetStringStrict("name"));
        Assert.Null(readEls[0]!.AsObject().GetStringStrict("value"));

        // 6. pc.browser_navigate blocks sensitive URLs before hitting backend.
        var navBlocked = await dispatcher.HandleAsync("pc.browser_navigate", new JsonObject
        {
            ["target_id"] = "tab-bg",
            ["action"] = "goto",
            ["url"] = "chrome://settings/passwords",
        }, CancellationToken.None);
        Assert.False(navBlocked.GetBoolStrict("ok"));
        Assert.Equal("blocked_browser_url", navBlocked.GetObjectStrict("payload")?.GetStringStrict("code"));

        // 7. pc.batch forwards default target_id to browser steps and keeps cursor/focus untouched.
        var batchRes = await dispatcher.HandleAsync("pc.batch", new JsonObject
        {
            ["target_id"] = "tab-bg",
            ["steps"] = new JsonArray(
                new JsonObject { ["command"] = "pc.browser_click", ["params"] = new JsonObject { ["selector"] = "#editor" } },
                new JsonObject { ["command"] = "pc.browser_type", ["params"] = new JsonObject { ["selector"] = "#editor", ["text"] = "hello tofu", ["enter"] = true } }),
        }, CancellationToken.None);
        Assert.True(batchRes.GetBoolStrict("ok"));
        Assert.Equal(2, batchRes.GetObjectStrict("payload")?.GetIntStrict("completed_steps"));
        Assert.Equal("tab-bg", backend.LastBrowserTargetId);
        Assert.False(batchRes.GetObjectStrict("payload")?.GetBoolStrict("cursor_touched"));
        Assert.False(batchRes.GetObjectStrict("payload")?.GetBoolStrict("focus_touched"));

        // 8. Same-tab conflict returns tab_in_use_by_user with retry_after_ms and triggers yield callback.
        backend.NextBrowserTypeResult = new BrowserActionResult(false, "cdp_insert_text", true, false, false, false,
            TargetId: "tab-visible", Code: "tab_in_use_by_user", Reason: "Owner is actively using this tab.", Error: "Owner is actively using this tab.", RetryAfterMs: 3200);
        var tabYield = await dispatcher.HandleAsync("pc.browser_type", new JsonObject
        {
            ["target_id"] = "tab-visible",
            ["selector"] = "#editor",
            ["text"] = "should yield",
        }, CancellationToken.None);
        Assert.False(tabYield.GetBoolStrict("ok"));
        Assert.Equal("tab_in_use_by_user", tabYield.GetObjectStrict("payload")?.GetStringStrict("code"));
        Assert.Equal(3200, tabYield.GetObjectStrict("payload")?.GetIntStrict("retry_after_ms"));
        Assert.Contains("browser tab", yields);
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
        private int _bgClickCount;
        public string AppDataDirectory => "/tmp/musedive-appdata";
        public string DownloadsDirectory => "/tmp/downloads";
        public bool IsRunningElevated => false;
        public bool IsSecureDesktopActive => false;
        public int HumanCooldownMs { get; set; }
        public bool NextConfirmResult { get; set; }
        public int ConfirmPromptsShown { get; private set; }
        public int PowerExecutions { get; private set; }
        public int ForegroundClicks { get; private set; }
        public ActionExecutionResult? NextBackgroundClickResult { get; set; }
        public BrowserActionResult? NextBrowserTypeResult { get; set; }
        public string? LastBrowserTargetId { get; private set; }
        public bool NextScreenshotUnchanged { get; set; }
        public bool CancelMidFlightOnNextType { get; set; }
        public int TriggerConflictOnCallNumber { get; set; }
        private CancellationTokenSource? _activeBgCts;
        public WindowInfo Foreground { get; set; } = new(1, "Notepad", "notepad.exe", 10, new RectPx(0, 0, 800, 600), "mon0", "normal", true, false);
        public Dictionary<long, WindowInfo> WindowsByHwnd { get; } = new();
        public Dictionary<long, WindowConflictInfo> ConflictForHwnd { get; } = new();
        public Dictionary<string, WindowConflictInfo> ConflictForProcess { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<UiElementInfo>? ScreenElements { get; set; }

        public bool IsHumanActivityPaused(out int remainingMs) { remainingMs = HumanCooldownMs; return HumanCooldownMs > 0; }
        public WindowInfo? GetForegroundWindow() => Foreground;
        public WindowInfo? GetWindowByHandle(long hwnd) => WindowsByHwnd.TryGetValue(hwnd, out var w) ? w : (Foreground.Hwnd == hwnd ? Foreground : null);
        public bool IsSelfWindow(long hwnd) => hwnd == 9999;

        public WindowConflictInfo CheckWindowConflict(long hwnd, string? processName, bool yieldOnSameApp)
        {
            if (ConflictForHwnd.TryGetValue(hwnd, out var wc) && wc.HasConflict) return wc;
            if (yieldOnSameApp && !string.IsNullOrEmpty(processName) &&
                ConflictForProcess.TryGetValue(UserPolicyConfig.NormalizeProcessName(processName), out var pc) && pc.HasConflict)
            {
                return pc;
            }
            return WindowConflictInfo.None;
        }

        public IDisposable BeginBackgroundTarget(long hwnd, string? processName, bool yieldOnSameApp, CancellationTokenSource cancelOnConflict)
        {
            _activeBgCts = cancelOnConflict;
            return new ActionDisposable(() => { if (ReferenceEquals(_activeBgCts, cancelOnConflict)) _activeBgCts = null; });
        }

        public void InvalidateWindowCache(long hwnd) { }

        public Task<IReadOnlyList<MonitorInfo>> GetMonitorsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<MonitorInfo>>([new("mon0", "Primary", true, new RectPx(0, 0, 1920, 1080), new RectPx(0, 0, 1920, 1040), 96, 96)]);
        public Task<IReadOnlyList<WindowInfo>> GetWindowsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<WindowInfo>>(WindowsByHwnd.Count > 0 ? WindowsByHwnd.Values.ToList() : [Foreground]);
        public Task<(bool, string?)> ControlWindowAsync(long hwnd, string action, int? x, int? y, int? width, int? height, CancellationToken ct = default) =>
            Task.FromResult<(bool, string?)>((true, null));

        public Task<ScreenTreeResult> ReadScreenTreeAsync(long? hwnd, int maxNodes, ScreenQueryOptions? query = null, CancellationToken ct = default)
        {
            var win = hwnd is not null ? GetWindowByHandle(hwnd.Value) ?? Foreground : Foreground;
            var els = ScreenElements ??
                [new UiElementInfo(0, "MyRealPass", "Edit", "pwd", new RectPx(10, 10, 200, 40), true, true, IsPassword: true, Value: "SuperSecret", null, null, ["value"], Ref: "r:0")];
            return Task.FromResult(new ScreenTreeResult(win.Hwnd, win.Title, win.ProcessName, win.Elevated, new RectPx(0, 0, 1920, 1080), els, false));
        }

        public Task<ActionExecutionResult> InvokeUiElementAsync(long hwnd, int? elementIndex, string? elementRef, string action, string? textValue, double? rangeValue = null, int? deltaY = null, int? deltaX = null, CancellationToken ct = default) =>
            Task.FromResult(ActionExecutionResult.Success("uia_invoke", background: true, focusTouched: false, cursorTouched: false, targetHwnd: hwnd));

        public Task<ActionExecutionResult> BackgroundClickAsync(long hwnd, int? elementIndex, string? elementRef, int? x, int? y, string button, int clicks, string? action = null, double? rangeValue = null, CancellationToken ct = default)
        {
            var call = ++_bgClickCount;
            if (TriggerConflictOnCallNumber > 0 && call == TriggerConflictOnCallNumber)
            {
                ConflictForHwnd[hwnd] = new WindowConflictInfo(true, "same_window", 3000, "code");
            }
            if (NextBackgroundClickResult is not null) return Task.FromResult(NextBackgroundClickResult);
            return Task.FromResult(ActionExecutionResult.Success("uia_invoke", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd));
        }

        public Task<ActionExecutionResult> BackgroundTypeAsync(long hwnd, int? elementIndex, string? elementRef, string text, bool pressEnter, bool clearFirst, CancellationToken ct = default)
        {
            if (CancelMidFlightOnNextType)
            {
                _activeBgCts?.Cancel();
                ct.ThrowIfCancellationRequested();
            }
            return Task.FromResult(ActionExecutionResult.Success("uia_value", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd));
        }

        public Task<ActionExecutionResult> BackgroundKeyAsync(long hwnd, string keySpec, CancellationToken ct = default) =>
            Task.FromResult(ActionExecutionResult.Success("post_message_verified", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd, verifyMs: 18));

        public Task<ActionExecutionResult> BackgroundScrollAsync(long hwnd, int? elementIndex, string? elementRef, int? x, int? y, int deltaY, int deltaX, CancellationToken ct = default) =>
            Task.FromResult(ActionExecutionResult.Success("uia_scroll", background: true, focusTouched: false, cursorTouched: false, verified: true, targetHwnd: hwnd));

        public Task<ActionExecutionResult> OpenAppBackgroundAsync(string nameOrPath, CancellationToken ct = default) =>
            Task.FromResult(ActionExecutionResult.Success("shell_no_activate", background: true, focusTouched: false, cursorTouched: false, detail: nameOrPath));

        public Task<WaitForResult> WaitForAsync(WaitForRequest request, CancellationToken ct = default) =>
            Task.FromResult(new WaitForResult(true, true, 12, "uia_event", Hwnd: request.Hwnd));

        public Task<ScreenshotResult> CaptureScreenshotAsync(string mode, string? monitorId, long? hwnd, RectPx? region, int maxSide, int qualityPercent, ScreenshotOptions? options = null, CancellationToken ct = default)
        {
            if (NextScreenshotUnchanged)
                return Task.FromResult(new ScreenshotResult(true, null, 100, 100, new RectPx(0, 0, 100, 100), Route: "print_window", Background: true, Hash: "abc123", Unchanged: true));
            return Task.FromResult(new ScreenshotResult(true, [0xFF, 0xD8, 0xFF], 100, 100, new RectPx(0, 0, 100, 100), Route: mode == "window" ? "print_window" : "copy_from_screen", Background: mode == "window", Hash: "def456"));
        }

        public Task<(bool, string?)> ClickAsync(int x, int y, string button, int clicks, IReadOnlyList<string> modifiers, CancellationToken ct = default) { ForegroundClicks++; return Task.FromResult<(bool, string?)>((true, null)); }
        public Task<(bool, string?)> DragAsync(int fromX, int fromY, int toX, int toY, string button, int durationMs, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> ScrollAsync(int? x, int? y, int deltaY, int deltaX, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> ZoomAsync(int? x, int? y, int steps, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> TypeTextAsync(string text, bool pressEnter, bool clearFirst, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<(bool, string?)> SendKeyChordAsync(string keySpec, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
        public Task<IReadOnlyList<AppEntry>> ListInstalledAppsAsync(string? filter, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<AppEntry>>([]);
        public Task<(bool, string?, string?)> OpenAppAsync(string nameOrPath, CancellationToken ct = default) => Task.FromResult<(bool, string?, string?)>((true, nameOrPath, null));
        public Task<IReadOnlyList<ProcessEntry>> ListProcessesAsync(string? filter, int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ProcessEntry>>([]);
        public Task<ClipboardContent> GetClipboardAsync(CancellationToken ct = default) => Task.FromResult(new ClipboardContent("text", Text: "hello"));
        public Task<(bool, string?)> SetClipboardAsync(string kind, string? text, byte[]? imagePng, IReadOnlyList<string>? files, CancellationToken ct = default) => Task.FromResult<(bool, string?)>((true, null));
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

        public Task<BrowserTabsResult> BrowserListTabsAsync(CancellationToken ct = default) =>
            Task.FromResult(new BrowserTabsResult(true, "chrome", "chrome_remote_debugging",
                [new BrowserTabInfo("tab-bg", "Antigravity", "https://antigravity.google/chat", false, "chrome", false)]));

        public Task<BrowserReadResult> BrowserReadTabAsync(string targetId, string? selector, string? query, bool interactiveOnly, int maxNodes, CancellationToken ct = default) =>
            Task.FromResult(new BrowserReadResult(true, targetId, "Antigravity", "https://antigravity.google/chat",
                [new BrowserElementInfo(0, "b:1", "textbox", "input", "RealPwdLabel", "TopSecret", true, true, true, new RectPx(10, 10, 200, 40), "#pwd")], false));

        public Task<BrowserActionResult> BrowserClickAsync(string targetId, string? selector, string? elementRef, string? text, double? x, double? y, string button, int clicks, CancellationToken ct = default)
        {
            LastBrowserTargetId = targetId;
            return Task.FromResult(new BrowserActionResult(true, "cdp_mouse", true, false, false, true, targetId));
        }

        public Task<BrowserActionResult> BrowserTypeAsync(string targetId, string? selector, string? elementRef, double? x, double? y, string text, bool enter, bool clear, CancellationToken ct = default)
        {
            LastBrowserTargetId = targetId;
            if (NextBrowserTypeResult is not null) return Task.FromResult(NextBrowserTypeResult);
            return Task.FromResult(new BrowserActionResult(true, "cdp_insert_text", true, false, false, true, targetId));
        }

        public Task<BrowserActionResult> BrowserKeyAsync(string targetId, string keySpec, CancellationToken ct = default) =>
            Task.FromResult(new BrowserActionResult(true, "cdp_key", true, false, false, true, targetId));

        public Task<BrowserActionResult> BrowserScrollAsync(string targetId, string? selector, double? x, double? y, int deltaY, int deltaX, CancellationToken ct = default) =>
            Task.FromResult(new BrowserActionResult(true, "cdp_wheel", true, false, false, true, targetId));

        public Task<BrowserActionResult> BrowserNavigateAsync(string targetId, string action, string? url, CancellationToken ct = default) =>
            Task.FromResult(new BrowserActionResult(true, "cdp_navigate", true, false, false, true, action == "new_tab" ? "tab-new" : targetId));

        public Task<BrowserScreenshotResult> BrowserScreenshotAsync(string targetId, string? selector, string? elementRef, int qualityPercent, bool ifChanged, string? sinceHash, CancellationToken ct = default) =>
            Task.FromResult(new BrowserScreenshotResult(true, [0xFF, 0xD8, 0xFF], 800, 600, "hash123", false, targetId));

        public Task<bool> ConfirmActionLocallyAsync(PowerConfirmRequest request, CancellationToken ct = default) { ConfirmPromptsShown++; return Task.FromResult(NextConfirmResult); }
        public void ReleaseAllHeldInput() { }

        private sealed class ActionDisposable(Action onDispose) : IDisposable { public void Dispose() => onDispose(); }
    }
}
