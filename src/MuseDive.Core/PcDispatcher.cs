// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Text.Json.Nodes;
using MuseDive.Protocol;

namespace MuseDive.Core;

public delegate Task<bool> FileUploadDelegate(string remotePath, byte[] data, string filename, string mimeType, CancellationToken ct);

/// <summary>
/// Routes every incoming Muse link.invoke command through CommandGate with background-first semantics,
/// per-window/same-app conflict yielding, pc.batch, event-driven pc.wait_for, compact screen diffs,
/// if_changed screenshot hashing, and per-stage latency telemetry in the redacted audit log.
/// </summary>
public sealed class PcDispatcher(
    IPcBackend backend,
    CommandGate gate,
    Func<UserPolicyConfig> getPolicy,
    IAuditLogger audit,
    Func<bool> isRunning,
    Func<bool> isConnected,
    Func<bool> isPausedByUser,
    FileUploadDelegate uploadFile,
    string appVersion,
    Action<string>? onCommandActivity = null,
    Action<string>? onConflictYield = null)
{
    private static readonly HashSet<string> BatchAllowedCommands = new(StringComparer.Ordinal)
    {
        "pc.click", "pc.type", "pc.key", "pc.scroll", "pc.zoom", "pc.drag",
        "pc.window", "pc.open", "pc.screen", "pc.screenshot", "pc.wait_for", "sleep",
        "pc.browser_tabs", "pc.browser_read", "pc.browser_click", "pc.browser_type",
        "pc.browser_key", "pc.browser_scroll", "pc.browser_navigate", "pc.browser_screenshot",
    };

    private readonly SemaphoreSlim _foregroundLock = new(1, 1);
    private readonly ScreenDiffTracker _diffTracker = new();
    private readonly LatencyTracker _latencyTracker = new();

    private sealed class TimingContext
    {
        public long GateMs;
        public long ExecMs;
        public long VerifyMs;
        public long UploadMs;
        public string? Route;
        public bool? Background;
    }

    public LatencyStats GetLatencyStats() => _latencyTracker.GetStats();

    public Task<JsonObject> HandleAsync(string command, JsonObject parameters, CancellationToken ct) =>
        ExecuteCommandAsync(command, parameters, isBatchStep: false, ct);

    private async Task<JsonObject> ExecuteCommandAsync(string command, JsonObject parameters, bool isBatchStep, CancellationToken ct)
    {
        var totalSw = Stopwatch.StartNew();
        var timing = new TimingContext();
        var invokeId = Guid.NewGuid().ToString("N")[..12];
        var tier = UserPolicyConfig.TierOf(command);
        var policy = getPolicy();
        var sanitized = AuditRedactor.SanitizeParams(command, parameters);
        var targetHwnd = ExtractLong(parameters, "hwnd");
        var requestedMode = NormalizeMode(parameters.GetStringStrict("mode"));
        var targetWin = targetHwnd is not null ? backend.GetWindowByHandle(targetHwnd.Value) : null;
        var fgBefore = backend.GetForegroundWindow();
        var targetProcLabel = targetWin?.ProcessName ?? parameters.GetStringStrict("process") ?? fgBefore?.ProcessName ?? "";

        var isBgAttempt = IsBackgroundEligibleAttempt(command, parameters, targetHwnd, requestedMode, policy);
        var gateSw = Stopwatch.StartNew();
        var verdict = gate.Evaluate(
            command,
            backend,
            targetHwnd: targetHwnd,
            targetProcessOverride: command == "pc.wait_for" ? (targetWin?.ProcessName ?? parameters.GetStringStrict("process")) : targetWin?.ProcessName,
            isBackgroundAction: isBgAttempt,
            requestedMode: requestedMode);
        gateSw.Stop();
        timing.GateMs = gateSw.ElapsedMilliseconds;

        if (!verdict.Allowed)
        {
            var errPayload = new JsonObject
            {
                ["code"] = verdict.DenyCode ?? "denied",
                ["route"] = "none",
                ["background"] = isBgAttempt,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
                ["verified"] = false,
                ["latency_ms"] = totalSw.ElapsedMilliseconds,
            };
            if (verdict.RetryAfterMs > 0) errPayload["retry_after_ms"] = verdict.RetryAfterMs;
            if (!string.IsNullOrEmpty(verdict.ConflictScope)) errPayload["conflict_scope"] = verdict.ConflictScope;
            if (verdict.DenyCode == "window_in_use_by_user")
                onConflictYield?.Invoke(string.IsNullOrEmpty(targetProcLabel) ? "active window" : targetProcLabel);

            RecordAudit(invokeId, command, tier, targetProcLabel, sanitized, $"denied:{verdict.DenyCode}", totalSw.ElapsedMilliseconds, timing, verdict.DenyMessage);
            return LinkResult.Error(verdict.DenyMessage ?? "command denied", errPayload);
        }

        if (verdict.RequiresConfirmation)
        {
            var desc = BuildConfirmationDescription(command, parameters);
            var confirmed = await backend.ConfirmActionLocallyAsync(
                new PowerConfirmRequest(command, desc, command, TimeoutSeconds: 30), ct).ConfigureAwait(false);
            if (!confirmed)
            {
                RecordAudit(invokeId, command, tier, targetProcLabel, sanitized, "denied_by_user", totalSw.ElapsedMilliseconds, timing, desc);
                return LinkResult.Error("Owner denied or did not confirm the request.", new JsonObject { ["code"] = "denied_by_user" });
            }
        }

        if (!isBatchStep) onCommandActivity?.Invoke(command);

        using var conflictCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        IDisposable? conflictGuard = null;
        if (isBgAttempt && targetHwnd is not null && (tier != PermissionTier.Observe || command == "pc.wait_for"))
        {
            conflictGuard = backend.BeginBackgroundTarget(targetHwnd.Value, targetWin?.ProcessName, policy.YieldOnSameApp, conflictCts);
        }

        try
        {
            var serializeForeground = !isBgAttempt && tier != PermissionTier.Observe && command != "pc.batch";
            if (serializeForeground) await _foregroundLock.WaitAsync(conflictCts.Token).ConfigureAwait(false);
            try
            {
                var execSw = Stopwatch.StartNew();
                var result = await DispatchCoreAsync(command, parameters, timing, conflictCts.Token).ConfigureAwait(false);
                execSw.Stop();
                timing.ExecMs = Math.Max(0, execSw.ElapsedMilliseconds - timing.UploadMs);

                var ok = result.GetBoolStrict("ok") == true;
                var detail = ok ? null : result.GetStringStrict("error");
                if (result.GetObjectStrict("payload") is { } resPayload && resPayload["latency_ms"] is null)
                    resPayload["latency_ms"] = totalSw.ElapsedMilliseconds;
                RecordAudit(invokeId, command, tier, targetProcLabel, sanitized, ok ? "ok" : "error", totalSw.ElapsedMilliseconds, timing, detail);
                return result;
            }
            finally
            {
                if (serializeForeground) _foregroundLock.Release();
            }
        }
        catch (OperationCanceledException) when (conflictCts.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            var proc = targetWin?.ProcessName ?? targetProcLabel;
            onConflictYield?.Invoke(string.IsNullOrEmpty(proc) ? "active window" : proc);
            var conflict = targetHwnd is not null
                ? backend.CheckWindowConflict(targetHwnd.Value, targetWin?.ProcessName, policy.YieldOnSameApp)
                : new WindowConflictInfo(true, "same_window", policy.HumanInputPauseCooldownMs, proc);
            var retryMs = conflict.RetryAfterMs > 0 ? conflict.RetryAfterMs : policy.HumanInputPauseCooldownMs;
            var scope = string.IsNullOrEmpty(conflict.Scope) ? "same_window" : conflict.Scope;
            var msg = $"Owner started using '{proc}'. Yielded mid-action instead of fighting for it.";
            RecordAudit(invokeId, command, tier, proc, sanitized, "yielded:window_in_use_by_user", totalSw.ElapsedMilliseconds, timing, msg);
            return LinkResult.Error(msg, new JsonObject
            {
                ["code"] = "window_in_use_by_user",
                ["conflict_scope"] = scope,
                ["retry_after_ms"] = retryMs,
                ["route"] = "none",
                ["background"] = true,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
                ["verified"] = false,
                ["latency_ms"] = totalSw.ElapsedMilliseconds,
            });
        }
        catch (OperationCanceledException)
        {
            if (!isBgAttempt) backend.ReleaseAllHeldInput();
            RecordAudit(invokeId, command, tier, targetProcLabel, sanitized, "cancelled", totalSw.ElapsedMilliseconds, timing);
            return LinkResult.Error("command cancelled");
        }
        catch (Exception ex)
        {
            if (!isBgAttempt) backend.ReleaseAllHeldInput();
            RecordAudit(invokeId, command, tier, targetProcLabel, sanitized, "exception", totalSw.ElapsedMilliseconds, timing, ex.Message);
            return LinkResult.Error(ex.Message);
        }
        finally
        {
            conflictGuard?.Dispose();
        }
    }

    private async Task<JsonObject> DispatchCoreAsync(string command, JsonObject p, TimingContext timing, CancellationToken ct) => command switch
    {
        "device.health" or "pc.status" => await HandleHealthAsync(ct).ConfigureAwait(false),
        "pc.monitors" => await HandleMonitorsAsync(ct).ConfigureAwait(false),
        "pc.windows" => await HandleWindowsAsync(ct).ConfigureAwait(false),
        "pc.window" => await HandleWindowControlAsync(p, timing, ct).ConfigureAwait(false),
        "pc.screen" => await HandleScreenTreeAsync(p, timing, ct).ConfigureAwait(false),
        "pc.screenshot" => await HandleScreenshotAsync(p, timing, ct).ConfigureAwait(false),
        "pc.click" => await HandleClickAsync(p, timing, ct).ConfigureAwait(false),
        "pc.drag" => await HandleDragAsync(p, timing, ct).ConfigureAwait(false),
        "pc.scroll" => await HandleScrollAsync(p, timing, ct).ConfigureAwait(false),
        "pc.zoom" => await HandleZoomAsync(p, timing, ct).ConfigureAwait(false),
        "pc.type" => await HandleTypeAsync(p, timing, ct).ConfigureAwait(false),
        "pc.key" => await HandleKeyAsync(p, timing, ct).ConfigureAwait(false),
        "pc.wait_for" => await HandleWaitForAsync(p, timing, ct).ConfigureAwait(false),
        "pc.batch" => await HandleBatchAsync(p, timing, ct).ConfigureAwait(false),
        "pc.apps" => await HandleAppsAsync(p, ct).ConfigureAwait(false),
        "pc.open" => await HandleOpenAppAsync(p, timing, ct).ConfigureAwait(false),
        "pc.processes" => await HandleProcessesAsync(p, ct).ConfigureAwait(false),
        "pc.clipboard_get" => await HandleClipboardGetAsync(ct).ConfigureAwait(false),
        "pc.clipboard_set" => await HandleClipboardSetAsync(p, ct).ConfigureAwait(false),
        "pc.volume" => await HandleVolumeAsync(p, ct).ConfigureAwait(false),
        "pc.brightness" => await HandleBrightnessAsync(p, ct).ConfigureAwait(false),
        "pc.file_open" => await HandleFileOpenAsync(p, ct).ConfigureAwait(false),
        "pc.downloads" => await HandleDownloadsAsync(p, ct).ConfigureAwait(false),
        "pc.exec" => await HandleExecAsync(p, ct).ConfigureAwait(false),
        "pc.power" => await HandlePowerAsync(p, ct).ConfigureAwait(false),
        "pc.browser_tabs" => await HandleBrowserTabsAsync(timing, ct).ConfigureAwait(false),
        "pc.browser_read" => await HandleBrowserReadAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_click" => await HandleBrowserClickAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_type" => await HandleBrowserTypeAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_key" => await HandleBrowserKeyAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_scroll" => await HandleBrowserScrollAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_navigate" => await HandleBrowserNavigateAsync(p, timing, ct).ConfigureAwait(false),
        "pc.browser_screenshot" => await HandleBrowserScreenshotAsync(p, timing, ct).ConfigureAwait(false),
        _ => LinkResult.Error($"unknown command: {command}"),
    };

    private static bool IsBackgroundEligibleAttempt(
        string command,
        JsonObject p,
        long? targetHwnd,
        string? requestedMode,
        UserPolicyConfig policy)
    {
        if (UserPolicyConfig.IsBrowserCdpCommand(command)) return true;
        if (command == "pc.batch") return true;
        if (command == "pc.wait_for") return true;
        if (command == "pc.screen" && targetHwnd is not null) return true;
        if (command == "pc.screenshot" && string.Equals(p.GetStringStrict("mode"), "window", StringComparison.OrdinalIgnoreCase) && targetHwnd is not null)
            return true;

        var effective = ResolveEffectiveMode(requestedMode, policy);
        if (command == "pc.open")
            return effective is "background" or "auto";

        if (command == "pc.window")
        {
            var act = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
            if (act == "focus") return effective == "background"; // handled as refusal if strict background
            return targetHwnd is not null;
        }

        if (command is "pc.click" or "pc.type" or "pc.key" or "pc.scroll")
        {
            if (effective == "background") return true;
            if (effective == "auto" && targetHwnd is not null) return true;
        }

        if (command is "pc.drag" or "pc.zoom")
            return effective == "background";

        return false;
    }

    private static string ResolveEffectiveMode(string? requestedMode, UserPolicyConfig policy)
    {
        if (policy.DefaultInputMode == InputModePolicy.BackgroundOnly)
            return "background";

        if (requestedMode is "background" or "foreground" or "auto")
            return requestedMode;

        return policy.DefaultInputMode switch
        {
            InputModePolicy.BackgroundFirst => "auto",
            InputModePolicy.ForegroundAllowed => "foreground",
            _ => "auto",
        };
    }

    private static string? NormalizeMode(string? raw)
    {
        var s = raw?.Trim().ToLowerInvariant();
        return s is "background" or "foreground" or "auto" ? s : null;
    }

    private async Task<JsonObject> HandleHealthAsync(CancellationToken ct)
    {
        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        var virtualBounds = CoordinateMath.ComputeVirtualBounds(monitors);
        var battery = await backend.GetBatteryStatusAsync(ct).ConfigureAwait(false);
        var network = await backend.GetNetworkStatusAsync(ct).ConfigureAwait(false);
        var fg = backend.GetForegroundWindow();
        var userPaused = backend.IsHumanActivityPaused(out var remMs);
        var policy = getPolicy();
        var stats = _latencyTracker.GetStats();

        return LinkResult.Ok(new JsonObject
        {
            ["app"] = PcIdentity.DisplayName,
            ["version"] = appVersion,
            ["running"] = isRunning(),
            ["connected"] = isConnected(),
            ["paused_by_user"] = isPausedByUser(),
            ["user_activity_paused"] = userPaused,
            ["user_activity_cooldown_ms"] = remMs,
            ["input_mode"] = policy.DefaultInputMode.ToString(),
            ["yield_on_same_app"] = policy.YieldOnSameApp,
            ["browser_cdp_enabled"] = policy.BrowserCdpEnabled,
            ["running_elevated"] = backend.IsRunningElevated,
            ["secure_desktop_active"] = backend.IsSecureDesktopActive,
            ["foreground_process"] = fg?.ProcessName ?? "",
            ["foreground_elevated"] = fg?.Elevated ?? false,
            ["virtual_bounds_px"] = RectToJson(virtualBounds),
            ["monitors"] = MonitorsToJson(monitors),
            ["battery"] = new JsonObject
            {
                ["has_battery"] = battery.HasBattery,
                ["percent"] = battery.Percent,
                ["on_ac_power"] = battery.OnAcPower,
                ["power_saver"] = battery.PowerSaver,
            },
            ["network"] = new JsonObject
            {
                ["online"] = network.Online,
                ["adapter_type"] = network.AdapterType,
                ["vpn_active"] = network.VpnActive,
                ["adapters"] = new JsonArray(network.ActiveAdapters.Select(a => (JsonNode)JsonValue.Create(a)!).ToArray()),
            },
            ["latency"] = new JsonObject
            {
                ["sample_count"] = stats.SampleCount,
                ["p50_ms"] = stats.P50Ms,
                ["p95_ms"] = stats.P95Ms,
                ["slowest_command"] = stats.SlowestCommand ?? "",
                ["slowest_ms"] = stats.SlowestMs,
            },
            ["permissions"] = new JsonObject
            {
                ["browser_cdp"] = policy.BrowserCdpEnabled ? "allow" : "off",
                ["clipboard_read"] = policy.ClipboardReadPolicy.ToString().ToLowerInvariant(),
                ["file_open"] = policy.FileOpenPolicy.ToString().ToLowerInvariant(),
                ["downloads"] = policy.DownloadsPolicy.ToString().ToLowerInvariant(),
                ["terminal_exec"] = policy.TerminalExecPolicy.ToString().ToLowerInvariant(),
                ["terminal_templates"] = new JsonArray(policy.TerminalAllowlist.Select(t => (JsonNode)new JsonObject
                {
                    ["id"] = t.Id,
                    ["description"] = t.Description,
                }).ToArray()),
                ["power"] = "ask",
            },
        });
    }

    private async Task<JsonObject> HandleMonitorsAsync(CancellationToken ct)
    {
        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        return LinkResult.Ok(new JsonObject
        {
            ["virtual_bounds_px"] = RectToJson(CoordinateMath.ComputeVirtualBounds(monitors)),
            ["monitors"] = MonitorsToJson(monitors),
        });
    }

    private async Task<JsonObject> HandleWindowsAsync(CancellationToken ct)
    {
        var policy = getPolicy();
        var windows = await backend.GetWindowsAsync(ct).ConfigureAwait(false);
        var arr = new JsonArray();
        foreach (var w in windows)
        {
            if (backend.IsSelfWindow(w.Hwnd)) continue;
            var blocked = policy.IsBlockedProcess(w.ProcessName);
            arr.Add(new JsonObject
            {
                ["hwnd"] = w.Hwnd,
                ["title"] = blocked ? "[protected window]" : w.Title,
                ["process"] = w.ProcessName,
                ["pid"] = w.Pid,
                ["bounds_px"] = RectToJson(w.BoundsPx),
                ["monitor_id"] = w.MonitorId,
                ["state"] = w.State,
                ["focused"] = w.Focused,
                ["elevated"] = w.Elevated,
                ["blocked"] = blocked,
            });
        }
        return LinkResult.Ok(new JsonObject { ["windows"] = arr });
    }

    private async Task<JsonObject> HandleWindowControlAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var hwnd = ExtractLong(p, "hwnd");
        var action = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        if (hwnd is null || string.IsNullOrEmpty(action))
            return LinkResult.Error("hwnd and action are required");
        if (action is not ("focus" or "restore_background" or "move" or "resize" or "minimize" or "maximize" or "restore" or "close"))
            return LinkResult.Error($"unsupported window action: {action}");

        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);

        if (action == "focus")
        {
            if (effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("focus_steals_foreground",
                        "pc.window action=focus steals foreground focus; use action=restore_background or foreground mode when idle.", hwnd),
                    timing);
            }
            var fb = gate.EvaluateForegroundFallback("pc.window", backend);
            if (!fb.Allowed)
                return DenyFromGate(fb, background: false);
        }

        var fgBefore = backend.GetForegroundWindow()?.Hwnd;
        var (ok, err) = await backend.ControlWindowAsync(
            hwnd.Value, action, p.GetIntStrict("x"), p.GetIntStrict("y"),
            p.GetIntStrict("width"), p.GetIntStrict("height"), ct).ConfigureAwait(false);
        var fgAfter = backend.GetForegroundWindow()?.Hwnd;
        var focusTouched = action == "focus" || (fgBefore != fgAfter && fgAfter == hwnd.Value);

        if (ok) backend.InvalidateWindowCache(hwnd.Value);
        var res = ok
            ? ActionExecutionResult.Success(action == "focus" ? "win32_focus" : "win32_window_bg", background: !focusTouched, focusTouched: focusTouched, cursorTouched: false, verified: true, targetHwnd: hwnd.Value)
            : ActionExecutionResult.Failure(err ?? "window_action_failed", "win32_window", background: action != "focus", targetHwnd: hwnd.Value);

        return BuildActionResponse(res, timing, pl =>
        {
            pl["hwnd"] = hwnd.Value;
            pl["action"] = action;
        });
    }

    private async Task<JsonObject> HandleScreenTreeAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var hwnd = ExtractLong(p, "hwnd");
        var maxNodes = Math.Clamp(p.GetIntStrict("max_nodes") ?? 250, 10, 1000);
        var query = new ScreenQueryOptions(
            Query: p.GetStringStrict("query") ?? p.GetStringStrict("name_contains"),
            AutomationId: p.GetStringStrict("automation_id"),
            ControlType: p.GetStringStrict("control_type"),
            InteractiveOnly: p.GetBoolStrict("interactive_only") ?? false,
            RootRef: p.GetStringStrict("root_ref"),
            MaxDepth: p.GetIntStrict("max_depth") is { } md ? Math.Clamp(md, 1, 20) : null,
            ForceRefresh: p.GetBoolStrict("force_refresh") ?? false);

        var tree = await backend.ReadScreenTreeAsync(hwnd, maxNodes, query, ct).ConfigureAwait(false);
        if (getPolicy().IsBlockedProcess(tree.ProcessName))
            return LinkResult.Error("blocked_app");

        timing.Route = tree.FromCache ? "uia_cache" : "uia_walk";
        timing.Background = true;

        var compact = p.GetBoolStrict("compact") ?? false;
        var wantDiff = p.GetBoolStrict("diff") ?? false;
        var sinceRev = ExtractLong(p, "since_rev");

        var hasFilter = !string.IsNullOrEmpty(query.Query) || !string.IsNullOrEmpty(query.AutomationId) ||
                        !string.IsNullOrEmpty(query.ControlType) || query.InteractiveOnly || !string.IsNullOrEmpty(query.RootRef);

        var payload = new JsonObject
        {
            ["hwnd"] = tree.Hwnd,
            ["window_title"] = tree.WindowTitle,
            ["process"] = tree.ProcessName,
            ["elevated"] = tree.Elevated,
            ["virtual_bounds_px"] = RectToJson(tree.VirtualBoundsPx),
            ["truncated"] = tree.Truncated,
            ["from_cache"] = tree.FromCache,
            ["walk_ms"] = tree.WalkMs,
            ["route"] = timing.Route,
            ["background"] = true,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
        };

        if (tree.Hwnd is not null && !hasFilter)
        {
            var diff = _diffTracker.RecordAndComputeDiff(tree.Hwnd.Value, tree.Elements, wantDiff ? sinceRev : null);
            payload["tree_rev"] = diff.TreeRev;
            if (wantDiff && diff.IsDiff)
            {
                payload["diff"] = true;
                payload["added"] = ElementsToJson(diff.Added, compact);
                payload["changed"] = ElementsToJson(diff.Changed, compact);
                payload["removed_refs"] = new JsonArray(diff.RemovedRefs.Select(r => (JsonNode)JsonValue.Create(r)!).ToArray());
                return LinkResult.Ok(payload);
            }
        }

        payload["diff"] = false;
        payload["elements"] = ElementsToJson(tree.Elements, compact);
        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleScreenshotAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var mode = p.GetStringStrict("mode")?.Trim().ToLowerInvariant() ?? "full";
        if (mode is not ("full" or "monitor" or "window" or "region"))
            return LinkResult.Error($"invalid screenshot mode: {mode}");

        var monitorId = p.GetStringStrict("monitor_id");
        var hwnd = ExtractLong(p, "hwnd");
        RectPx? region = null;
        if (mode == "region")
        {
            var rx = p.GetIntStrict("x");
            var ry = p.GetIntStrict("y");
            var rw = p.GetIntStrict("width");
            var rh = p.GetIntStrict("height");
            if (rx is null || ry is null || rw is null || rh is null || rw <= 0 || rh <= 0)
                return LinkResult.Error("mode=region requires positive x, y, width, height");
            region = new RectPx(rx.Value, ry.Value, rx.Value + rw.Value, ry.Value + rh.Value);
        }

        RectPx? windowCrop = null;
        var cropObj = p.GetObjectStrict("crop");
        if (cropObj is not null)
        {
            var cx = cropObj.GetIntStrict("x");
            var cy = cropObj.GetIntStrict("y");
            var cw = cropObj.GetIntStrict("width");
            var ch = cropObj.GetIntStrict("height");
            if (cx is not null && cy is not null && cw is > 0 && ch is > 0)
                windowCrop = new RectPx(cx.Value, cy.Value, cx.Value + cw.Value, cy.Value + ch.Value);
        }

        var options = new ScreenshotOptions(
            WindowCrop: windowCrop,
            AroundRef: p.GetStringStrict("around_ref"),
            AroundPaddingPx: Math.Clamp(p.GetIntStrict("around_padding_px") ?? 24, 0, 200),
            IfChanged: p.GetBoolStrict("if_changed") ?? false,
            SinceHash: p.GetStringStrict("since_hash"));

        var quality = Math.Clamp(p.GetNumberStrict("quality") ?? 0.65, 0.3, 0.85);
        var maxSide = Math.Clamp(p.GetIntStrict("max_side") ?? 1440, 320, 2560);
        var includeImage = p.GetBoolStrict("include_image") ?? true;
        var doUpload = p.GetBoolStrict("upload") ?? true;

        var shot = await backend.CaptureScreenshotAsync(mode, monitorId, hwnd, region, maxSide, (int)Math.Round(quality * 100), options, ct).ConfigureAwait(false);
        timing.Route = shot.Route;
        timing.Background = shot.Background;

        if (!shot.Ok)
            return LinkResult.Error(shot.Error ?? "screenshot_failed", new JsonObject
            {
                ["route"] = shot.Route,
                ["background"] = shot.Background,
                ["focus_touched"] = shot.FocusTouched,
                ["cursor_touched"] = shot.CursorTouched,
            });

        if (shot.Unchanged)
        {
            return LinkResult.Ok(new JsonObject
            {
                ["mode"] = mode,
                ["unchanged"] = true,
                ["hash"] = shot.Hash ?? "",
                ["width"] = shot.Width,
                ["height"] = shot.Height,
                ["bytes"] = 0,
                ["uploaded"] = false,
                ["route"] = shot.Route,
                ["background"] = shot.Background,
                ["focus_touched"] = shot.FocusTouched,
                ["cursor_touched"] = shot.CursorTouched,
            });
        }

        if (shot.JpegBytes is null)
            return LinkResult.Error("screenshot_empty");

        var uploaded = false;
        if (doUpload)
        {
            var upSw = Stopwatch.StartNew();
            uploaded = await uploadFile(PcIdentity.ScreenUploadPath, shot.JpegBytes, "windows-screen.jpg", "image/jpeg", ct).ConfigureAwait(false);
            upSw.Stop();
            timing.UploadMs = upSw.ElapsedMilliseconds;
        }

        var payload = new JsonObject
        {
            ["mode"] = mode,
            ["unchanged"] = false,
            ["hash"] = shot.Hash ?? "",
            ["width"] = shot.Width,
            ["height"] = shot.Height,
            ["captured_bounds_px"] = RectToJson(shot.CapturedBoundsPx),
            ["bytes"] = shot.JpegBytes.Length,
            ["uploaded"] = uploaded,
            ["route"] = shot.Route,
            ["background"] = shot.Background,
            ["focus_touched"] = shot.FocusTouched,
            ["cursor_touched"] = shot.CursorTouched,
        };
        if (uploaded) payload["uploaded_path"] = PcIdentity.ScreenUploadPath;
        if (includeImage) payload["data_base64"] = Convert.ToBase64String(shot.JpegBytes);
        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleClickAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);
        var hwnd = ExtractLong(p, "hwnd");
        var elemIdx = p.GetIntStrict("element_index");
        var elemRef = p.GetStringStrict("element_ref");
        var uiaAction = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        var rangeVal = p.GetNumberStrict("range_value");
        var button = p.GetStringStrict("button")?.Trim().ToLowerInvariant() ?? "left";
        if (button is not ("left" or "right" or "middle"))
            return LinkResult.Error($"invalid button: {button}");

        var clicks = Math.Clamp(p.GetIntStrict("clicks") ?? ((p.GetBoolStrict("double") ?? false) ? 2 : 1), 1, 3);
        var modifiers = ParseModifiers(p.GetStringStrict("modifiers"));

        int? resolvedX = null, resolvedY = null;
        var rawX = p.GetNumberStrict("x");
        var rawY = p.GetNumberStrict("y");
        if (rawX is not null && rawY is not null)
        {
            var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
            var monitorId = p.GetStringStrict("monitor_id");
            var useDip = p.GetBoolStrict("use_dip") ?? false;
            var pt = CoordinateMath.ResolvePoint(rawX.Value, rawY.Value, monitorId, useDip, monitors);
            if (pt is null) return LinkResult.Error($"unknown monitor_id: {monitorId}");
            resolvedX = pt.Value.X;
            resolvedY = pt.Value.Y;
        }

        // Background-first path (or explicit element_ref / element_index / action).
        if (effectiveMode is "background" or "auto" || (hwnd is not null && (!string.IsNullOrEmpty(elemRef) || elemIdx is not null || !string.IsNullOrEmpty(uiaAction))))
        {
            if (modifiers.Count > 0 && effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("modifiers_require_foreground",
                        "Modifier+click combinations cannot be sent reliably in background mode.", hwnd),
                    timing);
            }

            if (hwnd is not null && modifiers.Count == 0)
            {
                var bgRes = await backend.BackgroundClickAsync(hwnd.Value, elemIdx, elemRef, resolvedX, resolvedY, button, clicks, uiaAction, rangeVal, ct).ConfigureAwait(false);
                if (bgRes.Ok)
                {
                    backend.InvalidateWindowCache(hwnd.Value);
                    return BuildActionResponse(bgRes, timing, pl => pl["hwnd"] = hwnd.Value);
                }
                if (effectiveMode == "background")
                    return BuildActionResponse(bgRes, timing);

                // In auto mode, only fall back to foreground SendInput if we have coordinates AND the owner is idle.
                if (resolvedX is null || resolvedY is null)
                    return BuildActionResponse(bgRes, timing);
            }
            else if (effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("target_hwnd_required_for_background",
                        "Pass hwnd from pc.windows to click in background mode without touching the cursor or focus."),
                    timing);
            }
        }

        if (resolvedX is null || resolvedY is null)
            return LinkResult.Error("x and y (or hwnd + element_ref/element_index) are required");

        // Never fall back silently to foreground while owner is active or BackgroundOnly is set.
        if (effectiveMode != "foreground")
        {
            var fb = gate.EvaluateForegroundFallback("pc.click", backend);
            if (!fb.Allowed) return DenyFromGate(fb, background: false);
        }

        var (ok, err) = await backend.ClickAsync(resolvedX.Value, resolvedY.Value, button, clicks, modifiers, ct).ConfigureAwait(false);
        if (hwnd is not null && ok) backend.InvalidateWindowCache(hwnd.Value);
        var fgRes = ok
            ? ActionExecutionResult.Success("send_input", background: false, focusTouched: true, cursorTouched: true, verified: true, targetHwnd: hwnd)
            : ActionExecutionResult.Failure(err ?? "click_failed", "send_input", background: false, focusTouched: true, cursorTouched: true, targetHwnd: hwnd);
        return BuildActionResponse(fgRes, timing, pl =>
        {
            pl["x"] = resolvedX.Value;
            pl["y"] = resolvedY.Value;
            pl["button"] = button;
            pl["clicks"] = clicks;
        });
    }

    private async Task<JsonObject> HandleDragAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);
        if (effectiveMode == "background")
        {
            return BuildActionResponse(
                ActionExecutionResult.UnsupportedInBackground("drag_requires_foreground",
                    "Drag-and-drop requires foreground mouse input (or use pc.click action=range_set for sliders)."),
                timing);
        }

        var fx = p.GetNumberStrict("from_x");
        var fy = p.GetNumberStrict("from_y");
        var tx = p.GetNumberStrict("to_x");
        var ty = p.GetNumberStrict("to_y");
        if (fx is null || fy is null || tx is null || ty is null)
            return LinkResult.Error("from_x, from_y, to_x, to_y are required");

        var fb = gate.EvaluateForegroundFallback("pc.drag", backend);
        if (!fb.Allowed) return DenyFromGate(fb, background: false);

        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        var monitorId = p.GetStringStrict("monitor_id");
        var start = CoordinateMath.ResolvePoint(fx.Value, fy.Value, monitorId, false, monitors);
        var end = CoordinateMath.ResolvePoint(tx.Value, ty.Value, monitorId, false, monitors);
        if (start is null || end is null) return LinkResult.Error($"unknown monitor_id: {monitorId}");

        var button = p.GetStringStrict("button")?.Trim().ToLowerInvariant() ?? "left";
        if (button is not ("left" or "right" or "middle")) return LinkResult.Error($"invalid button: {button}");
        var duration = Math.Clamp(p.GetIntStrict("duration_ms") ?? 350, 100, 4000);

        var (ok, err) = await backend.DragAsync(start.Value.X, start.Value.Y, end.Value.X, end.Value.Y, button, duration, ct).ConfigureAwait(false);
        var res = ok
            ? ActionExecutionResult.Success("send_input", background: false, focusTouched: true, cursorTouched: true)
            : ActionExecutionResult.Failure(err ?? "drag_failed", "send_input", background: false, focusTouched: true, cursorTouched: true);
        return BuildActionResponse(res, timing, pl =>
        {
            pl["from_x"] = start.Value.X;
            pl["from_y"] = start.Value.Y;
            pl["to_x"] = end.Value.X;
            pl["to_y"] = end.Value.Y;
        });
    }

    private async Task<JsonObject> HandleScrollAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var dy = Math.Clamp(p.GetIntStrict("delta_y") ?? 0, -50, 50);
        var dx = Math.Clamp(p.GetIntStrict("delta_x") ?? 0, -50, 50);
        if (dy == 0 && dx == 0) return LinkResult.Error("delta_y or delta_x must be non-zero");

        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);
        var hwnd = ExtractLong(p, "hwnd");
        var elemIdx = p.GetIntStrict("element_index");
        var elemRef = p.GetStringStrict("element_ref");

        int? px = null, py = null;
        var rx = p.GetNumberStrict("x");
        var ry = p.GetNumberStrict("y");
        if (rx is not null && ry is not null)
        {
            var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
            var resolved = CoordinateMath.ResolvePoint(rx.Value, ry.Value, p.GetStringStrict("monitor_id"), false, monitors);
            if (resolved is null) return LinkResult.Error("unknown monitor_id");
            px = resolved.Value.X;
            py = resolved.Value.Y;
        }

        if (effectiveMode is "background" or "auto")
        {
            if (hwnd is not null)
            {
                var bgRes = await backend.BackgroundScrollAsync(hwnd.Value, elemIdx, elemRef, px, py, dy, dx, ct).ConfigureAwait(false);
                if (bgRes.Ok)
                {
                    backend.InvalidateWindowCache(hwnd.Value);
                    return BuildActionResponse(bgRes, timing, pl =>
                    {
                        pl["delta_y"] = dy;
                        pl["delta_x"] = dx;
                    });
                }
                if (effectiveMode == "background")
                    return BuildActionResponse(bgRes, timing);
            }
            else if (effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("target_hwnd_required_for_background",
                        "Pass hwnd from pc.windows to scroll in background mode."),
                    timing);
            }
        }

        if (effectiveMode != "foreground")
        {
            var fb = gate.EvaluateForegroundFallback("pc.scroll", backend);
            if (!fb.Allowed) return DenyFromGate(fb, background: false);
        }

        var (ok, err) = await backend.ScrollAsync(px, py, dy, dx, ct).ConfigureAwait(false);
        var res = ok
            ? ActionExecutionResult.Success("send_input", background: false, focusTouched: false, cursorTouched: px is not null)
            : ActionExecutionResult.Failure(err ?? "scroll_failed", "send_input", background: false, cursorTouched: px is not null);
        return BuildActionResponse(res, timing, pl =>
        {
            pl["delta_y"] = dy;
            pl["delta_x"] = dx;
        });
    }

    private async Task<JsonObject> HandleZoomAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);
        if (effectiveMode == "background")
        {
            return BuildActionResponse(
                ActionExecutionResult.UnsupportedInBackground("zoom_requires_foreground",
                    "Ctrl+MouseWheel zoom requires foreground keyboard modifier state."),
                timing);
        }

        var steps = p.GetIntStrict("steps");
        if (steps is null || steps == 0) return LinkResult.Error("steps must be a non-zero integer");
        var clamped = Math.Clamp(steps.Value, -10, 10);

        var fb = gate.EvaluateForegroundFallback("pc.zoom", backend);
        if (!fb.Allowed) return DenyFromGate(fb, background: false);

        int? px = null, py = null;
        var rx = p.GetNumberStrict("x");
        var ry = p.GetNumberStrict("y");
        if (rx is not null && ry is not null)
        {
            var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
            var resolved = CoordinateMath.ResolvePoint(rx.Value, ry.Value, p.GetStringStrict("monitor_id"), false, monitors);
            if (resolved is null) return LinkResult.Error("unknown monitor_id");
            px = resolved.Value.X;
            py = resolved.Value.Y;
        }
        var (ok, err) = await backend.ZoomAsync(px, py, clamped, ct).ConfigureAwait(false);
        var res = ok
            ? ActionExecutionResult.Success("ctrl_wheel", background: false, focusTouched: false, cursorTouched: px is not null)
            : ActionExecutionResult.Failure(err ?? "zoom_failed", "ctrl_wheel", background: false, cursorTouched: px is not null);
        return BuildActionResponse(res, timing, pl => pl["steps"] = clamped);
    }

    private async Task<JsonObject> HandleTypeAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var text = p.GetStringStrict("text");
        if (text is null) return LinkResult.Error("text is required");
        if (text.Length > 32_768) return LinkResult.Error("text exceeds 32 KiB limit");

        var enter = p.GetBoolStrict("enter") ?? false;
        var clear = p.GetBoolStrict("clear") ?? false;
        var hwnd = ExtractLong(p, "hwnd");
        var elemIdx = p.GetIntStrict("element_index");
        var elemRef = p.GetStringStrict("element_ref");
        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);

        if (effectiveMode is "background" or "auto" || (hwnd is not null && (!string.IsNullOrEmpty(elemRef) || elemIdx is not null)))
        {
            if (hwnd is not null)
            {
                var bgRes = await backend.BackgroundTypeAsync(hwnd.Value, elemIdx, elemRef, text, enter, clear, ct).ConfigureAwait(false);
                if (bgRes.Ok)
                {
                    backend.InvalidateWindowCache(hwnd.Value);
                    return BuildActionResponse(bgRes, timing, pl =>
                    {
                        pl["length"] = text.Length;
                        pl["enter_sent"] = enter;
                        pl["clipboard_touched"] = false;
                    });
                }
                if (effectiveMode == "background")
                    return BuildActionResponse(bgRes, timing);
            }
            else if (effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("target_hwnd_required_for_background",
                        "Pass hwnd from pc.windows to type in background mode without stealing focus or touching the clipboard."),
                    timing);
            }
        }

        if (effectiveMode != "foreground")
        {
            var fb = gate.EvaluateForegroundFallback("pc.type", backend);
            if (!fb.Allowed) return DenyFromGate(fb, background: false);
        }

        var (ok, err) = await backend.TypeTextAsync(text, enter, clear, ct).ConfigureAwait(false);
        if (hwnd is not null && ok) backend.InvalidateWindowCache(hwnd.Value);
        var res = ok
            ? ActionExecutionResult.Success("send_input", background: false, focusTouched: false, cursorTouched: false, targetHwnd: hwnd)
            : ActionExecutionResult.Failure(err ?? "type_failed", "send_input", background: false, targetHwnd: hwnd);
        return BuildActionResponse(res, timing, pl =>
        {
            pl["length"] = text.Length;
            pl["enter_sent"] = enter;
            pl["clipboard_touched"] = false;
        });
    }

    private async Task<JsonObject> HandleKeyAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var key = p.GetStringStrict("key")?.Trim();
        if (string.IsNullOrEmpty(key)) return LinkResult.Error("key is required");

        var norm = key.ToLowerInvariant().Replace(" ", "");
        if (norm is "ctrl+alt+del" or "ctrl+alt+delete" or "win+l" or "lwin+l" or "rwin+l")
            return LinkResult.Error("blocked_security_hotkey: use pc.power for lock; Windows security combos are blocked.");

        var hwnd = ExtractLong(p, "hwnd");
        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);

        if (effectiveMode is "background" or "auto")
        {
            if (hwnd is not null)
            {
                var bgRes = await backend.BackgroundKeyAsync(hwnd.Value, key, ct).ConfigureAwait(false);
                if (bgRes.Ok)
                {
                    backend.InvalidateWindowCache(hwnd.Value);
                    return BuildActionResponse(bgRes, timing, pl => pl["key"] = key);
                }
                if (effectiveMode == "background")
                    return BuildActionResponse(bgRes, timing);
            }
            else if (effectiveMode == "background")
            {
                return BuildActionResponse(
                    ActionExecutionResult.UnsupportedInBackground("target_hwnd_required_for_background",
                        "Pass hwnd from pc.windows to send simple keys in background mode."),
                    timing);
            }
        }

        if (effectiveMode != "foreground")
        {
            var fb = gate.EvaluateForegroundFallback("pc.key", backend);
            if (!fb.Allowed) return DenyFromGate(fb, background: false);
        }

        var (ok, err) = await backend.SendKeyChordAsync(key, ct).ConfigureAwait(false);
        var res = ok
            ? ActionExecutionResult.Success("send_input", background: false, focusTouched: false, cursorTouched: false, targetHwnd: hwnd)
            : ActionExecutionResult.Failure(err ?? "key_failed", "send_input", background: false, targetHwnd: hwnd);
        return BuildActionResponse(res, timing, pl => pl["key"] = key);
    }

    private async Task<JsonObject> HandleWaitForAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var kind = p.GetStringStrict("kind")?.Trim().ToLowerInvariant();
        if (kind is not ("window" or "element" or "value" or "text"))
            return LinkResult.Error("kind must be window, element, value, or text");

        var hwnd = ExtractLong(p, "hwnd");
        if (kind != "window" && hwnd is null)
            return LinkResult.Error($"hwnd is required for kind={kind}");

        var req = new WaitForRequest(
            Kind: kind,
            Hwnd: hwnd,
            TitleContains: p.GetStringStrict("title_contains"),
            Process: p.GetStringStrict("process"),
            State: p.GetStringStrict("state")?.Trim().ToLowerInvariant(),
            NameContains: p.GetStringStrict("name_contains"),
            AutomationId: p.GetStringStrict("automation_id"),
            ControlType: p.GetStringStrict("control_type"),
            ElementRef: p.GetStringStrict("element_ref"),
            Contains: p.GetStringStrict("contains"),
            ChangedFrom: p.GetStringStrict("changed_from"),
            Absent: p.GetBoolStrict("absent") ?? false,
            TimeoutMs: Math.Clamp(p.GetIntStrict("timeout_ms") ?? 5_000, 250, 20_000));

        var res = await backend.WaitForAsync(req, ct).ConfigureAwait(false);
        timing.Route = res.Route;
        timing.Background = true;

        var payload = new JsonObject
        {
            ["kind"] = kind,
            ["matched"] = res.Matched,
            ["timed_out"] = res.TimedOut,
            ["elapsed_ms"] = res.ElapsedMs,
            ["route"] = res.Route,
            ["background"] = true,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
        };
        if (res.Hwnd is not null) payload["hwnd"] = res.Hwnd.Value;
        if (!string.IsNullOrEmpty(res.Title)) payload["title"] = res.Title;
        if (!string.IsNullOrEmpty(res.ProcessName)) payload["process"] = res.ProcessName;
        if (res.Value is not null) payload["value"] = res.Value;
        if (res.Element is not null) payload["element"] = ElementToJson(res.Element, compact: true);

        if (!res.Ok)
        {
            if (!string.IsNullOrEmpty(res.Code)) payload["code"] = res.Code;
            return LinkResult.Error(res.Error ?? "wait_for_failed", payload);
        }
        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleBatchAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var steps = p.GetArrayStrict("steps");
        if (steps is null || steps.Count == 0)
            return LinkResult.Error("steps array is required and must be non-empty");
        if (steps.Count > 20)
            return LinkResult.Error("pc.batch allows at most 20 steps per call");

        var defaultMode = NormalizeMode(p.GetStringStrict("mode"));
        var defaultHwnd = ExtractLong(p, "hwnd");
        var defaultTargetId = p.GetStringStrict("target_id")?.Trim();
        var stopOnError = p.GetBoolStrict("stop_on_error") ?? true;
        var returnScreen = p.GetStringStrict("return_screen")?.Trim().ToLowerInvariant() ?? "none";
        var sinceRev = ExtractLong(p, "since_rev");

        using var batchCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        batchCts.CancelAfter(TimeSpan.FromSeconds(60));

        var stepResults = new JsonArray();
        var anyFocus = false;
        var anyCursor = false;
        var allBackground = true;
        int? stoppedAt = null;
        string? stopCode = null;
        string? stopError = null;

        for (var i = 0; i < steps.Count; i++)
        {
            batchCts.Token.ThrowIfCancellationRequested();
            if (steps[i] is not JsonObject stepObj)
            {
                stoppedAt = i;
                stopCode = "invalid_batch_step";
                stopError = $"step {i} must be an object with command and params";
                break;
            }

            var cmd = stepObj.GetStringStrict("command")?.Trim();
            if (string.IsNullOrEmpty(cmd) || !BatchAllowedCommands.Contains(cmd))
            {
                stoppedAt = i;
                stopCode = "batch_command_not_allowed";
                stopError = $"command '{cmd}' is not allowed inside pc.batch";
                break;
            }

            if (cmd == "sleep")
            {
                var sp = stepObj.GetObjectStrict("params");
                var ms = Math.Clamp(sp?.GetIntStrict("ms") ?? stepObj.GetIntStrict("ms") ?? 200, 10, 5_000);
                await Task.Delay(ms, batchCts.Token).ConfigureAwait(false);
                stepResults.Add(new JsonObject { ["step"] = i, ["command"] = "sleep", ["ok"] = true, ["ms"] = ms });
                continue;
            }

            var stepParams = stepObj.GetObjectStrict("params")?.DeepClone().AsObject() ?? new JsonObject();
            if (UserPolicyConfig.IsBrowserCdpCommand(cmd))
            {
                if (!string.IsNullOrEmpty(defaultTargetId) && stepParams["target_id"] is null && cmd != "pc.browser_tabs")
                    stepParams["target_id"] = defaultTargetId;
            }
            else
            {
                if (defaultMode is not null && stepParams["mode"] is null)
                    stepParams["mode"] = defaultMode;
                if (defaultHwnd is not null && stepParams["hwnd"] is null && cmd is not ("pc.open" or "pc.drag" or "pc.zoom"))
                    stepParams["hwnd"] = defaultHwnd.Value;
            }

            var res = await ExecuteCommandAsync(cmd, stepParams, isBatchStep: true, batchCts.Token).ConfigureAwait(false);
            var ok = res.GetBoolStrict("ok") == true;
            var rp = res.GetObjectStrict("payload");
            if (rp?.GetBoolStrict("focus_touched") == true) anyFocus = true;
            if (rp?.GetBoolStrict("cursor_touched") == true) anyCursor = true;
            if (rp?.GetBoolStrict("background") == false) allBackground = false;

            var summary = new JsonObject
            {
                ["step"] = i,
                ["command"] = cmd,
                ["ok"] = ok,
                ["route"] = rp?.GetStringStrict("route") ?? "",
                ["latency_ms"] = rp?["latency_ms"]?.DeepClone(),
            };
            if (!ok)
            {
                summary["code"] = rp?.GetStringStrict("code") ?? "error";
                summary["error"] = res.GetStringStrict("error") ?? "step failed";
                if (rp?["retry_after_ms"] is not null) summary["retry_after_ms"] = rp["retry_after_ms"]!.DeepClone();
            }
            else if (cmd == "pc.wait_for" && rp is not null)
            {
                summary["matched"] = rp["matched"]?.DeepClone();
                summary["elapsed_ms"] = rp["elapsed_ms"]?.DeepClone();
            }
            else if (cmd == "pc.open" && rp?["launched"] is not null)
            {
                summary["launched"] = rp["launched"]!.DeepClone();
            }
            stepResults.Add(summary);

            if (!ok && stopOnError)
            {
                stoppedAt = i;
                stopCode = rp?.GetStringStrict("code") ?? "step_failed";
                stopError = res.GetStringStrict("error") ?? $"step {i} ({cmd}) failed";
                break;
            }
        }

        timing.Route = "batch";
        timing.Background = allBackground;

        var payload = new JsonObject
        {
            ["completed_steps"] = stepResults.Count,
            ["total_steps"] = steps.Count,
            ["steps"] = stepResults,
            ["route"] = "batch",
            ["background"] = allBackground,
            ["focus_touched"] = anyFocus,
            ["cursor_touched"] = anyCursor,
        };

        if (stoppedAt is null && returnScreen is ("diff" or "summary") && defaultHwnd is not null)
        {
            var screenParams = new JsonObject
            {
                ["hwnd"] = defaultHwnd.Value,
                ["compact"] = true,
                ["interactive_only"] = returnScreen == "summary",
                ["diff"] = returnScreen == "diff",
            };
            if (sinceRev is not null) screenParams["since_rev"] = sinceRev.Value;
            payload["screen"] = await ExecuteCommandAsync("pc.screen", screenParams, isBatchStep: true, batchCts.Token).ConfigureAwait(false);
        }

        if (stoppedAt is not null)
        {
            payload["stopped_at_step"] = stoppedAt.Value;
            payload["code"] = stopCode ?? "batch_stopped";
            return LinkResult.Error(stopError ?? "batch stopped", payload);
        }

        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleAppsAsync(JsonObject p, CancellationToken ct)
    {
        var apps = await backend.ListInstalledAppsAsync(p.GetStringStrict("filter"), ct).ConfigureAwait(false);
        var arr = new JsonArray();
        foreach (var a in apps)
            arr.Add(new JsonObject { ["name"] = a.Name, ["source"] = a.Source });
        return LinkResult.Ok(new JsonObject { ["apps"] = arr });
    }

    private async Task<JsonObject> HandleOpenAppAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var name = p.GetStringStrict("name")?.Trim();
        if (string.IsNullOrEmpty(name)) return LinkResult.Error("name is required");

        var policy = getPolicy();
        var effectiveMode = ResolveEffectiveMode(NormalizeMode(p.GetStringStrict("mode")), policy);
        if (effectiveMode is "background" or "auto")
        {
            var bgRes = await backend.OpenAppBackgroundAsync(name, ct).ConfigureAwait(false);
            return BuildActionResponse(bgRes, timing, pl =>
            {
                if (!string.IsNullOrEmpty(bgRes.Detail)) pl["launched"] = bgRes.Detail;
            });
        }

        var (ok, launched, err) = await backend.OpenAppAsync(name, ct).ConfigureAwait(false);
        var fgRes = ok
            ? ActionExecutionResult.Success("shell_execute", background: false, focusTouched: true, cursorTouched: false, detail: launched ?? name)
            : ActionExecutionResult.Failure(err ?? "open_app_failed", "shell_execute", background: false);
        return BuildActionResponse(fgRes, timing, pl =>
        {
            if (ok) pl["launched"] = launched ?? name;
        });
    }

    private async Task<JsonObject> HandleProcessesAsync(JsonObject p, CancellationToken ct)
    {
        var limit = Math.Clamp(p.GetIntStrict("limit") ?? 80, 1, 300);
        var procs = await backend.ListProcessesAsync(p.GetStringStrict("filter"), limit, ct).ConfigureAwait(false);
        var arr = new JsonArray();
        foreach (var pr in procs)
        {
            arr.Add(new JsonObject
            {
                ["pid"] = pr.Pid,
                ["name"] = pr.Name,
                ["window_title"] = pr.MainWindowTitle ?? "",
                ["memory_mb"] = pr.WorkingSetMb,
                ["elevated"] = pr.Elevated,
            });
        }
        return LinkResult.Ok(new JsonObject { ["processes"] = arr });
    }

    private async Task<JsonObject> HandleClipboardGetAsync(CancellationToken ct)
    {
        var content = await backend.GetClipboardAsync(ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(content.BlockedReason))
            return LinkResult.Error(content.BlockedReason);

        var payload = new JsonObject { ["kind"] = content.Kind };
        if (content.Text is not null)
        {
            payload["text"] = content.Text.Length > 64_000 ? content.Text[..64_000] : content.Text;
            payload["truncated"] = content.Text.Length > 64_000;
        }
        if (content.ImagePng is not null)
        {
            var uploaded = await uploadFile(PcIdentity.ClipboardImageUploadPath, content.ImagePng, "windows-clipboard.png", "image/png", ct).ConfigureAwait(false);
            payload["uploaded"] = uploaded;
            if (uploaded) payload["uploaded_path"] = PcIdentity.ClipboardImageUploadPath;
            payload["bytes"] = content.ImagePng.Length;
            payload["data_base64"] = Convert.ToBase64String(content.ImagePng);
        }
        if (content.Files is not null)
            payload["files"] = new JsonArray(content.Files.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleClipboardSetAsync(JsonObject p, CancellationToken ct)
    {
        var kind = p.GetStringStrict("kind")?.Trim().ToLowerInvariant();
        if (kind is not ("text" or "image" or "files"))
            return LinkResult.Error("kind must be text, image, or files");

        string? text = null;
        byte[]? img = null;
        List<string>? files = null;
        switch (kind)
        {
            case "text":
                text = p.GetStringStrict("text") ?? "";
                break;
            case "image":
                var b64 = p.GetStringStrict("image_base64");
                if (string.IsNullOrWhiteSpace(b64)) return LinkResult.Error("image_base64 is required");
                try { img = Convert.FromBase64String(b64); }
                catch { return LinkResult.Error("invalid base64 image"); }
                break;
            case "files":
                var raw = p.GetStringStrict("files") ?? "";
                files = raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                if (files.Count == 0) return LinkResult.Error("files list is empty");
                foreach (var f in files)
                {
                    if (FileSafety.IsInsideDirectory(f, backend.AppDataDirectory))
                        return LinkResult.Error("musedive_data_protected");
                }
                break;
        }

        var (ok, err) = await backend.SetClipboardAsync(kind, text, img, files, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["kind"] = kind }) : LinkResult.Error(err ?? "clipboard_set_failed");
    }

    private async Task<JsonObject> HandleVolumeAsync(JsonObject p, CancellationToken ct)
    {
        var percent = p.GetIntStrict("percent");
        var mute = p.GetBoolStrict("mute");
        var state = percent is null && mute is null
            ? await backend.GetVolumeAsync(ct).ConfigureAwait(false)
            : await backend.SetVolumeAsync(percent is not null ? Math.Clamp(percent.Value, 0, 100) : null, mute, ct).ConfigureAwait(false);
        return LinkResult.Ok(new JsonObject { ["percent"] = state.VolumePercent, ["muted"] = state.Muted });
    }

    private async Task<JsonObject> HandleBrightnessAsync(JsonObject p, CancellationToken ct)
    {
        var percent = p.GetIntStrict("percent");
        var state = percent is null
            ? await backend.GetBrightnessAsync(ct).ConfigureAwait(false)
            : await backend.SetBrightnessAsync(Math.Clamp(percent.Value, 0, 100), ct).ConfigureAwait(false);
        if (!state.Supported) return LinkResult.Error(state.Note ?? "brightness_not_supported");
        return LinkResult.Ok(new JsonObject { ["percent"] = state.Percent });
    }

    private async Task<JsonObject> HandleFileOpenAsync(JsonObject p, CancellationToken ct)
    {
        var target = p.GetStringStrict("target")?.Trim();
        if (string.IsNullOrEmpty(target)) return LinkResult.Error("target is required");

        if (FileSafety.IsSafeHttpUrl(target))
        {
            var (uOk, uErr) = await backend.OpenSafeFileOrUrlAsync(target, isUrl: true, ct).ConfigureAwait(false);
            return uOk ? LinkResult.Ok(new JsonObject { ["opened_url"] = target }) : LinkResult.Error(uErr ?? "open_url_failed");
        }

        var roots = getPolicy().AllowedFileRoots;
        var effectiveRoots = roots.Count > 0 ? roots : DefaultUserFileRoots();
        var (fullPath, err) = FileSafety.ValidateFileOpenPath(target, effectiveRoots, backend.AppDataDirectory);
        if (fullPath is null) return LinkResult.Error(err ?? "path_blocked");

        var (ok, openErr) = await backend.OpenSafeFileOrUrlAsync(fullPath, isUrl: false, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["opened_path"] = fullPath }) : LinkResult.Error(openErr ?? "file_open_failed");
    }

    private async Task<JsonObject> HandleDownloadsAsync(JsonObject p, CancellationToken ct)
    {
        var action = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        if (action == "list")
        {
            var limit = Math.Clamp(p.GetIntStrict("limit") ?? 25, 1, 100);
            var files = await backend.ListDownloadsAsync(limit, ct).ConfigureAwait(false);
            var arr = new JsonArray();
            foreach (var f in files)
            {
                arr.Add(new JsonObject
                {
                    ["name"] = f.Name,
                    ["path"] = f.FullPath,
                    ["size_bytes"] = f.SizeBytes,
                    ["modified_utc"] = f.ModifiedUtc.ToString("O"),
                });
            }
            return LinkResult.Ok(new JsonObject { ["directory"] = backend.DownloadsDirectory, ["files"] = arr });
        }
        if (action == "save")
        {
            var name = p.GetStringStrict("filename") ?? "";
            var (safeName, err) = FileSafety.SanitizeDownloadFileName(name);
            if (safeName is null) return LinkResult.Error(err ?? "invalid_filename");
            var b64 = p.GetStringStrict("content_base64");
            if (string.IsNullOrWhiteSpace(b64)) return LinkResult.Error("content_base64 is required");
            byte[] bytes;
            try { bytes = Convert.FromBase64String(b64); }
            catch { return LinkResult.Error("invalid base64"); }
            if (bytes.Length > 2 * 1024 * 1024) return LinkResult.Error("file exceeds 2 MiB save limit");

            var (ok, savedPath, saveErr) = await backend.SaveDownloadFileAsync(safeName, bytes, ct).ConfigureAwait(false);
            return ok
                ? LinkResult.Ok(new JsonObject { ["saved_path"] = savedPath ?? safeName, ["bytes"] = bytes.Length, ["motw_applied"] = true })
                : LinkResult.Error(saveErr ?? "save_failed");
        }
        return LinkResult.Error("action must be list or save");
    }

    private async Task<JsonObject> HandleExecAsync(JsonObject p, CancellationToken ct)
    {
        var templateId = p.GetStringStrict("template_id") ?? "";
        var argsObj = p.GetObjectStrict("args");
        var argMap = new Dictionary<string, string>(StringComparer.Ordinal);
        if (argsObj is not null)
        {
            foreach (var (k, v) in argsObj)
            {
                if (v is JsonValue jv && jv.TryGetValue<string>(out var s)) argMap[k] = s;
                else return LinkResult.Error($"arg '{k}' must be a string");
            }
        }

        var (resolved, err) = TerminalAllowlist.Resolve(getPolicy(), templateId, argMap);
        if (resolved is null) return LinkResult.Error(err ?? "not_allowlisted");

        if (resolved.Template.ConfirmEachTime)
        {
            var desc = $"Run allowlisted command '{resolved.Template.Id}':\n{resolved.ExecutablePath} {string.Join(" ", resolved.Arguments)}";
            var confirmed = await backend.ConfirmActionLocallyAsync(
                new PowerConfirmRequest("pc.exec", desc, resolved.Template.Id, 30), ct).ConfigureAwait(false);
            if (!confirmed) return LinkResult.Error("denied_by_user");
        }

        var res = await backend.RunAllowlistedCommandAsync(resolved, ct).ConfigureAwait(false);
        if (!res.Ok) return LinkResult.Error(res.Error ?? "exec_failed");
        return LinkResult.Ok(new JsonObject
        {
            ["template_id"] = resolved.Template.Id,
            ["exit_code"] = res.ExitCode,
            ["timed_out"] = res.TimedOut,
            ["stdout"] = AuditRedactor.ScrubText(Truncate(res.StdOut, 16_000)),
            ["stderr"] = AuditRedactor.ScrubText(Truncate(res.StdErr, 8_000)),
        });
    }

    private async Task<JsonObject> HandlePowerAsync(JsonObject p, CancellationToken ct)
    {
        var action = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        if (action is not ("lock" or "sleep" or "shutdown" or "restart"))
            return LinkResult.Error("action must be lock, sleep, shutdown, or restart");

        var (ok, err) = await backend.ExecutePowerActionAsync(action, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["action"] = action, ["confirmed"] = true }) : LinkResult.Error(err ?? "power_failed");
    }

    private async Task<JsonObject> HandleBrowserTabsAsync(TimingContext timing, CancellationToken ct)
    {
        var res = await backend.BrowserListTabsAsync(ct).ConfigureAwait(false);
        timing.Route = "cdp_tabs";
        timing.Background = true;

        if (!res.Ok)
        {
            return LinkResult.Error(res.Error ?? "cdp_not_attached", new JsonObject
            {
                ["code"] = res.Code ?? "cdp_not_attached",
                ["route"] = "cdp",
                ["background"] = true,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
            });
        }

        var arr = new JsonArray();
        foreach (var t in res.Tabs)
        {
            arr.Add(new JsonObject
            {
                ["target_id"] = t.TargetId,
                ["title"] = t.Blocked ? "[protected tab]" : t.Title,
                ["url"] = t.Blocked ? "[protected url]" : t.Url,
                ["active"] = t.Active,
                ["browser"] = t.Browser,
                ["blocked"] = t.Blocked,
            });
        }

        return LinkResult.Ok(new JsonObject
        {
            ["browser"] = res.Browser,
            ["connection_kind"] = res.ConnectionKind,
            ["tabs"] = arr,
            ["route"] = "cdp_tabs",
            ["background"] = true,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
        });
    }

    private async Task<JsonObject> HandleBrowserReadAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required (get it from pc.browser_tabs)");

        var selector = p.GetStringStrict("selector")?.Trim();
        var query = p.GetStringStrict("query")?.Trim();
        var interactiveOnly = p.GetBoolStrict("interactive_only") ?? false;
        var maxNodes = Math.Clamp(p.GetIntStrict("max_nodes") ?? 180, 10, 500);

        var res = await backend.BrowserReadTabAsync(targetId, selector, query, interactiveOnly, maxNodes, ct).ConfigureAwait(false);
        timing.Route = "cdp_dom";
        timing.Background = true;

        if (!res.Ok)
        {
            return LinkResult.Error(res.Error ?? "cdp_read_failed", new JsonObject
            {
                ["code"] = res.Code ?? "cdp_read_failed",
                ["target_id"] = targetId,
                ["route"] = "cdp_dom",
                ["background"] = true,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
            });
        }

        var arr = new JsonArray();
        foreach (var el in res.Elements)
        {
            var item = new JsonObject
            {
                ["index"] = el.Index,
                ["ref"] = el.Ref,
                ["role"] = el.Role,
                ["tag"] = el.Tag,
                ["name"] = el.IsPassword ? "[password]" : el.Name,
                ["enabled"] = el.Enabled,
                ["editable"] = el.Editable,
                ["x"] = el.BoundsPx.CenterX,
                ["y"] = el.BoundsPx.CenterY,
                ["w"] = el.BoundsPx.Width,
                ["h"] = el.BoundsPx.Height,
            };
            if (el.IsPassword) item["password"] = true;
            else if (!string.IsNullOrEmpty(el.Value)) item["value"] = el.Value;
            if (!string.IsNullOrEmpty(el.Selector)) item["selector"] = el.Selector;
            arr.Add(item);
        }

        return LinkResult.Ok(new JsonObject
        {
            ["target_id"] = res.TargetId,
            ["title"] = res.Title,
            ["url"] = res.Url,
            ["truncated"] = res.Truncated,
            ["elements"] = arr,
            ["route"] = "cdp_dom",
            ["background"] = true,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
        });
    }

    private async Task<JsonObject> HandleBrowserClickAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required");

        var selector = p.GetStringStrict("selector")?.Trim();
        var elementRef = p.GetStringStrict("element_ref")?.Trim();
        var text = p.GetStringStrict("text")?.Trim();
        var x = p.GetNumberStrict("x");
        var y = p.GetNumberStrict("y");
        if (string.IsNullOrEmpty(selector) && string.IsNullOrEmpty(elementRef) && string.IsNullOrEmpty(text) && (x is null || y is null))
            return LinkResult.Error("provide selector, element_ref, text, or x and y");

        var button = p.GetStringStrict("button")?.Trim().ToLowerInvariant() ?? "left";
        if (button is not ("left" or "right" or "middle"))
            return LinkResult.Error($"invalid button: {button}");
        var clicks = Math.Clamp(p.GetIntStrict("clicks") ?? ((p.GetBoolStrict("double") ?? false) ? 2 : 1), 1, 3);

        var res = await backend.BrowserClickAsync(targetId, selector, elementRef, text, x, y, button, clicks, ct).ConfigureAwait(false);
        return BuildBrowserActionResponse(res, timing, pl =>
        {
            pl["button"] = button;
            pl["clicks"] = clicks;
        });
    }

    private async Task<JsonObject> HandleBrowserTypeAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required");

        var text = p.GetStringStrict("text");
        if (text is null) return LinkResult.Error("text is required");
        if (text.Length > 32_768) return LinkResult.Error("text exceeds 32 KiB limit");

        var selector = p.GetStringStrict("selector")?.Trim();
        var elementRef = p.GetStringStrict("element_ref")?.Trim();
        var x = p.GetNumberStrict("x");
        var y = p.GetNumberStrict("y");
        var enter = p.GetBoolStrict("enter") ?? false;
        var clear = p.GetBoolStrict("clear") ?? false;

        var res = await backend.BrowserTypeAsync(targetId, selector, elementRef, x, y, text, enter, clear, ct).ConfigureAwait(false);
        return BuildBrowserActionResponse(res, timing, pl =>
        {
            pl["length"] = text.Length;
            pl["enter_sent"] = enter;
            pl["clipboard_touched"] = false;
        });
    }

    private async Task<JsonObject> HandleBrowserKeyAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required");

        var key = p.GetStringStrict("key")?.Trim();
        if (string.IsNullOrEmpty(key))
            return LinkResult.Error("key is required");

        var norm = key.ToLowerInvariant().Replace(" ", "");
        if (norm is "ctrl+alt+del" or "ctrl+alt+delete" or "win+l" or "lwin+l" or "rwin+l")
            return LinkResult.Error("blocked_security_hotkey");

        var res = await backend.BrowserKeyAsync(targetId, key, ct).ConfigureAwait(false);
        return BuildBrowserActionResponse(res, timing, pl => pl["key"] = key);
    }

    private async Task<JsonObject> HandleBrowserScrollAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required");

        var dy = Math.Clamp(p.GetIntStrict("delta_y") ?? 0, -50, 50);
        var dx = Math.Clamp(p.GetIntStrict("delta_x") ?? 0, -50, 50);
        if (dy == 0 && dx == 0)
            return LinkResult.Error("delta_y or delta_x must be non-zero");

        var selector = p.GetStringStrict("selector")?.Trim();
        var x = p.GetNumberStrict("x");
        var y = p.GetNumberStrict("y");

        var res = await backend.BrowserScrollAsync(targetId, selector, x, y, dy, dx, ct).ConfigureAwait(false);
        return BuildBrowserActionResponse(res, timing, pl =>
        {
            pl["delta_y"] = dy;
            pl["delta_x"] = dx;
        });
    }

    private async Task<JsonObject> HandleBrowserNavigateAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var action = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        if (action is not ("goto" or "new_tab" or "back" or "forward" or "reload" or "close"))
            return LinkResult.Error("action must be goto, new_tab, back, forward, reload, or close");

        var targetId = p.GetStringStrict("target_id")?.Trim() ?? "";
        if (action != "new_tab" && string.IsNullOrEmpty(targetId))
            return LinkResult.Error($"target_id is required for action={action}");

        var url = p.GetStringStrict("url")?.Trim();
        if (action is "goto" or "new_tab")
        {
            if (!BrowserSafety.IsSafeNavigationUrl(url, getPolicy().BlockedBrowserDomains, out var reason))
            {
                var code = reason.StartsWith("blocked_", StringComparison.Ordinal) ||
                           reason.StartsWith("sensitive_", StringComparison.Ordinal)
                    ? "blocked_browser_url"
                    : "invalid_url";
                return LinkResult.Error(reason, new JsonObject
                {
                    ["code"] = code,
                    ["route"] = "cdp_navigate",
                    ["background"] = true,
                    ["focus_touched"] = false,
                    ["cursor_touched"] = false,
                    ["verified"] = false,
                });
            }
        }

        var res = await backend.BrowserNavigateAsync(targetId, action, url, ct).ConfigureAwait(false);
        return BuildBrowserActionResponse(res, timing, pl => pl["action"] = action);
    }

    private async Task<JsonObject> HandleBrowserScreenshotAsync(JsonObject p, TimingContext timing, CancellationToken ct)
    {
        var targetId = p.GetStringStrict("target_id")?.Trim();
        if (string.IsNullOrEmpty(targetId))
            return LinkResult.Error("target_id is required");

        var selector = p.GetStringStrict("selector")?.Trim();
        var elementRef = p.GetStringStrict("element_ref")?.Trim();
        var quality = Math.Clamp(p.GetNumberStrict("quality") ?? 0.65, 0.3, 0.85);
        var ifChanged = p.GetBoolStrict("if_changed") ?? false;
        var sinceHash = p.GetStringStrict("since_hash");
        var includeImage = p.GetBoolStrict("include_image") ?? true;
        var doUpload = p.GetBoolStrict("upload") ?? true;

        var shot = await backend.BrowserScreenshotAsync(targetId, selector, elementRef, (int)Math.Round(quality * 100), ifChanged, sinceHash, ct).ConfigureAwait(false);
        timing.Route = "cdp_screenshot";
        timing.Background = true;

        if (!shot.Ok)
        {
            return LinkResult.Error(shot.Error ?? "cdp_screenshot_failed", new JsonObject
            {
                ["code"] = shot.Code ?? "cdp_screenshot_failed",
                ["target_id"] = targetId,
                ["route"] = "cdp_screenshot",
                ["background"] = true,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
            });
        }

        if (shot.Unchanged)
        {
            return LinkResult.Ok(new JsonObject
            {
                ["target_id"] = shot.TargetId ?? targetId,
                ["unchanged"] = true,
                ["hash"] = shot.Hash ?? "",
                ["width"] = shot.Width,
                ["height"] = shot.Height,
                ["bytes"] = 0,
                ["uploaded"] = false,
                ["route"] = "cdp_screenshot",
                ["background"] = true,
                ["focus_touched"] = false,
                ["cursor_touched"] = false,
            });
        }

        if (shot.JpegBytes is null)
            return LinkResult.Error("cdp_screenshot_empty");

        var uploaded = false;
        if (doUpload)
        {
            var upSw = Stopwatch.StartNew();
            uploaded = await uploadFile(PcIdentity.ScreenUploadPath, shot.JpegBytes, "browser-tab.jpg", "image/jpeg", ct).ConfigureAwait(false);
            upSw.Stop();
            timing.UploadMs = upSw.ElapsedMilliseconds;
        }

        var payload = new JsonObject
        {
            ["target_id"] = shot.TargetId ?? targetId,
            ["unchanged"] = false,
            ["hash"] = shot.Hash ?? "",
            ["width"] = shot.Width,
            ["height"] = shot.Height,
            ["bytes"] = shot.JpegBytes.Length,
            ["uploaded"] = uploaded,
            ["route"] = "cdp_screenshot",
            ["background"] = true,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
        };
        if (uploaded) payload["uploaded_path"] = PcIdentity.ScreenUploadPath;
        if (includeImage) payload["data_base64"] = Convert.ToBase64String(shot.JpegBytes);
        return LinkResult.Ok(payload);
    }

    private JsonObject BuildBrowserActionResponse(BrowserActionResult r, TimingContext timing, Action<JsonObject>? enrich = null)
    {
        timing.Route = r.Route;
        timing.Background = r.Background;

        if (!r.Ok && r.Code == "tab_in_use_by_user")
            onConflictYield?.Invoke("browser tab");

        var payload = new JsonObject
        {
            ["route"] = r.Route,
            ["background"] = r.Background,
            ["focus_touched"] = r.FocusTouched,
            ["cursor_touched"] = r.CursorTouched,
            ["verified"] = r.Verified,
        };
        if (!string.IsNullOrEmpty(r.TargetId)) payload["target_id"] = r.TargetId;
        if (!string.IsNullOrEmpty(r.Detail)) payload["detail"] = r.Detail;
        enrich?.Invoke(payload);

        if (r.Ok) return LinkResult.Ok(payload);

        if (!string.IsNullOrEmpty(r.Code)) payload["code"] = r.Code;
        if (!string.IsNullOrEmpty(r.Reason)) payload["reason"] = r.Reason;
        if (r.RetryAfterMs > 0) payload["retry_after_ms"] = r.RetryAfterMs;
        return LinkResult.Error(r.Error ?? r.Reason ?? "cdp_action_failed", payload);
    }

    private static JsonObject BuildActionResponse(ActionExecutionResult r, TimingContext timing, Action<JsonObject>? enrich = null)
    {
        timing.Route = r.Route;
        timing.Background = r.Background;
        timing.VerifyMs = r.VerifyMs;

        var payload = new JsonObject
        {
            ["route"] = r.Route,
            ["background"] = r.Background,
            ["focus_touched"] = r.FocusTouched,
            ["cursor_touched"] = r.CursorTouched,
            ["verified"] = r.Verified,
        };
        if (r.VerifyMs > 0) payload["verified_in_ms"] = r.VerifyMs;
        if (r.TargetHwnd is not null) payload["hwnd"] = r.TargetHwnd.Value;
        if (!string.IsNullOrEmpty(r.Detail)) payload["detail"] = r.Detail;
        enrich?.Invoke(payload);

        if (r.Ok) return LinkResult.Ok(payload);

        if (!string.IsNullOrEmpty(r.Code)) payload["code"] = r.Code;
        if (!string.IsNullOrEmpty(r.Reason)) payload["reason"] = r.Reason;
        return LinkResult.Error(r.Error ?? r.Reason ?? "action_failed", payload);
    }

    private static JsonObject DenyFromGate(GateVerdict v, bool background)
    {
        var payload = new JsonObject
        {
            ["code"] = v.DenyCode ?? "denied",
            ["route"] = "none",
            ["background"] = background,
            ["focus_touched"] = false,
            ["cursor_touched"] = false,
            ["verified"] = false,
        };
        if (v.RetryAfterMs > 0) payload["retry_after_ms"] = v.RetryAfterMs;
        if (!string.IsNullOrEmpty(v.ConflictScope)) payload["conflict_scope"] = v.ConflictScope;
        return LinkResult.Error(v.DenyMessage ?? "command denied", payload);
    }

    private static JsonArray ElementsToJson(IReadOnlyList<UiElementInfo> list, bool compact)
    {
        var arr = new JsonArray();
        foreach (var el in list) arr.Add(ElementToJson(el, compact));
        return arr;
    }

    private static JsonObject ElementToJson(UiElementInfo el, bool compact)
    {
        var item = new JsonObject
        {
            ["index"] = el.Index,
            ["name"] = el.IsPassword ? "[password]" : el.Name,
            ["control_type"] = el.ControlType,
            ["x"] = el.BoundsPx.CenterX,
            ["y"] = el.BoundsPx.CenterY,
            ["w"] = el.BoundsPx.Width,
            ["h"] = el.BoundsPx.Height,
        };
        if (!string.IsNullOrEmpty(el.Ref)) item["ref"] = el.Ref;
        if (!compact || !el.Enabled) item["enabled"] = el.Enabled;
        if (!string.IsNullOrEmpty(el.AutomationId)) item["automation_id"] = el.AutomationId;
        if (el.Focused) item["focused"] = true;
        if (el.IsPassword) item["password"] = true;
        else if (!string.IsNullOrEmpty(el.Value)) item["value"] = el.Value;
        if (el.Checked is not null) item["checked"] = el.Checked.Value;
        if (el.Selected is not null) item["selected"] = el.Selected.Value;
        if (el.RangeValue is not null)
        {
            item["range_value"] = el.RangeValue.Value;
            if (el.RangeMin is not null) item["range_min"] = el.RangeMin.Value;
            if (el.RangeMax is not null) item["range_max"] = el.RangeMax.Value;
        }
        if (el.Patterns.Count > 0)
            item["patterns"] = new JsonArray(el.Patterns.Select(pt => (JsonNode)JsonValue.Create(pt)!).ToArray());
        return item;
    }

    private List<string> DefaultUserFileRoots()
    {
        var list = new List<string>();
        if (!string.IsNullOrEmpty(backend.DownloadsDirectory)) list.Add(backend.DownloadsDirectory);
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (!string.IsNullOrEmpty(docs)) list.Add(docs);
        var desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (!string.IsNullOrEmpty(desk)) list.Add(desk);
        return list;
    }

    private static string BuildConfirmationDescription(string command, JsonObject p) => command switch
    {
        "pc.power" => $"Tofu requested a power action: {(p.GetStringStrict("action") ?? "unknown").ToUpperInvariant()}",
        "pc.clipboard_get" => "Tofu requested to read your Windows clipboard.",
        "pc.file_open" => $"Tofu requested to open: {p.GetStringStrict("target")}",
        "pc.downloads" => $"Tofu requested downloads action: {p.GetStringStrict("action")}",
        "pc.exec" => $"Tofu requested allowlisted command: {p.GetStringStrict("template_id")}",
        _ => $"Tofu requested: {command}",
    };

    private static long? ExtractLong(JsonObject p, string key)
    {
        var n = p.GetNumberStrict(key);
        if (n is null || double.IsNaN(n.Value) || double.IsInfinity(n.Value)) return null;
        var v = (long)Math.Truncate(n.Value);
        return Math.Abs(n.Value - v) < 1e-9 ? v : null;
    }

    private static IReadOnlyList<string> ParseModifiers(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Array.Empty<string>();
        return raw.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(m => m.ToLowerInvariant())
            .ToList();
    }

    private static JsonObject RectToJson(RectPx r) => new()
    {
        ["left"] = r.Left,
        ["top"] = r.Top,
        ["right"] = r.Right,
        ["bottom"] = r.Bottom,
        ["width"] = r.Width,
        ["height"] = r.Height,
    };

    private static JsonArray MonitorsToJson(IReadOnlyList<MonitorInfo> monitors)
    {
        var arr = new JsonArray();
        foreach (var m in monitors)
        {
            arr.Add(new JsonObject
            {
                ["id"] = m.Id,
                ["name"] = m.Name,
                ["primary"] = m.Primary,
                ["bounds_px"] = RectToJson(m.BoundsPx),
                ["work_area_px"] = RectToJson(m.WorkAreaPx),
                ["dpi_x"] = m.DpiX,
                ["dpi_y"] = m.DpiY,
                ["scale"] = m.Scale,
            });
        }
        return arr;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "\n...[truncated]";

    private void RecordAudit(
        string id,
        string command,
        PermissionTier tier,
        string targetProcess,
        string paramsJson,
        string outcome,
        long durationMs,
        TimingContext timing,
        string? detail = null)
    {
        _latencyTracker.Record(command, durationMs);
        audit.Record(new AuditEntry(
            DateTimeOffset.UtcNow,
            id,
            command,
            tier.ToString(),
            targetProcess,
            paramsJson,
            outcome,
            durationMs,
            detail,
            Route: timing.Route,
            Background: timing.Background,
            GateMs: timing.GateMs,
            ExecMs: timing.ExecMs,
            VerifyMs: timing.VerifyMs,
            UploadMs: timing.UploadMs));
    }
}
