// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Text.Json.Nodes;
using MuseDive.Protocol;

namespace MuseDive.Core;

public delegate Task<bool> FileUploadDelegate(string remotePath, byte[] data, string filename, string mimeType, CancellationToken ct);

/// <summary>
/// Routes every incoming Muse link.invoke command through CommandGate, executes against IPcBackend,
/// handles /fs/upload for screenshots/clipboard images, and writes a redacted audit entry.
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
    Action<string>? onCommandActivity = null)
{
    private readonly SemaphoreSlim _actionLock = new(1, 1);

    public async Task<JsonObject> HandleAsync(string command, JsonObject parameters, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var invokeId = Guid.NewGuid().ToString("N")[..12];
        var tier = UserPolicyConfig.TierOf(command);
        var fgBefore = backend.GetForegroundWindow();
        var sanitized = AuditRedactor.SanitizeParams(command, parameters);
        var targetHwnd = ExtractLong(parameters, "hwnd");

        var verdict = gate.Evaluate(command, backend, targetHwnd);
        if (!verdict.Allowed)
        {
            var errPayload = new JsonObject { ["code"] = verdict.DenyCode ?? "denied" };
            if (verdict.RetryAfterMs > 0) errPayload["retry_after_ms"] = verdict.RetryAfterMs;
            RecordAudit(invokeId, command, tier, fgBefore?.ProcessName ?? "", sanitized, $"denied:{verdict.DenyCode}", sw.ElapsedMilliseconds, verdict.DenyMessage);
            return LinkResult.Error(verdict.DenyMessage ?? "command denied", errPayload);
        }

        if (verdict.RequiresConfirmation)
        {
            var desc = BuildConfirmationDescription(command, parameters);
            var confirmed = await backend.ConfirmActionLocallyAsync(
                new PowerConfirmRequest(command, desc, command, TimeoutSeconds: 30), ct).ConfigureAwait(false);
            if (!confirmed)
            {
                RecordAudit(invokeId, command, tier, fgBefore?.ProcessName ?? "", sanitized, "denied_by_user", sw.ElapsedMilliseconds, desc);
                return LinkResult.Error("Owner denied or did not confirm the request.", new JsonObject { ["code"] = "denied_by_user" });
            }
        }

        onCommandActivity?.Invoke(command);

        try
        {
            var serializeAction = tier != PermissionTier.Observe;
            if (serializeAction) await _actionLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var result = await DispatchCoreAsync(command, parameters, ct).ConfigureAwait(false);
                var ok = result.GetBoolStrict("ok") == true;
                var detail = ok ? null : result.GetStringStrict("error");
                RecordAudit(invokeId, command, tier, fgBefore?.ProcessName ?? "", sanitized, ok ? "ok" : "error", sw.ElapsedMilliseconds, detail);
                return result;
            }
            finally
            {
                if (serializeAction) _actionLock.Release();
            }
        }
        catch (OperationCanceledException)
        {
            backend.ReleaseAllHeldInput();
            RecordAudit(invokeId, command, tier, fgBefore?.ProcessName ?? "", sanitized, "cancelled", sw.ElapsedMilliseconds);
            return LinkResult.Error("command cancelled");
        }
        catch (Exception ex)
        {
            backend.ReleaseAllHeldInput();
            RecordAudit(invokeId, command, tier, fgBefore?.ProcessName ?? "", sanitized, "exception", sw.ElapsedMilliseconds, ex.Message);
            return LinkResult.Error(ex.Message);
        }
    }

    private async Task<JsonObject> DispatchCoreAsync(string command, JsonObject p, CancellationToken ct) => command switch
    {
        "device.health" or "pc.status" => await HandleHealthAsync(ct).ConfigureAwait(false),
        "pc.monitors" => await HandleMonitorsAsync(ct).ConfigureAwait(false),
        "pc.windows" => await HandleWindowsAsync(ct).ConfigureAwait(false),
        "pc.window" => await HandleWindowControlAsync(p, ct).ConfigureAwait(false),
        "pc.screen" => await HandleScreenTreeAsync(p, ct).ConfigureAwait(false),
        "pc.screenshot" => await HandleScreenshotAsync(p, ct).ConfigureAwait(false),
        "pc.click" => await HandleClickAsync(p, ct).ConfigureAwait(false),
        "pc.drag" => await HandleDragAsync(p, ct).ConfigureAwait(false),
        "pc.scroll" => await HandleScrollAsync(p, ct).ConfigureAwait(false),
        "pc.zoom" => await HandleZoomAsync(p, ct).ConfigureAwait(false),
        "pc.type" => await HandleTypeAsync(p, ct).ConfigureAwait(false),
        "pc.key" => await HandleKeyAsync(p, ct).ConfigureAwait(false),
        "pc.apps" => await HandleAppsAsync(p, ct).ConfigureAwait(false),
        "pc.open" => await HandleOpenAppAsync(p, ct).ConfigureAwait(false),
        "pc.processes" => await HandleProcessesAsync(p, ct).ConfigureAwait(false),
        "pc.clipboard_get" => await HandleClipboardGetAsync(ct).ConfigureAwait(false),
        "pc.clipboard_set" => await HandleClipboardSetAsync(p, ct).ConfigureAwait(false),
        "pc.volume" => await HandleVolumeAsync(p, ct).ConfigureAwait(false),
        "pc.brightness" => await HandleBrightnessAsync(p, ct).ConfigureAwait(false),
        "pc.file_open" => await HandleFileOpenAsync(p, ct).ConfigureAwait(false),
        "pc.downloads" => await HandleDownloadsAsync(p, ct).ConfigureAwait(false),
        "pc.exec" => await HandleExecAsync(p, ct).ConfigureAwait(false),
        "pc.power" => await HandlePowerAsync(p, ct).ConfigureAwait(false),
        _ => LinkResult.Error($"unknown command: {command}"),
    };

    private async Task<JsonObject> HandleHealthAsync(CancellationToken ct)
    {
        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        var virtualBounds = CoordinateMath.ComputeVirtualBounds(monitors);
        var battery = await backend.GetBatteryStatusAsync(ct).ConfigureAwait(false);
        var network = await backend.GetNetworkStatusAsync(ct).ConfigureAwait(false);
        var fg = backend.GetForegroundWindow();
        var userPaused = backend.IsHumanActivityPaused(out var remMs);
        var policy = getPolicy();

        return LinkResult.Ok(new JsonObject
        {
            ["app"] = PcIdentity.DisplayName,
            ["version"] = appVersion,
            ["running"] = isRunning(),
            ["connected"] = isConnected(),
            ["paused_by_user"] = isPausedByUser(),
            ["user_activity_paused"] = userPaused,
            ["user_activity_cooldown_ms"] = remMs,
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
            ["permissions"] = new JsonObject
            {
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

    private async Task<JsonObject> HandleWindowControlAsync(JsonObject p, CancellationToken ct)
    {
        var hwnd = ExtractLong(p, "hwnd");
        var action = p.GetStringStrict("action")?.Trim().ToLowerInvariant();
        if (hwnd is null || string.IsNullOrEmpty(action))
            return LinkResult.Error("hwnd and action are required");
        if (action is not ("focus" or "move" or "resize" or "minimize" or "maximize" or "restore" or "close"))
            return LinkResult.Error($"unsupported window action: {action}");

        var (ok, err) = await backend.ControlWindowAsync(
            hwnd.Value, action, p.GetIntStrict("x"), p.GetIntStrict("y"),
            p.GetIntStrict("width"), p.GetIntStrict("height"), ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["hwnd"] = hwnd.Value, ["action"] = action }) : LinkResult.Error(err ?? "window action failed");
    }

    private async Task<JsonObject> HandleScreenTreeAsync(JsonObject p, CancellationToken ct)
    {
        var hwnd = ExtractLong(p, "hwnd");
        var maxNodes = Math.Clamp(p.GetIntStrict("max_nodes") ?? 250, 10, 1000);
        var tree = await backend.ReadScreenTreeAsync(hwnd, maxNodes, ct).ConfigureAwait(false);
        if (getPolicy().IsBlockedProcess(tree.ProcessName))
            return LinkResult.Error("blocked_app");

        var elements = new JsonArray();
        foreach (var el in tree.Elements)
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
                ["enabled"] = el.Enabled,
            };
            if (!string.IsNullOrEmpty(el.AutomationId)) item["automation_id"] = el.AutomationId;
            if (el.Focused) item["focused"] = true;
            if (el.IsPassword) item["password"] = true;
            else if (!string.IsNullOrEmpty(el.Value)) item["value"] = el.Value;
            if (el.Checked is not null) item["checked"] = el.Checked.Value;
            if (el.Selected is not null) item["selected"] = el.Selected.Value;
            if (el.Patterns.Count > 0)
                item["patterns"] = new JsonArray(el.Patterns.Select(pt => (JsonNode)JsonValue.Create(pt)!).ToArray());
            elements.Add(item);
        }

        return LinkResult.Ok(new JsonObject
        {
            ["hwnd"] = tree.Hwnd,
            ["window_title"] = tree.WindowTitle,
            ["process"] = tree.ProcessName,
            ["elevated"] = tree.Elevated,
            ["virtual_bounds_px"] = RectToJson(tree.VirtualBoundsPx),
            ["truncated"] = tree.Truncated,
            ["elements"] = elements,
        });
    }

    private async Task<JsonObject> HandleScreenshotAsync(JsonObject p, CancellationToken ct)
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

        var quality = Math.Clamp(p.GetNumberStrict("quality") ?? 0.65, 0.3, 0.85);
        var maxSide = Math.Clamp(p.GetIntStrict("max_side") ?? 1440, 320, 2560);
        var includeImage = p.GetBoolStrict("include_image") ?? true;
        var doUpload = p.GetBoolStrict("upload") ?? true;

        var shot = await backend.CaptureScreenshotAsync(mode, monitorId, hwnd, region, maxSide, (int)Math.Round(quality * 100), ct).ConfigureAwait(false);
        if (!shot.Ok || shot.JpegBytes is null)
            return LinkResult.Error(shot.Error ?? "screenshot_failed");

        var uploaded = false;
        if (doUpload)
        {
            uploaded = await uploadFile(PcIdentity.ScreenUploadPath, shot.JpegBytes, "windows-screen.jpg", "image/jpeg", ct).ConfigureAwait(false);
        }

        var payload = new JsonObject
        {
            ["mode"] = mode,
            ["width"] = shot.Width,
            ["height"] = shot.Height,
            ["captured_bounds_px"] = RectToJson(shot.CapturedBoundsPx),
            ["bytes"] = shot.JpegBytes.Length,
            ["uploaded"] = uploaded,
        };
        if (uploaded) payload["uploaded_path"] = PcIdentity.ScreenUploadPath;
        if (includeImage) payload["data_base64"] = Convert.ToBase64String(shot.JpegBytes);
        return LinkResult.Ok(payload);
    }

    private async Task<JsonObject> HandleClickAsync(JsonObject p, CancellationToken ct)
    {
        var hwnd = ExtractLong(p, "hwnd");
        var elemIdx = p.GetIntStrict("element_index");
        if (hwnd is not null && elemIdx is not null)
        {
            var (uiaOk, method, uiaErr) = await backend.InvokeUiElementAsync(hwnd.Value, elemIdx.Value, "invoke", null, ct).ConfigureAwait(false);
            if (uiaOk)
            {
                return LinkResult.Ok(new JsonObject { ["method"] = method, ["hwnd"] = hwnd.Value, ["element_index"] = elemIdx.Value });
            }
            if (p.GetNumberStrict("x") is null || p.GetNumberStrict("y") is null)
                return LinkResult.Error(uiaErr ?? "element_invoke_failed");
        }

        var rawX = p.GetNumberStrict("x");
        var rawY = p.GetNumberStrict("y");
        if (rawX is null || rawY is null)
            return LinkResult.Error("x and y (or hwnd + element_index) are required");

        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        var monitorId = p.GetStringStrict("monitor_id");
        var useDip = p.GetBoolStrict("use_dip") ?? false;
        var pt = CoordinateMath.ResolvePoint(rawX.Value, rawY.Value, monitorId, useDip, monitors);
        if (pt is null) return LinkResult.Error($"unknown monitor_id: {monitorId}");

        var button = p.GetStringStrict("button")?.Trim().ToLowerInvariant() ?? "left";
        if (button is not ("left" or "right" or "middle"))
            return LinkResult.Error($"invalid button: {button}");

        var clicks = p.GetIntStrict("clicks") ?? ((p.GetBoolStrict("double") ?? false) ? 2 : 1);
        clicks = Math.Clamp(clicks, 1, 3);
        var modifiers = ParseModifiers(p.GetStringStrict("modifiers"));

        var (ok, err) = await backend.ClickAsync(pt.Value.X, pt.Value.Y, button, clicks, modifiers, ct).ConfigureAwait(false);
        return ok
            ? LinkResult.Ok(new JsonObject { ["x"] = pt.Value.X, ["y"] = pt.Value.Y, ["button"] = button, ["clicks"] = clicks })
            : LinkResult.Error(err ?? "click_failed");
    }

    private async Task<JsonObject> HandleDragAsync(JsonObject p, CancellationToken ct)
    {
        var fx = p.GetNumberStrict("from_x");
        var fy = p.GetNumberStrict("from_y");
        var tx = p.GetNumberStrict("to_x");
        var ty = p.GetNumberStrict("to_y");
        if (fx is null || fy is null || tx is null || ty is null)
            return LinkResult.Error("from_x, from_y, to_x, to_y are required");

        var monitors = await backend.GetMonitorsAsync(ct).ConfigureAwait(false);
        var monitorId = p.GetStringStrict("monitor_id");
        var start = CoordinateMath.ResolvePoint(fx.Value, fy.Value, monitorId, false, monitors);
        var end = CoordinateMath.ResolvePoint(tx.Value, ty.Value, monitorId, false, monitors);
        if (start is null || end is null) return LinkResult.Error($"unknown monitor_id: {monitorId}");

        var button = p.GetStringStrict("button")?.Trim().ToLowerInvariant() ?? "left";
        if (button is not ("left" or "right" or "middle")) return LinkResult.Error($"invalid button: {button}");
        var duration = Math.Clamp(p.GetIntStrict("duration_ms") ?? 350, 100, 4000);

        var (ok, err) = await backend.DragAsync(start.Value.X, start.Value.Y, end.Value.X, end.Value.Y, button, duration, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["from_x"] = start.Value.X, ["from_y"] = start.Value.Y, ["to_x"] = end.Value.X, ["to_y"] = end.Value.Y })
                  : LinkResult.Error(err ?? "drag_failed");
    }

    private async Task<JsonObject> HandleScrollAsync(JsonObject p, CancellationToken ct)
    {
        var dy = Math.Clamp(p.GetIntStrict("delta_y") ?? 0, -50, 50);
        var dx = Math.Clamp(p.GetIntStrict("delta_x") ?? 0, -50, 50);
        if (dy == 0 && dx == 0) return LinkResult.Error("delta_y or delta_x must be non-zero");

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
        var (ok, err) = await backend.ScrollAsync(px, py, dy, dx, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["delta_y"] = dy, ["delta_x"] = dx }) : LinkResult.Error(err ?? "scroll_failed");
    }

    private async Task<JsonObject> HandleZoomAsync(JsonObject p, CancellationToken ct)
    {
        var steps = p.GetIntStrict("steps");
        if (steps is null || steps == 0) return LinkResult.Error("steps must be a non-zero integer");
        var clamped = Math.Clamp(steps.Value, -10, 10);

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
        return ok ? LinkResult.Ok(new JsonObject { ["steps"] = clamped, ["method"] = "ctrl_wheel" }) : LinkResult.Error(err ?? "zoom_failed");
    }

    private async Task<JsonObject> HandleTypeAsync(JsonObject p, CancellationToken ct)
    {
        var text = p.GetStringStrict("text");
        if (text is null) return LinkResult.Error("text is required");
        if (text.Length > 32_768) return LinkResult.Error("text exceeds 32 KiB limit");

        var enter = p.GetBoolStrict("enter") ?? false;
        var clear = p.GetBoolStrict("clear") ?? false;
        var hwnd = ExtractLong(p, "hwnd");
        var elemIdx = p.GetIntStrict("element_index");
        if (hwnd is not null && elemIdx is not null && !enter)
        {
            var (uiaOk, method, _) = await backend.InvokeUiElementAsync(hwnd.Value, elemIdx.Value, "set_value", text, ct).ConfigureAwait(false);
            if (uiaOk) return LinkResult.Ok(new JsonObject { ["method"] = method, ["length"] = text.Length });
        }

        var (ok, err) = await backend.TypeTextAsync(text, enter, clear, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["method"] = "send_input", ["length"] = text.Length, ["enter_sent"] = enter })
                  : LinkResult.Error(err ?? "type_failed");
    }

    private async Task<JsonObject> HandleKeyAsync(JsonObject p, CancellationToken ct)
    {
        var key = p.GetStringStrict("key")?.Trim();
        if (string.IsNullOrEmpty(key)) return LinkResult.Error("key is required");

        var norm = key.ToLowerInvariant().Replace(" ", "");
        if (norm is "ctrl+alt+del" or "ctrl+alt+delete" or "win+l" or "lwin+l" or "rwin+l")
            return LinkResult.Error("blocked_security_hotkey: use pc.power for lock; Windows security combos are blocked.");

        var (ok, err) = await backend.SendKeyChordAsync(key, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["key"] = key }) : LinkResult.Error(err ?? "key_failed");
    }

    private async Task<JsonObject> HandleAppsAsync(JsonObject p, CancellationToken ct)
    {
        var apps = await backend.ListInstalledAppsAsync(p.GetStringStrict("filter"), ct).ConfigureAwait(false);
        var arr = new JsonArray();
        foreach (var a in apps)
        {
            arr.Add(new JsonObject { ["name"] = a.Name, ["source"] = a.Source });
        }
        return LinkResult.Ok(new JsonObject { ["apps"] = arr });
    }

    private async Task<JsonObject> HandleOpenAppAsync(JsonObject p, CancellationToken ct)
    {
        var name = p.GetStringStrict("name")?.Trim();
        if (string.IsNullOrEmpty(name)) return LinkResult.Error("name is required");
        var (ok, launched, err) = await backend.OpenAppAsync(name, ct).ConfigureAwait(false);
        return ok ? LinkResult.Ok(new JsonObject { ["launched"] = launched ?? name }) : LinkResult.Error(err ?? "open_app_failed");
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
        {
            payload["files"] = new JsonArray(content.Files.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
        }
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

    private void RecordAudit(string id, string command, PermissionTier tier, string targetProcess, string paramsJson, string outcome, long durationMs, string? detail = null) =>
        audit.Record(new AuditEntry(DateTimeOffset.UtcNow, id, command, tier.ToString(), targetProcess, paramsJson, outcome, durationMs, detail));
}
