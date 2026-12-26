// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MuseDive.Core;
using MuseDive.Protocol;

namespace MuseDive.Windows;

/// <summary>
/// Localhost-only Chrome/Edge DevTools Protocol (CDP) v1 controller for background and minimized browser tabs.
/// Supports:
///   1) Same-window Chrome/Edge 144+ via chrome://inspect/#remote-debugging (auto-reads DevToolsActivePort).
///   2) Isolated MuseDive Browser profile (%LOCALAPPDATA%\MuseDive\browser-profile) launched on 127.0.0.1.
/// Never force-kills or restarts the owner's browser, never passes --remote-debugging-port to the default profile,
/// never activates tabs (no Target.activateTarget), never touches the shared clipboard, redacts passwords,
/// enforces blocked browser URLs/domains, and yields when the owner is actively using the same visible tab.
/// </summary>
public sealed class CdpBrowserController : IDisposable
{
    private readonly string _appDataDirectory;
    private readonly Func<UserPolicyConfig> _getPolicy;
    private readonly HumanInputMonitor _humanInput;
    private readonly WindowManager _windows;

    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly ConcurrentDictionary<int, TaskCompletionSource<JsonObject>> _pending = new();
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromMilliseconds(1200) };

    private ClientWebSocket? _ws;
    private CancellationTokenSource? _rxCts;
    private Task? _rxTask;
    private string _connectedWsUrl = "";
    private string _connectedBrowser = "chrome";
    private string _connectedKind = "";
    private int _nextId;
    private volatile bool _disposed;

    private sealed record DiscoveredEndpoint(string WsUrl, string Browser, string ConnectionKind);
    private sealed record TabTargetInfo(string TargetId, string Title, string Url, string Browser);

    public CdpBrowserController(
        string appDataDirectory,
        Func<UserPolicyConfig> getPolicy,
        HumanInputMonitor humanInput,
        WindowManager windows)
    {
        _appDataDirectory = appDataDirectory;
        _getPolicy = getPolicy;
        _humanInput = humanInput;
        _windows = windows;
    }

    public string IsolatedProfileDirectory => Path.Combine(_appDataDirectory, "browser-profile");

    /// <summary>
    /// Launches an isolated Chrome or Edge instance with its own user-data-dir and localhost-only debugging port.
    /// Never kills, restarts, or modifies the owner's regular browser or default profile.
    /// </summary>
    public (bool Ok, string Message) LaunchIsolatedBrowser()
    {
        var exe = FindChromiumExecutable(out var browserName);
        if (exe is null)
            return (false, "Could not find Chrome or Edge installed on this PC.");

        var policy = _getPolicy();
        var port = Math.Clamp(policy.IsolatedBrowserPort, 1024, 65535);
        var profileDir = IsolatedProfileDirectory;
        Directory.CreateDirectory(profileDir);

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add($"--user-data-dir={profileDir}");
            psi.ArgumentList.Add($"--remote-debugging-port={port}");
            psi.ArgumentList.Add("--remote-debugging-address=127.0.0.1");
            psi.ArgumentList.Add("--no-first-run");
            psi.ArgumentList.Add("--no-default-browser-check");
            psi.ArgumentList.Add("about:blank");

            Process.Start(psi);
            return (true, $"Launched isolated MuseDive {browserName} on 127.0.0.1:{port} (separate profile).");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to launch {browserName}: {ex.Message}");
        }
    }

    public async Task<BrowserTabsResult> ListTabsAsync(CancellationToken ct = default)
    {
        var (ok, err) = await EnsureConnectedAsync(ct).ConfigureAwait(false);
        if (!ok)
            return new BrowserTabsResult(false, "", "", [], Code: "cdp_not_attached", Error: err);

        try
        {
            var res = await SendCdpAsync("Target.getTargets", null, null, ct).ConfigureAwait(false);
            var infos = res.GetArrayStrict("targetInfos");
            var policy = _getPolicy();
            var fg = _windows.GetForegroundWindow();
            var fgTitle = fg is not null && IsBrowserProcess(fg.ProcessName) ? fg.Title : "";

            var tabs = new List<BrowserTabInfo>();
            if (infos is not null)
            {
                foreach (var node in infos)
                {
                    if (node is not JsonObject obj) continue;
                    var type = obj.GetStringStrict("type") ?? "";
                    if (!type.Equals("page", StringComparison.OrdinalIgnoreCase)) continue;

                    var targetId = obj.GetStringStrict("targetId") ?? "";
                    if (string.IsNullOrEmpty(targetId)) continue;
                    var title = obj.GetStringStrict("title") ?? "";
                    var url = obj.GetStringStrict("url") ?? "";
                    var blocked = BrowserSafety.IsBlockedUrl(url, policy.BlockedBrowserDomains, out _);
                    var active = !string.IsNullOrEmpty(fgTitle) && !string.IsNullOrEmpty(title) &&
                                 fgTitle.Contains(title.Length > 40 ? title[..40] : title, StringComparison.OrdinalIgnoreCase);

                    tabs.Add(new BrowserTabInfo(
                        TargetId: targetId,
                        Title: blocked ? "[protected tab]" : title,
                        Url: blocked ? "[protected url]" : url,
                        Active: active,
                        Browser: _connectedBrowser,
                        Blocked: blocked));
                }
            }

            return new BrowserTabsResult(true, _connectedBrowser, _connectedKind, tabs);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return new BrowserTabsResult(false, _connectedBrowser, _connectedKind, [], Code: "cdp_error", Error: ex.Message);
        }
    }

    public async Task<BrowserReadResult> ReadTabAsync(
        string targetId,
        string? selector,
        string? query,
        bool interactiveOnly,
        int maxNodes,
        CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: false,
            onError: (code, msg, _) => new BrowserReadResult(false, targetId, "", "", [], false, Code: code, Error: msg),
            action: async (sessionId, tabInfo) =>
            {
                var js = BuildReadDomScript(selector, query, interactiveOnly, maxNodes);
                var evalVal = await EvaluateJsonAsync(sessionId, js, ct).ConfigureAwait(false);
                if (evalVal is not JsonObject obj)
                    return new BrowserReadResult(false, targetId, tabInfo.Title, tabInfo.Url, [], false, Code: "cdp_read_failed", Error: "DOM read returned empty result.");

                var title = obj.GetStringStrict("title") ?? tabInfo.Title;
                var url = obj.GetStringStrict("url") ?? tabInfo.Url;
                var truncated = obj.GetBoolStrict("truncated") ?? false;
                var rawEls = obj.GetArrayStrict("elements");
                var elements = new List<BrowserElementInfo>();

                if (rawEls is not null)
                {
                    var idx = 0;
                    foreach (var n in rawEls)
                    {
                        if (n is not JsonObject e) continue;
                        var isPwd = e.GetBoolStrict("isPassword") ?? false;
                        var left = e.GetIntStrict("left") ?? 0;
                        var top = e.GetIntStrict("top") ?? 0;
                        var right = e.GetIntStrict("right") ?? left;
                        var bottom = e.GetIntStrict("bottom") ?? top;
                        elements.Add(new BrowserElementInfo(
                            Index: idx++,
                            Ref: e.GetStringStrict("ref") ?? $"b:{idx}",
                            Role: e.GetStringStrict("role") ?? "",
                            Tag: e.GetStringStrict("tag") ?? "",
                            Name: isPwd ? "[password]" : (e.GetStringStrict("name") ?? ""),
                            Value: isPwd ? null : e.GetStringStrict("value"),
                            IsPassword: isPwd,
                            Enabled: e.GetBoolStrict("enabled") ?? true,
                            Editable: e.GetBoolStrict("editable") ?? false,
                            BoundsPx: new RectPx(left, top, right, bottom),
                            Selector: e.GetStringStrict("selector")));
                    }
                }

                return new BrowserReadResult(true, targetId, title, url, elements, truncated);
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserActionResult> ClickAsync(
        string targetId,
        string? selector,
        string? elementRef,
        string? text,
        double? x,
        double? y,
        string button,
        int clicks,
        CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: true,
            onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_mouse", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
            action: async (sessionId, _) =>
            {
                double cx, cy;
                string detail;

                if (x is not null && y is not null)
                {
                    cx = x.Value;
                    cy = y.Value;
                    detail = $"coords({cx:F0},{cy:F0})";
                }
                else
                {
                    var resolved = await EvaluateJsonAsync(sessionId, BuildResolveElementScript(selector, elementRef, text, allowActiveFallback: false), ct).ConfigureAwait(false) as JsonObject;
                    if (resolved is null || resolved.GetBoolStrict("ok") != true)
                    {
                        var err = resolved?.GetStringStrict("error") ?? "element_not_found";
                        return new BrowserActionResult(false, "cdp_mouse", true, false, false, false, targetId, "element_not_found", err, err);
                    }
                    cx = resolved.GetNumberStrict("x") ?? 0;
                    cy = resolved.GetNumberStrict("y") ?? 0;
                    detail = resolved.GetStringStrict("tag") ?? "element";
                }

                await DispatchMouseClickAsync(sessionId, cx, cy, button, clicks, ct).ConfigureAwait(false);
                return new BrowserActionResult(true, "cdp_mouse", true, false, false, true, targetId, Detail: detail);
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserActionResult> TypeAsync(
        string targetId,
        string? selector,
        string? elementRef,
        double? x,
        double? y,
        string text,
        bool enter,
        bool clear,
        CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: true,
            onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_insert_text", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
            action: async (sessionId, _) =>
            {
                var hasTarget = !string.IsNullOrEmpty(selector) || !string.IsNullOrEmpty(elementRef) || (x is not null && y is not null);
                var prepJs = BuildPrepareTypeTargetScript(selector, elementRef, x, y, allowActiveFallback: !hasTarget);
                var prep = await EvaluateJsonAsync(sessionId, prepJs, ct).ConfigureAwait(false) as JsonObject;
                if (prep is null || prep.GetBoolStrict("ok") != true)
                {
                    var code = prep?.GetStringStrict("code") ?? "element_not_found";
                    var err = prep?.GetStringStrict("error") ?? "Could not locate editable target element.";
                    return new BrowserActionResult(false, "cdp_insert_text", true, false, false, false, targetId, code, err, err);
                }

                if (prep.GetBoolStrict("isPassword") == true)
                {
                    return new BrowserActionResult(false, "cdp_insert_text", true, false, false, false, targetId,
                        "password_field_protected", "Refused to type into a password field.", "Refused to type into a password field.");
                }

                var cx = prep.GetNumberStrict("x") ?? 0;
                var cy = prep.GetNumberStrict("y") ?? 0;
                var beforeText = prep.GetStringStrict("beforeText") ?? "";
                var isFormInput = prep.GetBoolStrict("isFormInput") ?? false;

                // Click inside the tab at element center so React/ProseMirror/Lexical/Antigravity place the caret.
                if (cx > 0 || cy > 0)
                    await DispatchMouseClickAsync(sessionId, cx, cy, "left", 1, ct).ConfigureAwait(false);

                await EvaluateJsonAsync(sessionId, "(() => { const el = window.__musediveTypeTarget; if (el && el.focus) el.focus(); return true; })()", ct).ConfigureAwait(false);

                if (clear)
                {
                    await SendCdpKeyChordAsync(sessionId, "ctrl+a", ct).ConfigureAwait(false);
                    await SendCdpKeyChordAsync(sessionId, "backspace", ct).ConfigureAwait(false);
                    if (isFormInput)
                    {
                        await EvaluateJsonAsync(sessionId, """
                            (() => {
                              const el = window.__musediveTypeTarget;
                              if (!el) return false;
                              if (typeof el.select === 'function') el.select();
                              return true;
                            })()
                            """, ct).ConfigureAwait(false);
                        await SendCdpKeyChordAsync(sessionId, "backspace", ct).ConfigureAwait(false);
                    }
                }

                // Primary insertion path: CDP Input.insertText (no clipboard, handles rich-text editors natively).
                if (text.Length > 0)
                {
                    await SendCdpAsync("Input.insertText", new JsonObject { ["text"] = text }, sessionId, ct).ConfigureAwait(false);
                }

                // Mandatory read-back verification BEFORE optional Enter (Enter may submit & clear a chat box).
                var verified = text.Length == 0 || await VerifyTypedTextAsync(sessionId, beforeText, text, clear, ct).ConfigureAwait(false);
                var route = "cdp_insert_text";

                if (!verified && text.Length > 0)
                {
                    // One clean fallback for stubborn controlled inputs / contenteditable editors.
                    await EvaluateJsonAsync(sessionId, BuildFallbackInsertScript(text, clear), ct).ConfigureAwait(false);
                    verified = await VerifyTypedTextAsync(sessionId, beforeText, text, clear, ct).ConfigureAwait(false);
                    if (verified) route = "cdp_dom_insert";
                }

                if (!verified)
                {
                    return new BrowserActionResult(false, route, true, false, false, false, targetId,
                        "cdp_type_unverified",
                        "Text did not appear in the target browser element after Input.insertText.",
                        "Text did not appear in the target browser element after Input.insertText.");
                }

                if (enter)
                    await SendCdpKeyChordAsync(sessionId, "enter", ct).ConfigureAwait(false);

                return new BrowserActionResult(true, route, true, false, false, true, targetId);
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserActionResult> KeyAsync(string targetId, string keySpec, CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: true,
            onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_key", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
            action: async (sessionId, _) =>
            {
                var (ok, err) = await SendCdpKeyChordAsync(sessionId, keySpec, ct).ConfigureAwait(false);
                return ok
                    ? new BrowserActionResult(true, "cdp_key", true, false, false, true, targetId)
                    : new BrowserActionResult(false, "cdp_key", true, false, false, false, targetId, "invalid_key", err, err);
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserActionResult> ScrollAsync(
        string targetId,
        string? selector,
        double? x,
        double? y,
        int deltaY,
        int deltaX,
        CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: true,
            onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_wheel", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
            action: async (sessionId, _) =>
            {
                double cx, cy;
                if (x is not null && y is not null)
                {
                    cx = x.Value;
                    cy = y.Value;
                }
                else if (!string.IsNullOrEmpty(selector))
                {
                    var resolved = await EvaluateJsonAsync(sessionId, BuildResolveElementScript(selector, null, null, allowActiveFallback: false), ct).ConfigureAwait(false) as JsonObject;
                    if (resolved is null || resolved.GetBoolStrict("ok") != true)
                        return new BrowserActionResult(false, "cdp_wheel", true, false, false, false, targetId, "element_not_found", "Scroll target selector not found.", "Scroll target selector not found.");
                    cx = resolved.GetNumberStrict("x") ?? 200;
                    cy = resolved.GetNumberStrict("y") ?? 200;
                }
                else
                {
                    var vp = await EvaluateJsonAsync(sessionId, "({ x: Math.round(window.innerWidth / 2), y: Math.round(window.innerHeight / 2) })", ct).ConfigureAwait(false) as JsonObject;
                    cx = vp?.GetNumberStrict("x") ?? 400;
                    cy = vp?.GetNumberStrict("y") ?? 300;
                }

                // Match Windows pc.scroll convention (delta_y > 0 scrolls up, delta_y < 0 scrolls down).
                await SendCdpAsync("Input.dispatchMouseEvent", new JsonObject
                {
                    ["type"] = "mouseWheel",
                    ["x"] = cx,
                    ["y"] = cy,
                    ["deltaX"] = deltaX * 120.0,
                    ["deltaY"] = -deltaY * 120.0,
                }, sessionId, ct).ConfigureAwait(false);

                return new BrowserActionResult(true, "cdp_wheel", true, false, false, true, targetId);
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserActionResult> NavigateAsync(string targetId, string action, string? url, CancellationToken ct = default)
    {
        if (action == "new_tab")
        {
            var (ok, err) = await EnsureConnectedAsync(ct).ConfigureAwait(false);
            if (!ok)
                return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, Code: "cdp_not_attached", Reason: err, Error: err);

            try
            {
                var created = await SendCdpAsync("Target.createTarget", new JsonObject
                {
                    ["url"] = url ?? "about:blank",
                    ["background"] = true,
                }, null, ct).ConfigureAwait(false);
                var newId = created.GetStringStrict("targetId") ?? "";
                return new BrowserActionResult(true, "cdp_navigate", true, false, false, !string.IsNullOrEmpty(newId), TargetId: newId, Detail: url);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, Code: "cdp_error", Error: ex.Message);
            }
        }

        if (action == "close")
        {
            // Check same-tab conflict before closing so we never close a tab the owner is actively typing in.
            var check = await WithTabSessionAsync(
                targetId,
                isMutating: true,
                onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
                action: (_, _) => Task.FromResult(new BrowserActionResult(true, "cdp_navigate", true, false, false, true, targetId)),
                ct).ConfigureAwait(false);
            if (!check.Ok) return check;

            try
            {
                await SendCdpAsync("Target.closeTarget", new JsonObject { ["targetId"] = targetId }, null, ct).ConfigureAwait(false);
                return new BrowserActionResult(true, "cdp_navigate", true, false, false, true, targetId);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, "cdp_error", Error: ex.Message);
            }
        }

        return await WithTabSessionAsync(
            targetId,
            isMutating: true,
            onError: (code, msg, retryMs) => new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, code, msg, msg, RetryAfterMs: retryMs),
            action: async (sessionId, _) =>
            {
                switch (action)
                {
                    case "goto":
                    {
                        var nav = await SendCdpAsync("Page.navigate", new JsonObject { ["url"] = url ?? "" }, sessionId, ct).ConfigureAwait(false);
                        var navErr = nav.GetStringStrict("errorText");
                        if (!string.IsNullOrEmpty(navErr))
                            return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, "navigation_failed", navErr, navErr);
                        return new BrowserActionResult(true, "cdp_navigate", true, false, false, true, targetId, Detail: url);
                    }
                    case "reload":
                    {
                        await SendCdpAsync("Page.reload", new JsonObject { ["ignoreCache"] = false }, sessionId, ct).ConfigureAwait(false);
                        return new BrowserActionResult(true, "cdp_navigate", true, false, false, true, targetId);
                    }
                    case "back":
                    case "forward":
                    {
                        var hist = await SendCdpAsync("Page.getNavigationHistory", null, sessionId, ct).ConfigureAwait(false);
                        var cur = hist.GetIntStrict("currentIndex") ?? -1;
                        var entries = hist.GetArrayStrict("entries");
                        var nextIdx = action == "back" ? cur - 1 : cur + 1;
                        if (entries is null || nextIdx < 0 || nextIdx >= entries.Count || entries[nextIdx] is not JsonObject entry)
                            return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, "no_history_entry", $"No {action} history entry.", $"No {action} history entry.");
                        var entryId = entry.GetIntStrict("id");
                        if (entryId is null)
                            return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, "no_history_entry", "Invalid history entry.", "Invalid history entry.");
                        await SendCdpAsync("Page.navigateToHistoryEntry", new JsonObject { ["entryId"] = entryId.Value }, sessionId, ct).ConfigureAwait(false);
                        return new BrowserActionResult(true, "cdp_navigate", true, false, false, true, targetId, Detail: entry.GetStringStrict("url"));
                    }
                    default:
                        return new BrowserActionResult(false, "cdp_navigate", true, false, false, false, targetId, "invalid_action", $"Unsupported action: {action}", $"Unsupported action: {action}");
                }
            },
            ct).ConfigureAwait(false);
    }

    public async Task<BrowserScreenshotResult> ScreenshotAsync(
        string targetId,
        string? selector,
        string? elementRef,
        int qualityPercent,
        bool ifChanged,
        string? sinceHash,
        CancellationToken ct = default)
    {
        return await WithTabSessionAsync(
            targetId,
            isMutating: false,
            onError: (code, msg, _) => new BrowserScreenshotResult(false, null, 0, 0, TargetId: targetId, Code: code, Error: msg),
            action: async (sessionId, _) =>
            {
                var capParams = new JsonObject
                {
                    ["format"] = "jpeg",
                    ["quality"] = Math.Clamp(qualityPercent, 30, 85),
                    ["fromSurface"] = true,
                };

                if (!string.IsNullOrEmpty(selector) || !string.IsNullOrEmpty(elementRef))
                {
                    var rectObj = await EvaluateJsonAsync(sessionId, BuildElementClipRectScript(selector, elementRef), ct).ConfigureAwait(false) as JsonObject;
                    if (rectObj is null || rectObj.GetBoolStrict("ok") != true)
                        return new BrowserScreenshotResult(false, null, 0, 0, TargetId: targetId, Code: "element_not_found", Error: "Screenshot target element not found.");

                    var w = Math.Max(1.0, rectObj.GetNumberStrict("width") ?? 0);
                    var h = Math.Max(1.0, rectObj.GetNumberStrict("height") ?? 0);
                    capParams["clip"] = new JsonObject
                    {
                        ["x"] = Math.Max(0.0, rectObj.GetNumberStrict("x") ?? 0),
                        ["y"] = Math.Max(0.0, rectObj.GetNumberStrict("y") ?? 0),
                        ["width"] = w,
                        ["height"] = h,
                        ["scale"] = 1.0,
                    };
                }

                var cap = await SendCdpAsync("Page.captureScreenshot", capParams, sessionId, ct).ConfigureAwait(false);
                var b64 = cap.GetStringStrict("data");
                if (string.IsNullOrEmpty(b64))
                    return new BrowserScreenshotResult(false, null, 0, 0, TargetId: targetId, Code: "cdp_screenshot_empty", Error: "Browser returned empty screenshot.");

                var bytes = Convert.FromBase64String(b64);
                var hash = Convert.ToHexString(SHA256.HashData(bytes))[..16].ToLowerInvariant();
                if (ifChanged && !string.IsNullOrEmpty(sinceHash) && hash.Equals(sinceHash.Trim(), StringComparison.OrdinalIgnoreCase))
                    return new BrowserScreenshotResult(true, null, 0, 0, Hash: hash, Unchanged: true, TargetId: targetId);

                int imgW = 0, imgH = 0;
                try
                {
                    using var ms = new MemoryStream(bytes);
                    using var img = System.Drawing.Image.FromStream(ms, useEmbeddedColorManagement: false, validateImageData: false);
                    imgW = img.Width;
                    imgH = img.Height;
                }
                catch
                {
                    // Non-fatal: still return the valid JPEG bytes.
                }

                return new BrowserScreenshotResult(true, bytes, imgW, imgH, Hash: hash, Unchanged: false, TargetId: targetId);
            },
            ct).ConfigureAwait(false);
    }

    private async Task<T> WithTabSessionAsync<T>(
        string targetId,
        bool isMutating,
        Func<string, string, int, T> onError,
        Func<string, TabTargetInfo, Task<T>> action,
        CancellationToken ct)
    {
        var (ok, connErr) = await EnsureConnectedAsync(ct).ConfigureAwait(false);
        if (!ok) return onError("cdp_not_attached", connErr ?? "cdp_not_attached", 0);

        TabTargetInfo? target;
        try
        {
            target = await FindTargetAsync(targetId, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return onError("cdp_error", ex.Message, 0);
        }

        if (target is null)
            return onError("cdp_target_not_found", $"Browser tab '{targetId}' not found. Call pc.browser_tabs to refresh.", 0);

        var policy = _getPolicy();
        if (BrowserSafety.IsBlockedUrl(target.Url, policy.BlockedBrowserDomains, out var blockReason))
            return onError("blocked_browser_url", $"Blocked sensitive browser tab ({blockReason}).", 0);

        string sessionId;
        try
        {
            // NEVER call Target.activateTarget — attach quietly in the background.
            var attached = await SendCdpAsync("Target.attachToTarget", new JsonObject
            {
                ["targetId"] = targetId,
                ["flatten"] = true,
            }, null, ct).ConfigureAwait(false);
            sessionId = attached.GetStringStrict("sessionId") ?? "";
            if (string.IsNullOrEmpty(sessionId))
                return onError("cdp_attach_failed", "Failed to attach CDP session to tab.", 0);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return onError("cdp_attach_failed", ex.Message, 0);
        }

        var focusEmulated = false;
        try
        {
            // Evaluate visibility BEFORE enabling focus emulation so same-tab conflict detection sees true visibility.
            var isVisible = await EvaluateBoolAsync(sessionId, "document.visibilityState === 'visible'", ct).ConfigureAwait(false);
            if (isMutating)
            {
                var conflict = _humanInput.CheckBrowserTabConflict(target.Browser, target.Title, isVisible);
                if (conflict.HasConflict)
                {
                    return onError("tab_in_use_by_user",
                        "Owner is actively using this browser tab. Yielding instead of fighting for it.",
                        conflict.RetryAfterMs);
                }
            }

            try
            {
                await SendCdpAsync("Emulation.setFocusEmulationEnabled", new JsonObject { ["enabled"] = true }, sessionId, ct).ConfigureAwait(false);
                focusEmulated = true;
            }
            catch
            {
                // Some pages do not need/allow focus emulation; proceed best-effort.
            }

            return await action(sessionId, target).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return onError("cdp_error", ex.Message, 0);
        }
        finally
        {
            using var cleanupCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1200));
            if (focusEmulated)
            {
                try { await SendCdpAsync("Emulation.setFocusEmulationEnabled", new JsonObject { ["enabled"] = false }, sessionId, cleanupCts.Token).ConfigureAwait(false); }
                catch { }
            }
            try { await SendCdpAsync("Target.detachFromTarget", new JsonObject { ["sessionId"] = sessionId }, null, cleanupCts.Token).ConfigureAwait(false); }
            catch { }
        }
    }

    private async Task<TabTargetInfo?> FindTargetAsync(string targetId, CancellationToken ct)
    {
        var res = await SendCdpAsync("Target.getTargets", null, null, ct).ConfigureAwait(false);
        var infos = res.GetArrayStrict("targetInfos");
        if (infos is null) return null;
        foreach (var node in infos)
        {
            if (node is not JsonObject obj) continue;
            if (!string.Equals(obj.GetStringStrict("targetId"), targetId, StringComparison.Ordinal)) continue;
            return new TabTargetInfo(
                TargetId: targetId,
                Title: obj.GetStringStrict("title") ?? "",
                Url: obj.GetStringStrict("url") ?? "",
                Browser: _connectedBrowser);
        }
        return null;
    }

    private async Task<(bool Ok, string? Error)> EnsureConnectedAsync(CancellationToken ct)
    {
        if (_ws is { State: WebSocketState.Open }) return (true, null);

        await _connectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_ws is { State: WebSocketState.Open }) return (true, null);
            await CloseSocketLockedAsync().ConfigureAwait(false);

            var candidates = await DiscoverCandidatesAsync(ct).ConfigureAwait(false);
            string? lastErr = null;
            foreach (var c in candidates)
            {
                if (!BrowserSafety.IsLocalhostCdpUrl(c.WsUrl)) continue;
                var ws = new ClientWebSocket();
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
                using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connCts.CancelAfter(TimeSpan.FromSeconds(4));
                try
                {
                    await ws.ConnectAsync(new Uri(c.WsUrl), connCts.Token).ConfigureAwait(false);
                    _ws = ws;
                    _connectedWsUrl = c.WsUrl;
                    _connectedBrowser = c.Browser;
                    _connectedKind = c.ConnectionKind;
                    _rxCts = new CancellationTokenSource();
                    _rxTask = Task.Run(() => ReceiveLoopAsync(ws, _rxCts.Token));
                    return (true, null);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    ws.Dispose();
                    throw;
                }
                catch (Exception ex)
                {
                    lastErr = ex.Message;
                    ws.Dispose();
                }
            }

            var hint = "No Chrome/Edge CDP endpoint reachable on 127.0.0.1. Enable chrome://inspect/#remote-debugging in Chrome 144+, or click 'Launch MuseDive Browser' in Settings, or fall back to UIA.";
            return (false, string.IsNullOrEmpty(lastErr) ? hint : $"{hint} ({lastErr})");
        }
        finally
        {
            _connectLock.Release();
        }
    }

    private async Task<List<DiscoveredEndpoint>> DiscoverCandidatesAsync(CancellationToken ct)
    {
        var list = new List<DiscoveredEndpoint>();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        TryAddDevToolsActivePort(list, Path.Combine(localAppData, "Google", "Chrome", "User Data", "DevToolsActivePort"), "chrome", "chrome_remote_debugging");
        TryAddDevToolsActivePort(list, Path.Combine(localAppData, "Microsoft", "Edge", "User Data", "DevToolsActivePort"), "msedge", "edge_remote_debugging");
        TryAddDevToolsActivePort(list, Path.Combine(IsolatedProfileDirectory, "DevToolsActivePort"), "chrome", "isolated_profile");

        var port = Math.Clamp(_getPolicy().IsolatedBrowserPort, 1024, 65535);
        var versionUrl = $"http://127.0.0.1:{port}/json/version";
        if (BrowserSafety.IsLocalhostCdpUrl(versionUrl))
        {
            try
            {
                using var resp = await _http.GetAsync(versionUrl, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    var json = JsonNode.Parse(text)?.AsObject();
                    var wsUrl = json?.GetStringStrict("webSocketDebuggerUrl");
                    if (BrowserSafety.IsLocalhostCdpUrl(wsUrl))
                    {
                        var browserStr = json?.GetStringStrict("Browser") ?? "";
                        var browserName = browserStr.Contains("Edg/", StringComparison.OrdinalIgnoreCase) ? "msedge" : "chrome";
                        if (!list.Any(x => x.WsUrl.Equals(wsUrl, StringComparison.OrdinalIgnoreCase)))
                            list.Add(new DiscoveredEndpoint(wsUrl!, browserName, "isolated_profile"));
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch
            {
                // Port not listening; skip.
            }
        }

        return list;
    }

    private static void TryAddDevToolsActivePort(List<DiscoveredEndpoint> list, string filePath, string browser, string kind)
    {
        try
        {
            if (!File.Exists(filePath)) return;
            var lines = File.ReadAllLines(filePath)
                .Select(l => l.Trim())
                .Where(l => l.Length > 0)
                .ToArray();
            if (lines.Length < 2) return;
            if (!int.TryParse(lines[0], out var port) || port < 1 || port > 65535) return;
            var wsPath = lines[1];
            if (!wsPath.StartsWith('/')) wsPath = "/" + wsPath;
            var wsUrl = $"ws://127.0.0.1:{port}{wsPath}";
            if (BrowserSafety.IsLocalhostCdpUrl(wsUrl) && !list.Any(x => x.WsUrl.Equals(wsUrl, StringComparison.OrdinalIgnoreCase)))
                list.Add(new DiscoveredEndpoint(wsUrl, browser, kind));
        }
        catch
        {
            // Ignore unreadable or stale DevToolsActivePort file.
        }
    }

    private async Task<JsonObject> SendCdpAsync(string method, JsonObject? parameters, string? sessionId, CancellationToken ct)
    {
        var ws = _ws;
        if (ws is null || ws.State != WebSocketState.Open)
            throw new InvalidOperationException("CDP WebSocket is not connected.");

        var id = Interlocked.Increment(ref _nextId);
        var tcs = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;

        var msg = new JsonObject
        {
            ["id"] = id,
            ["method"] = method,
        };
        if (parameters is not null) msg["params"] = parameters;
        if (!string.IsNullOrEmpty(sessionId)) msg["sessionId"] = sessionId;

        var bytes = Encoding.UTF8.GetBytes(msg.ToJsonString());

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
        using var reg = timeoutCts.Token.Register(() =>
        {
            if (_pending.TryRemove(id, out var pendingTcs))
            {
                if (ct.IsCancellationRequested) pendingTcs.TrySetCanceled(ct);
                else pendingTcs.TrySetException(new TimeoutException($"CDP command '{method}' timed out."));
            }
        });

        try
        {
            await _sendLock.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            try
            {
                await ws.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, timeoutCts.Token).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }

            return await tcs.Task.ConfigureAwait(false);
        }
        catch
        {
            _pending.TryRemove(id, out _);
            throw;
        }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[16 * 1024];
        var segment = new ArraySegment<byte>(buffer);
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult result;
                do
                {
                    result = await ws.ReceiveAsync(segment, ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close) return;
                    if (result.Count > 0) ms.Write(buffer, 0, result.Count);
                }
                while (!result.EndOfMessage);

                if (result.MessageType != WebSocketMessageType.Text) continue;
                var json = JsonNode.Parse(ms.ToArray()) as JsonObject;
                if (json is null) continue;

                var id = json.GetIntStrict("id");
                if (id is null) continue;
                if (!_pending.TryRemove(id.Value, out var tcs)) continue;

                if (json.GetObjectStrict("error") is { } errObj)
                {
                    var errMsg = errObj.GetStringStrict("message") ?? "CDP command failed";
                    tcs.TrySetException(new InvalidOperationException(errMsg));
                }
                else
                {
                    tcs.TrySetResult(json.GetObjectStrict("result") ?? new JsonObject());
                }
            }
        }
        catch
        {
            // Socket dropped or cancelled; clean up pending calls below.
        }
        finally
        {
            foreach (var kv in _pending)
            {
                if (_pending.TryRemove(kv.Key, out var tcs))
                    tcs.TrySetException(new InvalidOperationException("CDP connection closed."));
            }
        }
    }

    private async Task CloseSocketLockedAsync()
    {
        try { _rxCts?.Cancel(); } catch { }
        if (_ws is not null)
        {
            try
            {
                if (_ws.State == WebSocketState.Open)
                    await _ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "closing", CancellationToken.None).ConfigureAwait(false);
            }
            catch { }
            _ws.Dispose();
            _ws = null;
        }
        _rxCts?.Dispose();
        _rxCts = null;
        _rxTask = null;
        _connectedWsUrl = "";
    }

    private async Task<JsonNode?> EvaluateJsonAsync(string sessionId, string expression, CancellationToken ct)
    {
        var res = await SendCdpAsync("Runtime.evaluate", new JsonObject
        {
            ["expression"] = expression,
            ["returnByValue"] = true,
            ["awaitPromise"] = false,
        }, sessionId, ct).ConfigureAwait(false);

        if (res.GetObjectStrict("exceptionDetails") is { } exObj)
            throw new InvalidOperationException(exObj.GetStringStrict("text") ?? "JS evaluation failed");

        return res.GetObjectStrict("result")?["value"];
    }

    private async Task<bool> EvaluateBoolAsync(string sessionId, string expression, CancellationToken ct)
    {
        var v = await EvaluateJsonAsync(sessionId, expression, ct).ConfigureAwait(false);
        return v is JsonValue jv && jv.TryGetValue<bool>(out var b) && b;
    }

    private async Task DispatchMouseClickAsync(string sessionId, double x, double y, string button, int clicks, CancellationToken ct)
    {
        var buttonsMask = button switch
        {
            "right" => 2,
            "middle" => 4,
            _ => 1,
        };

        await SendCdpAsync("Input.dispatchMouseEvent", new JsonObject
        {
            ["type"] = "mouseMoved",
            ["x"] = x,
            ["y"] = y,
        }, sessionId, ct).ConfigureAwait(false);

        for (var c = 1; c <= clicks; c++)
        {
            await SendCdpAsync("Input.dispatchMouseEvent", new JsonObject
            {
                ["type"] = "mousePressed",
                ["x"] = x,
                ["y"] = y,
                ["button"] = button,
                ["buttons"] = buttonsMask,
                ["clickCount"] = c,
            }, sessionId, ct).ConfigureAwait(false);

            await SendCdpAsync("Input.dispatchMouseEvent", new JsonObject
            {
                ["type"] = "mouseReleased",
                ["x"] = x,
                ["y"] = y,
                ["button"] = button,
                ["buttons"] = 0,
                ["clickCount"] = c,
            }, sessionId, ct).ConfigureAwait(false);
        }
    }

    private async Task<bool> VerifyTypedTextAsync(string sessionId, string beforeText, string typedText, bool wasCleared, CancellationToken ct)
    {
        var val = await EvaluateJsonAsync(sessionId, """
            (() => {
              const el = window.__musediveTypeTarget || document.activeElement;
              if (!el) return '';
              if (typeof el.value === 'string') return el.value;
              return el.innerText ?? el.textContent ?? '';
            })()
            """, ct).ConfigureAwait(false);

        var afterText = val is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : "";
        var normTyped = typedText.Replace("\r\n", "\n").Trim();
        var normAfter = afterText.Replace("\r\n", "\n");
        var normBefore = beforeText.Replace("\r\n", "\n");

        if (string.IsNullOrEmpty(normTyped))
            return !string.Equals(normAfter, normBefore, StringComparison.Ordinal) || afterText.Length > 0;

        var needle = normTyped.Length <= 24 ? normTyped : normTyped[^24..];
        if (normAfter.Contains(needle, StringComparison.Ordinal))
            return true;

        // Also accept when content changed cleanly relative to beforeText (e.g. editor formatted spaces/newlines).
        var firstWord = normTyped.Split([' ', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (!string.IsNullOrEmpty(firstWord) && normAfter.Contains(firstWord, StringComparison.Ordinal) &&
            (wasCleared || !string.Equals(normAfter, normBefore, StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    private async Task<(bool Ok, string? Error)> SendCdpKeyChordAsync(string sessionId, string keySpec, CancellationToken ct)
    {
        var parts = keySpec.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) return (false, "empty key");

        var modifiers = 0;
        for (var i = 0; i < parts.Length - 1; i++)
        {
            switch (parts[i].ToLowerInvariant())
            {
                case "alt" or "menu": modifiers |= 1; break;
                case "ctrl" or "control": modifiers |= 2; break;
                case "meta" or "win" or "cmd" or "super": modifiers |= 4; break;
                case "shift": modifiers |= 8; break;
                default: return (false, $"unknown modifier: {parts[i]}");
            }
        }

        var main = parts[^1];
        if (!TryMapCdpKey(main, out var key, out var code, out var vk, out var text))
            return (false, $"unknown key: {main}");

        var keyDown = new JsonObject
        {
            ["type"] = "rawKeyDown",
            ["modifiers"] = modifiers,
            ["key"] = key,
            ["code"] = code,
            ["windowsVirtualKeyCode"] = vk,
            ["nativeVirtualKeyCode"] = vk,
        };
        if (modifiers == 2)
        {
            var cmd = key.ToLowerInvariant() switch
            {
                "a" => "selectAll",
                "z" => "undo",
                "y" => "redo",
                _ => null,
            };
            if (cmd is not null) keyDown["commands"] = new JsonArray(cmd);
        }
        if (!string.IsNullOrEmpty(text) && (modifiers & (1 | 2 | 4)) == 0)
            keyDown["text"] = text;

        await SendCdpAsync("Input.dispatchKeyEvent", keyDown, sessionId, ct).ConfigureAwait(false);

        if (!string.IsNullOrEmpty(text) && text != "\r" && (modifiers & (1 | 2 | 4)) == 0)
        {
            await SendCdpAsync("Input.dispatchKeyEvent", new JsonObject
            {
                ["type"] = "char",
                ["modifiers"] = modifiers,
                ["text"] = text,
                ["unmodifiedText"] = text,
                ["key"] = key,
                ["code"] = code,
                ["windowsVirtualKeyCode"] = vk,
            }, sessionId, ct).ConfigureAwait(false);
        }

        await SendCdpAsync("Input.dispatchKeyEvent", new JsonObject
        {
            ["type"] = "keyUp",
            ["modifiers"] = modifiers,
            ["key"] = key,
            ["code"] = code,
            ["windowsVirtualKeyCode"] = vk,
            ["nativeVirtualKeyCode"] = vk,
        }, sessionId, ct).ConfigureAwait(false);

        return (true, null);
    }

    private static bool TryMapCdpKey(string raw, out string key, out string code, out int vk, out string text)
    {
        var lower = raw.Trim().ToLowerInvariant();
        text = "";
        switch (lower)
        {
            case "enter" or "return": key = "Enter"; code = "Enter"; vk = 13; text = "\r"; return true;
            case "tab": key = "Tab"; code = "Tab"; vk = 9; return true;
            case "esc" or "escape": key = "Escape"; code = "Escape"; vk = 27; return true;
            case "backspace" or "back": key = "Backspace"; code = "Backspace"; vk = 8; return true;
            case "delete" or "del": key = "Delete"; code = "Delete"; vk = 46; return true;
            case "space": key = " "; code = "Space"; vk = 32; text = " "; return true;
            case "up" or "arrowup": key = "ArrowUp"; code = "ArrowUp"; vk = 38; return true;
            case "down" or "arrowdown": key = "ArrowDown"; code = "ArrowDown"; vk = 40; return true;
            case "left" or "arrowleft": key = "ArrowLeft"; code = "ArrowLeft"; vk = 37; return true;
            case "right" or "arrowright": key = "ArrowRight"; code = "ArrowRight"; vk = 39; return true;
            case "home": key = "Home"; code = "Home"; vk = 36; return true;
            case "end": key = "End"; code = "End"; vk = 35; return true;
            case "pageup" or "pgup": key = "PageUp"; code = "PageUp"; vk = 33; return true;
            case "pagedown" or "pgdn": key = "PageDown"; code = "PageDown"; vk = 34; return true;
            case "insert" or "ins": key = "Insert"; code = "Insert"; vk = 45; return true;
        }

        if (lower.StartsWith('f') && int.TryParse(lower[1..], out var fn) && fn is >= 1 and <= 12)
        {
            key = $"F{fn}";
            code = $"F{fn}";
            vk = 111 + fn;
            return true;
        }

        if (raw.Length == 1)
        {
            var ch = raw[0];
            key = raw;
            text = raw;
            if (char.IsAsciiLetter(ch))
            {
                var upper = char.ToUpperInvariant(ch);
                code = $"Key{upper}";
                vk = upper;
                return true;
            }
            if (char.IsAsciiDigit(ch))
            {
                code = $"Digit{ch}";
                vk = ch;
                return true;
            }
            code = "";
            vk = ch;
            return true;
        }

        key = "";
        code = "";
        vk = 0;
        return false;
    }

    private static string BuildReadDomScript(string? selector, string? query, bool interactiveOnly, int maxNodes)
    {
        var selJson = JsonSerializer.Serialize(selector ?? "");
        var qJson = JsonSerializer.Serialize(query ?? "");
        var interJson = interactiveOnly ? "true" : "false";
        return $$"""
        (() => {
          const sel = {{selJson}};
          const q = ({{qJson}}).toLowerCase();
          const interactiveOnly = {{interJson}};
          const maxNodes = {{maxNodes}};
          window.__musediveRefSeq = window.__musediveRefSeq || 1;
          const root = sel ? document.querySelector(sel) : document.body;
          if (!root) return { title: document.title || '', url: location.href || '', truncated: false, elements: [] };

          const out = [];
          let truncated = false;
          const interTags = new Set(['a','button','input','textarea','select','canvas','summary']);
          const interRoles = new Set(['button','link','textbox','combobox','menuitem','tab','checkbox','radio','switch','slider','option','searchbox']);

          function cssHint(el) {
            if (el.id) return '#' + CSS.escape(el.id);
            const tag = el.tagName.toLowerCase();
            const aria = el.getAttribute('aria-label');
            if (aria && aria.length <= 48) return `${tag}[aria-label=${JSON.stringify(aria)}]`;
            const name = el.getAttribute('name');
            if (name && name.length <= 48) return `${tag}[name=${JSON.stringify(name)}]`;
            const ph = el.getAttribute('placeholder');
            if (ph && ph.length <= 48) return `${tag}[placeholder=${JSON.stringify(ph)}]`;
            return '';
          }

          function visit(node) {
            if (truncated || !node || node.nodeType !== 1) return;
            const el = node;
            const style = getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return;

            const tag = el.tagName.toLowerCase();
            const role = (el.getAttribute('role') || '').toLowerCase() || (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag === 'textarea' || (tag === 'input' && !['button','submit','checkbox','radio'].includes((el.type||'').toLowerCase())) ? 'textbox' : tag);
            const isEditable = tag === 'textarea' || tag === 'select' || (tag === 'input' && !['button','submit','reset','hidden'].includes((el.type||'').toLowerCase())) || el.isContentEditable || role === 'textbox' || role === 'searchbox' || role === 'combobox';
            const isInteractive = interTags.has(tag) || interRoles.has(role) || isEditable || typeof el.onclick === 'function' || el.getAttribute('tabindex') === '0';
            const isPwd = (tag === 'input' && (el.type || '').toLowerCase() === 'password') || (el.getAttribute('autocomplete') || '').toLowerCase().includes('password');

            const rect = el.getBoundingClientRect();
            const hasBox = rect.width >= 2 && rect.height >= 2;

            let name = (el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('placeholder') || el.getAttribute('alt') || '').trim();
            if (!name && (isInteractive || el.children.length === 0)) {
              name = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
            }
            if (name.length > 160) name = name.slice(0, 160);

            let val = null;
            if (!isPwd) {
              if (typeof el.value === 'string' && el.value.length > 0) val = el.value.slice(0, 200);
              else if (el.isContentEditable) {
                const t = (el.innerText || el.textContent || '').trim();
                if (t) val = t.slice(0, 200);
              }
            }

            const include = hasBox && (!interactiveOnly || isInteractive) && (isInteractive || isPwd || name.length > 0 || val);
            if (include) {
              const hay = isPwd ? '[password]' : `${name} ${val || ''} ${role} ${tag}`.toLowerCase();
              if (!q || hay.includes(q)) {
                if (out.length >= maxNodes) { truncated = true; return; }
                let r = el.getAttribute('data-musedive-ref');
                if (!r) { r = 'b:' + (window.__musediveRefSeq++); el.setAttribute('data-musedive-ref', r); }
                out.push({
                  ref: r,
                  role,
                  tag,
                  name: isPwd ? '[password]' : name,
                  value: isPwd ? null : val,
                  isPassword: isPwd,
                  enabled: !el.disabled && el.getAttribute('aria-disabled') !== 'true',
                  editable: isEditable,
                  left: Math.round(rect.left),
                  top: Math.round(rect.top),
                  right: Math.round(rect.right),
                  bottom: Math.round(rect.bottom),
                  selector: cssHint(el)
                });
              }
            }

            if (el.shadowRoot) {
              for (const c of el.shadowRoot.children) { visit(c); if (truncated) return; }
            }
            for (const c of el.children) { visit(c); if (truncated) return; }
          }

          visit(root);
          return { title: document.title || '', url: location.href || '', truncated, elements: out };
        })()
        """;
    }

    private static string BuildResolveElementScript(string? selector, string? elementRef, string? text, bool allowActiveFallback)
    {
        var selJson = JsonSerializer.Serialize(selector ?? "");
        var refJson = JsonSerializer.Serialize(elementRef ?? "");
        var txtJson = JsonSerializer.Serialize(text ?? "");
        var activeJson = allowActiveFallback ? "true" : "false";
        return $$"""
        (() => {
          function findBySelectorDeep(sel, root) {
            if (!sel || !root) return null;
            const direct = root.querySelector(sel);
            if (direct) return direct;
            for (const el of root.querySelectorAll('*')) {
              if (el.shadowRoot) {
                const hit = findBySelectorDeep(sel, el.shadowRoot);
                if (hit) return hit;
              }
            }
            return null;
          }

          function findByText(needle) {
            const q = needle.toLowerCase();
            let best = null;
            const all = document.querySelectorAll('button,a,[role="button"],[role="link"],[role="menuitem"],[role="tab"],input[type="submit"],input[type="button"],label,span,div');
            for (const el of all) {
              const r = el.getBoundingClientRect();
              if (r.width < 2 || r.height < 2) continue;
              const t = (el.getAttribute('aria-label') || el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
              if (!t || !t.includes(q)) continue;
              if (t === q) return el;
              if (!best || t.length < (best.innerText || '').length) best = el;
            }
            return best;
          }

          const ref = {{refJson}};
          const sel = {{selJson}};
          const txt = {{txtJson}};
          let el = null;
          if (ref) el = findBySelectorDeep(`[data-musedive-ref="${CSS.escape(ref)}"]`, document);
          if (!el && sel) el = findBySelectorDeep(sel, document);
          if (!el && txt) el = findByText(txt);
          if (!el && {{activeJson}}) el = document.activeElement;
          if (!el) return { ok: false, error: 'element_not_found' };

          try { el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch {}
          const r = el.getBoundingClientRect();
          return { ok: true, x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName.toLowerCase() };
        })()
        """;
    }

    private static string BuildPrepareTypeTargetScript(string? selector, string? elementRef, double? x, double? y, bool allowActiveFallback)
    {
        var selJson = JsonSerializer.Serialize(selector ?? "");
        var refJson = JsonSerializer.Serialize(elementRef ?? "");
        var hasXY = x is not null && y is not null ? "true" : "false";
        var xVal = x?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "0";
        var yVal = y?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "0";
        var activeJson = allowActiveFallback ? "true" : "false";
        return $$"""
        (() => {
          function findBySelectorDeep(sel, root) {
            if (!sel || !root) return null;
            const direct = root.querySelector(sel);
            if (direct) return direct;
            for (const el of root.querySelectorAll('*')) {
              if (el.shadowRoot) {
                const hit = findBySelectorDeep(sel, el.shadowRoot);
                if (hit) return hit;
              }
            }
            return null;
          }

          const ref = {{refJson}};
          const sel = {{selJson}};
          let el = null;
          if (ref) el = findBySelectorDeep(`[data-musedive-ref="${CSS.escape(ref)}"]`, document);
          if (!el && sel) el = findBySelectorDeep(sel, document);
          if (!el && {{hasXY}}) el = document.elementFromPoint({{xVal}}, {{yVal}});
          if (!el && {{activeJson}}) el = document.activeElement;
          if (!el || el === document.body || el === document.documentElement) {
            return { ok: false, code: 'element_not_found', error: 'No target editable element found. Pass selector, element_ref, or x/y.' };
          }

          const tag = el.tagName.toLowerCase();
          const isPwd = (tag === 'input' && (el.type || '').toLowerCase() === 'password') ||
                        (el.getAttribute('autocomplete') || '').toLowerCase().includes('password');
          if (isPwd) {
            return { ok: true, isPassword: true };
          }

          window.__musediveTypeTarget = el;
          try { el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch {}
          const r = el.getBoundingClientRect();
          const isFormInput = tag === 'input' || tag === 'textarea';
          const beforeText = isFormInput ? (el.value || '') : (el.innerText ?? el.textContent ?? '');
          return {
            ok: true,
            isPassword: false,
            isFormInput,
            x: {{hasXY}} ? {{xVal}} : (r.left + r.width / 2),
            y: {{hasXY}} ? {{yVal}} : (r.top + r.height / 2),
            beforeText
          };
        })()
        """;
    }

    private static string BuildFallbackInsertScript(string text, bool clear)
    {
        var textJson = JsonSerializer.Serialize(text);
        var clearJson = clear ? "true" : "false";
        return $$"""
        (() => {
          const el = window.__musediveTypeTarget || document.activeElement;
          if (!el) return false;
          const txt = {{textJson}};
          const clearFirst = {{clearJson}};
          el.focus();
          const tag = el.tagName.toLowerCase();
          if (tag === 'input' || tag === 'textarea') {
            const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            const nextVal = clearFirst ? txt : ((el.value || '') + txt);
            if (setter) setter.call(el, nextVal);
            else el.value = nextVal;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return true;
          }
          if (el.isContentEditable) {
            if (clearFirst) {
              try { document.execCommand('selectAll', false); document.execCommand('delete', false); } catch {}
            }
            try { return document.execCommand('insertText', false, txt); } catch { return false; }
          }
          return false;
        })()
        """;
    }

    private static string BuildElementClipRectScript(string? selector, string? elementRef)
    {
        var selJson = JsonSerializer.Serialize(selector ?? "");
        var refJson = JsonSerializer.Serialize(elementRef ?? "");
        return $$"""
        (() => {
          const ref = {{refJson}};
          const sel = {{selJson}};
          let el = ref ? document.querySelector(`[data-musedive-ref="${CSS.escape(ref)}"]`) : null;
          if (!el && sel) el = document.querySelector(sel);
          if (!el) return { ok: false };
          try { el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch {}
          const r = el.getBoundingClientRect();
          return { ok: r.width > 0 && r.height > 0, x: r.left, y: r.top, width: r.width, height: r.height };
        })()
        """;
    }

    private static bool IsBrowserProcess(string? proc)
    {
        var norm = UserPolicyConfig.NormalizeProcessName(proc ?? "");
        return norm is "chrome" or "msedge" or "brave";
    }

    private static string? FindChromiumExecutable(out string browserName)
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        var candidates = new (string Path, string Name)[]
        {
            (Path.Combine(pf, "Google", "Chrome", "Application", "chrome.exe"), "Chrome"),
            (Path.Combine(pfx86, "Google", "Chrome", "Application", "chrome.exe"), "Chrome"),
            (Path.Combine(local, "Google", "Chrome", "Application", "chrome.exe"), "Chrome"),
            (Path.Combine(pfx86, "Microsoft", "Edge", "Application", "msedge.exe"), "Edge"),
            (Path.Combine(pf, "Microsoft", "Edge", "Application", "msedge.exe"), "Edge"),
        };

        foreach (var (p, name) in candidates)
        {
            if (File.Exists(p))
            {
                browserName = name;
                return p;
            }
        }

        browserName = "Chrome";
        return null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _rxCts?.Cancel(); } catch { }
        try { _ws?.Dispose(); } catch { }
        _rxCts?.Dispose();
        _http.Dispose();
        _connectLock.Dispose();
        _sendLock.Dispose();
    }
}
