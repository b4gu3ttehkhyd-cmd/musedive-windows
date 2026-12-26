// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public sealed record GateVerdict(
    bool Allowed,
    bool RequiresConfirmation,
    string? DenyCode = null,
    string? DenyMessage = null,
    int RetryAfterMs = 0,
    string? ConflictScope = null);

/// <summary>
/// Central local safety gate checked before every remote command executes.
/// Enforces paused state, local InputModePolicy override, per-window/same-app conflict yielding for
/// background tasks, global human-activity auto-pause for foreground SendInput, blocked apps,
/// self-protection, UAC/secure-desktop limits, 4-tier permissions, and mandatory power confirmation.
/// </summary>
public sealed class CommandGate(Func<UserPolicyConfig> getPolicy, Func<bool> isPausedByUser)
{
    private static readonly HashSet<string> AlwaysAllowedDiagnostics = new(StringComparer.Ordinal)
    {
        "device.health", "device.guide", "pc.status", "pc.monitors",
    };

    public GateVerdict Evaluate(
        string command,
        IPcBackend backend,
        long? targetHwnd = null,
        string? targetProcessOverride = null,
        bool isBackgroundAction = false,
        string? requestedMode = null)
    {
        if (AlwaysAllowedDiagnostics.Contains(command))
            return new GateVerdict(true, false);

        if (isPausedByUser())
            return new GateVerdict(false, false, "paused_by_user", "MuseDive is paused by the owner.");

        var policy = getPolicy();
        var tier = UserPolicyConfig.TierOf(command);

        if (backend.IsSecureDesktopActive)
            return new GateVerdict(false, false, "secure_desktop_active", "Windows lock screen or UAC prompt is active; owner must handle it.");

        // Local owner policy ALWAYS overrides remote mode requests.
        if (policy.DefaultInputMode == InputModePolicy.BackgroundOnly &&
            string.Equals(requestedMode, "foreground", StringComparison.OrdinalIgnoreCase))
        {
            return new GateVerdict(false, false, "background_only_enforced",
                "Owner set MuseDive PC to Background only; foreground input is disabled.");
        }

        // Shared clipboard is a global resource; protect it in strict background mode.
        if (command == "pc.clipboard_set" &&
            (policy.DefaultInputMode == InputModePolicy.BackgroundOnly ||
             string.Equals(requestedMode, "background", StringComparison.OrdinalIgnoreCase)))
        {
            return new GateVerdict(false, false, "shared_clipboard_protected_in_background",
                "Shared Windows clipboard cannot be modified in background-only mode so it never overwrites the owner's clipboard.");
        }

        if (targetHwnd is not null && backend.IsSelfWindow(targetHwnd.Value))
            return new GateVerdict(false, false, "self_window_protected", "MuseDive's own windows cannot be controlled remotely.");

        if (UserPolicyConfig.IsBrowserCdpCommand(command))
        {
            var cdpDecision = policy.DecisionFor(command);
            return cdpDecision switch
            {
                CapabilityDecision.Allow => new GateVerdict(true, false),
                CapabilityDecision.Ask => new GateVerdict(true, true),
                _ => new GateVerdict(false, false, "capability_disabled",
                    "Browser CDP is disabled. Enable 'Browser CDP' in MuseDive PC Settings -> Permissions & Safety."),
            };
        }

        if (isBackgroundAction)
        {
            var targetWin = targetHwnd is not null ? backend.GetWindowByHandle(targetHwnd.Value) : null;
            var targetProc = targetProcessOverride ?? targetWin?.ProcessName;

            if (policy.IsBlockedProcess(targetProc) && IsProcessSensitiveCommand(command))
                return new GateVerdict(false, false, "blocked_app", $"Access blocked because protected app '{targetProc}' is targeted.");

            if (targetWin is { Elevated: true } && IsControlCommand(command))
            {
                return new GateVerdict(false, false, "elevated_window_requires_user",
                    $"'{targetWin.ProcessName}' is running as Administrator. MuseDive does not bypass UAC/UIPI; owner must handle it.");
            }

            // Never pause background work because the owner is using a different window.
            // Yield ONLY when the owner is actively using THIS target window or (by default) this app.
            if (targetHwnd is not null && (tier != PermissionTier.Observe || command == "pc.wait_for"))
            {
                var conflict = backend.CheckWindowConflict(targetHwnd.Value, targetProc, policy.YieldOnSameApp);
                if (conflict.HasConflict)
                {
                    var label = string.IsNullOrEmpty(conflict.ProcessName) ? "this window" : $"'{conflict.ProcessName}'";
                    return new GateVerdict(false, false, "window_in_use_by_user",
                        $"Owner is actively using {label}. Yielding instead of fighting for it.",
                        RetryAfterMs: conflict.RetryAfterMs,
                        ConflictScope: conflict.Scope);
                }
            }
        }
        else
        {
            if (policy.AutoPauseOnHumanInput && tier != PermissionTier.Observe &&
                backend.IsHumanActivityPaused(out var remainingMs))
            {
                return new GateVerdict(false, false, "user_active_paused",
                    $"Owner is actively typing or moving the mouse. Wait {remainingMs} ms before retrying.", remainingMs);
            }

            var fg = backend.GetForegroundWindow();
            if (fg is not null && backend.IsSelfWindow(fg.Hwnd) && NeedsForegroundTarget(command))
                return new GateVerdict(false, false, "self_window_protected", "MuseDive's own window is in focus and cannot be controlled remotely.");

            var proc = targetProcessOverride ?? fg?.ProcessName;
            if (policy.IsBlockedProcess(proc) && IsProcessSensitiveCommand(command))
                return new GateVerdict(false, false, "blocked_app", $"Access blocked because protected app '{proc}' is active.");

            if (fg is { Elevated: true } && NeedsForegroundTarget(command))
            {
                return new GateVerdict(false, false, "elevated_window_requires_user",
                    $"'{fg.ProcessName}' is running as Administrator. MuseDive does not bypass UAC/UIPI; owner must handle it.");
            }
        }

        var decision = policy.DecisionFor(command);
        return decision switch
        {
            CapabilityDecision.Allow => new GateVerdict(true, false),
            CapabilityDecision.Ask => new GateVerdict(true, true),
            CapabilityDecision.Off => new GateVerdict(false, false, "capability_disabled",
                $"Command '{command}' is disabled in MuseDive PC permissions."),
            _ => new GateVerdict(false, false, "capability_disabled", "Command is disabled."),
        };
    }

    /// <summary>
    /// Checked in auto mode before ever falling back from background to foreground SendInput.
    /// Guarantees auto mode NEVER steals focus or the cursor while the owner is actively using the PC.
    /// </summary>
    public GateVerdict EvaluateForegroundFallback(string command, IPcBackend backend)
    {
        var policy = getPolicy();
        if (policy.DefaultInputMode == InputModePolicy.BackgroundOnly)
        {
            return new GateVerdict(false, false, "background_only_enforced",
                "Owner set MuseDive PC to Background only; foreground fallback is disabled.");
        }
        return Evaluate(command, backend, targetHwnd: null, targetProcessOverride: null, isBackgroundAction: false, requestedMode: "foreground");
    }

    private static bool NeedsForegroundTarget(string command) =>
        command is "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or "pc.type" or "pc.key";

    private static bool IsControlCommand(string command) =>
        command is "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or "pc.type" or "pc.key" or "pc.window";

    private static bool IsProcessSensitiveCommand(string command) =>
        command is "pc.screen" or "pc.screenshot" or "pc.wait_for" or "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or
            "pc.type" or "pc.key" or "pc.window" or "pc.clipboard_get";
}
