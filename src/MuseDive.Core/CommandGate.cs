// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public sealed record GateVerdict(bool Allowed, bool RequiresConfirmation, string? DenyCode = null, string? DenyMessage = null, int RetryAfterMs = 0);

/// <summary>
/// Central local safety gate checked before every remote command executes.
/// Enforces paused state, human-activity auto-pause, blocked apps, self-protection, UAC/secure-desktop limits,
/// 4-tier permissions, and mandatory per-use confirmation for critical power actions.
/// </summary>
public sealed class CommandGate(Func<UserPolicyConfig> getPolicy, Func<bool> isPausedByUser)
{
    private static readonly HashSet<string> AlwaysAllowedDiagnostics = new(StringComparer.Ordinal)
    {
        "device.health", "device.guide", "pc.status", "pc.monitors",
    };

    public GateVerdict Evaluate(string command, IPcBackend backend, long? targetHwnd = null, string? targetProcessOverride = null)
    {
        if (AlwaysAllowedDiagnostics.Contains(command))
            return new GateVerdict(true, false);

        if (isPausedByUser())
            return new GateVerdict(false, false, "paused_by_user", "MuseDive is paused by the owner.");

        var policy = getPolicy();
        var tier = UserPolicyConfig.TierOf(command);

        if (backend.IsSecureDesktopActive)
            return new GateVerdict(false, false, "secure_desktop_active", "Windows lock screen or UAC prompt is active; owner must handle it.");

        if (policy.AutoPauseOnHumanInput && tier != PermissionTier.Observe &&
            backend.IsHumanActivityPaused(out var remainingMs))
        {
            return new GateVerdict(false, false, "user_active_paused",
                $"Owner is actively typing or moving the mouse. Wait {remainingMs} ms before retrying.", remainingMs);
        }

        if (targetHwnd is not null && backend.IsSelfWindow(targetHwnd.Value))
            return new GateVerdict(false, false, "self_window_protected", "MuseDive's own windows cannot be controlled remotely.");

        var fg = backend.GetForegroundWindow();
        if (fg is not null && backend.IsSelfWindow(fg.Hwnd) && NeedsForegroundTarget(command))
            return new GateVerdict(false, false, "self_window_protected", "MuseDive's own window is in focus and cannot be controlled remotely.");

        var proc = targetProcessOverride ?? fg?.ProcessName;
        if (policy.IsBlockedProcess(proc) && IsProcessSensitiveCommand(command))
            return new GateVerdict(false, false, "blocked_app", $"Access blocked because protected app '{proc}' is active.");

        if (fg is { Elevated: true } && NeedsForegroundTarget(command))
            return new GateVerdict(false, false, "elevated_window_requires_user",
                $"'{fg.ProcessName}' is running as Administrator. MuseDive does not bypass UAC/UIPI; owner must handle it.");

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

    private static bool NeedsForegroundTarget(string command) =>
        command is "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or "pc.type" or "pc.key";

    private static bool IsProcessSensitiveCommand(string command) =>
        command is "pc.screen" or "pc.screenshot" or "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or
            "pc.type" or "pc.key" or "pc.window" or "pc.clipboard_get";
}
