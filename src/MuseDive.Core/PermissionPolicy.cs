// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Serialization;

namespace MuseDive.Core;

public enum PermissionTier
{
    Observe = 0,
    StandardControl = 1,
    Sensitive = 2,
    CriticalPower = 3,
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CapabilityDecision
{
    Allow,
    Ask,
    Off,
}

public sealed record TerminalArgRule(
    string Name,
    string Pattern,
    bool Required = true,
    int MaxLength = 256);

public sealed record TerminalCommandTemplate(
    string Id,
    string Description,
    string ExecutablePath,
    IReadOnlyList<string> FixedArgs,
    IReadOnlyList<TerminalArgRule> ArgRules,
    string? WorkingDirectory = null,
    int TimeoutMs = 15_000,
    bool ConfirmEachTime = true);

/// <summary>
/// Local owner-controlled security and behavior policy. Never remotely mutable by Muse/Tofu.
/// </summary>
public sealed class UserPolicyConfig
{
    public bool StartWithWindows { get; set; }
    public bool AutoPauseOnHumanInput { get; set; } = true;
    public int HumanInputPauseCooldownMs { get; set; } = 4_000;
    public int HumanMouseDeadzonePx { get; set; } = 12;
    public bool ShowCursorIndicator { get; set; } = true;
    public bool ShowActionNotifications { get; set; } = true;
    public string EmergencyStopHotkey { get; set; } = "Ctrl+Alt+Shift+Esc";

    // Tier 2 sensitive capabilities (each configurable: Allow / Ask / Off).
    public CapabilityDecision ClipboardReadPolicy { get; set; } = CapabilityDecision.Allow;
    public CapabilityDecision FileOpenPolicy { get; set; } = CapabilityDecision.Allow;
    public CapabilityDecision DownloadsPolicy { get; set; } = CapabilityDecision.Allow;
    /// <summary>Off by default until Jeffrey explicitly enables and approves templates.</summary>
    public CapabilityDecision TerminalExecPolicy { get; set; } = CapabilityDecision.Off;

    // Tier 3 power actions are ALWAYS Ask — no config field can ever set them to Allow silently.

    public List<string> BlockedProcesses { get; set; } =
    [
        "1password",
        "bitwarden",
        "keepass",
        "keepassxc",
        "lastpass",
        "dashlane",
        "enpass",
        "protonpass",
        "credentialuibroker",
        "consent",
        "lockapp",
        "musedive",
        "musedive.app",
    ];

    public List<string> AllowedFileRoots { get; set; } = [];

    public List<TerminalCommandTemplate> TerminalAllowlist { get; set; } = [];

    public static PermissionTier TierOf(string command) => command switch
    {
        "device.health" or "device.guide" or "pc.status" or "pc.monitors" or "pc.windows" or
            "pc.apps" or "pc.processes" or "pc.screen" or "pc.screenshot" => PermissionTier.Observe,
        "pc.click" or "pc.drag" or "pc.scroll" or "pc.zoom" or "pc.type" or "pc.key" or
            "pc.window" or "pc.open" or "pc.volume" or "pc.brightness" or "pc.clipboard_set" => PermissionTier.StandardControl,
        "pc.clipboard_get" or "pc.file_open" or "pc.downloads" or "pc.exec" => PermissionTier.Sensitive,
        "pc.power" => PermissionTier.CriticalPower,
        _ => PermissionTier.CriticalPower,
    };

    public CapabilityDecision DecisionFor(string command) => command switch
    {
        "pc.power" => CapabilityDecision.Ask, // Hard-coded: lock/sleep/shutdown ALWAYS require explicit confirmation.
        "pc.clipboard_get" => ClipboardReadPolicy,
        "pc.file_open" => FileOpenPolicy,
        "pc.downloads" => DownloadsPolicy,
        "pc.exec" => TerminalExecPolicy,
        _ => TierOf(command) is PermissionTier.Observe or PermissionTier.StandardControl
            ? CapabilityDecision.Allow
            : CapabilityDecision.Off,
    };

    public bool IsBlockedProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var norm = NormalizeProcessName(processName);
        if (norm is "musedive" or "musedive.app" or "consent" or "credentialuibroker" or "lockapp")
            return true;
        return BlockedProcesses.Any(b => NormalizeProcessName(b) == norm);
    }

    public static string NormalizeProcessName(string name)
    {
        var trimmed = name.Trim().ToLowerInvariant();
        return trimmed.EndsWith(".exe", StringComparison.Ordinal) ? trimmed[..^4] : trimmed;
    }
}
