// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;

namespace MuseDive.Core;

public sealed record ResolvedTerminalCommand(
    TerminalCommandTemplate Template,
    string ExecutablePath,
    IReadOnlyList<string> Arguments,
    string? WorkingDirectory,
    int TimeoutMs);

/// <summary>
/// Validates terminal commands strictly against user-approved allowlist templates.
/// Never invokes a shell (cmd.exe / powershell) unless explicitly pinned in an approved template,
/// and validates every dynamic argument with regex + metacharacter rejection.
/// </summary>
public static class TerminalAllowlist
{
    private static readonly char[] ForbiddenChars = ['\r', '\n', '\0'];

    public static (ResolvedTerminalCommand? Resolved, string? Error) Resolve(
        UserPolicyConfig policy,
        string templateId,
        IReadOnlyDictionary<string, string>? suppliedArgs)
    {
        if (string.IsNullOrWhiteSpace(templateId))
            return (null, "missing_template_id");

        var tpl = policy.TerminalAllowlist.FirstOrDefault(t => t.Id.Equals(templateId, StringComparison.Ordinal));
        if (tpl is null)
            return (null, $"template_not_allowlisted:{templateId}");

        if (string.IsNullOrWhiteSpace(tpl.ExecutablePath))
            return (null, "invalid_template_executable");

        var args = new List<string>(tpl.FixedArgs);
        var provided = suppliedArgs ?? new Dictionary<string, string>(StringComparer.Ordinal);

        // Reject unknown argument keys.
        var allowedNames = tpl.ArgRules.Select(r => r.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var key in provided.Keys)
        {
            if (!allowedNames.Contains(key))
                return (null, $"unexpected_arg:{key}");
        }

        // Validate and substitute placeholders ({argName}) or append validated args.
        var substituted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rule in tpl.ArgRules)
        {
            if (!provided.TryGetValue(rule.Name, out var value) || string.IsNullOrEmpty(value))
            {
                if (rule.Required) return (null, $"missing_required_arg:{rule.Name}");
                continue;
            }
            if (value.Length > rule.MaxLength)
                return (null, $"arg_too_long:{rule.Name}");
            if (value.IndexOfAny(ForbiddenChars) >= 0)
                return (null, $"invalid_arg_chars:{rule.Name}");

            var rx = new Regex($"^(?:{rule.Pattern})$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
            if (!rx.IsMatch(value))
                return (null, $"arg_pattern_mismatch:{rule.Name}");

            var token = "{" + rule.Name + "}";
            var replacedAny = false;
            for (var i = 0; i < args.Count; i++)
            {
                if (args[i].Contains(token, StringComparison.Ordinal))
                {
                    args[i] = args[i].Replace(token, value, StringComparison.Ordinal);
                    replacedAny = true;
                }
            }
            if (replacedAny)
            {
                substituted.Add(rule.Name);
            }
            else
            {
                args.Add(value);
                substituted.Add(rule.Name);
            }
        }

        // Remove any unreplaced optional placeholders safely or reject if malformed.
        for (var i = args.Count - 1; i >= 0; i--)
        {
            if (Regex.IsMatch(args[i], @"^\{[a-zA-Z0-9_]+\}$"))
                args.RemoveAt(i);
        }

        var timeout = Math.Clamp(tpl.TimeoutMs, 1_000, 120_000);
        return (new ResolvedTerminalCommand(tpl, tpl.ExecutablePath, args, tpl.WorkingDirectory, timeout), null);
    }
}
