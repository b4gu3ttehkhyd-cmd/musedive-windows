// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

/// <summary>
/// Enforces localhost-only CDP connections and blocks sensitive browser URLs,
/// password managers, extensions, and owner-configured blocked domains.
/// </summary>
public static class BrowserSafety
{
    private static readonly string[] BlockedUrlPrefixes =
    [
        "chrome://settings/passwords",
        "chrome://password-manager",
        "chrome://extensions",
        "chrome://flags",
        "chrome://policy",
        "chrome://signin-internals",
        "edge://settings/passwords",
        "edge://wallet",
        "edge://extensions",
        "edge://flags",
        "chrome-extension://",
        "extension://",
        "devtools://",
        "file://",
    ];

    public static bool IsLocalhostCdpUrl(string? wsOrHttpUrl)
    {
        if (string.IsNullOrWhiteSpace(wsOrHttpUrl)) return false;
        if (!Uri.TryCreate(wsOrHttpUrl.Trim(), UriKind.Absolute, out var uri)) return false;
        var schemeOk = uri.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ||
                       uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase);
        if (!schemeOk) return false;
        var host = uri.Host.ToLowerInvariant();
        return host is "127.0.0.1" or "localhost" or "::1" or "[::1]";
    }

    public static bool IsBlockedUrl(string? rawUrl, IReadOnlyList<string>? blockedDomains, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(rawUrl)) return false;
        var trimmed = rawUrl.Trim();
        var lower = trimmed.ToLowerInvariant();

        foreach (var prefix in BlockedUrlPrefixes)
        {
            if (lower.StartsWith(prefix, StringComparison.Ordinal))
            {
                reason = $"sensitive_browser_url_blocked:{prefix.TrimEnd('/')}";
                return true;
            }
        }

        if (blockedDomains is { Count: > 0 } && Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            var host = uri.Host.ToLowerInvariant();
            foreach (var rawDomain in blockedDomains)
            {
                var dom = NormalizeDomain(rawDomain);
                if (string.IsNullOrEmpty(dom)) continue;
                if (host == dom || host.EndsWith("." + dom, StringComparison.Ordinal))
                {
                    reason = $"blocked_browser_domain:{dom}";
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsSafeNavigationUrl(string? rawUrl, IReadOnlyList<string>? blockedDomains, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            reason = "empty_url";
            return false;
        }
        if (IsBlockedUrl(rawUrl, blockedDomains, out reason))
            return false;
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
        {
            reason = "invalid_url";
            return false;
        }
        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            reason = $"unsupported_url_scheme:{uri.Scheme.ToLowerInvariant()}";
            return false;
        }
        return true;
    }

    public static string NormalizeDomain(string raw)
    {
        var s = raw.Trim().ToLowerInvariant();
        if (s.StartsWith("https://", StringComparison.Ordinal)) s = s["https://".Length..];
        else if (s.StartsWith("http://", StringComparison.Ordinal)) s = s["http://".Length..];
        var slash = s.IndexOf('/');
        if (slash >= 0) s = s[..slash];
        return s.Trim('.');
    }
}
