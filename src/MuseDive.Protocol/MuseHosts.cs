// Portions translated from the Muse Gadget SDK (linux/src/musegadget/server_hosts.py and ble_setup.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

public static class MuseBleConstants
{
    public const string ServiceUuid = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c";
    public const string RxUuid = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01";
    public const string TxUuid = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c";
    public const string DefaultApiBase = "https://api.muse.ai";
    public const string DefaultNoiseHost = "hatch.metaaivm.com";

    public static readonly IReadOnlySet<string> AllowedApiUrls = new HashSet<string>(StringComparer.Ordinal)
    {
        "https://api.muse.ai",
        "https://hatch-api.meta.ai",
    };

    public static readonly IReadOnlySet<string> AllowedNoiseHosts = new HashSet<string>(StringComparer.Ordinal)
    {
        "hatch.metaaivm.com",
    };
}

public static class MuseServerHosts
{
    public static bool ApiAllowed(string? url) => string.IsNullOrEmpty(url) || MuseBleConstants.AllowedApiUrls.Contains(url);

    public static bool NoiseAllowed(string? host) => string.IsNullOrEmpty(host) || MuseBleConstants.AllowedNoiseHosts.Contains(host);

    public static string ApiRoot(string? apiUrlV2)
    {
        var chosen = ApiAllowed(apiUrlV2) ? (apiUrlV2 ?? string.Empty) : string.Empty;
        var effective = string.IsNullOrEmpty(chosen) ? MuseBleConstants.DefaultApiBase : chosen;
        return effective.TrimEnd('/');
    }

    public static string NoiseHost(string? saved) =>
        string.IsNullOrEmpty(saved) || !NoiseAllowed(saved) ? MuseBleConstants.DefaultNoiseHost : saved;
}
