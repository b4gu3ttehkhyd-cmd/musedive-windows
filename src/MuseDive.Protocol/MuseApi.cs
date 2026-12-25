// Portions translated from the Muse Gadget SDK (linux/src/musegadget/muse_api.py and link_client.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

public sealed record HttpRequest(
    string Method,
    string Url,
    IReadOnlyList<(string Key, string Value)> Headers,
    byte[]? Body = null);

public sealed record HttpReply(int Status, byte[] Body);

public interface IMuseHttp
{
    Task<HttpReply?> SendAsync(HttpRequest request, CancellationToken ct = default);
}

public interface ILinkSocket : IAsyncDisposable
{
    Task SendAsync(byte[] frame, CancellationToken ct = default);
    Task<byte[]> ReceiveAsync(CancellationToken ct = default);
    void Close();
}

public interface ILinkSocketFactory
{
    Task<ILinkSocket> OpenAsync(string url, IReadOnlyList<(string Key, string Value)> headers, CancellationToken ct = default);
}

public sealed record MuseEndpoints(string ApiRoot, string NoiseRoot)
{
    public string NoiseUrl(string sessionId) => MuseApi.NoiseUrlAt(NoiseRoot, sessionId);

    public static MuseEndpoints Of(MusePairingRecord record) =>
        new(MuseServerHosts.ApiRoot(record.ApiUrlV2), "wss://" + MuseServerHosts.NoiseHost(record.NoiseHost));
}

public static class MuseApi
{
    public static string UserAgent(string appVersion) => $"musedive-windows/{appVersion}";

    public static HttpRequest FetchVmsRequest(MusePairingRecord record, string userAgent, string? apiRoot = null) => new(
        Method: "GET",
        Url: $"{apiRoot ?? MuseServerHosts.ApiRoot(record.ApiUrlV2)}/fetch_vms",
        Headers:
        [
            ("Authorization", $"Bearer {record.AccessToken}"),
            ("X-API-Version", "1.0.0"),
            ("User-Agent", userAgent),
        ]);

    public static List<MuseVm>? ParseVms(byte[] body)
    {
        var arr = MuseJson.ParseObject(body)?.GetArrayStrict("vm_list");
        if (arr is null) return null;
        var outList = new List<MuseVm>();
        foreach (var entry in arr)
        {
            if (entry is not JsonObject vm) continue;
            var url = vm.GetStringStrict("vm_ws_url") ?? vm.GetStringStrict("vm_url") ?? "";
            var token = vm.GetStringStrict("vm_auth_token") ?? "";
            if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(token)) continue;
            outList.Add(new MuseVm(
                VmId: vm.GetStringStrict("vm_id") ?? "",
                VmName: vm.GetStringStrict("vm_name") ?? "",
                VmUrl: url,
                VmAuthToken: token,
                IsDefault: vm.GetBoolStrict("default") ?? false));
        }
        return outList;
    }

    public static HttpRequest RefreshRequest(MusePairingRecord record, string userAgent, string? apiRoot = null)
    {
        var parts = record.RefreshToken.Split(':');
        var raw = parts.LastOrDefault(p => p.Length > 0) ?? record.RefreshToken;
        var body = new JsonObject { ["device_id"] = record.NodeId };
        if (!string.IsNullOrEmpty(record.SdkToken)) body["sdk_token"] = record.SdkToken;
        return new HttpRequest(
            Method: "POST",
            Url: $"{apiRoot ?? MuseServerHosts.ApiRoot(record.ApiUrlV2)}/device_token/refresh",
            Headers:
            [
                ("Authorization", $"Bearer hatch_refresh:{raw}"),
                ("Content-Type", "application/json"),
                ("User-Agent", userAgent),
            ],
            Body: MuseJson.SortedUtf8(body));
    }

    public static (string AccessToken, string RefreshToken)? ParseRefresh(byte[] body)
    {
        var root = MuseJson.ParseObject(body);
        if (root is null) return null;
        var fields = root.GetObjectStrict("payload") ?? root;
        var access = fields.GetStringStrict("access_token");
        var refresh = fields.GetStringStrict("refresh_token");
        if (string.IsNullOrEmpty(access) || string.IsNullOrEmpty(refresh)) return null;
        return (access, refresh);
    }

    public static string NoiseUrl(string noiseHost, string sessionId) => NoiseUrlAt($"wss://{noiseHost}", sessionId);

    public static string NoiseUrlAt(string root, string sessionId) =>
        $"{root}/v1/noise?vm_id={Uri.EscapeDataString(sessionId)}";

    public static IReadOnlyList<(string Key, string Value)> NoiseHeaders(string vmAuthToken, string userAgent) =>
    [
        ("Authorization", $"Bearer {vmAuthToken}"),
        ("User-Agent", userAgent),
    ];

    public static JsonObject RegisterParams(
        string nodeId,
        string appVersion,
        string displayName,
        string modelId,
        JsonObject commands,
        string platform = "linux") => new()
    {
        ["node_id"] = nodeId,
        ["display_name"] = displayName,
        ["platform"] = platform,
        ["version"] = appVersion,
        ["device_family"] = "gadget",
        ["model_id"] = modelId,
        ["metadata"] = new JsonObject { ["model_name"] = displayName },
        ["is_wakeup_supported"] = false,
        ["commands_v2"] = commands.DeepClone(),
    };
}
