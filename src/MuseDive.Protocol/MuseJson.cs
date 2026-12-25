// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

/// <summary>
/// Strict JSON helpers with canonical sorted-key serialization matching the Muse Gadget SDK.
/// </summary>
public static class MuseJson
{
    private static readonly JsonSerializerOptions CompactOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string Sorted(JsonNode? node) => SortKeys(node)?.ToJsonString(CompactOptions) ?? "null";

    public static byte[] SortedUtf8(JsonNode? node) => Encoding.UTF8.GetBytes(Sorted(node));

    public static JsonNode? Parse(byte[] bytes)
    {
        try
        {
            return JsonNode.Parse(bytes);
        }
        catch
        {
            return null;
        }
    }

    public static JsonNode? Parse(string text)
    {
        try
        {
            return JsonNode.Parse(text);
        }
        catch
        {
            return null;
        }
    }

    public static JsonObject? ParseObject(byte[] bytes) => Parse(bytes) as JsonObject;

    public static JsonObject? ParseObject(string text) => Parse(text) as JsonObject;

    private static JsonNode? SortKeys(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            var sorted = new JsonObject();
            foreach (var kv in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
            {
                sorted[kv.Key] = SortKeys(kv.Value);
            }
            return sorted;
        }
        if (node is JsonArray arr)
        {
            var copy = new JsonArray();
            foreach (var item in arr)
            {
                copy.Add(SortKeys(item));
            }
            return copy;
        }
        return node?.DeepClone();
    }

    /// <summary>Returns the value only when it is a JSON string (never coerces numbers/booleans).</summary>
    public static string? GetStringStrict(this JsonObject obj, string key)
    {
        if (!obj.TryGetPropertyValue(key, out var node) || node is not JsonValue val) return null;
        return val.TryGetValue<string>(out var s) ? s : null;
    }

    public static bool? GetBoolStrict(this JsonObject obj, string key)
    {
        if (!obj.TryGetPropertyValue(key, out var node) || node is not JsonValue val) return null;
        return val.TryGetValue<bool>(out var b) ? b : null;
    }

    public static double? GetNumberStrict(this JsonObject obj, string key)
    {
        if (!obj.TryGetPropertyValue(key, out var node) || node is not JsonValue val) return null;
        if (val.TryGetValue<string>(out _) || val.TryGetValue<bool>(out _)) return null;
        if (val.TryGetValue<double>(out var d)) return d;
        if (val.TryGetValue<long>(out var l)) return l;
        if (val.TryGetValue<int>(out var i)) return i;
        return null;
    }

    public static int? GetIntStrict(this JsonObject obj, string key)
    {
        var num = obj.GetNumberStrict(key);
        if (num is null || double.IsNaN(num.Value) || double.IsInfinity(num.Value)) return null;
        if (num.Value < int.MinValue || num.Value > int.MaxValue) return null;
        var rounded = (int)Math.Truncate(num.Value);
        return Math.Abs(num.Value - rounded) < 1e-9 ? rounded : null;
    }

    public static JsonObject? GetObjectStrict(this JsonObject obj, string key) =>
        obj.TryGetPropertyValue(key, out var node) ? node as JsonObject : null;

    public static JsonArray? GetArrayStrict(this JsonObject obj, string key) =>
        obj.TryGetPropertyValue(key, out var node) ? node as JsonArray : null;
}
