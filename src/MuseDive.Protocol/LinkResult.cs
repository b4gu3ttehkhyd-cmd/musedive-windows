// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;

namespace MuseDive.Protocol;

/// <summary>link.result builder enforcing Muse's 256 KiB control frame budget.</summary>
public static class LinkResult
{
    public static JsonObject Ok(JsonObject payload) => new()
    {
        ["ok"] = true,
        ["payload"] = payload,
    };

    public static JsonObject Error(string message, JsonObject? payload = null)
    {
        var obj = new JsonObject
        {
            ["ok"] = false,
            ["error"] = message,
        };
        if (payload is not null) obj["payload"] = payload;
        return obj;
    }

    public static JsonObject Fitted(string invokeId, JsonObject result)
    {
        var whole = Addressed(invokeId, result);
        if (Fits(whole)) return whole;

        var payload = result.GetObjectStrict("payload");
        if (payload is not null && payload.ContainsKey("data_base64"))
        {
            var slimPayload = (JsonObject)payload.DeepClone();
            slimPayload.Remove("data_base64");
            slimPayload["image_omitted"] = "exceeded_256kb_budget";
            var slimResult = (JsonObject)result.DeepClone();
            slimResult["payload"] = slimPayload;
            var trimmed = Addressed(invokeId, slimResult);
            if (Fits(trimmed)) return trimmed;
        }
        return Addressed(invokeId, Error("result exceeded the 256 KiB control budget"));
    }

    private static JsonObject Addressed(string invokeId, JsonObject result)
    {
        var copy = (JsonObject)result.DeepClone();
        copy["method"] = "link.result";
        copy["id"] = invokeId;
        return copy;
    }

    private static bool Fits(JsonObject message) =>
        MuseControlFraming.Encode(message).Length <= MuseControlFraming.MaxControlMessageBytes;
}
