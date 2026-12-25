// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json.Nodes;
using MuseDive.Protocol;
using Xunit;

namespace MuseDive.Protocol.Tests;

public sealed class NoiseAndProtocolVectorTests
{
    private static byte[] Hex(string hex) => Convert.FromHexString(hex);
    private static string ToHex(byte[] data) => Convert.ToHexString(data).ToLowerInvariant();

    /// <summary>
    /// Exact Noise_XX_25519_AESGCM_SHA256 vector from cacophony (public domain).
    /// </summary>
    [Fact]
    public void NoiseXxReproducesPublishedCacophonyVectorBitForBit()
    {
        var prologue = Hex("4a6f686e2047616c74");
        var initStatic = Hex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
        var initEphemeral = Hex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
        var respStatic = Hex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
        var respEphemeral = Hex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
        const string expectedHash = "1b7aefb1125762aa21a252890d00af54519638b76437444538f9a52f21e2e0dc";

        (string Pt, string Ct)[] vectors =
        [
            ("4c756477696720766f6e204d69736573",
             "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573"),
            ("4d757272617920526f746862617264",
             "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843757117acceb05bd7a45733bc22015c97a9d0cbaf41b80446d5988ff5127235d76b79eade70f473d6a4ef521fdcbeda5340d01e028ba793fc059f2724a83af05f12dda0448a7621a926b379a92477fd"),
            ("462e20412e20486179656b",
             "c90f1cf77eba4e50edb038991565e36c9758943a989229b6051244dc4fbecb6946744b401af2ee1a5881b65fbb87fd07cb6a328ececc9ce6ce84c399dc332d4fd521fa4bb7f467ce909395"),
            ("4361726c204d656e676572", "bc3fa77f6aca3e8466d7dc6bea10013e88a6a29add5132b461806c"),
            ("4a65616e2d426170746973746520536179", "250b01074cdfe0df2ecf8ccbf1737b15a2ddb5b52fd9a396604e9c793cee3b3bb9"),
            ("457567656e2042f6686d20766f6e2042617765726b", "449d4d433b3cdc3d02bf6fc881774b9df54366ebcffb9689bb13f14709822cd7ef42bcdb4d"),
        ];

        var initiator = new MuseNoiseXXInitiator(new FixedX25519KeySource(initEphemeral, initStatic));
        var responder = new MuseNoiseXXResponder(new FixedX25519KeySource(respEphemeral, respStatic));
        initiator.Initialize(prologue);
        responder.Initialize(prologue);

        var msg1 = initiator.WriteMessage1(Hex(vectors[0].Pt));
        Assert.Equal(vectors[0].Ct, ToHex(msg1));
        Assert.Equal(vectors[0].Pt, ToHex(responder.ReadMessage1(msg1)));

        var msg2 = responder.WriteMessage2(Hex(vectors[1].Pt));
        Assert.Equal(vectors[1].Ct, ToHex(msg2));
        Assert.Equal(vectors[1].Pt, ToHex(initiator.ReadMessage2(msg2)));

        var msg3 = initiator.WriteMessage3(Hex(vectors[2].Pt));
        Assert.Equal(vectors[2].Ct, ToHex(msg3));
        Assert.Equal(vectors[2].Pt, ToHex(responder.ReadMessage3(msg3)));

        Assert.Equal(expectedHash, ToHex(initiator.HandshakeHash));
        Assert.Equal(expectedHash, ToHex(responder.HandshakeHash));

        var (iSend, iRecv) = initiator.Split();
        var (rSend, _) = responder.Split();
        Assert.Equal(vectors[3].Ct, ToHex(rSend.Encrypt([], Hex(vectors[3].Pt))));
        Assert.Equal(vectors[3].Pt, ToHex(iRecv.Decrypt([], Hex(vectors[3].Ct))));
        Assert.Equal(vectors[4].Ct, ToHex(iSend.Encrypt([], Hex(vectors[4].Pt))));
        Assert.Equal(vectors[5].Pt, ToHex(iRecv.Decrypt([], Hex(vectors[5].Ct))));
    }

    /// <summary>
    /// Exact Muse Gadget SDK BLE pairing v5 community confirm_app test vector (link_pairing_v5.json).
    /// </summary>
    [Fact]
    public void BlePairingV5CommunityAppVectorMatchesSdk()
    {
        const string mobilePub = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
        const string mobileNonce = "AAECAwQFBgcICQoLDA0ODw";
        var deviceNonce = MuseBase64Url.Decode("EBESExQVFhcYGRobHB0eHw");
        var devicePriv = P256KeyPair.FromPrivateScalar(Hex("0000000000000000000000000000000000000000000000000000000000000002"));

        Assert.Equal(
            "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
            ToHex(devicePriv.Agree(MuseBase64Url.Decode(mobilePub))));

        var session = new MusePairingSession(
            nodeId: "homelink-000001",
            deviceId: "hatch-link:02:00:00:00:00:01",
            mac: "02:00:00:00:00:01",
            firmwareVersion: "1.0.0",
            sdkToken: "mgst_testtoken");

        var hello = new JsonObject
        {
            ["action"] = "pairing_client_hello",
            ["version"] = 5,
            ["pairing_auth"] = "none",
            ["pairing_policy"] = "confirm_app",
            ["mobile_pub"] = mobilePub,
            ["mobile_nonce"] = mobileNonce,
        };

        var ready = session.HandleHello(hello, devicePriv, deviceNonce);
        Assert.Equal("BHzyexiNA09-ilI4AwS1GsPAiWnid_IbNaYLSPxHZpl4B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E", ready.GetStringStrict("device_pub"));
        Assert.Equal("18Rs196tzddPGuj18pZ8rWObWYpwoDUIwocjnUASj_0", ready.GetStringStrict("transcript_hash"));
        Assert.Equal("z0eNLGw5mczvD4a1F2ubSQ", ready.GetStringStrict("session_id"));
        Assert.Equal("pairing_ready", ready.GetStringStrict("type"));

        var keys = MusePairingSession.DeriveSessionKeys(
            ecdhSecret: Hex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"),
            mobileNonce: MuseBase64Url.Decode(mobileNonce),
            deviceNonce: deviceNonce,
            transcriptHash: MuseBase64Url.Decode("18Rs196tzddPGuj18pZ8rWObWYpwoDUIwocjnUASj_0"));
        Assert.Equal("ee25e7f1eb3c05cc8465634e5f634deed858862b1c4c35fa434dc926f7facaeb", ToHex(keys.MobileTx));
        Assert.Equal("9abb2954b05e2f5f7112e9bfd41fd970602e27ed07453c1cff51f575de5d0b4e", ToHex(keys.MobileRx));

        var clientFinished = new JsonObject
        {
            ["type"] = "pairing_encrypted",
            ["session_id"] = "z0eNLGw5mczvD4a1F2ubSQ",
            ["counter"] = "0",
            ["ciphertext"] = "uwNX3KEkix5T6nWce3s2SKPPh-5E31x-UIHFSK6MpMUg562B",
            ["tag"] = "zT4kU6XK-rM7rvt3VEITLg",
        };
        var decrypted = session.Decrypt(clientFinished);
        Assert.Equal("{\"action\":\"pairing_client_finished\"}", decrypted);
        Assert.True(session.HandleClientFinished(MuseJson.ParseObject(decrypted)!));
        Assert.True(session.IsConfirmed);

        var confirmed = session.EncryptStatus("pairing_confirmed");
        Assert.NotNull(confirmed);
        var ct = MuseBase64Url.Decode(confirmed!.GetStringStrict("ciphertext"));
        var tag = MuseBase64Url.Decode(confirmed.GetStringStrict("tag"));
        var combined = ct.Concat(tag).ToArray();
        var plain = MuseCrypto.AesGcmOpen(keys.MobileRx, MusePairingSession.RecordNonce(1, 0), combined,
            MusePairingSession.RecordAad("z0eNLGw5mczvD4a1F2ubSQ", 1, 0));
        var obj = MuseJson.ParseObject(plain)!;
        Assert.Equal("pairing_confirmed", obj.GetStringStrict("status"));
        Assert.Equal("mgst_testtoken", obj.GetStringStrict("sdk_token"));
        Assert.Equal("0", confirmed.GetStringStrict("counter"));
        Assert.Equal("1", session.EncryptStatus("wifi_connected")!.GetStringStrict("counter"));
    }

    [Fact]
    public void NoiseTransportControlAndLinkResultBudgetWorkEndToEnd()
    {
        var initiator = new MuseNoiseXXInitiator();
        var responder = new MuseNoiseXXResponder();
        initiator.Initialize();
        responder.Initialize();
        responder.ReadMessage1(initiator.WriteMessage1());
        initiator.ReadMessage2(responder.WriteMessage2());
        responder.ReadMessage3(initiator.WriteMessage3());
        var (iSend, iRecv) = initiator.Split();
        var (rSend, rRecv) = responder.Split();
        var client = new MuseNoiseTransport(iSend, iRecv);

        var opened = client.StartStreamRequest("POST", "/api/gadget/control", MuseServiceType.Gadget);
        Assert.Equal(1UL, opened.StreamId);
        var assembled = new MuseNoiseFrameDecoder().Decode(rRecv.Decrypt([], opened.Frames[0]))!;
        var svcReq = MuseServiceRequest.Decode(assembled);
        Assert.Equal(MuseServiceType.Gadget, svcReq.Service);
        var sf = MuseServiceFrame.Decode(svcReq.Payload);
        var appReq = Assert.IsType<MuseServiceFrame.FramePayload.Request>(sf.Payload).Value;
        Assert.Equal("/api/gadget/control", appReq.Path);
        Assert.False(appReq.EndBody);

        var hugeImg = new string('A', 300_000);
        var fitted = LinkResult.Fitted("inv-big", LinkResult.Ok(new JsonObject
        {
            ["uploaded_path"] = "gadget-data/windows-screen.jpg",
            ["data_base64"] = hugeImg,
        }));
        var fittedPayload = fitted.GetObjectStrict("payload")!;
        Assert.False(fittedPayload.ContainsKey("data_base64"));
        Assert.Equal("exceeded_256kb_budget", fittedPayload.GetStringStrict("image_omitted"));
        Assert.True(MuseControlFraming.Encode(fitted).Length <= MuseControlFraming.MaxControlMessageBytes);

        // Server reply over Noise transport -> control decoder.
        var invoke = MuseControlFraming.Encode(new JsonObject
        {
            ["method"] = "link.invoke",
            ["id"] = "inv-9",
            ["command"] = "pc.screen",
            ["params"] = new JsonObject(),
        });
        var respFrame = new MuseServiceFrame(opened.StreamId, new MuseServiceFrame.FramePayload.Response(new MuseApplicationResponse(200, body: invoke)));
        var wire = MuseNoiseFrame.Split(new MuseServiceResponse(respFrame.Encode()).Encode()).Select(c => rSend.Encrypt([], c)).ToList();
        MuseServiceFrame? decoded = null;
        foreach (var w in wire) decoded = client.DecryptFrame(w);
        var appResp = Assert.IsType<MuseServiceFrame.FramePayload.Response>(decoded!.Payload).Value;
        var msgs = new MuseControlDecoder().Feed(appResp.Body);
        Assert.Single(msgs);
        Assert.Equal("pc.screen", msgs[0].GetStringStrict("command"));
    }

    [Fact]
    public void BleChunkingAndPairingFileHostValidationWork()
    {
        var payload = Enumerable.Range(0, 400).Select(i => (byte)(i & 0xFF)).ToArray();
        var chunks = MuseBleFraming.EncodeChunks(payload, mtu: 23);
        Assert.All(chunks, c => Assert.True(c.Length <= 20));
        var asm = new MuseBleChunkAssembler();
        byte[]? result = null;
        foreach (var pkt in chunks) result = asm.Feed(pkt);
        Assert.Equal(payload, result);

        var evilFile = Encoding.UTF8.GetBytes("""
            {"node_id":"gadget-1","access_token":"a","refresh_token":"r","api_url_v2":"https://evil.example","noise_host":"hatch.metaaivm.com"}
            """);
        var (rec, err) = PairingFileValidator.Parse(evilFile);
        Assert.Null(rec);
        Assert.Equal(PairingFileError.HostNotAllowed, err);

        var goodFile = Encoding.UTF8.GetBytes("""
            {"node_id":"gadget-1","access_token":"a","refresh_token":"r","api_url_v2":"https://api.muse.ai","noise_host":"hatch.metaaivm.com"}
            """);
        var (okRec, okErr) = PairingFileValidator.Parse(goodFile);
        Assert.NotNull(okRec);
        Assert.Null(okErr);
    }

    [Fact]
    public void VmSelectionMatchesSdkRules()
    {
        var vms = new List<MuseVm>
        {
            new("default", "Primary", "wss://default.example/", "t1", true),
            new("", "Kitchen", "wss://vm-two.example/", "t2", false),
        };
        var sel1 = MuseVmSelector.Select(vms, "vm-two");
        Assert.Equal("Kitchen", sel1?.Vm.VmName);
        Assert.Equal("vm-two", sel1?.SessionId);
        var sel2 = MuseVmSelector.Select(vms, "gone");
        Assert.Equal("Primary", sel2?.Vm.VmName);
    }
}
