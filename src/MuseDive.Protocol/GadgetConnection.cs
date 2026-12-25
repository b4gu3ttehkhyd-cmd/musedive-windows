// Portions translated from the Muse Gadget SDK (linux/src/musegadget/muse_api.py and link_client.py),
// Copyright (c) Meta Platforms, Inc. and affiliates. Licensed under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json.Nodes;
using System.Threading.Channels;

namespace MuseDive.Protocol;

public abstract record LinkState
{
    public sealed record CheckingVm : LinkState;
    public sealed record RefreshingToken : LinkState;
    public sealed record Connecting(string SessionId) : LinkState;
    public sealed record Connected : LinkState;
    public sealed record Retrying(string Reason, int DelayMs) : LinkState;
}

public enum LinkEnd { Unpaired, PairAgain, Stopped }

public abstract record RefreshVerdict
{
    public sealed record Rotated(string AccessToken, string RefreshToken) : RefreshVerdict;
    public sealed record Refused : RefreshVerdict;
    public sealed record NoAnswer : RefreshVerdict;

    public static RefreshVerdict Of(HttpReply? reply) => reply?.Status switch
    {
        null => new NoAnswer(),
        200 => MuseApi.ParseRefresh(reply.Body) is { } r ? new Rotated(r.AccessToken, r.RefreshToken) : new Refused(),
        400 or 401 or 403 => new Refused(),
        _ => new NoAnswer(),
    };
}

public sealed class Backoff
{
    private readonly int _startMs;
    private readonly int _maxMs;
    private int _current;

    public Backoff(int startMs = 2_000, int maxMs = 20_000)
    {
        _startMs = startMs;
        _maxMs = maxMs;
        _current = startMs;
    }

    public int CurrentMs => Volatile.Read(ref _current);

    public int Next()
    {
        var cur = Volatile.Read(ref _current);
        Volatile.Write(ref _current, Math.Min(cur * 2, _maxMs));
        return cur;
    }

    public void Reset() => Volatile.Write(ref _current, _startMs);
}

/// <summary>
/// Maintains the persistent connection to the owner's Muse VM with automatic token rotation,
/// immediate sleep/VPN reconnect, and exponential backoff.
/// </summary>
public sealed class GadgetConnection(
    MusePairingRecord record,
    IMuseHttp http,
    ILinkSocketFactory sockets,
    string appVersion,
    string displayName,
    string modelId,
    JsonObject commands,
    string guideMarkdown,
    Func<string, JsonObject, CancellationToken, Task<JsonObject>> onInvoke,
    Action<LinkState>? onState = null,
    Action<MusePairingRecord>? onRecordChanged = null,
    IX25519KeySource? keys = null,
    Func<MusePairingRecord, MuseEndpoints>? endpoints = null)
{
    private readonly Backoff _backoff = new();
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(new BoundedChannelOptions(1)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
    });
    private readonly Func<MusePairingRecord, MuseEndpoints> _endpoints = endpoints ?? MuseEndpoints.Of;
    private volatile bool _reopenNow;

    public MusePairingRecord Record { get; private set; } = record;
    public GadgetSession? Session { get; private set; }

    public void ReconnectNow()
    {
        _backoff.Reset();
        _wake.Writer.TryWrite(true);
    }

    public void NetworkChanged()
    {
        _reopenNow = true;
        ReconnectNow();
        Session?.Close();
    }

    public void Suspend()
    {
        Session?.Close();
    }

    public async Task<LinkEnd> RunAsync(CancellationToken ct = default)
    {
        var userAgent = MuseApi.UserAgent(appVersion);
        var rejectedInARow = 0;
        var refreshedJustNow = false;

        while (!ct.IsCancellationRequested)
        {
            onState?.Invoke(new LinkState.CheckingVm());
            var where = _endpoints(Record);
            var reply = await http.SendAsync(MuseApi.FetchVmsRequest(Record, userAgent, where.ApiRoot), ct).ConfigureAwait(false);
            if (reply?.Status == 401)
            {
                if (refreshedJustNow)
                {
                    await PauseAsync("Muse refused the new token", ct).ConfigureAwait(false);
                    if (ct.IsCancellationRequested) return LinkEnd.Stopped;
                }
                onState?.Invoke(new LinkState.RefreshingToken());
                var refresh = await http.SendAsync(MuseApi.RefreshRequest(Record, userAgent, where.ApiRoot), ct).ConfigureAwait(false);
                refreshedJustNow = false;
                switch (RefreshVerdict.Of(refresh))
                {
                    case RefreshVerdict.Rotated r:
                        Record = Record with { AccessToken = r.AccessToken, RefreshToken = r.RefreshToken };
                        onRecordChanged?.Invoke(Record);
                        refreshedJustNow = true;
                        break;
                    case RefreshVerdict.Refused:
                        return LinkEnd.PairAgain;
                    case RefreshVerdict.NoAnswer:
                        await PauseAsync($"token refresh: {(refresh is not null ? $"HTTP {refresh.Status}" : "network")}", ct).ConfigureAwait(false);
                        break;
                }
                continue;
            }

            refreshedJustNow = false;
            var vms = reply?.Status == 200 ? (MuseApi.ParseVms(reply.Body) ?? []) : [];
            var selected = MuseVmSelector.Select(vms, Record.PreferredVmId);
            if (selected is null)
            {
                await PauseAsync(reply is null ? "network" : $"no Muse VM (HTTP {reply.Status})", ct).ConfigureAwait(false);
                continue;
            }

            var (vm, sessionId) = selected.Value;
            onState?.Invoke(new LinkState.Connecting(sessionId));
            _wake.Reader.TryRead(out _);
            _reopenNow = false;

            ILinkSocket socket;
            try
            {
                socket = await sockets.OpenAsync(where.NoiseUrl(sessionId), MuseApi.NoiseHeaders(vm.VmAuthToken, userAgent), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return LinkEnd.Stopped;
            }
            catch (LinkClosedException lce) when (lce.HttpStatus == 401)
            {
                if (++rejectedInARow > 1) await PauseAsync("VM token refused", ct).ConfigureAwait(false);
                continue;
            }
            catch (Exception e)
            {
                await PauseAsync($"connect: {e.Message}", ct).ConfigureAwait(false);
                continue;
            }

            GadgetSession.Outcome outcome;
            await using (socket)
            {
                var current = new GadgetSession(
                    socket: socket,
                    registerParams: MuseApi.RegisterParams(Record.NodeId, appVersion, displayName, modelId, commands),
                    onInvoke: onInvoke,
                    guideMarkdown: guideMarkdown,
                    onRegistered: () =>
                    {
                        _backoff.Reset();
                        onState?.Invoke(new LinkState.Connected());
                    },
                    keys: keys);
                Session = current;
                try
                {
                    outcome = await current.RunAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return LinkEnd.Stopped;
                }
                finally
                {
                    Session = null;
                }
            }

            if (_reopenNow)
            {
                rejectedInARow = 0;
                continue;
            }

            switch (outcome)
            {
                case GadgetSession.Outcome.Unpaired:
                    return LinkEnd.Unpaired;
                case GadgetSession.Outcome.AuthRejected:
                    if (++rejectedInARow > 1) await PauseAsync("VM token refused", ct).ConfigureAwait(false);
                    break;
                case GadgetSession.Outcome.Forbidden:
                    await PauseAsync("refused by Muse", ct).ConfigureAwait(false);
                    break;
                case GadgetSession.Outcome.Closed c:
                    await PauseAsync(c.Reason, ct).ConfigureAwait(false);
                    break;
            }
            if (outcome is not GadgetSession.Outcome.AuthRejected) rejectedInARow = 0;
        }
        return LinkEnd.Stopped;
    }

    private async Task PauseAsync(string reason, CancellationToken ct)
    {
        var ms = _backoff.Next();
        onState?.Invoke(new LinkState.Retrying(reason, ms));
        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        delayCts.CancelAfter(ms);
        try
        {
            await _wake.Reader.ReadAsync(delayCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Normal backoff timeout elapsed.
        }
    }
}
