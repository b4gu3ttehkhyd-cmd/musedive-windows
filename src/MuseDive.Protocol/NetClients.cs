// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Net.Http.Headers;
using System.Net.WebSockets;

namespace MuseDive.Protocol;

public sealed class DotNetMuseHttp : IMuseHttp, IDisposable
{
    private readonly HttpClient _client;

    public DotNetMuseHttp(TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(15),
        };
        _client = new HttpClient(handler)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(20),
        };
    }

    public async Task<HttpReply?> SendAsync(HttpRequest request, CancellationToken ct = default)
    {
        try
        {
            using var msg = new HttpRequestMessage(new HttpMethod(request.Method), request.Url);
            string? contentType = null;
            foreach (var (key, value) in request.Headers)
            {
                if (key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                    contentType = value;
                else
                    msg.Headers.TryAddWithoutValidation(key, value);
            }
            if (request.Body is not null)
            {
                msg.Content = new ByteArrayContent(request.Body);
                if (contentType is not null)
                    msg.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            }
            using var resp = await _client.SendAsync(msg, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            return new HttpReply((int)resp.StatusCode, body);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    public void Dispose() => _client.Dispose();
}

public sealed class DotNetWebSocketFactory : ILinkSocketFactory
{
    public async Task<ILinkSocket> OpenAsync(string url, IReadOnlyList<(string Key, string Value)> headers, CancellationToken ct = default)
    {
        var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
        foreach (var (key, value) in headers)
        {
            ws.Options.SetRequestHeader(key, value);
        }
        try
        {
            await ws.ConnectAsync(new Uri(url), ct).ConfigureAwait(false);
            return new DotNetLinkSocket(ws);
        }
        catch (WebSocketException e)
        {
            ws.Dispose();
            int? status = e.Message.Contains("401", StringComparison.Ordinal) ? 401
                : e.Message.Contains("403", StringComparison.Ordinal) ? 403
                : null;
            throw new LinkClosedException(e.Message, status, e);
        }
        catch
        {
            ws.Dispose();
            throw;
        }
    }

    private sealed class DotNetLinkSocket(ClientWebSocket ws) : ILinkSocket
    {
        private readonly byte[] _recvBuf = new byte[64 * 1024];
        private int _closed;

        public async Task SendAsync(byte[] frame, CancellationToken ct = default)
        {
            try
            {
                await ws.SendAsync(frame, WebSocketMessageType.Binary, endOfMessage: true, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new LinkClosedException(e.Message, inner: e);
            }
        }

        public async Task<byte[]> ReceiveAsync(CancellationToken ct = default)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                WebSocketReceiveResult result;
                try
                {
                    result = await ws.ReceiveAsync(_recvBuf, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    throw new LinkClosedException(e.Message, inner: e);
                }

                if (result.MessageType == WebSocketMessageType.Close)
                    throw new LinkClosedException($"closed ({result.CloseStatus})");

                if (result.Count > 0) ms.Write(_recvBuf, 0, result.Count);
                if (result.EndOfMessage) return ms.ToArray();
            }
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            try
            {
                ws.Abort();
            }
            catch
            {
                // Ignore close races.
            }
        }

        public ValueTask DisposeAsync()
        {
            Close();
            ws.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
