// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Text;

namespace MuseDive.Protocol;

/// <summary>Multipart form builder for POST /fs/upload into the Muse VM.</summary>
public sealed class UploadForm
{
    public string ContentType { get; }
    public byte[] Body { get; }

    private UploadForm(string contentType, byte[] body)
    {
        ContentType = contentType;
        Body = body;
    }

    public static UploadForm Build(string path, byte[] data, string filename, string mimeType, string? boundary = null)
    {
        var b = boundary ?? ("musedive-" + Guid.NewGuid().ToString("N"));
        using var ms = new MemoryStream(data.Length + 512);
        void WriteText(string s) => ms.Write(Encoding.UTF8.GetBytes(s));
        void Field(string name, string value) =>
            WriteText($"--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n");

        Field("path", path);
        Field("overwrite", "true");
        Field("create_parent", "true");
        WriteText($"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {mimeType}\r\n\r\n");
        ms.Write(data);
        WriteText($"\r\n--{b}--\r\n");
        return new UploadForm($"multipart/form-data; boundary={b}", ms.ToArray());
    }
}
