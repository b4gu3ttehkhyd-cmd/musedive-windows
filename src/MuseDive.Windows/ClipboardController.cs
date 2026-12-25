// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Specialized;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using MuseDive.Core;
using WinFormsClipboard = System.Windows.Forms.Clipboard;
using WinFormsDataObject = System.Windows.Forms.DataObject;
using WinFormsDataFormats = System.Windows.Forms.DataFormats;

namespace MuseDive.Windows;

/// <summary>
/// Reads and writes Windows clipboard text, PNG images, and file lists (CF_HDROP) on a dedicated STA worker
/// so WPF/UI threads never block. Protects blocked apps / password managers and marks written clipboard data
/// to stay out of Windows Cloud Clipboard sync.
/// </summary>
public sealed class ClipboardController(
    WindowManager windows,
    Func<UserPolicyConfig> getPolicy,
    string appDataDirectory)
{
    public Task<ClipboardContent> GetAsync(CancellationToken ct)
    {
        var fg = windows.GetForegroundWindow();
        if (fg is not null && getPolicy().IsBlockedProcess(fg.ProcessName))
            return Task.FromResult(new ClipboardContent("blocked", BlockedReason: "blocked_app_clipboard_protected"));

        return RunOnStaAsync(() =>
        {
            if (WinFormsClipboard.ContainsText())
            {
                var text = WinFormsClipboard.GetText();
                return new ClipboardContent("text", Text: text);
            }

            if (WinFormsClipboard.ContainsFileDropList())
            {
                var list = WinFormsClipboard.GetFileDropList();
                var files = new List<string>();
                foreach (var item in list)
                {
                    if (!string.IsNullOrWhiteSpace(item) && !FileSafety.IsInsideDirectory(item, appDataDirectory))
                        files.Add(item);
                }
                return new ClipboardContent("files", Files: files);
            }

            if (WinFormsClipboard.ContainsImage())
            {
                using var img = WinFormsClipboard.GetImage();
                if (img is not null)
                {
                    var png = ImageToPngBytes(img, maxSide: 2048);
                    return new ClipboardContent("image", ImagePng: png);
                }
            }

            return new ClipboardContent("empty");
        }, ct);
    }

    public Task<(bool Ok, string? Error)> SetAsync(
        string kind,
        string? text,
        byte[]? imagePng,
        IReadOnlyList<string>? files,
        CancellationToken ct) =>
        RunOnStaAsync<(bool Ok, string? Error)>(() =>
        {
            try
            {
                switch (kind)
                {
                    case "text":
                        var data = new WinFormsDataObject();
                        data.SetData(WinFormsDataFormats.UnicodeText, true, text ?? "");
                        // Prevent remote clipboard writes from uploading to Windows Cloud Clipboard history.
                        data.SetData("CanIncludeInClipboardHistory", new MemoryStream(BitConverter.GetBytes(0)));
                        data.SetData("CanUploadToCloudClipboard", new MemoryStream(BitConverter.GetBytes(0)));
                        WinFormsClipboard.SetDataObject(data, copy: true);
                        return (true, null);

                    case "image":
                        if (imagePng is null || imagePng.Length == 0) return (false, "empty_image");
                        using (var ms = new MemoryStream(imagePng))
                        using (var img = Image.FromStream(ms))
                        {
                            WinFormsClipboard.SetImage(img);
                        }
                        return (true, null);

                    case "files":
                        if (files is null || files.Count == 0) return (false, "empty_files");
                        var col = new StringCollection();
                        foreach (var f in files)
                        {
                            var full = Path.GetFullPath(f);
                            if (FileSafety.IsInsideDirectory(full, appDataDirectory))
                                return (false, "musedive_data_protected");
                            if (!File.Exists(full) && !Directory.Exists(full))
                                return (false, $"file_not_found:{f}");
                            col.Add(full);
                        }
                        WinFormsClipboard.SetFileDropList(col);
                        return (true, null);

                    default:
                        return (false, $"unsupported_clipboard_kind:{kind}");
                }
            }
            catch (Exception ex)
            {
                return (false, ex.Message);
            }
        }, ct);

    private static byte[] ImageToPngBytes(Image source, int maxSide)
    {
        var longest = Math.Max(source.Width, source.Height);
        Bitmap? resized = null;
        try
        {
            Image toSave = source;
            if (longest > maxSide)
            {
                var scale = (double)maxSide / longest;
                var w = Math.Max(1, (int)Math.Round(source.Width * scale));
                var h = Math.Max(1, (int)Math.Round(source.Height * scale));
                resized = new Bitmap(w, h, PixelFormat.Format32bppArgb);
                using var g = Graphics.FromImage(resized);
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.DrawImage(source, 0, 0, w, h);
                toSave = resized;
            }
            using var ms = new MemoryStream();
            toSave.Save(ms, ImageFormat.Png);
            return ms.ToArray();
        }
        finally
        {
            resized?.Dispose();
        }
    }

    private static Task<T> RunOnStaAsync<T>(Func<T> action, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                if (ct.IsCancellationRequested)
                {
                    tcs.TrySetCanceled(ct);
                    return;
                }
                tcs.TrySetResult(action());
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        })
        {
            IsBackground = true,
            Name = "MuseDive-ClipboardSTA",
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
    }
}
