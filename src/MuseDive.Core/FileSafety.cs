// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

/// <summary>
/// Blocks executable extensions, MuseDive's own config directory, and path traversal for pc.file_open and pc.downloads.
/// </summary>
public static class FileSafety
{
    public static readonly IReadOnlySet<string> BlockedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".msp", ".msix", ".appx", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif", ".com",
        ".cpl", ".msc", ".reg", ".lnk", ".url", ".inf", ".jar", ".dll", ".sys", ".drv", ".ocx",
        ".gadget", ".application", ".appref-ms", ".py", ".rb", ".sh",
    };

    public static bool IsSafeHttpUrl(string target)
    {
        if (!Uri.TryCreate(target.Trim(), UriKind.Absolute, out var uri)) return false;
        return uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
               uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase);
    }

    public static (string? FullPath, string? Error) ValidateFileOpenPath(
        string rawPath,
        IReadOnlyList<string> allowedRoots,
        string appDataDirectory)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return (null, "empty_path");
        string full;
        try
        {
            full = Path.GetFullPath(rawPath.Trim());
        }
        catch
        {
            return (null, "invalid_path");
        }

        if (IsInsideDirectory(full, appDataDirectory))
            return (null, "musedive_data_protected");

        var ext = Path.GetExtension(full);
        if (!string.IsNullOrEmpty(ext) && BlockedExtensions.Contains(ext))
            return (null, $"executable_extension_blocked:{ext.ToLowerInvariant()}");

        if (allowedRoots.Count > 0 && !allowedRoots.Any(r => IsInsideDirectory(full, r)))
            return (null, "path_outside_allowed_folders");

        return (full, null);
    }

    public static (string? SafeName, string? Error) SanitizeDownloadFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName)) return (null, "empty_filename");
        var baseName = Path.GetFileName(fileName.Trim());
        if (string.IsNullOrWhiteSpace(baseName) || baseName != fileName.Trim() ||
            baseName is "." or ".." || baseName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            return (null, "invalid_filename");
        }
        var ext = Path.GetExtension(baseName);
        if (!string.IsNullOrEmpty(ext) && BlockedExtensions.Contains(ext))
            return (null, $"executable_extension_blocked:{ext.ToLowerInvariant()}");
        return (baseName, null);
    }

    public static bool IsInsideDirectory(string fullPath, string directory)
    {
        if (string.IsNullOrWhiteSpace(directory)) return false;
        try
        {
            var root = Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                       + Path.DirectorySeparatorChar;
            var candidate = Path.GetFullPath(fullPath);
            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return candidate.StartsWith(root, cmp) ||
                   string.Equals(candidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                       root.TrimEnd(Path.DirectorySeparatorChar), cmp);
        }
        catch
        {
            return false;
        }
    }
}
