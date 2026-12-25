// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Core;

public static class PcIdentity
{
    public const string DisplayName = "MuseDive PC";
    public const string ModelId = "musedive-windows";
    /// <summary>Muse's gadget registry expects "linux" for non-ESP32 custom gadgets (same as Android/iOS MuseDive).</summary>
    public const string Platform = "linux";
    public const string ScreenUploadPath = "gadget-data/windows-screen.jpg";
    public const string ClipboardImageUploadPath = "gadget-data/windows-clipboard.png";
}
