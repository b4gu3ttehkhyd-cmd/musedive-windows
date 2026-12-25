// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using MuseDive.Core;

namespace MuseDive.Windows.Native;

/// <summary>Native Windows Core Audio COM interop for master volume and mute.</summary>
internal static class CoreAudio
{
    private const int ERender = 0;
    private const int ERoleMultimedia = 1;
    private const uint ClsCtxAll = 0x17;

    [ComImport]
    [Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    private class MMDeviceEnumeratorComObject { }

    [ComImport]
    [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator
    {
        int EnumAudioEndpoints(int dataFlow, int stateMask, out IntPtr devices);
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
    }

    [ComImport]
    [Guid("D666063F-1587-4E43-81F1-B948E807363F")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice
    {
        int Activate(ref Guid iid, uint clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object interfacePointer);
    }

    [ComImport]
    [Guid("5CDF2C82-841E-4546-9722-0CF74078229A")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioEndpointVolume
    {
        int RegisterControlChangeNotify(IntPtr client);
        int UnregisterControlChangeNotify(IntPtr client);
        int GetChannelCount(out uint channelCount);
        int SetMasterVolumeLevel(float levelDb, ref Guid eventContext);
        int SetMasterVolumeLevelScalar(float level, ref Guid eventContext);
        int GetMasterVolumeLevel(out float levelDb);
        int GetMasterVolumeLevelScalar(out float level);
        int SetChannelVolumeLevel(uint channelNumber, float levelDb, ref Guid eventContext);
        int SetChannelVolumeLevelScalar(uint channelNumber, float level, ref Guid eventContext);
        int GetChannelVolumeLevel(uint channelNumber, out float levelDb);
        int GetChannelVolumeLevelScalar(uint channelNumber, out float level);
        int SetMute([MarshalAs(UnmanagedType.Bool)] bool mute, ref Guid eventContext);
        int GetMute([MarshalAs(UnmanagedType.Bool)] out bool mute);
    }

    public static AudioState GetState() => WithEndpoint(ep =>
    {
        ep.GetMasterVolumeLevelScalar(out var scalar);
        ep.GetMute(out var muted);
        return new AudioState((int)Math.Round(scalar * 100f), muted);
    });

    public static AudioState SetState(int? percent, bool? mute) => WithEndpoint(ep =>
    {
        var ctx = Guid.Empty;
        if (percent is not null)
        {
            var scalar = Math.Clamp(percent.Value, 0, 100) / 100f;
            ep.SetMasterVolumeLevelScalar(scalar, ref ctx);
        }
        if (mute is not null)
        {
            ep.SetMute(mute.Value, ref ctx);
        }
        ep.GetMasterVolumeLevelScalar(out var curScalar);
        ep.GetMute(out var curMuted);
        return new AudioState((int)Math.Round(curScalar * 100f), curMuted);
    });

    private static AudioState WithEndpoint(Func<IAudioEndpointVolume, AudioState> fn)
    {
        IMMDeviceEnumerator? enumerator = null;
        IMMDevice? device = null;
        IAudioEndpointVolume? endpoint = null;
        try
        {
            enumerator = (IMMDeviceEnumerator)new MMDeviceEnumeratorComObject();
            Marshal.ThrowExceptionForHR(enumerator.GetDefaultAudioEndpoint(ERender, ERoleMultimedia, out device));
            var iid = typeof(IAudioEndpointVolume).GUID;
            Marshal.ThrowExceptionForHR(device.Activate(ref iid, ClsCtxAll, IntPtr.Zero, out var obj));
            endpoint = (IAudioEndpointVolume)obj;
            return fn(endpoint);
        }
        finally
        {
            if (endpoint is not null) Marshal.ReleaseComObject(endpoint);
            if (device is not null) Marshal.ReleaseComObject(device);
            if (enumerator is not null) Marshal.ReleaseComObject(enumerator);
        }
    }
}
