// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

namespace MuseDive.Protocol;

public abstract class MuseNoiseException : Exception
{
    protected MuseNoiseException(string message) : base(message) { }

    public sealed class Protocol(string message) : MuseNoiseException(message);
    public sealed class Proto(string message) : MuseNoiseException(message);
    public sealed class Poisoned() : MuseNoiseException("noise state is poisoned");
    public sealed class PayloadTooLarge(int size) : MuseNoiseException($"payload too large ({size} bytes)");
}

public sealed class MusePairingException(string status) : Exception(status)
{
    public string Status { get; } = status;
}

public sealed class LinkClosedException : Exception
{
    public int? HttpStatus { get; }

    public LinkClosedException(string message, int? httpStatus = null, Exception? inner = null)
        : base(message, inner)
    {
        HttpStatus = httpStatus;
    }
}
