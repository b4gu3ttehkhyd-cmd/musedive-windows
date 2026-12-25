// Copyright 2026 MuseDive
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices.WindowsRuntime;
using MuseDive.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace MuseDive.Windows;

/// <summary>
/// Built-in Windows WinRT BLE GATT peripheral server for one-time Muse mobile app pairing,
/// plus validated muse-pairing.json import fallback for PCs whose Bluetooth adapter lacks BLE peripheral role.
/// </summary>
public sealed class WindowsBlePairingServer : IAsyncDisposable
{
    private readonly DpapiPairingStore _store;
    private readonly IMuseHttp _http;
    private readonly string _appVersion;
    private readonly SemaphoreSlim _rxLock = new(1, 1);

    private GattServiceProvider? _provider;
    private GattLocalCharacteristic? _rx;
    private GattLocalCharacteristic? _tx;
    private PairingResponder? _responder;
    private bool _disposed;

    public event Action<string>? StatusChanged;
    public event Action<MusePairingRecord>? PairingSucceeded;
    public event Action<string>? PairingFailed;

    public string? AdvertisedName { get; private set; }
    public bool IsAdvertising { get; private set; }

    public WindowsBlePairingServer(DpapiPairingStore store, IMuseHttp http, string appVersion)
    {
        _store = store;
        _http = http;
        _appVersion = appVersion;
    }

    public static async Task<(bool Supported, string Reason)> CheckBluetoothPeripheralSupportAsync()
    {
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync().AsTask().ConfigureAwait(false);
            if (adapter is null)
                return (false, "No Bluetooth adapter found on this PC. Use the Pairing File Import tab instead.");
            if (!adapter.IsLowEnergySupported)
                return (false, "Bluetooth adapter does not support BLE. Use the Pairing File Import tab instead.");
            if (!adapter.IsPeripheralRoleSupported)
                return (false, "This PC's Bluetooth driver does not support BLE Peripheral mode. Use the Pairing File Import tab instead.");
            return (true, $"Bluetooth BLE Peripheral ready (PC name: {Environment.MachineName}).");
        }
        catch (Exception ex)
        {
            return (false, $"Bluetooth check failed ({ex.Message}). Use the Pairing File Import tab instead.");
        }
    }

    public async Task<(bool Started, string Message)> StartAsync(string sdkToken)
    {
        var token = sdkToken.Trim();
        if (!PairingResponder.LooksLikeSdkToken(token))
            return (false, "Invalid Muse Gadget SDK token (expected mgst_...).");

        await StopAsync().ConfigureAwait(false);

        var (supported, reason) = await CheckBluetoothPeripheralSupportAsync().ConfigureAwait(false);
        if (!supported) return (false, reason);

        var session = PairingResponder.NewSession(token, _appVersion);
        _responder = new PairingResponder(session, token);
        AdvertisedName = PairingResponder.AdvertisedDeviceName(session.NodeId);

        var serviceUuid = Guid.Parse(MuseBleConstants.ServiceUuid);
        var createResult = await GattServiceProvider.CreateAsync(serviceUuid).AsTask().ConfigureAwait(false);
        if (createResult.Error != BluetoothError.Success)
            return (false, $"Failed to create BLE GATT service: {createResult.Error}");

        _provider = createResult.ServiceProvider;

        var rxParams = new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Write | GattCharacteristicProperties.WriteWithoutResponse,
            WriteProtectionLevel = GattProtectionLevel.Plain,
        };
        var rxRes = await _provider.Service.CreateCharacteristicAsync(Guid.Parse(MuseBleConstants.RxUuid), rxParams)
            .AsTask().ConfigureAwait(false);
        if (rxRes.Error != BluetoothError.Success)
            return (false, $"Failed to create RX characteristic: {rxRes.Error}");
        _rx = rxRes.Characteristic;
        _rx.WriteRequested += OnRxWriteRequested;

        var txParams = new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Notify,
            ReadProtectionLevel = GattProtectionLevel.Plain,
        };
        var txRes = await _provider.Service.CreateCharacteristicAsync(Guid.Parse(MuseBleConstants.TxUuid), txParams)
            .AsTask().ConfigureAwait(false);
        if (txRes.Error != BluetoothError.Success)
            return (false, $"Failed to create TX characteristic: {txRes.Error}");
        _tx = txRes.Characteristic;
        _tx.SubscribedClientsChanged += OnSubscribedClientsChanged;

        _provider.StartAdvertising(new GattServiceProviderAdvertisingParameters
        {
            IsConnectable = true,
            IsDiscoverable = true,
        });
        IsAdvertising = true;
        var msg = $"Advertising over BLE as '{Environment.MachineName}' ({AdvertisedName}). Open the Muse app and add this gadget.";
        StatusChanged?.Invoke(msg);
        return (true, msg);
    }

    public Task StopAsync()
    {
        if (_rx is not null) _rx.WriteRequested -= OnRxWriteRequested;
        if (_tx is not null) _tx.SubscribedClientsChanged -= OnSubscribedClientsChanged;
        if (_provider is not null)
        {
            try { _provider.StopAdvertising(); } catch { }
            _provider = null;
        }
        _rx = null;
        _tx = null;
        _responder = null;
        IsAdvertising = false;
        return Task.CompletedTask;
    }

    private void OnSubscribedClientsChanged(GattLocalCharacteristic sender, object args)
    {
        var count = sender.SubscribedClients.Count;
        if (count == 0)
        {
            _responder?.Disconnected();
            StatusChanged?.Invoke("Waiting for Muse app connection over BLE…");
        }
        else
        {
            StatusChanged?.Invoke("Muse app connected over BLE — negotiating encrypted pairing…");
        }
    }

    private async void OnRxWriteRequested(GattLocalCharacteristic sender, GattWriteRequestedEventArgs args)
    {
        var deferral = args.GetDeferral();
        try
        {
            var request = await args.GetRequestAsync().AsTask().ConfigureAwait(false);
            var bytes = request.Value.ToArray();
            if (request.Option == GattWriteOption.WriteWithResponse)
                request.Respond();

            await _rxLock.WaitAsync().ConfigureAwait(false);
            try
            {
                var responder = _responder;
                if (responder is null) return;

                var step = responder.Receive(bytes);
                await SendOutgoingAsync(step.OutgoingMessages).ConfigureAwait(false);

                if (step.Provisioned is { } record)
                {
                    StatusChanged?.Invoke("Credentials received — verifying with Muse servers…");
                    var verified = await VerifyRecordAsync(record, CancellationToken.None).ConfigureAwait(false);
                    if (!verified.Ok)
                    {
                        await SendOutgoingAsync(responder.Verified(false)).ConfigureAwait(false);
                        PairingFailed?.Invoke(verified.Message);
                        return;
                    }

                    if (!_store.Save(record))
                    {
                        await SendOutgoingAsync(responder.StorageFailed()).ConfigureAwait(false);
                        PairingFailed?.Invoke("Failed to save encrypted pairing credentials to DPAPI storage.");
                        return;
                    }

                    await SendOutgoingAsync(responder.Verified(true)).ConfigureAwait(false);
                    StatusChanged?.Invoke($"Paired successfully as {record.NodeId}!");
                    PairingSucceeded?.Invoke(record);
                }
            }
            finally
            {
                _rxLock.Release();
            }
        }
        catch (Exception ex)
        {
            PairingFailed?.Invoke($"BLE pairing error: {ex.Message}");
        }
        finally
        {
            deferral.Complete();
        }
    }

    private async Task SendOutgoingAsync(IReadOnlyList<PairingResponder.Outgoing> messages)
    {
        var tx = _tx;
        if (tx is null || messages.Count == 0) return;
        var clients = tx.SubscribedClients;
        if (clients.Count == 0) return;

        foreach (var client in clients)
        {
            var mtu = Math.Clamp((int)client.Session.MaxPduSize, 23, 247);
            foreach (var msg in messages)
            {
                foreach (var pkt in msg.Packets(mtu))
                {
                    try
                    {
                        await tx.NotifyValueAsync(pkt.AsBuffer(), client).AsTask().ConfigureAwait(false);
                    }
                    catch
                    {
                        // Client may have disconnected mid-transfer.
                    }
                }
            }
        }
    }

    public async Task<(bool Ok, string Message)> VerifyRecordAsync(MusePairingRecord record, CancellationToken ct)
    {
        var where = MuseEndpoints.Of(record);
        var req = MuseApi.FetchVmsRequest(record, MuseApi.UserAgent(_appVersion), where.ApiRoot);
        var reply = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (reply is null)
            return (false, "Could not reach Muse servers to verify credentials. Check internet/VPN.");
        if (reply.Status == 401 || reply.Status == 403)
            return (false, $"Muse rejected the credentials (HTTP {reply.Status}).");
        if (reply.Status != 200)
            return (false, $"Unexpected Muse API response (HTTP {reply.Status}).");
        var vms = MuseApi.ParseVms(reply.Body);
        if (vms is null || vms.Count == 0)
            return (false, "Credentials accepted, but no Muse VM was found for this account.");
        return (true, $"Verified ({vms.Count} Muse VM available).");
    }

    public async Task<(bool Ok, MusePairingRecord? Record, string Message)> ImportPairingFileAsync(
        string filePath,
        CancellationToken ct)
    {
        if (!File.Exists(filePath)) return (false, null, "Selected file does not exist.");
        var fi = new FileInfo(filePath);
        if (fi.Length > PairingFileValidator.MaxFileBytes)
            return (false, null, "Pairing file is larger than 64 KiB.");

        var bytes = await File.ReadAllBytesAsync(filePath, ct).ConfigureAwait(false);
        var (record, err) = PairingFileValidator.Parse(bytes);
        if (record is null)
        {
            var msg = err switch
            {
                PairingFileError.TooLarge => "Pairing file exceeds 64 KiB limit.",
                PairingFileError.NotJson => "File is not valid JSON.",
                PairingFileError.MissingField => "Missing required fields (node_id, access_token, refresh_token).",
                PairingFileError.HostNotAllowed => "Pairing file points to an untrusted host outside Muse domains.",
                _ => "Invalid pairing file.",
            };
            return (false, null, msg);
        }

        var check = await VerifyRecordAsync(record, ct).ConfigureAwait(false);
        if (!check.Ok) return (false, null, check.Message);

        if (!_store.Save(record))
            return (false, null, "Failed to encrypt and save pairing credentials via Windows DPAPI.");

        return (true, record, $"Imported and verified {record.NodeId}. You can now delete the plaintext JSON file.");
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        await StopAsync().ConfigureAwait(false);
        _rxLock.Dispose();
    }
}
