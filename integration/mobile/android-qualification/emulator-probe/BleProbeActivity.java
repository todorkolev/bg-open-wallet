package bg.openwallet.bleprobe;

import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattServer;
import android.bluetooth.BluetoothGattServerCallback;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.os.Bundle;
import android.os.ParcelUuid;
import android.util.Log;
import java.util.Collections;
import java.util.UUID;

public final class BleProbeActivity extends Activity {
    private static final String TAG = "BGOW_BLE";
    private static final UUID SERVICE = UUID.fromString("84aee905-14a6-4ce9-96ae-fec062450c01");
    private static final UUID CHARACTERISTIC = UUID.fromString("84aee905-14a6-4ce9-96ae-fec062450c02");
    private BluetoothGattServer server;
    private BluetoothLeScanner scanner;
    private BluetoothGatt client;
    private ScanCallback scanCallback;
    private boolean connected;

    private static void event(String message) { Log.i(TAG, message); }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        String role = getIntent().getStringExtra("role");
        event("START role=" + role);
        try {
            if ("network".equals(role)) { network(); return; }
            BluetoothManager manager = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
            BluetoothAdapter adapter = manager.getAdapter();
            if (adapter == null || !adapter.isEnabled()) {
                event("ADAPTER_UNAVAILABLE");
                return;
            }
            if ("advertise".equals(role)) advertise(manager, adapter);
            else if ("scan".equals(role)) scan(adapter);
            else event("INVALID_ROLE");
        } catch (RuntimeException error) {
            event("EXCEPTION " + error.getClass().getSimpleName() + ":" + error.getMessage());
        }
    }

    private void advertise(BluetoothManager manager, BluetoothAdapter adapter) {
        BluetoothLeAdvertiser advertiser = adapter.getBluetoothLeAdvertiser();
        if (advertiser == null) { event("ADVERTISER_UNAVAILABLE"); return; }
        server = manager.openGattServer(this, new BluetoothGattServerCallback() {
            @Override public void onServiceAdded(int status, BluetoothGattService service) {
                event("GATT_SERVICE_ADDED status=" + status);
                if (status != BluetoothGatt.GATT_SUCCESS) return;
                AdvertiseSettings settings = new AdvertiseSettings.Builder()
                    .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                    .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
                    .setConnectable(true).build();
                AdvertiseData data = new AdvertiseData.Builder()
                    .addServiceUuid(new ParcelUuid(SERVICE)).build();
                advertiser.startAdvertising(settings, data, new AdvertiseCallback() {
                    @Override public void onStartSuccess(AdvertiseSettings actual) { event("ADVERTISE_OK"); }
                    @Override public void onStartFailure(int code) { event("ADVERTISE_FAIL code=" + code); }
                });
            }
            @Override public void onCharacteristicReadRequest(BluetoothDevice device,
                    int requestId, int offset, BluetoothGattCharacteristic characteristic) {
                server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset,
                    new byte[] {0x42, 0x47, 0x4f, 0x57});
            }
        });
        if (server == null) { event("GATT_SERVER_UNAVAILABLE"); return; }
        BluetoothGattService service = new BluetoothGattService(SERVICE,
            BluetoothGattService.SERVICE_TYPE_PRIMARY);
        service.addCharacteristic(new BluetoothGattCharacteristic(CHARACTERISTIC,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ));
        if (!server.addService(service)) event("GATT_ADD_SERVICE_FAILED");
    }

    private void scan(BluetoothAdapter adapter) {
        scanner = adapter.getBluetoothLeScanner();
        if (scanner == null) { event("SCANNER_UNAVAILABLE"); return; }
        ScanFilter filter = new ScanFilter.Builder().setServiceUuid(new ParcelUuid(SERVICE)).build();
        ScanSettings settings = new ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build();
        scanCallback = new ScanCallback() {
            @Override public void onScanResult(int callbackType, ScanResult result) {
                if (connected) return;
                connected = true;
                event("SCAN_OK address=" + result.getDevice().getAddress());
                scanner.stopScan(this);
                client = result.getDevice().connectGatt(BleProbeActivity.this, false,
                    new BluetoothGattCallback() {
                        @Override public void onConnectionStateChange(BluetoothGatt gatt,
                                int status, int state) {
                            event("GATT_CONNECTION status=" + status + " state=" + state);
                            if (status == BluetoothGatt.GATT_SUCCESS &&
                                    state == BluetoothProfile.STATE_CONNECTED) {
                                event("GATT_CONNECTED");
                                gatt.discoverServices();
                            }
                        }
                        @Override public void onServicesDiscovered(BluetoothGatt gatt, int status) {
                            event("GATT_SERVICES status=" + status +
                                " found=" + (gatt.getService(SERVICE) != null));
                            if (status == BluetoothGatt.GATT_SUCCESS &&
                                    gatt.getService(SERVICE) != null) event("GATT_SERVICE_DISCOVERED");
                        }
                    });
            }
            @Override public void onScanFailed(int code) { event("SCAN_FAIL code=" + code); }
        };
        scanner.startScan(Collections.singletonList(filter), settings, scanCallback);
        event("SCAN_STARTED");
    }


    private void network() {
        new Thread(() -> {
            try {
                String host = getIntent().getStringExtra("host");
                String expectedAddress = getIntent().getStringExtra("address");
                String address = java.net.InetAddress.getByName(host).getHostAddress();
                if (!address.equals(expectedAddress)) { event("DNS_FAIL address=" + address); return; }
                event("DNS_RESULT host=" + host + " address=" + address);
                java.security.KeyStore store = java.security.KeyStore.getInstance("AndroidCAStore");
                store.load(null);
                java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
                java.util.Enumeration<String> aliases = store.aliases();
                while (aliases.hasMoreElements()) {
                    java.security.cert.Certificate certificate = store.getCertificate(aliases.nextElement());
                    if (certificate == null) continue;
                    byte[] bytes = digest.digest(certificate.getEncoded());
                    StringBuilder hex = new StringBuilder();
                    for (byte b : bytes) hex.append(String.format("%02x", b & 0xff));
                    if (hex.toString().equals(getIntent().getStringExtra("rootsha"))) {
                        event("OS_CA_FOUND sha256=" + hex);
                        return;
                    }
                }
                event("OS_CA_MISSING");
            } catch (Exception error) {
                event("NETWORK_EXCEPTION " + error.getClass().getSimpleName() + ":" + error.getMessage());
            }
        }).start();
    }

    @Override protected void onDestroy() {
        if (client != null) client.close();
        if (scanner != null && scanCallback != null) scanner.stopScan(scanCallback);
        if (server != null) server.close();
        super.onDestroy();
    }
}
