# DEC-030 KVM emulator lane

Use an isolated run directory on a filesystem with at least 10 GiB free beyond
the estimated AVD growth (the driver requires 6 GiB per instance). Supply the
accepted pinned SDK/JDK trees, a live run-scoped split resolver, and the
bootstrap-validated synthetic transport root. The resolver must answer the
exact `bg-open-wallet.test` zone without public fallback and preserve the
declared out-of-zone route; this lane verifies that its named run host resolves
*inside* each emulator. It does not create or certify the resolver or root.

```sh
cd /workspaces/bg-open-wallet
python3 -m scripts.platform.android_emulator_lane smoke \
  --sdk /absolute/pinned/sdk --jdk /absolute/pinned/jdk \
  --run-dir /absolute/scratch/run-83 --run-id bgow83a2 --count 2 \
  --dns-server 127.0.0.1 --dns-host wallet.bg-open-wallet.test \
  --dns-address 192.0.2.44 --root-pem /absolute/run/transport-root.pem
integration/mobile/android-qualification/qualification-harness-v1 \
  emulator-row /absolute/scratch/run-83/emulator-receipt.json \
  /absolute/scratch/run-83/emulator-row.tsv "$PWD"
```

`smoke` starts and stops one or two fresh pinned Android 37 x86_64 AVDs,
waits for `adb` and `sys.boot_completed=1`, rejects missing KVM, verifies
installed SDK tree digests against `scripts/build/toolchains.lock.json`,
installs the exact run CA in the Android 37 Conscrypt zygote namespace, and
uses a small APK to check device-side DNS and `AndroidCAStore`. With two
instances it requires real BLE advertise, scan and GATT service discovery.
It removes the CA mount, temporary root, probe APK and AVDs, and checks that
both adb serials disappear. Any failed check exits nonzero; only successful
teardown writes an admissible receipt. Run files retain emulator logs and the
receipt. `--count 1` records `NOT_RUN_ONE_INSTANCE` for BLE.

For a human demo use `start` with the same arguments, then `stop --run-dir
/absolute/scratch/run-83` after the demo; `stop` completes the receipt.
The driver owns only its AVDs and device CA state. The run resolver and
transport root are manager inputs, and their lifecycle is handled by the
run environment. Use unique run IDs/ports; the default ports are 5554 and
5556, and `--port-base` can select another even starting port.

The emitted class is `HARDWARE_ACCELERATED_KVM_EMULATOR` with
`assurance_claim: NONE` and `production_use: PROHIBITED`. The physical
qualification command and device policy remain separate. This negative
control must fail and must not create a physical row:

```sh
integration/mobile/android-qualification/qualification-harness-v1 \
  physical-row /absolute/scratch/run-83/emulator-receipt.json \
  /absolute/scratch/run-83/forbidden-physical-row.tsv "$PWD"
```

The probe is synthetic engineering evidence only. Wallet/verifier APK
install, upgrade, rollback, Compose semantics/Espresso and the human-visible
activation flow belong to their dependent application tasks.
