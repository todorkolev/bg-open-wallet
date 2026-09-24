#!/usr/bin/env python3
"""Admit a DEC-030 emulator receipt without changing the physical-device gate."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import json
from pathlib import Path
import sys

EMULATOR = "HARDWARE_ACCELERATED_KVM_EMULATOR"
PHYSICAL = "MANAGED_ANDROID_PHYSICAL_DEVICE"
PACKAGES = (
    "build-tools;37.0.0",
    "platform-tools",
    "emulator",
    "platforms;android-37.0",
    "system-images;android-37.0;google_apis;x86_64",
)


def admit(receipt: Path, root: Path) -> dict:
    value = json.loads(receipt.read_text(encoding="utf-8"))
    if set(value) != {
        "schema_version", "input_class", "assurance_claim", "production_use",
        "toolchain_lock_sha256", "packages", "kvm", "instances", "ble",
        "resolver", "trust", "teardown", "run_id", "root_der_sha256",
        "probe_apk_sha256", "dns_server", "dns_host", "dns_address",
    }:
        raise ValueError("EMULATOR_RECEIPT_SHAPE")
    if (value["schema_version"], value["input_class"], value["assurance_claim"],
            value["production_use"]) != (1, EMULATOR, "NONE", "PROHIBITED"):
        raise ValueError("EMULATOR_CLASS_OR_CLAIM")
    lock = root / "scripts/build/toolchains.lock.json"
    if value["toolchain_lock_sha256"] != hashlib.sha256(lock.read_bytes()).hexdigest():
        raise ValueError("EMULATOR_LOCK_BINDING")
    expected = {
        p["package_id"]: (p["revision"], p["archive_sha256"], p["tree_sha256"])
        for p in json.loads(lock.read_text())["android_foundation"]["sdk_packages"]
        if p["package_id"] in PACKAGES
    }
    if set(expected) != set(PACKAGES) or not isinstance(value["packages"], list):
        raise ValueError("EMULATOR_PACKAGE_SET")
    actual = {}
    for package in value["packages"]:
        if set(package) != {"package_id", "revision", "archive_sha256", "tree_sha256"}:
            raise ValueError("EMULATOR_PACKAGE_SHAPE")
        package_id = package["package_id"]
        if package_id in actual:
            raise ValueError("EMULATOR_PACKAGE_DUPLICATE")
        actual[package_id] = (package["revision"], package["archive_sha256"], package["tree_sha256"])
    if actual != expected:
        raise ValueError("EMULATOR_PACKAGE_BINDING")
    if (not isinstance(value["kvm"], str) or
            re.fullmatch(r"KVM \(version [0-9]+\) is installed and usable\.", value["kvm"]) is None or
            not isinstance(value["instances"], list) or len(value["instances"]) not in (1, 2)):
        raise ValueError("EMULATOR_KVM_OR_COUNT")
    if (not isinstance(value["run_id"], str) or
            re.fullmatch(r"[a-z0-9]{8,32}", value["run_id"]) is None or
            any(not isinstance(value[key], str) or re.fullmatch(r"[0-9a-f]{64}", value[key]) is None
                for key in ("root_der_sha256", "probe_apk_sha256")) or
            not isinstance(value["dns_host"], str) or
            re.fullmatch(r"[a-z0-9.-]+\.bg-open-wallet\.test", value["dns_host"]) is None):
        raise ValueError("EMULATOR_RUN_BINDING")
    for key in ("dns_server", "dns_address"):
        try:
            ipaddress.IPv4Address(value[key])
        except (ValueError, ipaddress.AddressValueError):
            raise ValueError("EMULATOR_DNS_BINDING") from None
    serials = set()
    for instance in value["instances"]:
        if set(instance) != {"serial", "api", "abi", "boot_completed", "adb_state", "qemu"}:
            raise ValueError("EMULATOR_INSTANCE_SHAPE")
        if (instance["api"], instance["abi"], instance["boot_completed"],
                instance["adb_state"], instance["qemu"]) != ("37", "x86_64", "1", "device", "1"):
            raise ValueError("EMULATOR_NOT_READY")
        if instance["serial"] in serials or not str(instance["serial"]).startswith("emulator-"):
            raise ValueError("EMULATOR_SERIAL")
        serials.add(instance["serial"])
    if value["resolver"] != "VERIFIED_IN_EMULATOR" or value["trust"] != "OS_CA_FOUND":
        raise ValueError("EMULATOR_RESOLVER_OR_TRUST")
    if value["teardown"] != "VERIFIED_REMOVED":
        raise ValueError("EMULATOR_TEARDOWN")
    ble = value["ble"]
    if len(serials) == 2:
        if ble != "ADVERTISE_SCAN_GATT_OK":
            raise ValueError("EMULATOR_BLE_NOT_PROVEN")
    elif ble != "NOT_RUN_ONE_INSTANCE":
        raise ValueError("EMULATOR_BLE_CLASS")
    return value


def main() -> int:
    if len(sys.argv) != 5 or sys.argv[1] not in ("emulator-row", "physical-row"):
        print("usage: emulator_input.py emulator-row|physical-row RECEIPT OUTPUT REPOSITORY_ROOT", file=sys.stderr)
        return 2
    operation, receipt, output, root = sys.argv[1:]
    try:
        value = admit(Path(receipt), Path(root))
        if operation == "physical-row":
            raise ValueError("PHYSICAL_HARDWARE_ROW_FROM_EMULATOR_REFUSED")
        path = Path(output)
        with path.open("x", encoding="utf-8") as stream:
            stream.write(
                "input_class\tassurance_claim\ttoolchain_lock_sha256\n"
                f"{EMULATOR}\tNONE\t{value["toolchain_lock_sha256"]}\n"
            )
        print("EMULATOR_QUALIFICATION_INPUT_ADMITTED")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
