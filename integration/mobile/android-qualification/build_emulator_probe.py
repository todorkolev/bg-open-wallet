#!/usr/bin/env python3
"""Build the disposable Android emulator probe with the pinned offline SDK/JDK."""
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import sys
import zipfile


def run(*args: object) -> str:
    done = subprocess.run([str(arg) for arg in args], check=True, capture_output=True, text=True, timeout=120)
    return done.stdout


def build(sdk: Path, jdk: Path, destination: Path) -> Path:
    source = Path(__file__).parent / "emulator-probe"
    tools = sdk / "build-tools/37.0.0"
    android_jar = sdk / "platforms/android-37.0/android.jar"
    classes = destination / "classes"
    dex = destination / "dex"
    classes.mkdir(parents=True, exist_ok=False)
    dex.mkdir()
    run(jdk / "bin/javac", "--release", 17, "-cp", android_jar, "-d", classes,
        source / "BleProbeActivity.java")
    unsigned = destination / "unsigned.apk"
    run(tools / "aapt2", "link", "-o", unsigned, "-I", android_jar,
        "--manifest", source / "AndroidManifest.xml", "--min-sdk-version", 29,
        "--target-sdk-version", 37)
    run(tools / "d8", "--lib", android_jar, "--min-api", 29, "--output", dex,
        *sorted(classes.rglob("*.class")))
    with zipfile.ZipFile(unsigned, "a") as archive:
        archive.write(dex / "classes.dex", "classes.dex")
    aligned = destination / "aligned.apk"
    run(tools / "zipalign", "-f", 4, unsigned, aligned)
    keystore = destination / "probe.jks"
    run(jdk / "bin/keytool", "-genkeypair", "-alias", "probe", "-keystore", keystore,
        "-storepass", "testtest", "-keypass", "testtest", "-dname", "CN=BGOW Emulator Probe",
        "-keyalg", "RSA", "-keysize", 2048, "-validity", 1, "-noprompt")
    apk = destination / "emulator-probe.apk"
    run(tools / "apksigner", "sign", "--ks", keystore, "--ks-pass", "pass:testtest",
        "--key-pass", "pass:testtest", "--out", apk, aligned)
    run(tools / "apksigner", "verify", apk)
    return apk


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: build_emulator_probe.py SDK JDK EMPTY_DESTINATION")
    path = build(*(Path(arg) for arg in sys.argv[1:]))
    print(path, hashlib.sha256(path.read_bytes()).hexdigest())
