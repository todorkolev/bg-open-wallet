#!/usr/bin/env python3
"""Drive the verifier's synthetic exchange on a running Android API 37 emulator."""

import argparse
from pathlib import Path
import re
import struct
import subprocess
import xml.etree.ElementTree as ET

PACKAGE = "bg.openwallet.verifier"
ACTIVITY = f"{PACKAGE}/.MainActivity"
WINDOW_DUMP = "/data/local/tmp/bgow-verifier-window.xml"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default="emulator-5588")
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path, required=True)
    args = parser.parse_args()

    def adb(*argv):
        return subprocess.check_output([args.adb, "-s", args.serial, *argv], timeout=45)

    def shell(*argv):
        return adb("shell", *argv).decode()

    def snapshot(*tags, texts=()):
        shell("uiautomator", "dump", WINDOW_DUMP)
        nodes = list(ET.fromstring(shell("cat", WINDOW_DUMP)).iter("node"))
        indexed = {item.get("resource-id"): item for item in nodes}
        for tag in tags:
            assert tag in indexed, f"Accessibility tag missing: {tag}"
        for text in texts:
            assert any(text in value for item in nodes for value in item.attrib.values()), text
        return indexed

    def click(indexed, tag):
        item = indexed[tag]
        left, top, right, bottom = map(int, re.findall(r"\d+", item.get("bounds")))
        assert right > left and bottom > top, tag
        shell("input", "tap", str((left + right) // 2), str((top + bottom) // 2))

    def capture(filename):
        image = adb("exec-out", "screencap", "-p")
        assert image.startswith(b"\x89PNG\r\n\x1a\n"), filename
        assert struct.unpack_from(">II", image, 16) == (1080, 2400), filename
        (args.screenshots / filename).write_bytes(image)

    def start_app(*extras):
        shell("am", "force-stop", PACKAGE)
        shell("am", "start", "-W", "-n", ACTIVITY, *extras)

    def open_check(home=None, scenario=None):
        if home is None:
            home = snapshot("verifier_home")
        if scenario:
            click(home, "verifier_fixture_picker")
            option = f"verifier_fixture_{scenario}"
            click(snapshot(option), option)
            home = snapshot("verifier_home")
        click(home, "verifier_start_age_check")
        click(snapshot("verifier_exchange"), "verifier_exchange_confirm")

    def result(outcome, *texts):
        nodes = snapshot(outcome, "verifier_erasure_status", "verifier_protocol_details", texts=texts)
        assert "verifier_banner" not in nodes
        assert not any("bgow.age-check.demo.readerauth.v1" in str(node.attrib) for node in nodes.values())
        return nodes

    assert shell("getprop", "ro.build.version.sdk").strip() == "37"
    args.screenshots.mkdir(parents=True, exist_ok=True)
    adb("install", "-r", str(args.apk))
    shell("input", "keyevent", "82")
    shell("logcat", "-c")
    start_app()
    snapshot("verifier_home")
    windows = shell("dumpsys", "window", "windows")
    app_window = next(
        item for item in windows.split("Window #")
        if f"{PACKAGE}/{PACKAGE}.MainActivity" in item.partition("\n")[0]
    )
    assert re.search(r"\bSECURE\b", app_window), "FLAG_SECURE is absent on default launch"
    start_app("--ez", "bg.openwallet.debug.ALLOW_SYNTHETIC_CAPTURE", "true")

    home = snapshot("verifier_home", texts=("Проверка на място", "Навършени 18 години"))
    assert "verifier_banner" not in home
    capture("verifier-home-bg.png")
    open_check(home)
    approved = result(
        "verifier_result",
        "Пълнолетието е потвърдено",
        "Данните от обмена са изтрити",
    )
    assert not any("Установена сесия" in str(node.attrib) for node in approved.values())
    capture("verifier-result-bg.png")
    click(approved, "verifier_protocol_details")
    expanded = snapshot("verifier_protocol_details", texts=("Установена сесия", "Скрий техническите подробности"))
    click(expanded, "verifier_protocol_details")
    click(snapshot("verifier_result"), "verifier_new_check")

    for fixture, reason in (
        ("foreign_root", "не е в списъка с доверени издатели"),
        ("reader_auth_unset", "няма настроено удостоверяване"),
        ("null_certificate", "не предостави сертификат"),
        ("expired_certificate", "сертификата на проверяващия е изтекъл"),
    ):
        open_check(scenario=fixture)
        refused = result("verifier_refusal", "Проверката е отказана", reason, "Данните от обмена са изтрити")
        if fixture == "foreign_root":
            capture("verifier-refusal-bg.png")
        click(refused, "verifier_new_check")

    click(snapshot("verifier_home"), "verifier_locale_en")
    home_en = snapshot("verifier_home", texts=("Proximity check", "Age 18 or older"))
    open_check(home_en, scenario="under_18")
    unconfirmed_en = result("verifier_result", "Age 18 or older not confirmed", "Exchange data erased")
    click(unconfirmed_en, "verifier_locale_bg")
    unconfirmed_bg = result("verifier_result", "Пълнолетието не е потвърдено")
    click(unconfirmed_bg, "verifier_new_check")

    assert shell("run-as", PACKAGE, "id").startswith("uid=")
    permissions = shell("dumpsys", "package", PACKAGE).partition("requested permissions:")[2]
    requested = permissions.partition("install permissions:")[0]
    declared = set(re.findall(r"^[ \t]+([a-zA-Z0-9_.]+)[ \t]*$", requested, re.M))
    # API 37 omits permissions restricted to Android 11 and older.
    assert declared == {
        "android.permission.CAMERA",
        "android.permission.NFC",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BLUETOOTH_CONNECT",
    }, f"Unexpected verifier permissions: {declared}"
    for store in ("files", "cache", "code_cache", "databases", "shared_prefs", "no_backup"):
        files = shell("run-as", PACKAGE, "find", store, "-type", "f", "2>/dev/null", "||", "true").splitlines()
        for file in files:
            # AndroidX ProfileInstaller records only install state, sizes and timestamps.
            blob = adb("exec-out", "run-as", PACKAGE, "cat", file)
            if file == "files/profileInstalled":
                assert len(blob) == 24 and struct.unpack_from(">I", blob)[0] == 1, file
            else:
                assert file == "files/profileinstaller_profileWrittenFor_lastUpdateTime.dat" and len(blob) == 8, file
    logs = shell("logcat", "-d", "--pid", shell("pidof", PACKAGE).strip())
    assert not re.search(r"mdoc:[A-Za-z0-9_-]{16}|SessionTranscript|DeviceResponse|bgow-canary-", logs)
    shell("rm", WINDOW_DUMP)
    print("PASS API 37 • secure default • BG/EN • positive and empty proof • four refusals • erasure • app files and logs")


if __name__ == "__main__":
    main()
