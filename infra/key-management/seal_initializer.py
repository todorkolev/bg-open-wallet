#!/usr/bin/env python3
"""One-use, seal-only SoftHSM2 bootstrap. Secret bytes never enter argv/env/logs."""

import argparse
import hashlib
import os
import pty
import re
import select
import stat
import subprocess
import sys
import time
from pathlib import Path
from image_classes import required_image

INIT_IMAGE = required_image("BGOW_SEAL_INIT_IMAGE")
TOKEN_PATH = "/var/lib/softhsm/tokens"
MODULE = "/usr/lib/softhsm/libsofthsm2.so"
SOFTHSM_CONFIG = Path(__file__).resolve().parent / "softhsm-seal.conf"


def secret_dir(path: Path) -> int:
    resolved = path.resolve(strict=False)
    if not str(resolved).startswith("/dev/shm/"):
        raise RuntimeError("seal secret directory must be below /dev/shm")
    path.mkdir(mode=0o700)
    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        dir_stat = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_stat.st_mode) or stat.S_IMODE(dir_stat.st_mode) != 0o700:
            raise RuntimeError("seal secret directory mode is not 0700")
        fs_type = subprocess.check_output(
            ["stat", "-f", "-c", "%T", f"/proc/self/fd/{dir_fd}"], text=True, pass_fds=(dir_fd,)
        ).strip()
        if fs_type != "tmpfs":
            raise RuntimeError("seal secret directory is not tmpfs")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def run_with_tty(command: list[str], pin: bytes, prompts: int) -> bytes:
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    finally:
        os.close(slave)
    output = bytearray()
    seen = 0
    deadline = time.monotonic() + 60
    try:
        while True:
            if time.monotonic() > deadline:
                process.kill()
                raise RuntimeError("seal initializer prompt timeout")
            if not select.select([master], [], [], 0.2)[0]:
                if process.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
            while seen < prompts and re.search(rb"PIN:\s*$", output, re.I):
                seen += 1
                os.write(master, pin + b"\n")
                output.clear()
        exit_code = process.wait(timeout=5)
        if exit_code != 0 or seen != prompts:
            tail = bytes(output).replace(pin, b"<redacted>")[-200:].decode("utf-8", "replace")
            raise RuntimeError(
                f"seal initializer refused at {command[command.index('--entrypoint') + 1]} "
                f"(exit {exit_code}, prompts {seen}/{prompts}, sanitized tail {tail!r}); whole-run rebuild required"
            )
        return bytes(output)
    finally:
        os.close(master)


def docker_command(volume: str, entrypoint: str, args: list[str]) -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216",
        "--mount", f"type=volume,src={volume},dst={TOKEN_PATH}",
        "--mount", f"type=bind,src={SOFTHSM_CONFIG},dst=/opt/bgow/softhsm2.conf,readonly",
        "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf",
        "--entrypoint", entrypoint, INIT_IMAGE, *args,
    ]


def seal_token_label(run_id: str) -> str:
    readable = f"{run_id}-openbao-seal"
    if len(readable) <= 32:
        return readable
    return "bgow" + hashlib.sha256(readable.encode("ascii")).hexdigest()[:28]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--volume", required=True)
    parser.add_argument("--secret-dir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.run_id):
        raise RuntimeError("invalid run ID")
    if not re.fullmatch(r"bgow-[a-z0-9_-]{1,90}-seal", args.volume):
        raise RuntimeError("invalid seal volume name")
    if subprocess.run(["docker", "volume", "inspect", args.volume], capture_output=True).returncode == 0:
        raise RuntimeError("seal volume already exists; whole-run rebuild required")
    dir_fd = secret_dir(args.secret_dir)
    pin_file = args.secret_dir / "openbao-seal-pin"
    pin = os.urandom(32).hex().encode("ascii")
    pin_written = False
    try:
        descriptor = os.open(
            "openbao-seal-pin",
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        pin_written = True
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(pin)
            if stat.S_IMODE(os.fstat(handle.fileno()).st_mode) != 0o600:
                raise RuntimeError("seal PIN file mode is not 0600")
        label = seal_token_label(args.run_id)
        subprocess.run(["docker", "volume", "create", "--label", "bgow.owner=BGOW-001.151", args.volume],
                       check=True, stdout=subprocess.DEVNULL)
        run_with_tty(docker_command(args.volume, "/usr/bin/softhsm2-util",
                                    ["--init-token", "--free", "--label", label]), pin, 4)
        run_with_tty(docker_command(args.volume, "/usr/bin/pkcs11-tool",
                                    ["--module", MODULE, "--token-label", label, "--login", "--keygen",
                                     "--key-type", "aes:32", "--label", "syn-openbao-seal",
                                     "--private", "--sensitive"]), pin, 1)
        inventory = run_with_tty(docker_command(args.volume, "/usr/bin/pkcs11-tool",
                                                ["--module", MODULE, "--token-label", label, "--login",
                                                 "--list-objects"]), pin, 1)
        if inventory.count(b"Secret Key Object") != 1 or b"never extractable" not in inventory or b"always sensitive" not in inventory:
            raise RuntimeError("seal token inventory failed; whole-run rebuild required")
        init_fd = os.open(
            "initialized",
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        os.close(init_fd)
        print(f"seal_initialized={label} volume={args.volume} pin_file={pin_file}")
    except BaseException:
        if pin_written:
            try:
                os.unlink("openbao-seal-pin", dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        raise
    finally:
        os.close(dir_fd)


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        print(f"seal_initializer: {failure}", file=sys.stderr)
        raise SystemExit(1) from None
