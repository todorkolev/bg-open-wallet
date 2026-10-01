#!/usr/bin/env python3
"""Disposable, live TLS 1.3 edge over its isolated non-exportable PKCS#11 key."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import threading
import time
from image_classes import required_image

from docker_absent import absent

from seal_initializer import run_with_tty


EDGE_IMAGE = required_image("BGOW_EDGE_IMAGE")
INIT_IMAGE = required_image("BGOW_SEAL_INIT_IMAGE")
MODULE = "/usr/lib/softhsm/libsofthsm2.so"
SOURCE = Path(__file__).resolve().parent


def docker(*args: str, pin: bytes = b"", check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=90)
    if check and result.returncode:
        detail = result.stderr[-400:].replace(pin.decode("ascii"), "<redacted>") if pin else result.stderr[-400:]
        raise RuntimeError(f"docker {args[0]} exit {result.returncode}: {detail}")
    return result


def token_command(volume: str, entrypoint: str, args: list[str]) -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
        "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
        "--mount", f"type=bind,src={SOURCE / 'softhsm-broker.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
        "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf",
        "--entrypoint", entrypoint, INIT_IMAGE, *args,
    ]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--provider-debug", action="store_true")
    parser.add_argument("--softhsm-syslog", action="store_true")
    args = parser.parse_args()
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    run = "b151e" + secrets.token_hex(4)
    root = Path("/dev/shm") / run
    secret_dir = root / "edge-secret"
    cert_dir = root / "cert"
    volume = "bgow-" + run + "-transport-tls-edge"
    empty_key_volume = "bgow-" + run + "-transport-tls-edge-empty-key"
    network = run + "-net"
    container = run + "-edge"
    label = run + "-edge"
    # Pinned pkcs11-provider v1.0 reads at most 31 bytes from a PIN file.
    pin = secrets.token_urlsafe(22).encode("ascii")
    report: dict[str, object] = {"run_id": run, "result": "FAIL", "tests": {}}
    created_volume = created_empty_key_volume = created_network = False
    syslog_socket = None
    syslog_thread = None
    syslog_stop = threading.Event()
    syslog_messages: list[str] = []
    try:
        root.mkdir(mode=0o700)
        secret_dir.mkdir(mode=0o700)
        cert_dir.mkdir(mode=0o700)
        if subprocess.check_output(["stat", "-f", "-c", "%T", str(root)], text=True).strip() != "tmpfs":
            raise RuntimeError("edge state is not tmpfs")
        pin_path = secret_dir / "transport-edge-pin"
        fd = os.open(pin_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pin + b"\n")
        if stat.S_IMODE(pin_path.stat().st_mode) != 0o600:
            raise RuntimeError("edge PIN is not 0600")

        docker("volume", "create", volume)
        created_volume = True
        docker("network", "create", "--internal", network)
        created_network = True
        run_with_tty(token_command(volume, "/usr/bin/softhsm2-util", [
            "--init-token", "--free", "--label", label,
        ]), pin, 4)
        run_with_tty(token_command(volume, "/usr/bin/pkcs11-tool", [
            "--module", MODULE, "--token-label", label, "--login", "--keypairgen",
            "--key-type", "EC:prime256v1", "--label", "transport-tls-edge-signer", "--id", "01",
            "--usage-sign", "--private", "--sensitive",
        ]), pin, 1)
        inventory = run_with_tty(token_command(volume, "/usr/bin/pkcs11-tool", [
            "--module", MODULE, "--token-label", label, "--login", "--list-objects",
        ]), pin, 1)
        if inventory.count(b"Private Key Object") != 1 or inventory.count(b"Public Key Object") != 1:
            raise RuntimeError("edge token did not contain exactly one keypair")
        if b"never extractable" not in inventory or b"always sensitive" not in inventory:
            raise RuntimeError("edge private object is not non-exportable")
        report["tests"]["isolated_single_nonexportable_edge_key"] = "PASS"

        key_uri = f"pkcs11:token={label};object=transport-tls-edge-signer;type=private"
        token_mount = ["--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens"]
        mounts = [
            "--mount", f"type=bind,src={secret_dir},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={SOURCE / 'edge-openssl.cnf'},dst=/opt/bgow/openssl.cnf,readonly",
        ]
        if args.softhsm_syslog:
            syslog_path = root / "dev-log"
            syslog_socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            syslog_socket.bind(str(syslog_path))
            syslog_path.chmod(0o600)
            syslog_socket.settimeout(0.2)

            def collect_syslog() -> None:
                while True:
                    try:
                        syslog_messages.append(syslog_socket.recv(8192).decode("utf-8", "replace"))
                    except socket.timeout:
                        if syslog_stop.is_set():
                            return
                    except OSError:
                        return

            syslog_thread = threading.Thread(target=collect_syslog)
            syslog_thread.start()
        certificate_run = docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--tmpfs", "/var/lib/softhsm:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
            *(["-e", "PKCS11_PROVIDER_DEBUG=file:/dev/stderr,level:2"] if args.provider_debug else []),
            *token_mount, *mounts,
            *(["--mount", f"type=bind,src={syslog_path},dst=/dev/log"] if args.softhsm_syslog else []),
            "--mount", f"type=bind,src={cert_dir},dst=/out",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
            "--entrypoint", "/opt/bgow/edge-cert-signer", EDGE_IMAGE,
            key_uri, "/out/cert.pem",
            pin=pin, check=False,
        )
        signer_output = (certificate_run.stdout + "\n" + certificate_run.stderr).replace(
            pin.decode("ascii"), "<redacted-pin>")
        args.evidence.with_suffix(".cert-signer.log").write_text(signer_output)
        report["certificate_signer_native_exit"] = certificate_run.returncode
        if args.softhsm_syslog:
            syslog_stop.set()
            syslog_thread.join(timeout=2)
            syslog_socket.close()
            syslog_socket = None
            syslog = "\n".join(syslog_messages)
            syslog = syslog.replace(pin.decode("ascii"), "<redacted-pin>")
            syslog = re.sub(r"\b[0-9a-fA-F]{64}\b", "<redacted-64hex>", syslog)
            syslog = re.sub(r"(?i)(pin-value[=:]\s*)[^;\s]+", r"\1<redacted-pin>", syslog)
            args.evidence.parent.mkdir(parents=True, exist_ok=True)
            syslog_output = args.evidence.with_suffix(".softhsm-syslog.log")
            syslog_output.write_text(syslog + "\n")
            report["softhsm_syslog_log"] = str(syslog_output)
        if args.provider_debug:
            debug = certificate_run.stdout + "\n" + certificate_run.stderr
            debug = debug.replace(pin.decode("ascii"), "<redacted-pin>")
            debug = re.sub(r"\b[0-9a-fA-F]{64}\b", "<redacted-64hex>", debug)
            debug = re.sub(r"(?i)(pin-value[=:]\s*)[^;\s]+", r"\1<redacted-pin>", debug)
            args.evidence.parent.mkdir(parents=True, exist_ok=True)
            debug_path = args.evidence.with_suffix(".provider-debug.log")
            debug_path.write_text(debug)
            report["provider_debug_log"] = str(debug_path)
        if certificate_run.returncode:
            detail = certificate_run.stderr[-400:].replace(pin.decode("ascii"), "<redacted-pin>")
            raise RuntimeError(f"provider-backed openssl req exit {certificate_run.returncode}: {detail}")
        certificate = cert_dir / "cert.pem"
        if not certificate.is_file() or b"PRIVATE KEY" in certificate.read_bytes():
            raise RuntimeError("edge certificate contains private material")
        config = root / "nginx.conf"
        config.write_text(
            "env SOFTHSM2_CONF;\nworker_processes 1;\nerror_log /dev/stderr info;\npid /tmp/nginx.pid;\n"
            "events { worker_connections 32; }\n"
            f'http {{ map $ssl_server_name $edge_store_key {{ default "store:{key_uri}"; }}\n'
            "access_log off; server { listen 8443 ssl; server_name edge.bgow.test;\n"
            "ssl_protocols TLSv1.3; ssl_conf_command SignatureAlgorithms ecdsa_secp256r1_sha256;\n"
            "ssl_certificate /run/cert/cert.pem;\n"
            "ssl_certificate_key $edge_store_key;\n"
            "location / { return 204; } } }\n",
            encoding="ascii",
        )
        config.chmod(0o600)

        def start_edge(token_volume: str | None = volume, provider_config: Path = SOURCE / "edge-openssl.cnf",
                       writable_parent: bool = True) -> None:
            edge_mounts = ["--mount", f"type=bind,src={secret_dir},dst=/run/secrets,readonly"]
            if token_volume is not None:
                edge_mounts += ["--mount", f"type=volume,src={token_volume},dst=/var/lib/softhsm/tokens"]
            edge_mounts += ["--mount", f"type=bind,src={provider_config},dst=/opt/bgow/openssl.cnf,readonly"]
            started = docker(
                "run", "-d", "--name", container, "--network", network,
                "--network-alias", "edge", "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                *(["--tmpfs", "/var/lib/softhsm:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000"]
                  if writable_parent else []),
                *edge_mounts,
                "--mount", f"type=bind,src={certificate},dst=/run/cert/cert.pem,readonly",
                "--mount", f"type=bind,src={config},dst=/opt/bgow/nginx.conf,readonly",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
                "--tmpfs", "/var/cache/nginx:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
                "--entrypoint", "/usr/sbin/nginx", EDGE_IMAGE,
                "-c", "/opt/bgow/nginx.conf", "-g", "daemon off;",
                pin=pin, check=False,
            )
            if started.returncode != 0 or docker("inspect", container, check=False).returncode != 0:
                raise RuntimeError("edge launcher failed before PKCS#11 control")

        start_edge()
        address = json.loads(docker("inspect", container, "--format", "{{json .NetworkSettings.Networks}}").stdout)[network]["IPAddress"]
        command = [
            "openssl", "s_client", "-brief", "-tls1_3", "-sigalgs", "ecdsa_secp256r1_sha256",
            "-groups", "P-256", "-connect", f"{address}:8443", "-servername", "edge.bgow.test",
            "-CAfile", str(certificate), "-verify_return_error",
        ]
        handshake = None
        for _ in range(20):
            result = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
            if result.returncode == 0 and "Protocol version: TLSv1.3" in result.stderr:
                handshake = result
                break
            time.sleep(0.2)
        if handshake is None or "Signature type: ECDSA" not in handshake.stderr or "Verification: OK" not in handshake.stderr:
            raise RuntimeError("pinned edge did not complete verified TLS 1.3 P-256 ECDSA handshake")
        args.evidence.with_suffix(".tls-client.log").write_text(handshake.stderr)
        report["tls_client_native_exit"] = handshake.returncode
        inspect = docker("inspect", container).stdout
        logs = docker("logs", container, check=False).stdout + docker("logs", container, check=False).stderr
        process = docker("top", container, "-eo", "pid,args").stdout
        if any(pin.decode("ascii") in item for item in (inspect, logs, process)):
            raise RuntimeError("edge PIN escaped into inspect, logs or process arguments")
        mounts_seen = json.loads(docker("inspect", container, "--format", "{{json .Mounts}}").stdout)
        volumes = {entry.get("Name") for entry in mounts_seen if entry.get("Type") == "volume"}
        if volumes != {volume}:
            raise RuntimeError("edge process mounted a non-edge token volume")
        report["tests"]["tls13_p256_certificate_verify_from_edge_token"] = "PASS"
        report["tests"]["edge_no_other_token_or_pin_exposure"] = "PASS"

        docker("kill", "--signal=HUP", container)
        for _ in range(30):
            reload_output = docker("logs", container, check=False)
            reload_logs = reload_output.stdout + reload_output.stderr
            if "exited on signal" in reload_logs or "core dumped" in reload_logs:
                raise RuntimeError("edge worker crashed during configuration reload")
            if (reload_logs.count("start worker process") >= 2 and
                    re.search(r"worker process \d+ exited with code 0", reload_logs)):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("edge worker did not exit cleanly on configuration reload")
        reloaded = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
        if (reloaded.returncode != 0 or "Protocol version: TLSv1.3" not in reloaded.stderr or
                "Signature type: ECDSA" not in reloaded.stderr or "Verification: OK" not in reloaded.stderr):
            raise RuntimeError("new edge worker did not complete verified TLS 1.3 P-256 ECDSA handshake")
        args.evidence.with_suffix(".reload-tls-client.log").write_text(reloaded.stderr)
        report["reload_tls_client_native_exit"] = reloaded.returncode
        report["tests"]["tls13_p256_certificate_verify_after_worker_reload"] = "PASS"

        def stop_edge_gracefully(label: str) -> None:
            if docker("inspect", container, check=False).returncode != 0:
                return
            if docker("inspect", container, "--format", "{{.State.Running}}").stdout.strip() == "true":
                docker("kill", "--signal=QUIT", container)
                exit_code = docker("wait", container).stdout.strip()
                report.setdefault("edge_process_exits", {})[label] = exit_code
                if exit_code != "0":
                    raise RuntimeError(label + " edge process did not exit normally: " + exit_code)
            edge_output = docker("logs", container, check=False)
            redacted = (edge_output.stdout + "\n" + edge_output.stderr).replace(
                pin.decode("ascii"), "<redacted-pin>")
            args.evidence.with_name(args.evidence.stem + "." + label + ".edge.log").write_text(redacted)
            if "exited on signal" in redacted or "core dumped" in redacted:
                raise RuntimeError(label + " Nginx worker crashed during graceful shutdown")
            docker("rm", container)

        stop_edge_gracefully("positive")

        def assert_new_handshake_refused(label: str, token_volume: str | None = volume,
                                         provider_config: Path = SOURCE / "edge-openssl.cnf",
                                         writable_parent: bool = True,
                                         expected_error: str = "") -> None:
            start_edge(token_volume, provider_config, writable_parent)
            if docker("inspect", container, "--format", "{{.State.Running}}").stdout.strip() == "true":
                networks = json.loads(docker("inspect", container, "--format", "{{json .NetworkSettings.Networks}}").stdout)
                negative_command = command.copy()
                negative_command[negative_command.index("-connect") + 1] = f"{networks[network]['IPAddress']}:8443"
                denied = subprocess.run(negative_command, input="", capture_output=True, text=True, timeout=10)
                if denied.returncode == 0 and "Protocol version: TLSv1.3" in denied.stderr:
                    raise RuntimeError(label + " allowed a new TLS handshake")
                report.setdefault("negative_client_exits", {})[label] = denied.returncode
                args.evidence.with_name(args.evidence.stem + "." + label + ".client.log").write_text(
                    denied.stderr.replace(pin.decode("ascii"), "<redacted-pin>"))
            edge_logs = docker("logs", container, check=False)
            if pin.decode("ascii") in edge_logs.stdout + edge_logs.stderr:
                raise RuntimeError(label + " exposed the edge PIN in logs")
            if expected_error not in edge_logs.stdout + edge_logs.stderr:
                raise RuntimeError(label + " failed for an unexpected reason")
            stop_edge_gracefully(label)
            report["tests"][label] = "PASS"

        no_provider_config = root / "no-provider.cnf"
        no_provider_config.write_text(
            "openssl_conf = openssl_init\n[openssl_init]\nproviders = providers\n"
            "[providers]\ndefault = default_provider\n[default_provider]\nactivate = 1\n",
            encoding="ascii",
        )
        no_provider_config.chmod(0o600)
        assert_new_handshake_refused("missing_edge_provider_fails_new_tls_handshake",
                                     provider_config=no_provider_config, expected_error="No store loader found")
        assert_new_handshake_refused("missing_edge_writable_softhsm_parent_fails_initialization",
                                     writable_parent=False, expected_error="Module initialization failed")
        assert_new_handshake_refused("missing_edge_token_fails_new_tls_handshake", token_volume=None,
                                     expected_error="Module initialization failed")

        docker("volume", "create", empty_key_volume)
        created_empty_key_volume = True
        run_with_tty(token_command(empty_key_volume, "/usr/bin/softhsm2-util", [
            "--init-token", "--free", "--label", label,
        ]), pin, 4)
        assert_new_handshake_refused("missing_edge_key_fails_new_tls_handshake",
                                     token_volume=empty_key_volume, expected_error="OSSL_STORE_load() failed")

        pin_path.unlink()
        assert_new_handshake_refused("missing_edge_pin_fails_new_tls_handshake",
                                     expected_error="No store loader found")
        report["result"] = "PASS"
    except Exception as failure:
        edge_output = docker("logs", container, check=False)
        if edge_output.returncode == 0:
            redacted = (edge_output.stdout + "\n" + edge_output.stderr).replace(
                pin.decode("ascii"), "<redacted-pin>")
            args.evidence.with_suffix(".failure.edge.log").write_text(redacted)
        state = docker("inspect", container, "--format", "{{json .State}}", check=False)
        if state.returncode == 0:
            current = json.loads(state.stdout)
            report["edge_failure_state"] = {
                key: current.get(key) for key in ("Status", "ExitCode", "OOMKilled", "Error")
            }
        report["failure"] = str(failure).replace(pin.decode("ascii"), "<redacted>")
        raise
    finally:
        syslog_stop.set()
        if syslog_socket is not None:
            syslog_socket.close()
        if syslog_thread is not None:
            syslog_thread.join(timeout=2)
        docker("rm", "-f", container, check=False)
        if created_network:
            docker("network", "rm", network, check=False)
        if created_volume:
            docker("volume", "rm", volume, check=False)
        if created_empty_key_volume:
            docker("volume", "rm", empty_key_volume, check=False)
        shutil.rmtree(root, ignore_errors=True)
        surfaces = {
            "edge_container_removed": absent(docker("inspect", container, check=False)),
            "edge_network_removed": absent(docker("network", "inspect", network, check=False)),
            "edge_volume_removed": absent(docker("volume", "inspect", volume, check=False)),
            "empty_key_volume_removed": absent(docker("volume", "inspect", empty_key_volume, check=False)),
            "private_state_removed": not root.exists(),
        }
        if args.softhsm_syslog:
            surfaces["syslog_receiver_stopped"] = syslog_thread is None or not syslog_thread.is_alive()
            surfaces["syslog_socket_removed"] = not (root / "dev-log").exists()
        report["teardown"] = {"surfaces": surfaces, "result": "PASS" if all(surfaces.values()) else "FAIL"}
        if report["teardown"]["result"] != "PASS":
            report["result"] = "FAIL"
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if report["teardown"]["result"] != "PASS":
            raise RuntimeError("edge control teardown failed")


if __name__ == "__main__":
    main()
