#!/usr/bin/env python3
"""Produce, then smoke-verify, the accepted transport and key-provider locks in their documented owner order.

`produce` runs one real FULL-selected OPS-KEYS run from the CURRENT accepted image set: seal init, OpenBao, the SPIRE
bootstrap credential and the first broker SVID; it then destroys that credential and disables its endpoint. Only after
that, as the normal-SPIFFE `ops-platform` manager inside the selected horizon's preparation gap, it generates the edge
key in its isolated PKCS#11 token under an OpenBao-issued PIN, lets OPS-KEYS root custody certify that key's SPKI for
the selected authority list and seal, writes the transport lock and then the key-provider lock that binds it, and binds
that lock chain into a broker's prospective state through typed operation 13. One TLS 1.3 handshake per authority, at a
time inside the run horizon, proves the PKCS#11 edge signer before run start. The run is never bootstrapped (that is
BGOW-001.86), so it is abandoned and torn down. `verify` is the automated smoke over the committed outputs.
"""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from scripts.platform.common import canonical  # noqa: E402
from scripts.platform import transport_lock as owner  # noqa: E402
import registry_smoke  # noqa: E402

MODULE = "/usr/lib/softhsm/libsofthsm2.so"
PROVIDER_MODULE = "/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so"
PLUGIN = "/opt/bgow/plugins/openbao-plugin-kms-pkcs11"
EDGE_KEY = "transport-tls-edge-signer"
JVM_MAIN = "bg.openwallet.infra.keys.OwnerLockProducerKt"
COMMITTED = (owner.LOCK_PATH, owner.ROOT_SIDECAR_PATH, owner.TRANSPORT_RECEIPTS_PATH,
             owner.PROVIDER_LOCK_PATH, owner.PROVIDER_RECEIPTS_PATH)
STAGED_INPUTS = ("baseline/versions.lock", str(owner.PROVIDER_SCHEMA_PATH),
                 "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
                 "infra/key-management/Dockerfile", "infra/key-management/Dockerfile.openbao",
                 "infra/key-management/Dockerfile.seal-init", "infra/key-management/Dockerfile.edge")


def docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} exit {result.returncode}: {result.stderr[-400:]}")
    return result


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def image_file(image: str, path: str) -> bytes:
    """The exact bytes of one file inside a local image, following a symlink, without running the image."""
    container = docker("create", image).stdout.strip()
    try:
        archive = subprocess.run(["docker", "cp", "-L", f"{container}:{path}", "-"], capture_output=True,
                                 check=True, timeout=120).stdout
    finally:
        docker("rm", container, check=False)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        members = [member for member in tar if member.isfile()]
        if len(members) != 1:
            raise RuntimeError(f"{image}:{path} is not one regular file")
        return tar.extractfile(members[0]).read()


def index_bytes(reference: str) -> bytes:
    """The local OCI index blob whose SHA-256 is the image's descriptor digest, streamed from `docker image save`."""
    digest = json.loads(docker("image", "inspect", reference, "--format", "{{json .Descriptor}}").stdout)["digest"]
    if "sha256:" + reference.rsplit("@sha256:", 1)[1] != digest:
        raise RuntimeError(f"{reference} resolves to another local descriptor")
    process = subprocess.Popen(["docker", "image", "save", reference], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    found = None
    with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
        for member in archive:
            if member.name == "blobs/sha256/" + digest[7:]:
                found = archive.extractfile(member).read()
    process.wait(timeout=120)
    if found is None or "sha256:" + sha(found) != digest:
        raise RuntimeError(f"{reference} index blob is absent or changed")
    return found


def registry_matrix(registry: Path) -> dict[str, object]:
    """The exact 33-row comparison of the CURRENT accepted registry, recomputed from its row receipts."""
    files = {name: registry / name for name in ("manifest.json", "registry-result.json")}
    digests = {"manifest_file_sha256": sha(files["manifest.json"].read_bytes()),
               "registry_result_sha256": sha(files["registry-result.json"].read_bytes())}
    for name, value in digests.items():
        if value != owner.PRODUCER_SET[name]:
            raise RuntimeError(f"registry {name} is not the CURRENT accepted one")
    metadata = json.loads(files["manifest.json"].read_text())
    stored = json.loads(files["registry-result.json"].read_text())
    if (metadata.get("candidate"), stored.get("candidate")) != (owner.PRODUCER_SET["candidate"],) * 2:
        raise RuntimeError("registry is not the CURRENT accepted candidate")
    registry_smoke.require_superseded(metadata)
    for relative, recorded in metadata["config_files"].items():
        if sha((ROOT / relative).read_bytes()) != recorded:
            raise RuntimeError(f"image config input changed since the accepted registry: {relative}")
    runtime, negative, obligations, owners = registry_smoke.registry()
    for index, name in enumerate(runtime, 1):
        registry_smoke.verified_receipt(registry / "runtime" / f"{index:02d}.json", registry, index, name, metadata, "runtime")
    pending, pending_producer = [], []
    for index, (name, obligation, owner_set) in enumerate(zip(negative, obligations, owners), 1):
        path = registry / "provider" / f"{index:02d}.json"
        if index in registry_smoke.PENDING_PRODUCER:
            row = registry_smoke.verified_pending(path, registry, index, name, metadata)
            if row.get("attempt") != obligation or set(row.get("later_owners", [])) != owner_set:
                raise RuntimeError(f"provider {index:02d} pending obligation/owner drift")
            pending_producer.append({"index": index, "name": name, "later_provider_owner": row["later_provider_owner"],
                                     "missing_authenticated_input": row["missing_authenticated_input"]})
            continue
        row = registry_smoke.verified_receipt(path, registry, index, name, metadata, "provider")
        expected_state = "PENDING_CONSUMER" if owner_set else "LIVE_PASS"
        if (row.get("attempt") != obligation or set(row.get("later_owners", [])) != owner_set or
                row.get("state") != expected_state or (owner_set and not row.get("missing_consumer_action"))):
            raise RuntimeError(f"provider {index:02d} attempt, owner or state drift")
        if owner_set:
            pending.append({"index": index, "name": name, "owners": sorted(owner_set),
                            "missing_action": row["missing_consumer_action"]})
    recomputed = {"candidate": owner.PRODUCER_SET["candidate"], "baseline_sha256": metadata["baseline_sha256"],
                  "config_sha256": metadata["config_sha256"], "image_set_sha256": metadata["image_set_sha256"],
                  "runtime_live_pass": len(runtime), "provider_live_pass": len(negative) - len(registry_smoke.PENDING_PRODUCER),
                  "provider_pending_producer": pending_producer, "pending_consumer": pending,
                  "supersedes": metadata["supersedes"], "supersedes_locator": metadata["supersedes_locator"],
                  "result": "PROVIDER_PARTIAL_PENDING_PRODUCER_AND_CONSUMER"}
    if recomputed != stored or (len(runtime), recomputed["provider_live_pass"], len(pending_producer)) != (9, 26, 7):
        raise RuntimeError("registry result differs from its recomputed exact 33-row matrix")
    return {"images": {name: image["immutable_reference"] for name, image in metadata["images"].items()},
            "matrix_sha256": sha(canonical.canonicalize(recomputed)), **digests,
            "runtime_live_pass": 9, "provider_live_pass": 26,
            "provider_pending_producer": [(row["index"], row["later_provider_owner"]) for row in pending_producer],
            "pending_consumer": len(pending)}


def base_pull(directory: Path, reference: str, row: str | None) -> dict[str, object]:
    """One .168 by-digest base-image pull receipt (argv, exit 0, stdout naming the exact digest)."""
    matches = [path for path in directory.glob("pull-*.argv") if path.read_text().split()[-1:] == [reference]]
    if len(matches) != 1:
        raise RuntimeError(f"no single pull receipt for {reference}")
    stem = str(matches[0])[:-len(".argv")]
    stdout = Path(stem + ".stdout").read_bytes()
    if Path(stem + ".exit").read_text().strip() != "0" or b"Digest: sha256:" + reference.rsplit("@sha256:", 1)[1].encode() not in stdout:
        raise RuntimeError(f"pull of {reference} did not complete by digest")
    argv = " ".join(matches[0].read_text().split()[-3:])
    return {"argv": argv, "exit": 0, "reference": reference, "row": row, "stdout_sha256": sha(stdout)}


def coredns_receipt(directory: Path) -> dict[str, object]:
    receipt = json.loads((directory / "PULL-RECEIPT.json").read_text())
    raw = (directory / "tag-index.raw").read_bytes()
    reference = owner.PINNED_IMAGES["coredns"]
    if (receipt["immutable_reference"] != reference or receipt["resolved_index_digest"] != "sha256:" + sha(raw) or
            receipt["pull_exit"] != 0 or receipt["version_observation"] != "CoreDNS-1.14.6" or
            receipt["official_release_binary_sha256"] != receipt["image_binary_sha256"]):
        raise RuntimeError("CoreDNS pull receipt is not the exact official 1.14.6 pull")
    return {"reference": reference, "source_tag": receipt["source_reference"], "index_sha256": sha(raw),
            "index_base64": base64.b64encode(raw).decode("ascii"), "version": receipt["version_observation"],
            "official_release_binary_sha256": receipt["official_release_binary_sha256"],
            "image_binary_sha256": receipt["image_binary_sha256"],
            "pull": {"argv": "docker pull " + reference, "exit": 0, "pulled_at": receipt["pulled_at"]}}


def measured(registry_images: dict[str, str]) -> dict[str, object]:
    """Every digest the two locks bind, re-derived from the local pinned images."""
    for name in ("edge", "openbao", "seal_init"):
        if registry_images[name] != owner.PINNED_IMAGES[name]:
            raise RuntimeError(f"{name} pin differs from the CURRENT registry image")
    edge, openbao, seal_init = (owner.PINNED_IMAGES[name] for name in ("edge", "openbao", "seal_init"))
    entrypoints = {name: json.loads(docker("image", "inspect", owner.PINNED_IMAGES[name], "--format",
                                           "{{json .Config.Entrypoint}}").stdout)[0] for name in ("openbao", "seal_init")}
    if entrypoints != {"openbao": "/usr/local/bin/bao", "seal_init": "/usr/bin/softhsm2-util"}:
        raise RuntimeError("provider image roles differ from their pin classes")
    modules = {sha(image_file(registry_images[name], MODULE)) for name in ("broker", "openbao", "seal_init", "edge")}
    if len(modules) != 1:
        raise RuntimeError("the SoftHSM2 PKCS#11 module differs between the provider images")
    coredns_digest = json.loads(docker("image", "inspect", owner.PINNED_IMAGES["coredns"], "--format",
                                       "{{json .Descriptor}}").stdout)["digest"]
    if "sha256:" + owner.PINNED_IMAGES["coredns"].rsplit("@sha256:", 1)[1] != coredns_digest:
        raise RuntimeError("local CoreDNS image is not the pinned pull")
    return {"edge_index": index_bytes(edge), "provider_module": image_file(edge, PROVIDER_MODULE),
            "softhsm2_module": modules.pop(), "plugin": sha(image_file(openbao, PLUGIN)), "entrypoints": entrypoints}


def jvm(broker_image: str, classes: Path, mounts: list[str], *args: str) -> None:
    result = docker("run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,size=16777216",
                    "--mount", f"type=bind,src={classes},dst=/opt/probe,readonly", *mounts,
                    "--entrypoint", "java", broker_image, "-cp",
                    "/opt/probe/main:/opt/probe/raw:/opt/bgow/lib/kotlin-stdlib.jar", JVM_MAIN, *args, check=False)
    if result.returncode:
        raise RuntimeError(f"OPS-KEYS {args[0]} refused: {result.stderr[-400:]}")


def pem(der: bytes) -> bytes:
    body = base64.encodebytes(der).replace(b"\n", b"")
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + \
        b"\n-----END CERTIFICATE-----\n"


def authorities() -> list[str]:
    import yaml
    profile = yaml.safe_load((ROOT / "baseline/test-profiles/synthetic-full-v1.yaml").read_text(encoding="utf-8"))
    names = profile["demo_delta"]["exact_https_dns_authorities"]
    if names != sorted(set(names)) or len(names) != 37:
        raise RuntimeError("selected FULL authority list is not the exact ascending unique 37 names")
    return names


def stage_and_validate(stage: Path, files: dict[Path, bytes]) -> None:
    for relative in STAGED_INPUTS:
        (stage / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, stage / relative)
    for relative, data in files.items():
        (stage / relative).parent.mkdir(parents=True, exist_ok=True)
        (stage / relative).write_bytes(data)


def produce(args: argparse.Namespace, report: dict[str, object]) -> None:
    import runtime_smoke
    from seal_initializer import run_with_tty
    from runtime_smoke import ConnectedRun, SPIFFE_ROOT, broker_token_label, frame_utf, iso_second, private_file
    runtime_smoke.PROFILE_ID, runtime_smoke.EXECUTION_OVERLAY = runtime_smoke.FULL_PROFILE_ID, runtime_smoke.FULL_EXECUTION_OVERLAY
    matrix = registry_matrix(args.registry)
    env = {name: os.environ.get("BGOW_" + name.upper() + "_IMAGE", "") for name in ("broker", "spire", "seal_init", "openbao", "edge")}
    if env != matrix["images"] or os.environ.get("BGOW_COREDNS_IMAGE") != owner.PINNED_IMAGES["coredns"]:
        raise RuntimeError("image inputs are not the CURRENT accepted set and the pinned CoreDNS pull")
    coredns = coredns_receipt(args.coredns)
    pulls = {name: base_pull(args.base_pulls, re.findall(pattern, (ROOT / path).read_text())[0], row)
             for name, (path, pattern, row) in owner.BASE_PINS.items()}
    measures = measured(matrix["images"])
    names = authorities()
    report.update({"matrix": matrix, "sequence": [], "tests": {}})
    run = ConnectedRun()
    report["run_id"] = run.run
    edge_volume = "bgow-" + run.run + "-transport-tls-edge"
    edge_container = run.run + "-edge"
    work = run.root / "transport"
    try:
        run.prepare()
        run.start_openbao()
        run.initialize_workload_token(run.issue_nonseal_pin("workload-identity"))
        bootstrap = run.start_bootstrap_broker()
        time.sleep(1)
        if not run.running(bootstrap):
            raise RuntimeError("bootstrap broker failed: " + run.sanitized_log_tail(bootstrap))
        server = run.start_spire_server()
        time.sleep(3)
        if not run.running(server):
            raise RuntimeError("SPIRE server failed: " + run.sanitized_log_tail(server))
        broker_agent = run.start_agent("broker", SPIFFE_ROOT + "/ops-keys")
        if not (broker_agent / "svid.0.pem").is_file():
            raise RuntimeError("no first broker SVID")
        report["sequence"].append("FIRST_BROKER_SVID")
        run.start_agent("server", SPIFFE_ROOT + "/ops-iam/spire-keymanager")
        run.retire_bootstrap(broker_agent)
        (run.secrets / "bootstrap.p12").unlink()
        (run.secrets / "bootstrap.pass").unlink()
        if (run.state / "bootstrap.cred").exists() or run.running(bootstrap):
            raise RuntimeError("bootstrap credential or endpoint survived retirement")
        report["sequence"].append("BOOTSTRAP_CREDENTIAL_DESTROYED_AND_ENDPOINT_DISABLED")
        run.start_normal_broker(broker_agent)
        run.manager = run.start_agent("platform", SPIFFE_ROOT + "/ops-platform")
        outsider = run.start_agent("unrelated", SPIFFE_ROOT + "/unrelated")
        broker, _ = run.start_domain_broker("trust-bootstrap", broker_agent)
        report["sequence"].append("MANAGER_NORMAL_SPIFFE_SVID")

        # Transport operations start only now. The edge PIN is OpenBao-generated (30 characters: the pinned
        # pkcs11-provider reads at most 31 bytes from its PIN file) and reaches only the token tool and the edge.
        work.mkdir(mode=0o700)
        (work / "secret").mkdir(mode=0o700)
        generated = run.openbao_request("POST", "sys/tools/random/15", {"format": "hex"})["data"]["random_bytes"]
        pin = bytes.fromhex(generated).hex().encode("ascii")
        run.openbao_request("POST", "bgow/data/transport-tls-edge",
                            {"data": {"pin": pin.decode(), "run_id": run.run, "domain": "transport-tls-edge"}})
        if run.openbao_request("GET", "bgow/data/transport-tls-edge")["data"]["data"]["pin"] != pin.decode():
            raise RuntimeError("OpenBao did not seal the edge PIN")
        private_file(work / "secret" / "transport-edge-pin", pin + b"\n")
        docker("volume", "create", edge_volume)
        run.volumes.append(edge_volume)
        label = broker_token_label(run.run, "transport-tls-edge")

        def token(*arguments: str, out: bool = False) -> list[str]:
            return ["docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only", "--user", "1000:1000",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--mount", f"type=volume,src={edge_volume},dst=/var/lib/softhsm/tokens",
                    "--mount", f"type=bind,src={SOURCE / 'softhsm-broker.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
                    *(["--mount", f"type=bind,src={work},dst=/out"] if out else []),
                    "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf", "--entrypoint", arguments[0],
                    owner.PINNED_IMAGES["seal_init"], *arguments[1:]]

        run_with_tty(token("/usr/bin/softhsm2-util", "--init-token", "--free", "--label", label), pin, 4)
        run_with_tty(token("/usr/bin/pkcs11-tool", "--module", MODULE, "--token-label", label, "--login",
                           "--keypairgen", "--key-type", "EC:prime256v1", "--label", EDGE_KEY, "--id", "01",
                           "--usage-sign", "--private", "--sensitive"), pin, 1)
        inventory = run_with_tty(token("/usr/bin/pkcs11-tool", "--module", MODULE, "--token-label", label,
                                       "--login", "--list-objects"), pin, 1)
        if (inventory.count(b"Private Key Object") != 1 or inventory.count(b"Public Key Object") != 1 or
                b"never extractable" not in inventory or b"always sensitive" not in inventory):
            raise RuntimeError("edge token is not one non-exportable P-256 key pair")
        # The key pair is CKA_PRIVATE, so even its public object is readable only after login.
        run_with_tty(token("/usr/bin/pkcs11-tool", "--module", MODULE, "--token-label", label, "--login",
                           "--read-object", "--type", "pubkey", "--label", EDGE_KEY, "-o", "/out/edge-spki.der",
                           out=True), pin, 1)
        edge_spki = (work / "edge-spki.der").read_bytes()
        report["tests"]["isolated_nonexportable_pkcs11_edge_key_with_openbao_pin"] = "PASS"

        now = int(time.time())
        horizon = {"generated_at": now + 90, "run_start": now + 150}
        horizon["expires_at"] = horizon["run_start"] + 25 * 3600
        (work / "authorities.txt").write_text("\n".join(names) + "\n", encoding="ascii")
        mounts = ["--mount", f"type=bind,src={work},dst=/w"]
        jvm(env["broker"], args.classes, mounts, "issue", iso_second(horizon["run_start"]),
            iso_second(horizon["expires_at"]), "/w/edge-spki.der", "/w/authorities.txt", "/w")
        root_der, edge_der = (work / "transport-root.der").read_bytes(), (work / "transport-edge.der").read_bytes()
        report["sequence"].append("TRANSPORT_ROOT_SELF_SIGNED_ONE_PKCS11_EDGE_LEAF_CERTIFIED_AND_ROOT_SEALED")

        transport_value = {
            "schema_version": 1, "profile_id": "onboarding-synthetic-v1", "execution_overlay": "SYNTHETIC_E2E_V1",
            "owner_task": "BGOW-001.05", "status": "ACCEPTED_TRANSPORT_INPUT",
            "baseline_versions_lock_sha256": sha((ROOT / "baseline/versions.lock").read_bytes()),
            "authority": "wallet.bg-open-wallet.test", "transport_root_der_sha256": sha(root_der),
            "transport_root_spki_sha256": sha(owner.certificate_spki(root_der)),
            "edge_image_manifest_sha256": sha(measures["edge_index"]),
            "coredns_image_manifest_sha256": coredns["index_sha256"],
            "openssl_provider_module_sha256": sha(measures["provider_module"]), "pin_state": "RESOLVED",
        }
        transport_raw = canonical.canonicalize(transport_value)
        owner.validate_transport_lock(transport_raw, transport_root_der=root_der,
                                      transport_root_spki_der=owner.certificate_spki(root_der),
                                      edge_image_manifest=measures["edge_index"],
                                      openssl_provider_module=measures["provider_module"])
        stage = work / "stage"
        stage_and_validate(stage, {owner.LOCK_PATH: transport_raw, owner.ROOT_SIDECAR_PATH: root_der})
        report["sequence"].append("TRANSPORT_LOCK")
        pins = {"OPENBAO_IMAGE": owner.PINNED_IMAGES["openbao"].rsplit(":", 1)[1],
                "SOFTHSM2_IMAGE": owner.PINNED_IMAGES["seal_init"].rsplit(":", 1)[1],
                "SOFTHSM2_PKCS11_MODULE": measures["softhsm2_module"], "OPENBAO_KMS_PKCS11_PLUGIN": measures["plugin"]}
        (work / "pins.txt").write_text("".join(f"{key}={value}\n" for key, value in sorted(pins.items())))
        jvm(env["broker"], args.classes, mounts, "provider", "/w/stage", "/w/transport-root.der", "/w/pins.txt",
            "/w/provider.lock.json")
        provider_raw = (work / "provider.lock.json").read_bytes()
        report["sequence"].append("PROVIDER_LOCK_FROM_THE_ACCEPTED_TRANSPORT_LOCK")

        leaf = owner.certificate_spki(edge_der)
        files = {
            owner.LOCK_PATH: transport_raw,
            owner.ROOT_SIDECAR_PATH: root_der,
            owner.TRANSPORT_RECEIPTS_PATH: canonical.canonicalize({
                "schema": "bgow.synthetic-run-transport-receipts.v1", "lock_sha256": sha(transport_raw),
                "production_run": {
                    "run_id": run.run, "profile_id": runtime_smoke.FULL_PROFILE_ID,
                    "execution_overlay": runtime_smoke.FULL_EXECUTION_OVERLAY,
                    **{key: iso_second(value) for key, value in horizon.items()},
                    "horizon": "UNSIGNED_PROSPECTIVE_UNTIL_BGOW_001_86_SIGNS_THE_SAME_HORIZON",
                    "sequence": report["sequence"] + ["PROSPECTIVE_HORIZON_AND_PROVIDER_LOCK_BOUND_BY_TYPED_OPERATION_13"],
                },
                "edge_certificate": {"der_sha256": sha(edge_der), "spki_sha256": sha(leaf),
                                     "subject_alternative_names": names, "key": EDGE_KEY,
                                     "custody": "ISOLATED_NON_EXTRACTABLE_TRANSPORT_TLS_EDGE_SOFTHSM_TOKEN_OPENBAO_PIN"},
                "images": {
                    "edge": {"reference": owner.PINNED_IMAGES["edge"], "index_sha256": sha(measures["edge_index"]),
                             "index_base64": base64.b64encode(measures["edge_index"]).decode("ascii"),
                             "base_pull": pulls["nginx"]},
                    "coredns": coredns,
                },
                "openssl_provider_module": {"image": owner.PINNED_IMAGES["edge"], "path": PROVIDER_MODULE,
                                            "sha256": sha(measures["provider_module"])},
            }),
            owner.PROVIDER_LOCK_PATH: provider_raw,
            owner.PROVIDER_RECEIPTS_PATH: canonical.canonicalize({
                "schema": "bgow.synthetic-key-provider-receipts.v1", "lock_sha256": sha(provider_raw),
                "transport_lock_sha256": sha(transport_raw), "producer_set": owner.PRODUCER_SET,
                "registry": {key: matrix[key] for key in ("matrix_sha256", "runtime_live_pass", "provider_live_pass",
                                                          "provider_pending_producer", "pending_consumer")},
                "pins": {
                    "OPENBAO_IMAGE": {"reference": owner.PINNED_IMAGES["openbao"], "sha256": pins["OPENBAO_IMAGE"],
                                      "entrypoint": measures["entrypoints"]["openbao"], "base_pull": pulls["openbao"]},
                    "SOFTHSM2_IMAGE": {"reference": owner.PINNED_IMAGES["seal_init"], "sha256": pins["SOFTHSM2_IMAGE"],
                                       "entrypoint": measures["entrypoints"]["seal_init"], "base_pull": pulls["debian"]},
                    "SOFTHSM2_PKCS11_MODULE": {"path": MODULE, "sha256": pins["SOFTHSM2_PKCS11_MODULE"],
                                               "measured_in": sorted(matrix["images"][name] for name in
                                                                     ("broker", "openbao", "seal_init", "edge"))},
                    "OPENBAO_KMS_PKCS11_PLUGIN": {"path": PLUGIN, "sha256": pins["OPENBAO_KMS_PKCS11_PLUGIN"],
                                                  "measured_in": [owner.PINNED_IMAGES["openbao"]]},
                },
            }),
        }
        stage_and_validate(stage, files)
        owner.validate_accepted_owner_locks(stage)
        jvm(env["broker"], args.classes, mounts, "admit", "/w/stage", "/w/transport-root.der")

        # Typed op 13 binds the horizon and the provider-lock chain (provider -> transport -> root) before generated_at.
        prepare = b"".join(frame_utf(value) for value in (
            runtime_smoke.FULL_PROFILE_ID, runtime_smoke.FULL_EXECUTION_OVERLAY, run.run,
            iso_second(horizon["generated_at"]), iso_second(horizon["run_start"]), iso_second(horizon["expires_at"]),
            sha(provider_raw)))
        if run.manager_refusal(broker, outsider, 13, prepare) != "WRONG_IDENTITY":
            raise RuntimeError("a non-manager identity opened the prospective run")
        if time.time() >= horizon["generated_at"]:
            raise RuntimeError("missed the preparation deadline; a new run is required")
        run.manager_operation(broker, 13, prepare)
        report["tests"]["typed_prepare_binds_horizon_and_provider_lock_manager_only"] = "PASS"

        chain = work / "chain.pem"
        chain.write_bytes(pem(edge_der) + pem(root_der))
        (work / "root.pem").write_bytes(pem(root_der))
        config = work / "nginx.conf"
        config.write_text(
            "env SOFTHSM2_CONF;\nworker_processes 1;\nerror_log /dev/stderr info;\npid /tmp/nginx.pid;\n"
            "events { worker_connections 32; }\n"
            f'http {{ map $ssl_server_name $edge_key {{ default "store:pkcs11:token={label};object={EDGE_KEY};type=private"; }}\n'
            "access_log off; server { listen 8443 ssl; ssl_protocols TLSv1.3;\n"
            "ssl_conf_command SignatureAlgorithms ecdsa_secp256r1_sha256; ssl_session_tickets off; ssl_early_data off;\n"
            "ssl_certificate /run/cert/chain.pem; ssl_certificate_key $edge_key; location / { return 204; } } }\n",
            encoding="ascii")
        docker("run", "-d", "--name", edge_container, "--network", run.network, "--read-only", "--user", "1000:1000",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--tmpfs", "/var/lib/softhsm:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
               "--mount", f"type=bind,src={work / 'secret'},dst=/run/secrets,readonly",
               "--mount", f"type=volume,src={edge_volume},dst=/var/lib/softhsm/tokens",
               "--mount", f"type=bind,src={chain},dst=/run/cert/chain.pem,readonly",
               "--mount", f"type=bind,src={config},dst=/opt/bgow/nginx.conf,readonly",
               "--tmpfs", "/tmp:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
               "--tmpfs", "/var/cache/nginx:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
               "--entrypoint", "/usr/sbin/nginx", env["edge"], "-c", "/opt/bgow/nginx.conf", "-g", "daemon off;")
        run.containers.append(edge_container)
        address = json.loads(docker("inspect", edge_container, "--format", "{{json .NetworkSettings.Networks}}").stdout)[run.network]["IPAddress"]

        def handshake(name: str, ca: Path, show: bool = False) -> subprocess.CompletedProcess[str]:
            command = ["openssl", "s_client", "-tls1_3", "-sigalgs", "ecdsa_secp256r1_sha256", "-groups", "P-256",
                       "-connect", f"{address}:8443", "-servername", name, "-verify_hostname", name, "-CAfile", str(ca),
                       "-verify_return_error", "-attime", str(horizon["run_start"] + 60), "-no_ticket"]
            command += ["-showcerts"] if show else ["-brief"]
            return subprocess.run(command, input="", capture_output=True, text=True, timeout=15)

        for _ in range(30):
            if handshake(names[-1], work / "root.pem").returncode == 0:
                break
            time.sleep(0.3)
        for name in names:
            result = handshake(name, work / "root.pem")
            if (result.returncode or "Protocol version: TLSv1.3" not in result.stderr or
                    "Verification: OK" not in result.stderr or "Signature type: ECDSA" not in result.stderr):
                raise RuntimeError(f"no verified TLS 1.3 ECDSA handshake for {name}")
        shown = handshake("wallet.bg-open-wallet.test", work / "root.pem", show=True).stdout
        served = [base64.b64decode("".join(block.split())) for block in
                  re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", shown, re.S)]
        if served != [edge_der, root_der]:
            raise RuntimeError("edge did not serve exactly the certified leaf plus the transport root")
        report["tests"]["pkcs11_edge_tls13_handshake_every_selected_authority"] = "PASS"
        foreign = work / "foreign"
        foreign.mkdir()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", str(foreign / "key.pem"), "-out", str(foreign / "root.pem"), "-days", "2",
                        "-subj", "/CN=foreign transport root"], capture_output=True, check=True, timeout=30)
        if handshake("wallet.bg-open-wallet.test", foreign / "root.pem").returncode == 0:
            raise RuntimeError("a foreign root verified the edge")
        if handshake("unknown.bg-open-wallet.test", work / "root.pem").returncode == 0:
            raise RuntimeError("an undeclared authority verified the edge")
        report["tests"]["foreign_root_and_undeclared_authority_refused"] = "PASS"
        observed = (docker("inspect", edge_container).stdout + docker("logs", edge_container, check=False).stderr +
                    docker("top", edge_container, "-eo", "pid,args").stdout)
        if pin.decode() in observed:
            raise RuntimeError("edge PIN escaped into inspect, logs or process arguments")
        report["tests"]["edge_pin_absent_from_inspect_logs_and_arguments"] = "PASS"
        if time.time() >= horizon["run_start"]:
            raise RuntimeError("the edge smoke did not finish before the unsigned run start")

        for relative, data in files.items():
            (ROOT / relative).parent.mkdir(parents=True, exist_ok=True)
            (ROOT / relative).write_bytes(data)
        owner.validate_accepted_owner_locks(ROOT)
        report["committed"] = {str(relative): sha(data) for relative, data in files.items()}
        report["horizon"] = {key: iso_second(value) for key, value in horizon.items()}
        report["result"] = "PASS"
    finally:
        report["teardown"] = run.cleanup()
        if report["teardown"]["result"] != "PASS":
            report["result"] = "FAIL"


def verify(args: argparse.Namespace, report: dict[str, object]) -> None:
    """The automated smoke over this task's committed outputs: every bound digest re-derived from the local images."""
    locks = owner.validate_accepted_owner_locks(ROOT)
    matrix = registry_matrix(args.registry)
    measures = measured(matrix["images"])
    coredns = coredns_receipt(args.coredns)
    transport, provider = locks["transport"], {row["pin_id"]: row["sha256"] for row in locks["provider"]["runtime_pins"]}
    observed = {
        "edge_image_manifest_sha256": sha(measures["edge_index"]),
        "openssl_provider_module_sha256": sha(measures["provider_module"]),
        "coredns_image_manifest_sha256": coredns["index_sha256"],
        "SOFTHSM2_PKCS11_MODULE": measures["softhsm2_module"], "OPENBAO_KMS_PKCS11_PLUGIN": measures["plugin"],
        "OPENBAO_IMAGE": owner.PINNED_IMAGES["openbao"].rsplit(":", 1)[1],
        "SOFTHSM2_IMAGE": owner.PINNED_IMAGES["seal_init"].rsplit(":", 1)[1],
    }
    bound = {**{key: transport[key] for key in observed if key in transport}, **{key: provider[key] for key in observed if key in provider}}
    if bound != observed:
        raise RuntimeError(f"committed locks differ from the local images: {sorted(k for k in observed if bound.get(k) != observed[k])}")
    version = docker("run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--cap-add",
                     "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", owner.PINNED_IMAGES["coredns"],
                     "-version").stdout.splitlines()[0]
    if version != "CoreDNS-1.14.6":
        raise RuntimeError("pinned CoreDNS image is not 1.14.6")
    jvm(matrix["images"]["broker"], args.classes, ["--mount", f"type=bind,src={ROOT},dst=/repo,readonly"],
        "admit", "/repo", "/repo/" + str(owner.ROOT_SIDECAR_PATH))
    report.update({"result": "PASS", "matrix": matrix, "observed": observed, "coredns_version": version,
                   "committed": {str(path): sha((ROOT / path).read_bytes()) for path in COMMITTED}})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("produce", "verify"))
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True, help="the CURRENT accepted .168 smoke receipts")
    parser.add_argument("--coredns", type=Path, required=True, help="the CoreDNS 1.14.6 by-digest pull receipt")
    parser.add_argument("--base-pulls", type=Path, help="the .168 by-digest base-image pull receipts (produce)")
    parser.add_argument("--classes", type=Path, required=True, help="OPS-KEYS classes compiled from this checkout")
    args = parser.parse_args()
    if args.evidence.exists():
        raise SystemExit("evidence file already exists; do not overwrite evidence")
    report: dict[str, object] = {"mode": args.mode, "result": "FAIL"}
    try:
        (produce if args.mode == "produce" else verify)(args, report)
    except Exception as failure:  # the refusal itself is the evidence; it never becomes a PASS
        report["result"], report["refusal"] = "FAIL", f"{type(failure).__name__}: {str(failure)[-800:]}"
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("result",)}, sort_keys=True))
    if report["result"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
