#!/usr/bin/env python3
"""Bind the one exact candidate's live image and config inputs before smoke."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

from registry_smoke import BASE, PRODUCER_TASK, require_exact_parent, verified_superseded


ROOT = Path(__file__).resolve().parents[2]
IMAGES = {
    "broker": "BGOW_BROKER_IMAGE",
    "seal_init": "BGOW_SEAL_INIT_IMAGE",
    "openbao": "BGOW_OPENBAO_IMAGE",
    "spire": "BGOW_SPIRE_IMAGE",
    "edge": "BGOW_EDGE_IMAGE",
}
CONFIG_FILES = (
    "infra/iam/compose.yaml",
    "infra/iam/spire/server.conf",
    "infra/iam/spire/agent.conf",
    "infra/iam/spire-keymanager/Dockerfile",
    "infra/key-management/catalogue.json",
    "infra/key-management/catalogue-full-v1.json",
    "infra/key-management/Dockerfile",
    "infra/key-management/Dockerfile.seal-init",
    "infra/key-management/Dockerfile.openbao",
    "infra/key-management/Dockerfile.edge",
    "infra/key-management/softhsm-broker.conf",
    "infra/key-management/softhsm-seal.conf",
    "infra/key-management/softhsm-openbao.conf",
    "infra/key-management/edge-openssl.cnf",
)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checked(*command: str) -> str:
    return subprocess.check_output(command, text=True, cwd=ROOT).strip()


def image_record(reference: str) -> dict[str, object]:
    inspected = json.loads(checked("docker", "image", "inspect", reference))[0]
    descriptor = inspected.get("Descriptor") or {}
    manifest = descriptor.get("digest")
    layers = inspected.get("RootFS", {}).get("Layers")
    if not isinstance(manifest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest):
        raise ValueError(f"image lacks OCI descriptor digest: {reference}")
    if not isinstance(layers, list) or not layers or any(
        not isinstance(item, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", item) for item in layers
    ):
        raise ValueError(f"image lacks exact uncompressed layer digests: {reference}")
    immutable = [item for item in inspected.get("RepoDigests", [])
                 if isinstance(item, str) and item.endswith("@" + manifest)]
    if len(immutable) != 1:
        raise ValueError(f"image lacks one locally resolvable immutable digest reference: {reference}")
    if json.loads(checked("docker", "image", "inspect", immutable[0]))[0].get("Id") != inspected.get("Id"):
        raise ValueError(f"immutable reference resolves to another image: {reference}")

    # Docker's image inspect exposes the OCI index and rootfs diff IDs but not
    # its config blob digest. Stream a save archive without writing an image copy.
    process = subprocess.Popen(["docker", "image", "save", reference], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    configs: dict[str, str] = {}
    manifests: list[dict[str, object]] | None = None
    try:
        assert process.stdout is not None
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                if member.name == "manifest.json":
                    stream = archive.extractfile(member)
                    assert stream is not None
                    manifests = json.load(stream)
                elif member.size <= 1_048_576:
                    stream = archive.extractfile(member)
                    assert stream is not None
                    configs[member.name] = sha(stream.read())
        stderr = process.stderr.read() if process.stderr is not None else b""
        if process.wait(timeout=30) != 0:
            raise ValueError(f"docker image save failed for {reference}: {stderr[-200:].decode('utf-8', 'replace')}")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    if not isinstance(manifests, list) or len(manifests) != 1:
        raise ValueError(f"image save contains no unique manifest for {reference}")
    config_name = manifests[0].get("Config")
    config_hash = configs.get(config_name)
    if (not config_hash or not isinstance(config_name, str) or
            config_name not in (config_hash + ".json", "blobs/sha256/" + config_hash)):
        raise ValueError(f"image config blob digest mismatch for {reference}")
    return {
        "reference": reference,
        "immutable_reference": immutable[0],
        "manifest_digest": manifest,
        "config_digest": "sha256:" + config_hash,
        "layer_digests": layers,
        "layer_digest_kind": "OCI rootfs uncompressed diff IDs",
        "descriptor_media_type": descriptor.get("mediaType"),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--supersedes", required=True, type=Path,
                        help="absolute directory of the accepted superseded registry's manifest.json and registry-result.json")
    args = parser.parse_args()
    if not args.evidence.is_absolute() or not re.fullmatch(r"[0-9a-f]{40}", args.candidate):
        raise ValueError("absolute evidence and exact candidate SHA required")
    require_exact_parent(args.candidate, checked("git", "rev-parse", "HEAD"), checked("git", "rev-parse", "HEAD^"))
    superseded = verified_superseded(args.supersedes)
    if checked("git", "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("registry manifest requires clean candidate source")
    if (args.evidence / "manifest.json").exists():
        raise ValueError("candidate registry manifest already exists; do not overwrite evidence")
    refs = {key: os.environ.get(variable, "") for key, variable in IMAGES.items()}
    if any(not re.fullmatch(r"[A-Za-z0-9._/@:-]+", ref) for ref in refs.values()):
        raise ValueError("all five explicit image references are required")
    configs = {relative: sha((ROOT / relative).read_bytes()) for relative in CONFIG_FILES}
    images = {name: image_record(ref) for name, ref in refs.items()}
    manifest = {
        "task": PRODUCER_TASK,
        "candidate": args.candidate,
        "base": BASE,
        "supersedes": superseded,
        "supersedes_locator": str(args.supersedes),
        "baseline_sha256": sha((ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml").read_bytes()),
        "config_files": configs,
        "config_sha256": sha(canonical(configs)),
        "images": images,
        "image_set_sha256": sha(canonical(images)),
    }
    args.evidence.mkdir(parents=True, exist_ok=True)
    with (args.evidence / "manifest.json").open("x", encoding="utf-8") as output:
        json.dump(manifest, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps({"candidate": args.candidate, "manifest_sha256": sha(canonical(manifest)),
                      "images": {name: image["manifest_digest"] for name, image in images.items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
