#!/usr/bin/env python3
"""Generate deterministic non-release B10 diagnostic evidence in a fresh temp directory."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

import component_registry
from verify_lock import dockerfile_from_references


ROOT = Path(__file__).resolve().parents[2]


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def inputs(root: Path = ROOT) -> list[Path]:
    fixed = [
        "build.gradle.kts", "settings.gradle.kts", "gradle.properties", "gradle/libs.versions.toml",
        "gradle/verification-metadata.xml", "gradle/wrapper/gradle-wrapper.jar",
        "gradle/wrapper/gradle-wrapper.properties", "package.json", "package-lock.json",
        "go.work", "go.work.sum", "infra/iam/spire-keymanager/go.sum",
        "scripts/build/Dockerfile", "scripts/build/Dockerfile.dockerignore",
        "scripts/build/container-entrypoint.sh", "scripts/build/toolchains.lock.json",
        "scripts/build/mobile-static-assessment/Dockerfile",
        "scripts/build/mobile-static-assessment/mobsf-offline-assess.py",
        "scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json",
        "scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json",
        "scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json",
        "scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json",
    ]
    fixed.extend(component.path for component in component_registry.COMPONENTS)
    fixed.extend([
        "build-logic/build.gradle.kts", "build-logic/settings.gradle.kts",
        "build-logic/src/main/java/bg/openwallet/buildlogic/BgowFoundationPlugin.java",
        "build-logic/node-foundation/src/foundation.mjs",
        "build-logic/node-foundation/test/foundation.test.mjs", "build-logic/go-foundation/go.mod",
        "build-logic/go-foundation/foundation.go", "build-logic/go-foundation/foundation_test.go",
    ])
    # Every registered npm workspace descriptor, read from the root manifest so
    # that adding a workspace cannot leave its bytes outside the evidence pack.
    fixed.extend(
        f"{directory}/package.json"
        for directory in json.loads((root / "package.json").read_bytes())["workspaces"]
    )
    # Every registered Go workspace module descriptor, on the same rule.
    fixed.extend(
        f"{module}/go.mod"
        for module in re.findall(r"^[ \t]*\./([^\s]+)[ \t]*$", (root / "go.work").read_text(encoding="utf-8"), re.MULTILINE)
    )
    result = [root / path for path in sorted(set(fixed))]
    missing = [path for path in result if not path.is_file() or path.is_symlink()]
    if missing:
        raise ValueError(f"missing/non-regular evidence inputs: {missing}")
    return result


def mode(path: Path) -> str:
    return "100755" if path.stat().st_mode & stat.S_IXUSR else "100644"


def artifacts(image_digest: str, config_digest: str, root: Path = ROOT) -> dict[str, bytes]:
    if not image_digest.startswith("sha256:") or not config_digest.startswith("sha256:"):
        raise ValueError("image/config digests must use sha256: encoding")
    lock = json.loads((root / "scripts/build/toolchains.lock.json").read_bytes())
    rows = []
    for path in inputs(root):
        raw = path.read_bytes()
        rows.append({"path": path.relative_to(root).as_posix(), "sha256": digest(raw), "size": len(raw), "mode": mode(path)})
    manifest = {"schema_version": 1, "profile_id": lock["profile_id"], "inputs": rows}
    manifest_raw = canonical(manifest)
    components = [
        {
            "type": "application", "name": row["tool_id"].lower(), "version": row["version"],
            "bom-ref": f"pkg:generic/{row['tool_id'].lower()}@{row['version']}",
            "hashes": [{"alg": "SHA-256", "content": row["artifact_sha256"]}],
            "licenses": [{"expression": row["licence"]["expression"]}],
        }
        for row in lock["toolchains"]
    ]
    mobile = lock["mobile_static_assessment"]
    components.append({
        "type": "application", "name": "mobsf", "version": mobile["version"],
        "bom-ref": f"pkg:generic/mobsf@{mobile['version']}",
        "hashes": [{"alg": "SHA-256", "content": mobile["container_manifest_sha256"]}],
        "licenses": [{"expression": "GPL-3.0-only"}],
    })
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {
            "type": "application", "name": "bg-open-wallet-build-foundation", "version": "1",
            "bom-ref": "pkg:generic/bg-open-wallet-build-foundation@1",
            "hashes": [{"alg": "SHA-256", "content": image_digest.removeprefix("sha256:")}],
            "properties": [
                {"name": "bgow:config-digest", "value": config_digest},
                {"name": "bgow:input-manifest-sha256", "value": digest(manifest_raw)},
            ],
        }},
        "components": sorted(components, key=lambda row: row["name"]),
    }
    licences = {
        "schema_version": 1, "profile_id": lock["profile_id"], "scope": "B10_BUILD_ONLY_DIAGNOSTIC",
        "dependencies": [
            *[
                {
                    "id": row["tool_id"],
                    "license_expression": row["licence"]["expression"],
                    "license_material": row["licence"]["materials"],
                    "verifier": row["licence"]["verifier"],
                }
                for row in lock["toolchains"]
            ],
            {"id": "MOBSF", "license_expression": "GPL-3.0-only"},
        ],
        "disposition": "DIAGNOSTIC_ONLY_NOT_RELEASE_EVIDENCE",
    }
    image_materials = []
    for reference in sorted(set(dockerfile_from_references(root / "scripts/build/Dockerfile"))):
        image, sha256 = reference.split("@sha256:", 1)
        image_materials.append({"uri": f"oci:{image}", "digest": {"sha256": sha256}})
    provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "bgow-build-foundation", "digest": {"sha256": image_digest.removeprefix("sha256:")}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://bg-open-wallet.test/build-types/b10-foundation-v1",
                "externalParameters": {"profile_id": lock["profile_id"], "execution_overlay": lock["execution_overlay"]},
                "internalParameters": {},
                "resolvedDependencies": [
                    *image_materials,
                    {"uri": "file:scripts/build/toolchains.lock.json", "digest": {"sha256": digest((root / "scripts/build/toolchains.lock.json").read_bytes())}},
                    {"uri": "file:input-manifest.json", "digest": {"sha256": digest(manifest_raw)}},
                    {"uri": "oci:bgow-mobsf-offline", "digest": {"sha256": mobile["container_manifest_sha256"]}},
                ],
            },
            "runDetails": {"builder": {"id": "https://bg-open-wallet.test/builders/b10-docker"}, "metadata": {}, "byproducts": []},
        },
    }
    return {
        "input-manifest.json": manifest_raw,
        "licence-report.json": canonical(licences),
        "provenance.intoto.json": canonical(provenance),
        "sbom.cdx.json": canonical(sbom),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--config-digest", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    generated = artifacts(args.image_digest, args.config_digest)
    if args.check:
        for name, raw in generated.items():
            if not (args.output / name).is_file() or (args.output / name).read_bytes() != raw:
                raise SystemExit(f"diagnostic evidence drift: {args.output / name}")
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        for name, raw in generated.items():
            with (args.output / name).open("xb") as stream:
                stream.write(raw)
    print("B10 diagnostic SBOM/licence/provenance evidence is deterministic (not release evidence).")


if __name__ == "__main__":
    main()
