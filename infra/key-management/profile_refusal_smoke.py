#!/usr/bin/env python3
"""Selected-profile startup of the shipped broker image, before any token access.

The broker takes its build/deployment profile selection only from an explicit BGOW_PROFILE_ID (DEC-030,
runtime_fallback PROHIBITED): the image ships no default, a missing, blank or unknown value refuses the start,
an E2E selection never admits a FULL token domain, and a FULL selection admits exactly its added domains.
"""

import argparse
import json
from pathlib import Path
import secrets
import shutil
import subprocess
from image_classes import required_image


BROKER_IMAGE = required_image("BGOW_BROKER_IMAGE")
E2E, FULL = "onboarding-synthetic-v1", "synthetic-full-v1"
REFUSED = "synthetic key provider refused outside the synthetic profile"
MISSING_SELECTION = "missing broker configuration: BGOW_PROFILE_ID"
RUN_ID_NEXT = "missing broker configuration: BGOW_RUN_ID"
TRUST_ROOT_NEXT = "missing broker configuration: BGOW_TRUST_ROOT_DER"
UNDECLARED = "undeclared token domain for the selected profile"


def full_domains() -> list[str]:
    """The seven domains the FULL selection adds, read from the catalogue delta this image ships."""
    delta = json.loads((Path(__file__).resolve().parent / "catalogue-full-v1.json").read_text())
    domains = [row["domain"] for row in delta["key_catalog_additions"]]
    if len(domains) != 7 or len(set(domains)) != 7:
        raise RuntimeError("the FULL catalogue does not add seven distinct domains")
    return domains


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args()
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    run_id = "b151profile" + secrets.token_hex(4)
    state = Path("/dev/shm") / run_id
    started: list[str] = []
    common = ["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
              "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    report: dict[str, object] = {"run_id": run_id, "result": "FAIL", "tests": {}, "teardown": "PENDING"}
    logs: dict[str, str] = {}

    def start(label: str, environment: dict[str, str] | None = None, mounted_state: bool = False) -> str:
        name = f"{run_id}-{label}"
        started.append(name)
        command = [*common, "--name", name]
        if mounted_state:
            command += ["--mount", f"type=bind,src={state},dst=/run/state,readonly"]
        for key, value in (environment or {}).items():
            command += ["-e", f"{key}={value}"]
        result = subprocess.run([*command, BROKER_IMAGE], capture_output=True, text=True, timeout=30)
        logs[label] = result.stderr
        if result.returncode == 0:
            raise RuntimeError(f"{label}: the broker started instead of refusing")
        return result.stderr

    def expect(label: str, stderr: str, present: str, absent: tuple[str, ...] = ()) -> None:
        if present not in stderr or any(text in stderr for text in absent):
            raise RuntimeError(f"{label}: expected '{present}' and not {list(absent)}, got: {stderr[-300:]}")

    try:
        env = json.loads(subprocess.run(["docker", "image", "inspect", "--format", "{{json .Config.Env}}", BROKER_IMAGE],
                                        capture_output=True, text=True, check=True, timeout=30).stdout)
        if any(item.startswith("BGOW_PROFILE_ID") for item in env or []):
            raise RuntimeError("the image ships a default profile selection")
        report["tests"]["image_ships_no_default_profile_selection"] = "PASS"
        # Missing and blank selection: the profile gate refuses first, before the run id is even read.
        for label, environment in (("missing", {}), ("blank", {"BGOW_PROFILE_ID": " "})):
            expect(label, start(label, environment), MISSING_SELECTION, (RUN_ID_NEXT,))
        report["tests"]["missing_profile_selection_refused_no_default"] = "PASS"
        expect("production", start("production", {"BGOW_PROFILE_ID": "production"}), REFUSED, (RUN_ID_NEXT,))
        report["tests"]["non_synthetic_profile_refused_before_token_access"] = "PASS"
        for label, value in (("overlay-name", "SYNTHETIC_FULL_V1"), ("unknown-version", "synthetic-full-v2"),
                             ("wrong-case", "Onboarding-Synthetic-V1")):
            expect(label, start(label, {"BGOW_PROFILE_ID": value}), REFUSED, (RUN_ID_NEXT,))
        report["tests"]["unknown_profile_selection_refused"] = "PASS"
        # Each known selection passes the profile gate and proceeds to the next (run id) requirement.
        expect("e2e", start("e2e", {"BGOW_PROFILE_ID": E2E}), RUN_ID_NEXT, (REFUSED, MISSING_SELECTION))
        expect("full", start("full", {"BGOW_PROFILE_ID": FULL}), RUN_ID_NEXT, (REFUSED, MISSING_SELECTION))
        report["tests"]["selected_e2e_and_full_profiles_pass_the_profile_gate"] = "PASS"

        # A FULL token domain is reachable only under the FULL selection; the marker stands for the
        # retired bootstrap so the start reaches the catalogue (no token, key or network exists here).
        state.mkdir(mode=0o700)
        (state / "bootstrap-retired").write_bytes(b"")
        domains = full_domains()
        for index, domain in enumerate(domains):
            base = {"BGOW_RUN_ID": run_id, "BGOW_BROKER_DOMAIN": domain, "BGOW_BROKER_STATE_DIR": "/run/state",
                    "BGOW_BROKER_MODE": "normal"}
            expect(f"e2e-{index}", start(f"e2e-{index}", {**base, "BGOW_PROFILE_ID": E2E}, True),
                   UNDECLARED, (TRUST_ROOT_NEXT,))
            expect(f"full-{index}", start(f"full-{index}", {**base, "BGOW_PROFILE_ID": FULL}, True),
                   TRUST_ROOT_NEXT, (UNDECLARED,))
        # The parent domains stay admitted under both selections, so the refusal is the FULL row's.
        parent = {"BGOW_RUN_ID": run_id, "BGOW_BROKER_DOMAIN": "supply-chain-tooling",
                  "BGOW_BROKER_STATE_DIR": "/run/state", "BGOW_BROKER_MODE": "normal"}
        for label, profile in (("parent-e2e", E2E), ("parent-full", FULL)):
            expect(label, start(label, {**parent, "BGOW_PROFILE_ID": profile}, True), TRUST_ROOT_NEXT, (UNDECLARED,))
        report["tests"]["full_token_domains_refused_under_e2e_and_admitted_under_full"] = "PASS"
        report["full_domains"] = domains
        report["result"] = "PASS"
    finally:
        shutil.rmtree(state, ignore_errors=True)
        absent = all(subprocess.run(["docker", "inspect", name], capture_output=True,
                                    timeout=10).returncode != 0 for name in started) and not state.exists()
        report["teardown"] = "PASS" if absent else "FAIL"
        if not absent:
            report["result"] = "FAIL"
        args.evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        args.evidence.with_suffix(".stderr.log").write_text("".join(f"== {label} ==\n{text}" for label, text in logs.items()))
    if report["result"] != "PASS" or report["teardown"] != "PASS":
        raise RuntimeError("selected-profile startup refusal did not complete")


if __name__ == "__main__":
    main()
