from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import tracemalloc
import unittest
from unittest import mock
import zipfile

from scripts.release import canonical, crypto, finalization, lock_index, supply_chain
from scripts.release.canonical import CanonicalError


ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path.home() / "bgow-scratch/bgow-044/scratch/tests"


def _scratch() -> tempfile.TemporaryDirectory[str]:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=SCRATCH)


def _write_jcs(root: Path, relative: str, value: object) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical.canonicalize(value))


def _copy(root: Path, relative: str) -> None:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / relative, target)


def _copy_security_gate_inputs(root: Path) -> None:
    _copy(root, "scripts/release/SECURITY-EXIT.json")
    _copy(root, finalization.COMPONENT_NEGATIVE_GATES_PATH.as_posix())
    ledger = root / finalization.COMPONENT_NEGATIVE_GATES_PATH
    for line in ledger.read_text(encoding="utf-8").splitlines()[1:]:
        source = line.split("\t")[3]
        if source != "NONE":
            _copy(root, source)


def _copy_privacy_observation_inputs(root: Path) -> None:
    for relative in (
        finalization.LEDGER_PATH.as_posix(),
        "integration/presentation/online/online-presentation-composition-v1.jcs.json",
        "integration/presentation/online/online-presentation-expected-results-v1.jcs.json",
        "integration/presentation/online/src/test/kotlin/bg/openwallet/integration/presentationonline/OnlinePresentationE2eTest.kt",
        "integration/presentation/proximity/proximity-presentation-composition-v1.jcs.json",
        "integration/presentation/proximity/proximity-presentation-expected-results-v1.jcs.json",
        "integration/presentation/proximity/src/test/kotlin/bg/openwallet/integration/presentationproximity/ProximityPresentationE2eTest.kt",
        "integration/presentation/trust-status/trust-status-composition-v1.jcs.json",
        "integration/presentation/trust-status/trust-status-expected-results-v1.jcs.json",
        "integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json",
        "integration/presentation/lifecycle/lifecycle-teardown-expected-results-v1.jcs.json",
    ):
        _copy(root, relative)


def _provider_lock(digest: str = "a" * 64, pin_id: str = "PROVIDER_BINARY") -> dict[str, object]:
    schema = json.loads((ROOT / lock_index.REQUIRED_OWNER_LOCKS[0]["schema_path"]).read_text())
    value = {
        name: rule["const"]
        for name, rule in schema["properties"].items()
        if "const" in rule
    }
    value.update({
        "baseline_versions_lock_sha256": digest,
        "runtime_pins": [{"pin_id": pin_id, "sha256": digest, "state": "RESOLVED"}],
        "transport_lock_sha256": digest,
    })
    return value


def _zip(rows: list[tuple[str, bytes]], *, force_zip64: bool = False) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in rows:
            if force_zip64:
                with archive.open(name, "w", force_zip64=True) as stream:
                    stream.write(content)
            else:
                archive.writestr(name, content)
    return output.getvalue()


def _schema() -> bytes:
    return base64.b64decode(
        b"".join((ROOT / "infra/platform/release/fixtures/osv-schema-v1.8.0.json.b64").read_bytes().split()),
        validate=True,
    )


def _osv(identifier: str = "OSV-2026-1") -> bytes:
    return json.dumps({"id": identifier, "modified": "2026-08-01T00:00:00Z"}).encode()


def _zip64_ending() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("OSV-2026-ZIP64.json", _osv("OSV-2026-ZIP64"))
    raw = output.getvalue()
    offset = raw.rfind(b"PK\x05\x06")
    classic = struct.unpack_from("<4s4H2LH", raw, offset)
    zip64 = struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, classic[1], classic[2], classic[3], classic[4], classic[5], classic[6])
    locator = struct.pack("<4sLQL", b"PK\x06\x07", classic[1], offset, 1)
    return raw[:offset] + zip64 + locator + struct.pack("<4s4H2LH", *classic)


class OwnerLockContentTests(unittest.TestCase):
    def _root(self, value: dict[str, object], owner_index: int = 0) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = _scratch()
        root = Path(temporary.name)
        owner = lock_index.REQUIRED_OWNER_LOCKS[owner_index]
        _copy(root, owner["schema_path"])
        _write_jcs(root, owner["path"], value)
        return temporary, root

    def test_schema_valid_provider_zero_digest_has_its_own_rejection(self) -> None:
        temporary, root = self._root(_provider_lock("0" * 64))
        with temporary, self.assertRaisesRegex(CanonicalError, "OWNER_ZERO_DIGEST"):
            lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[0])

    def test_schema_valid_provider_unresolved_pin_has_its_own_rejection(self) -> None:
        temporary, root = self._root(_provider_lock(pin_id="UNRESOLVED_PROVIDER"))
        with temporary, self.assertRaisesRegex(CanonicalError, "OWNER_UNRESOLVED_VALUE"):
            lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[0])

    def test_schema_valid_transport_zero_digest_is_rejected(self) -> None:
        fixture = json.loads((ROOT / "infra/platform/local/fixtures/transport-lock-placeholder.json").read_text())
        temporary, root = self._root(fixture, 2)
        with temporary, self.assertRaisesRegex(CanonicalError, "OWNER_ZERO_DIGEST"):
            lock_index.validate_owner_lock_contents(root, lock_index.REQUIRED_OWNER_LOCKS[2])

    def test_real_repository_discovery_reaches_absent_owner_lock(self) -> None:
        # The repository selects SYNTHETIC_FULL_V1, so discovery runs over the
        # selected input set. The accepted key-provider lock is tracked and
        # valid, so the first absent owner lock is the release run context.
        with self.assertRaisesRegex(
            CanonicalError,
            "required tracked input is absent: infra/platform/local/locks/synthetic-release-run-context-v1.lock.json",
        ):
            lock_index.expected_repository_rows(ROOT, lock_index.SELECTED_LOCK_INDEX)

    def test_unborn_repository_partial_index_with_empty_owner_locks_is_rejected(self) -> None:
        """Public admission must not inherit an unborn-HEAD exemption."""

        with _scratch() as directory:
            root = Path(directory)
            profile = lock_index.SELECTED_LOCK_INDEX
            registry = lock_index._component_registry()  # type: ignore[attr-defined]
            selection = registry.SELECTIONS[profile.registry_selection_profile_id]
            native = registry.validate_repository(ROOT, selection=selection)["native_locks"]
            discovered = list(registry.fixed_index_rows(selection))
            discovered.extend((path, "NATIVE_LOCK") for path in native)
            discovered.sort()
            _copy(root, "baseline/versions.lock")
            for path, _kind in discovered:
                source = ROOT / path
                if source.is_file():
                    _copy(root, path)
                else:
                    _write_jcs(root, path, {})
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            self.assertNotEqual(
                subprocess.run(
                    ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                ).returncode,
                0,
            )
            partial = canonical.canonicalize({
                "schema_version": 1,
                "profile_id": profile.profile_id,
                "execution_overlay": profile.execution_overlay,
                "versions_lock_sha256": canonical.sha256_hex(
                    (root / "baseline/versions.lock").read_bytes()
                ),
                "locks": [
                    {
                        "lock_kind": kind,
                        "path": path,
                        "sha256": canonical.sha256_hex((root / path).read_bytes()),
                    }
                    for path, kind in discovered
                ],
            })
            with self.assertRaisesRegex(CanonicalError, "OWNER_SCHEMA_REJECTED"):
                lock_index.validate_lock_index(
                    partial, repository_root=root, profile=profile
                )


class OsvStreamingTests(unittest.TestCase):
    def limits(self, **changes: int) -> supply_chain.OsvArchiveLimits:
        contract = supply_chain.feed_contract()["osv"]
        values = {name: contract[name] for name in (
            "maximum_zip_bytes", "maximum_entries", "maximum_entry_bytes",
            "maximum_total_uncompressed_bytes",
        )}
        values.update(changes)
        return supply_chain.OsvArchiveLimits(**values)

    def test_contract_carries_all_four_canonical_caps(self) -> None:
        limits = self.limits()
        self.assertEqual((limits.maximum_zip_bytes, limits.maximum_entries, limits.maximum_entry_bytes, limits.maximum_total_uncompressed_bytes), (2**32, 2_000_000, 64 * 2**20, 16 * 2**30))

    def test_compressed_cap_plus_one_is_rejected_by_stored_reason(self) -> None:
        raw = _zip([("one.json", _osv())])
        with self.assertRaisesRegex(CanonicalError, "stored-byte bound"):
            supply_chain.validate_osv_archive(raw, schema_raw=_schema(), limits=self.limits(maximum_zip_bytes=len(raw) - 1))

    def test_entry_count_cap_plus_one_is_rejected_by_cardinality_reason(self) -> None:
        raw = _zip([("one.json", _osv("OSV-1")), ("two.json", _osv("OSV-2"))])
        with self.assertRaisesRegex(CanonicalError, "entry cardinality"):
            supply_chain.validate_osv_archive(raw, schema_raw=_schema(), limits=self.limits(maximum_entries=1))

    def test_entry_cap_plus_one_is_rejected_by_member_reason(self) -> None:
        content = _osv()
        with self.assertRaisesRegex(CanonicalError, "uncompressed member exceeds"):
            supply_chain.validate_osv_archive(_zip([("one.json", content)]), schema_raw=_schema(), limits=self.limits(maximum_entry_bytes=len(content) - 1))

    def test_total_cap_plus_one_is_rejected_by_total_reason(self) -> None:
        first, second = _osv("OSV-1"), _osv("OSV-2")
        with self.assertRaisesRegex(CanonicalError, "total uncompressed bound"):
            supply_chain.validate_osv_archive(_zip([("one.json", first), ("two.json", second)]), schema_raw=_schema(), limits=self.limits(maximum_total_uncompressed_bytes=len(first) + len(second) - 1))

    def test_compression_ratio_bomb_has_its_own_reason(self) -> None:
        raw = _zip([("bomb.json", b'"' + b"A" * 4096 + b'"')])
        with self.assertRaisesRegex(CanonicalError, "compression ratio exceeds"):
            supply_chain.validate_osv_archive(raw, schema_raw=_schema(), limits=self.limits(maximum_compression_ratio=2))

    def test_zip64_member_form_is_admitted(self) -> None:
        self.assertEqual(supply_chain.validate_osv_archive(_zip64_ending(), schema_raw=_schema())["entries"], 1)

    def test_public_archive_stream_bound_fires_during_second_read(self) -> None:
        class Stream:
            reads = 0

            def __enter__(self) -> "Stream": return self
            def __exit__(self, *_args: object) -> None: return None
            def read(self, _size: int) -> bytes:
                type(self).reads += 1
                return b"1234" if type(self).reads <= 2 else b""

        class Info:
            filename = "generated.json"
            file_size = 7
            compress_size = 7
            flag_bits = 0
            external_attr = 0
            create_system = 0
            def is_dir(self) -> bool: return False

        class Archive:
            def __init__(self, *_args: object, **_kwargs: object) -> None: pass
            def __enter__(self) -> "Archive": return self
            def __exit__(self, *_args: object) -> None: return None
            def infolist(self) -> list[Info]: return [Info()]
            def open(self, _info: Info, _mode: str) -> Stream: return Stream()

        raw = _zip([("seed.json", _osv())])
        with mock.patch.object(supply_chain, "_require_exact_zip_extent", return_value=1), \
             mock.patch.object(supply_chain.zipfile, "ZipFile", Archive), \
             self.assertRaisesRegex(CanonicalError, "streamed member exceeds"):
            supply_chain.validate_osv_archive(
                raw, schema_raw=_schema(), limits=self.limits(maximum_entry_bytes=7)
            )
        self.assertEqual(Stream.reads, 2)

    def test_compressed_input_can_be_memory_mapped_without_read_bytes(self) -> None:
        with _scratch() as directory:
            path = Path(directory) / "all.zip"
            path.write_bytes(_zip([("one.json", _osv())]))
            schema = _schema()
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole-file read prohibited")):
                self.assertEqual(supply_chain.validate_osv_archive(path, schema_raw=schema)["entries"], 1)

    def test_more_than_obsolete_four_gib_total_reaches_public_stream_path(self) -> None:
        class LogicalInfo:
            def __init__(self, index: int) -> None:
                self.filename = f"OSV-{index:03d}.json"
                self.file_size = 64 * 2**20
                self.compress_size = self.file_size
                self.flag_bits = 0
                self.external_attr = 0
                self.create_system = 0

            def is_dir(self) -> bool:
                return False

        class GeneratedArchive:
            infos = [LogicalInfo(index) for index in range(65)]

            def __init__(self, *_args: object, **_kwargs: object) -> None:
                pass

            def __enter__(self) -> "GeneratedArchive":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def infolist(self) -> list[LogicalInfo]:
                return self.infos

            def open(self, _info: LogicalInfo, _mode: str) -> io.BytesIO:
                # The public validator must get past the old 4-GiB logical
                # total and enter its stream loop.  This deliberately short
                # generated member then proves that loop was reached without
                # allocating the declared 4.0625 GiB archive.
                return io.BytesIO(_osv())

        raw = _zip([("seed.json", _osv())])
        with mock.patch.object(supply_chain, "_require_exact_zip_extent", return_value=65), \
             mock.patch.object(supply_chain.zipfile, "ZipFile", GeneratedArchive), \
             self.assertRaisesRegex(CanonicalError, "streamed size differs"):
            supply_chain.validate_osv_archive(raw, schema_raw=_schema())


class FinalizationPolicyTests(unittest.TestCase):
    def test_ledger_has_row_derived_triggers_and_distinct_execution_targets(self) -> None:
        rows = finalization.parse_unresolved_ledger()
        execution = [row.trigger_target for row in rows if row.trigger_kind is finalization.TriggerKind.EXECUTION_EVIDENCE]
        self.assertEqual(len(execution), len(set(execution)))
        self.assertTrue(all(row.missing_input and row.trigger_target for row in rows))

    def test_ledger_rejects_a_row_not_bound_to_its_own_trigger(self) -> None:
        with _scratch() as directory:
            root = Path(directory); _copy(root, finalization.LEDGER_PATH.as_posix())
            path = root / finalization.LEDGER_PATH
            text = path.read_text().replace("results/osv-acquisition-run.dsse.json", "results/unrelated.dsse.json")
            path.write_text(text)
            with self.assertRaisesRegex(CanonicalError, "FINALIZATION_TRIGGER_BINDING"):
                finalization.parse_unresolved_ledger(root=root)

    def test_ledger_rejects_two_execution_rows_sharing_one_target(self) -> None:
        with _scratch() as directory:
            root = Path(directory); _copy(root, finalization.LEDGER_PATH.as_posix())
            shared = finalization._EVIDENCE_TARGETS["OSV_ACQUISITION_RUN"]
            mappings = dict(finalization._EVIDENCE_TARGETS); mappings["TRIVY_DB_ACQUISITION_RUN"] = shared
            path = root / finalization.LEDGER_PATH
            text = path.read_text().replace(finalization._EVIDENCE_TARGETS["TRIVY_DB_ACQUISITION_RUN"], shared)
            path.write_text(text)
            with mock.patch.object(finalization, "_EVIDENCE_TARGETS", mappings), self.assertRaisesRegex(CanonicalError, "FINALIZATION_EVIDENCE_TARGET_REUSE"):
                finalization.parse_unresolved_ledger(root=root)

    def test_operation_input_cannot_clear_execution_evidence_row(self) -> None:
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, finalization.LEDGER_PATH.as_posix())
            (root / "infra/platform/release/inputs").mkdir(parents=True)
            (root / "infra/platform/release/inputs/osv-all.zip").write_bytes(b"schema-valid input is not execution evidence")
            rows = finalization.unresolved_rows(root=root)
            self.assertIn("OSV_ACQUISITION_RUN", {row.oracle for row in rows})

    def _receipt(self, row: finalization.UnresolvedRow, directory: Path, private: int, keyid: str, *, signed_private: int | None = None, bindings: dict[str, object] | None = None) -> bytes:
        point = crypto._p256_multiply(private)
        assert point is not None
        spki = crypto.P256_SPKI_PREFIX + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
        if bindings is None and row.trigger_selector == "OSV_ACQUISITION_RUN":
            bindings = {"fetched_at": "2026-09-01T11:59:00Z", "object_sha256": "a" * 64, "source_uri": "https://storage.googleapis.com/osv-vulnerabilities/all.zip", "stored_bytes": 1, "time_proof_sha256": "b" * 64}
        payload = canonical.canonicalize({"bindings": bindings or {}, "operation": row.trigger_selector, "oracle": row.oracle, "outcome": "PASS", "performed_at": "2026-09-01T12:00:00Z", "run_id": "A" * 22, "schema_version": 1})
        pae = b"DSSEv1 " + str(len(finalization.RECEIPT_TYPE)).encode() + b" " + finalization.RECEIPT_TYPE.encode() + b" " + str(len(payload)).encode() + b" " + payload
        d = private if signed_private is None else signed_private
        k = 19
        q = crypto._p256_multiply(k); assert q is not None
        r = q[0] % crypto.P256_N
        z = int.from_bytes(hashlib.sha256(pae).digest(), "big")
        s = (pow(k, -1, crypto.P256_N) * (z + r * d)) % crypto.P256_N
        if s > crypto.P256_N // 2: s = crypto.P256_N - s
        envelope = {"payload": base64.b64encode(payload).decode(), "payloadType": finalization.RECEIPT_TYPE, "signatures": [{"keyid": keyid, "sig": base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()}]}
        _write_jcs(directory, row.trigger_target, envelope)
        return spki

    def test_receipt_ships_without_authority_and_positive_test_authority_works(self) -> None:
        self.assertEqual(finalization.RECEIPT_AUTHORITIES, {})
        row = next(item for item in finalization.parse_unresolved_ledger() if item.oracle == "OSV_ACQUISITION_RUN")
        with _scratch() as directory:
            root = Path(directory)
            spki = self._receipt(row, root, 7, "test-only")
            with self.assertRaisesRegex(CanonicalError, "FINALIZATION_NO_RECEIPT_AUTHORITY"):
                finalization.validate_execution_receipt(row, root=root, expected_run_id="A" * 22)
            result = finalization.validate_execution_receipt(row, root=root, authorities={"test-only": spki}, expected_run_id="A" * 22)
            self.assertEqual(result["outcome"], "PASS")

    def test_wrong_receipt_key_fails_for_signature_reason(self) -> None:
        row = next(item for item in finalization.parse_unresolved_ledger() if item.oracle == "OSV_ACQUISITION_RUN")
        with _scratch() as directory:
            root = Path(directory)
            spki = self._receipt(row, root, 7, "test-only", signed_private=11)
            with self.assertRaisesRegex(CanonicalError, "FINALIZATION_RECEIPT_SIGNATURE"):
                finalization.validate_execution_receipt(row, root=root, authorities={"test-only": spki}, expected_run_id="A" * 22)

    def test_signed_empty_operation_claim_does_not_clear_row(self) -> None:
        row = next(item for item in finalization.parse_unresolved_ledger() if item.oracle == "IPA_PUBLICATION_RETENTION_RUN")
        with _scratch() as directory:
            root = Path(directory); spki = self._receipt(row, root, 7, "test-only", bindings={})
            with self.assertRaisesRegex(CanonicalError, "IPA publication bindings"):
                finalization.validate_execution_receipt(row, root=root, authorities={"test-only": spki}, expected_run_id="A" * 22)

    def test_context_continuation_fails_without_allocating(self) -> None:
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, finalization.LEDGER_PATH.as_posix())
            before = sorted(path.relative_to(root) for path in root.rglob("*"))
            with self.assertRaisesRegex(CanonicalError, "FINALIZATION_ARTIFACT_ABSENT"):
                finalization.continue_release_context(root=root)
            self.assertEqual(before, sorted(path.relative_to(root) for path in root.rglob("*")))

    def test_digest_only_image_reference_policy(self) -> None:
        finalization.validate_image_reference("registry.example/image@sha256:" + "a" * 64, "image")
        for bad in ("registry.example/image:latest", "registry.example/image"):
            with self.subTest(bad=bad), self.assertRaisesRegex(CanonicalError, "FINALIZATION_IMAGE_NOT_DIGEST_PINNED"):
                finalization.validate_image_reference(bad, "image")
        with self.assertRaisesRegex(CanonicalError, "FINALIZATION_IMAGE_DIGEST_INVALID"):
            finalization.validate_image_reference("registry.example/image@sha256:" + "0" * 64, "image")

    def test_candidate_freeze_is_rejected_by_enforced_unresolved_state(self) -> None:
        with self.assertRaisesRegex(CanonicalError, "FINALIZATION_UNRESOLVED_QUALIFICATION"):
            finalization.assert_candidate_freeze()

    def test_two_rp_privacy_receipt_requires_two_real_rp_observations(self) -> None:
        bindings = {
            "format": "PID_SD_JWT_VC",
            "comparison": "TWO_RP",
            "session_observation_count": 2,
            "relying_party_observation_count": 2,
            "colluding_parties": ["RP_1", "RP_2"],
            "wire_visible_values": [
                "age_over_18", "holder_binding_ephemeral_key", "issuer_signature",
                "key_binding_nonce", "selective_disclosure_digest",
            ],
            "permitted_log_fields": [
                "format", "outcome", "request_digest", "session_local_trace_id",
            ],
            "linked_values": ["age_over_18"],
        }
        finalization.validate_operation_bindings(
            "ONLINE_TWO_RP_UNLINKABILITY_RUN", bindings
        )
        with self.assertRaisesRegex(CanonicalError, "PRIVACY_COMPARISON_RP_COUNT"):
            finalization.validate_operation_bindings(
                "ONLINE_TWO_RP_UNLINKABILITY_RUN",
                bindings | {"relying_party_observation_count": 1},
            )

    def test_privacy_receipt_rejects_a_forbidden_stable_link(self) -> None:
        bindings = {
            "format": "PID_MDOC",
            "comparison": "CROSS_SESSION",
            "session_observation_count": 2,
            "relying_party_observation_count": 1,
            "colluding_parties": [],
            "wire_visible_values": [
                "age_over_18", "device_auth_ephemeral_key", "issuer_auth",
                "mdoc_generated_nonce", "session_transcript_digest",
            ],
            "permitted_log_fields": [
                "format", "outcome", "request_digest", "session_local_trace_id",
            ],
            "linked_values": ["global_subject_id"],
        }
        with self.assertRaisesRegex(CanonicalError, "PRIVACY_COMPARISON_FORBIDDEN_LINK"):
            finalization.validate_operation_bindings(
                "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN", bindings
            )

    def test_privacy_receipt_rejects_arbitrary_residual_substrings(self) -> None:
        base = {
            "format": "PID_MDOC",
            "comparison": "CROSS_SESSION",
            "session_observation_count": 2,
            "relying_party_observation_count": 1,
            "colluding_parties": [],
            "wire_visible_values": [
                "age_over_18", "device_auth_ephemeral_key", "issuer_auth",
                "mdoc_generated_nonce", "session_transcript_digest",
            ],
            "permitted_log_fields": [
                "format", "outcome", "request_digest", "session_local_trace_id",
            ],
            "linked_values": ["age_over_18"],
        }
        finalization.validate_operation_bindings(
            "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN", base
        )
        finalization.validate_operation_bindings(
            "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN",
            base | {"linked_values": ["issuer identity and credential type"]},
        )
        for sneaky in ("a", "id", "value", "age", "18", "issuer", "purpose issuer", "issuer_auth"):
            with self.subTest(sneaky=sneaky), self.assertRaisesRegex(
                CanonicalError, "PRIVACY_COMPARISON_UNDECLARED_RESIDUAL"
            ):
                finalization.validate_operation_bindings(
                    "PROXIMITY_CROSS_SESSION_UNLINKABILITY_RUN",
                    base | {"linked_values": [sneaky]},
                )

    def test_trivy_feed_gzip_bomb_is_rejected_without_unbounded_allocation(self) -> None:
        # 64 MiB of zeros compresses to ~65 KiB (~1000:1 ratio), well above the
        # contracted compression ratio bound. Bounded streaming must reject it
        # immediately without allocating anywhere near 64 MiB.
        bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024), mtime=0)
        tracemalloc.start()
        try:
            with self.assertRaisesRegex(CanonicalError, "exceeds its .* bound"):
                supply_chain.validate_trivy_feed_layer(bomb, feed_id="TRIVY_DB")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 16 * 1024 * 1024)
        with self.assertRaisesRegex(CanonicalError, "exceeds its 1024-octet bound"):
            supply_chain._single_gzip_member(bomb, "bomb", max_bytes=1024)
        two_members = gzip.compress(b"one", mtime=0) + gzip.compress(b"two", mtime=0)
        with self.assertRaisesRegex(CanonicalError, "expected exactly one complete gzip member"):
            supply_chain._single_gzip_member(two_members, "two-members", max_bytes=1024)


class OfflineMaterialMutationTests(unittest.TestCase):
    def test_security_map_rejects_unmapped_case(self) -> None:
        value = json.loads((ROOT / "infra/platform/release/component-abuse-case-map.jcs.json").read_bytes())
        value["applicability_groups"][-1]["applicable_abuse_cases"] = []
        with _scratch() as directory:
            root = Path(directory)
            _copy_security_gate_inputs(root)
            _write_jcs(root, "infra/platform/release/component-abuse-case-map.jcs.json", value)
            with self.assertRaisesRegex(CanonicalError, "SECURITY_MAP_UNMAPPED_APPLICABLE_CASE"):
                finalization.validate_security_map(root)

    def test_security_map_rejects_exit_gate_bypass_by_its_own_reason(self) -> None:
        value = json.loads((ROOT / "infra/platform/release/component-abuse-case-map.jcs.json").read_bytes())
        value["applicability_groups"][0]["applicable_abuse_cases"].remove("SECURITY_EXIT_MAPPING_OR_GATE_BYPASS")
        with _scratch() as directory:
            root = Path(directory)
            _copy_security_gate_inputs(root)
            _write_jcs(root, "infra/platform/release/component-abuse-case-map.jcs.json", value)
            with self.assertRaisesRegex(CanonicalError, "SECURITY_MAP_EXIT_GATE_BYPASS"):
                finalization.validate_security_map(root)

    def test_security_map_rejects_high_finding(self) -> None:
        value = json.loads((ROOT / "scripts/release/SECURITY-EXIT.json").read_bytes())
        value["unresolved_findings"] = [{"severity": "HIGH"}]
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, "infra/platform/release/component-abuse-case-map.jcs.json")
            _copy_security_gate_inputs(root)
            _write_jcs(root, "scripts/release/SECURITY-EXIT.json", value)
            with self.assertRaisesRegex(CanonicalError, "SECURITY_MAP_EXECUTION_SOURCE"):
                finalization.validate_security_map(root)

    def test_component_negative_gate_rejects_a_selector_not_executed_by_its_source(self) -> None:
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, "infra/platform/release/component-abuse-case-map.jcs.json")
            _copy_security_gate_inputs(root)
            path = root / finalization.COMPONENT_NEGATIVE_GATES_PATH
            path.write_text(path.read_text().replace(
                "testEveryCallbackBindingMismatchFailsClosed",
                "testSelectorThatDoesNotExist",
            ))
            with self.assertRaisesRegex(CanonicalError, "SECURITY_COMPONENT_GATE_SELECTOR"):
                finalization.validate_security_map(root)

    def test_repository_wide_reachability_rejects_external_negative_reclassified_as_gap(self) -> None:
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, "infra/platform/release/component-abuse-case-map.jcs.json")
            _copy_security_gate_inputs(root)
            finalization.validate_security_map(root)
            platform = next(
                item for item in finalization._component_registry().COMPONENTS
                if item.component_id == "OPS-PLATFORM"
            )
            repository_tests = finalization._repository_test_sources(root)
            self.assertIn(
                root / "scripts/platform/test_lock_admission_runtime.py",
                finalization._component_negative_sources(
                    root, platform, repository_tests
                ),
            )
            ledger = root / finalization.COMPONENT_NEGATIVE_GATES_PATH
            ledger.write_text(ledger.read_text(encoding="utf-8").replace(
                "OPS-PLATFORM\tOPS_PLATFORM_COMPOSE_HOST_OR_EGRESS_ESCAPE\t"
                "EXECUTED_BY_REQUIRED_GATE\tscripts/platform/test_lock_admission_runtime.py\t"
                "test_compose_negative_fixtures_fail_for_their_own_reason\t"
                "make verify-build-foundation\tREJECTION_ASSERTED_BY_TEST",
                "OPS-PLATFORM\tOPS_PLATFORM_COMPONENT_LOCAL_NEGATIVE_PATH\t"
                "NO_COMPONENT_NEGATIVE_PATH_REACHABLE_OFFLINE\tNONE\tNONE\tNONE\t"
                "UNREACHABLE_OFFLINE",
            ), encoding="utf-8")
            with self.assertRaisesRegex(
                CanonicalError,
                "SECURITY_COMPONENT_GATE_REACHABLE_BUT_UNMAPPED: OPS-PLATFORM:",
            ):
                finalization.validate_security_map(root)

    def test_teardown_seal_rejects_second_seal_mutation_and_horizon_divergence(self) -> None:
        digest = "a" * 64
        base = {"context_lock_sha256": digest, "controller_sha256": digest, "credential_horizon": "2026-09-30T00:00:00Z", "inventory_sha256": digest, "leaf_horizon": "2026-09-30T00:00:00Z", "planned_environment_teardown_at": "2026-09-30T00:00:00Z", "previous_slot_state": "EMPTY", "retention_cap_horizon": "2026-09-30T00:00:00Z", "root_horizon": "2026-09-30T00:00:00Z", "seal_sequence": 1, "source_commit": "a" * 40, "status_horizon": "2026-09-30T00:00:00Z"}
        finalization.validate_teardown_seal_bindings(base, expected_inventory_digest=digest, expected_context_digest=digest, expected_controller_digest=digest)
        cases = (
            ("TEARDOWN_SECOND_SEAL_REJECTED", {"seal_sequence": 2}),
            ("teardown seal.inventory_sha256", {"inventory_sha256": "b" * 64}),
            ("teardown seal.context_lock_sha256", {"context_lock_sha256": "b" * 64}),
            ("teardown seal.controller_sha256", {"controller_sha256": "b" * 64}),
            ("TEARDOWN_HORIZON_DIVERGENCE", {"retention_cap_horizon": "2026-10-01T00:00:00Z"}),
        )
        for reason, change in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(CanonicalError, reason):
                finalization.validate_teardown_seal_bindings(base | change, expected_inventory_digest=digest, expected_context_digest=digest, expected_controller_digest=digest)

    def test_privacy_inventory_binds_public_presentation_producers_and_forbidden_set(self) -> None:
        finalization.validate_privacy_inventory(ROOT)
        value = json.loads((ROOT / "infra/platform/release/presentation-privacy-inventory.jcs.json").read_bytes())
        value["formats"][0]["wire_visible_values"].append("global_subject_id")
        with _scratch() as directory:
            root = Path(directory)
            _write_jcs(root, "infra/platform/release/presentation-privacy-inventory.jcs.json", value)
            _copy_privacy_observation_inputs(root)
            with self.assertRaisesRegex(CanonicalError, "PRIVACY_FORBIDDEN_VALUE_PRESENT"):
                finalization.validate_privacy_inventory(root)

    def test_privacy_inventory_rejects_candidate_substitution_of_observation_bytes(self) -> None:
        with _scratch() as directory:
            root = Path(directory)
            _copy(root, "infra/platform/release/presentation-privacy-inventory.jcs.json")
            _copy_privacy_observation_inputs(root)
            expected = root / "integration/presentation/online/online-presentation-expected-results-v1.jcs.json"
            expected.write_bytes(expected.read_bytes() + b"\n")
            with self.assertRaisesRegex(CanonicalError, "not exact RFC 8785|PRIVACY_OBSERVATION_DIGEST_MISMATCH"):
                finalization.validate_privacy_inventory(root)

    def _teardown_root(self) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = _scratch(); root = Path(temporary.name)
        for relative in ("infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json", "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json", "integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json", "packages/contracts/generated/evidence/release-teardown-inventory-v1.schema.json", "infra/platform/local/runtime.synthetic.yml"):
            _copy(root, relative)
        for source in (ROOT / "packages/contracts").glob("*/v1/contract-model.json"):
            relative = source.relative_to(ROOT); target = root / relative; target.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(source, target)
        for component in finalization._component_registry().COMPONENTS:
            if not component.active:
                continue
            for relative in (
                Path("docs/components") / f"{component.component_id.lower()}.md",
                Path(component.path).parent / "compose.yaml",
            ):
                if (ROOT / relative).is_file():
                    _copy(root, relative.as_posix())
        return temporary, root

    def test_teardown_bijection_rejects_inventory_missing_direction(self) -> None:
        temporary, root = self._teardown_root()
        value = json.loads((root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()); value["dynamic_route_cases"].pop()
        _write_jcs(root, "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json", value)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_DYNAMIC_ROUTE_CASES_INVENTORY_MISSING"):
            finalization.validate_teardown_inventory(root)

    def test_teardown_bijection_rejects_inventory_extra_direction(self) -> None:
        temporary, root = self._teardown_root()
        value = json.loads((root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()); extra = copy.deepcopy(value["dynamic_route_cases"][0]); extra["case_id"] = "undeployed-extra"; value["dynamic_route_cases"].append(extra)
        _write_jcs(root, "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json", value)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_DYNAMIC_ROUTE_CASES_INVENTORY_EXTRA"):
            finalization.validate_teardown_inventory(root)

    def test_teardown_contract_bijection_rejects_missing_contract_direction(self) -> None:
        temporary, root = self._teardown_root()
        relative = "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json"
        value = json.loads((root / relative).read_bytes()); value["dynamic_route_cases"].pop(0); _write_jcs(root, relative, value)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_DYNAMIC_ROUTE_CASES_INVENTORY_MISSING"):
            finalization.validate_teardown_inventory(root)

    def test_teardown_contract_bijection_rejects_extra_contract_direction(self) -> None:
        temporary, root = self._teardown_root()
        relative = "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json"
        value = json.loads((root / relative).read_bytes()); extra = copy.deepcopy(value["dynamic_route_cases"][0]); extra["case_id"] = "declared-undeclared-contract"; extra["route_id"] = "ctr-999-undeclared"; value["dynamic_route_cases"].append(extra); _write_jcs(root, relative, value)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_DYNAMIC_ROUTE_CASES_INVENTORY_EXTRA"):
            finalization.validate_teardown_inventory(root)

    def test_teardown_closure_and_adapter_are_bound(self) -> None:
        temporary, root = self._teardown_root()
        value = json.loads((root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json").read_bytes()); value["teardown_controller_artifact_sha256"] = "a" * 64
        _write_jcs(root, "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json", value)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_CONTROLLER_CLOSURE_MISMATCH"):
            finalization.validate_teardown_inventory(root)

        temporary, root = self._teardown_root()
        relative = "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json"
        value = json.loads((root / relative).read_bytes()); value["controller_adapters"] = []; _write_jcs(root, relative, value)
        inventory_path = root / "infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json"
        inventory = json.loads(inventory_path.read_bytes()); inventory["teardown_controller_artifact_sha256"] = canonical.sha256_hex((root / relative).read_bytes()); _write_jcs(root, inventory_path.relative_to(root).as_posix(), inventory)
        with temporary, self.assertRaisesRegex(CanonicalError, "TEARDOWN_CONTROLLER_ADAPTER_UNRESOLVED"):
            finalization.validate_teardown_inventory(root)

    def _upstream_root(self) -> tuple[tempfile.TemporaryDirectory[str], Path, object]:
        temporary = _scratch(); root = Path(temporary.name)
        _copy(root, "infra/platform/release/upstream-reuse-disposition.jcs.json")
        _copy(root, "docs/architecture/implementation-technology-stack.md")
        result = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--stage", "-z"], check=True, stdout=subprocess.PIPE)
        return temporary, root, result

    def test_upstream_disposition_rejects_missing_adopted_component(self) -> None:
        temporary, root, result = self._upstream_root()
        value = json.loads((root / "infra/platform/release/upstream-reuse-disposition.jcs.json").read_bytes()); value["components"].pop()
        _write_jcs(root, "infra/platform/release/upstream-reuse-disposition.jcs.json", value)
        with temporary, mock.patch.object(finalization.subprocess, "run", return_value=result), self.assertRaisesRegex(CanonicalError, "UPSTREAM_DISPOSITION_BIJECTION"):
            finalization.validate_upstream_disposition(root)

    def test_upstream_disposition_rejects_active_demo_default(self) -> None:
        temporary, root, result = self._upstream_root()
        value = json.loads((root / "infra/platform/release/upstream-reuse-disposition.jcs.json").read_bytes()); value["components"][0]["prohibited_demo_defaults"][0]["state"] = "ACTIVE"
        _write_jcs(root, "infra/platform/release/upstream-reuse-disposition.jcs.json", value)
        with temporary, mock.patch.object(finalization.subprocess, "run", return_value=result), self.assertRaisesRegex(CanonicalError, "UPSTREAM_DEMO_DEFAULT_ACTIVE"):
            finalization.validate_upstream_disposition(root)


if __name__ == "__main__":
    unittest.main()
