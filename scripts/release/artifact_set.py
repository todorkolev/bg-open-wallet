"""The exact 21-row / 20-family release artifact set and platform identity.

The literals below are transcribed from ``distribution.release_artifact_set``
and ``distribution.platform_application_identity_and_version`` in
``baseline/test-profiles/onboarding-synthetic-v1.yaml``. They are transcribed
rather than read at runtime so that this module has no parser dependency and
no load-order coupling to a 9 500-line canonical file -- and
``test_release_tooling`` re-derives every one of them from that file and fails
on any difference, so a transcription cannot silently drift from its source.

Only the ``ios-wallet`` family carries two rows (the simulator tar and the
physical IPA). Every other artifact identifier maps one-to-one to its family,
which is what makes 21 rows and 20 families the same statement.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any

from . import canonical
from .canonical import CanonicalError

PROFILE_ID = "onboarding-synthetic-v1"
EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"
RELEASE_PROFILE_ID = "V1-A_SYNTHETIC_SIGNING_ONLY"

ARTIFACT_SET_MEDIA_TYPE = "application/vnd.bg-open-wallet.release-artifact-set.v1+jcs"
ARTIFACT_SET_FILENAME = "release-artifact-set.json"
ARTIFACT_SET_MAXIMUM_BYTES = 262144

ARTIFACT_SET_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "release_profile_id",
    "execution_overlay",
    "source_commit",
    "artifacts",
)

ARTIFACT_ROW_EXACT_FIELDS = (
    "artifact_id",
    "artifact_family_id",
    "channel",
    "media_type",
    "artifact_digest",
    "sbom_digest",
    "provenance_digest",
    "signature_scheme",
    "signature_identity",
    "signature_evidence_digest",
)

ARTIFACT_TEMPLATE_EXACT_FIELDS = (
    "artifact_id",
    "artifact_family_id",
    "channel",
    "media_type",
    "signature_scheme",
    "signature_identity_source",
)

ARTIFACT_ROW_CARDINALITY = 21
ARTIFACT_FAMILY_CARDINALITY = 20

ALLOWED_SIGNATURE_SCHEMES = (
    "ANDROID_APK_V2_OR_V3_SYNTHETIC",
    "APPLE_DEVELOPMENT_OR_AD_HOC",
    "COSIGN_DSSE",
    "NONE_SIMULATOR_DIGEST_BOUND",
)

_OCI_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
_OCI_CHANNEL = "CONTENT_ADDRESSED_RELEASE_STORE"
_PROVENANCE_SIGNER = "CURRENT_KEY_VERSION_ID_FOR_RELEASE_PROVENANCE_SIGNER"
_APK_SIGNER = "CURRENT_KEY_VERSION_ID_FOR_ANDROID_SYNTHETIC_APK_SIGNER"


def _oci(artifact_id: str, family: str) -> dict[str, str]:
    return {
        "artifact_id": artifact_id,
        "artifact_family_id": family,
        "channel": _OCI_CHANNEL,
        "media_type": _OCI_MEDIA_TYPE,
        "signature_scheme": "COSIGN_DSSE",
        "signature_identity_source": _PROVENANCE_SIGNER,
    }


ARTIFACT_TEMPLATES: tuple[dict[str, str], ...] = (
    {
        "artifact_id": "android-verifier-apk",
        "artifact_family_id": "android-verifier",
        "channel": "ADB",
        "media_type": "application/vnd.android.package-archive",
        "signature_scheme": "ANDROID_APK_V2_OR_V3_SYNTHETIC",
        "signature_identity_source": _APK_SIGNER,
    },
    {
        "artifact_id": "android-wallet-apk",
        "artifact_family_id": "android-wallet",
        "channel": "ADB",
        "media_type": "application/vnd.android.package-archive",
        "signature_scheme": "ANDROID_APK_V2_OR_V3_SYNTHETIC",
        "signature_identity_source": _APK_SIGNER,
    },
    {
        "artifact_id": "extension-abca-keycloak-jar",
        "artifact_family_id": "extension-abca-keycloak",
        "channel": _OCI_CHANNEL,
        "media_type": "application/java-archive",
        "signature_scheme": "COSIGN_DSSE",
        "signature_identity_source": _PROVENANCE_SIGNER,
    },
    {
        "artifact_id": "extension-keycloak-ops-keys-provider-jar",
        "artifact_family_id": "extension-keycloak-ops-keys-provider",
        "channel": _OCI_CHANNEL,
        "media_type": "application/java-archive",
        "signature_scheme": "COSIGN_DSSE",
        "signature_identity_source": _PROVENANCE_SIGNER,
    },
    {
        "artifact_id": "extension-spire-keymanager-plugin",
        "artifact_family_id": "extension-spire-keymanager",
        "channel": _OCI_CHANNEL,
        "media_type": "application/vnd.bg-open-wallet.spire-keymanager-plugin",
        "signature_scheme": "COSIGN_DSSE",
        "signature_identity_source": _PROVENANCE_SIGNER,
    },
    {
        "artifact_id": "ios-wallet-physical-ipa",
        "artifact_family_id": "ios-wallet",
        "channel": "QUALIFIED_MACOS_RUNNER",
        "media_type": "application/octet-stream",
        "signature_scheme": "APPLE_DEVELOPMENT_OR_AD_HOC",
        "signature_identity_source": "BGOW_001_49_QUALIFICATION_LOCK_CERTIFICATE_DER_SHA256",
    },
    {
        "artifact_id": "ios-wallet-simulator-app-tar",
        "artifact_family_id": "ios-wallet",
        "channel": "SIMCTL",
        "media_type": "application/x-tar",
        "signature_scheme": "NONE_SIMULATOR_DIGEST_BOUND",
        "signature_identity_source": "NONE",
    },
    _oci("oci-adapter-worker", "adapter-worker"),
    _oci("oci-assurance-service", "assurance-service"),
    _oci("oci-evidence-service", "evidence-service"),
    _oci("oci-iam-controller", "iam-controller"),
    _oci("oci-issuer-service", "issuer-service"),
    _oci("oci-key-broker", "key-broker"),
    _oci("oci-operations-service", "operations-service"),
    _oci("oci-registry-service", "registry-service"),
    _oci("oci-selfcare-service", "selfcare-service"),
    _oci("oci-transparency-log", "transparency-log"),
    _oci("oci-transparency-witness", "transparency-witness"),
    _oci("oci-validation-worker", "validation-worker"),
    _oci("oci-verifier-service", "verifier-service"),
    _oci("oci-wallet-provider", "wallet-provider"),
)

TEMPLATE_BY_ARTIFACT_ID = {row["artifact_id"]: row for row in ARTIFACT_TEMPLATES}
REQUIRED_ARTIFACT_IDS = tuple(row["artifact_id"] for row in ARTIFACT_TEMPLATES)
IOS_WALLET_FAMILY_ROWS = ("ios-wallet-physical-ipa", "ios-wallet-simulator-app-tar")
IOS_WALLET_FAMILY_ID = "ios-wallet"


def check_template_table() -> None:
    """Assert the 21-row / 20-family invariant over the template table itself.

    This is where the cardinality rule is enforceable. Once a row's family is
    pinned by its template and the accepted identifier set is exactly these 21
    identifiers, an *instance* can no longer carry a different family count, so
    counting families in ``validate_artifact_set`` would be a check that cannot
    fail. The invariant belongs to the table, and it is checked at import so a
    future edit to the table fails immediately rather than at the next release.
    """

    identifiers = [row["artifact_id"] for row in ARTIFACT_TEMPLATES]
    if len(identifiers) != ARTIFACT_ROW_CARDINALITY:
        raise CanonicalError(
            f"template table must hold exactly {ARTIFACT_ROW_CARDINALITY} rows, holds {len(identifiers)}"
        )
    if sorted(identifiers) != identifiers or len(set(identifiers)) != len(identifiers):
        raise CanonicalError("template table is not artifact-identifier ascending unique")
    families = {row["artifact_family_id"] for row in ARTIFACT_TEMPLATES}
    if len(families) != ARTIFACT_FAMILY_CARDINALITY:
        raise CanonicalError(
            f"template table must span exactly {ARTIFACT_FAMILY_CARDINALITY} families, spans {len(families)}"
        )
    multi = [
        family
        for family in families
        if sum(1 for row in ARTIFACT_TEMPLATES if row["artifact_family_id"] == family) > 1
    ]
    if multi != [IOS_WALLET_FAMILY_ID]:
        raise CanonicalError(
            f"only {IOS_WALLET_FAMILY_ID} may carry more than one row, found {sorted(multi)}"
        )
    ios_rows = tuple(
        row["artifact_id"]
        for row in ARTIFACT_TEMPLATES
        if row["artifact_family_id"] == IOS_WALLET_FAMILY_ID
    )
    if ios_rows != IOS_WALLET_FAMILY_ROWS:
        raise CanonicalError(f"the {IOS_WALLET_FAMILY_ID} family rows changed: {list(ios_rows)}")
    for row in ARTIFACT_TEMPLATES:
        if set(row) != set(ARTIFACT_TEMPLATE_EXACT_FIELDS):
            raise CanonicalError(f"template {row.get('artifact_id')!r} has the wrong field set")
        if row["signature_scheme"] not in ALLOWED_SIGNATURE_SCHEMES:
            raise CanonicalError(f"template {row['artifact_id']!r} has an unknown signature scheme")


check_template_table()


# ---------------------------------------------------------------------------
# The SYNTHETIC_FULL_V1 selected inventory.
#
# The parent inventory above is untouched: an E2E-selected release still has
# exactly its 21 ordered rows, 20 families and channel/signature rules. The
# FULL inventory is DERIVED from the canonical active execution-unit rows and
# the applicable owner locks, so its row and family counts are consequences of
# that derivation rather than the inherited ceiling or an invented constant.
# ---------------------------------------------------------------------------
FULL_PROFILE_ID = "synthetic-full-v1"
FULL_EXECUTION_OVERLAY = "SYNTHETIC_FULL_V1"
# baseline/test-profiles/synthetic-full-v1.yaml inherits the parent release
# profile unchanged (`parent_release_profile: V1-A_SYNTHETIC_SIGNING_ONLY`).
FULL_RELEASE_PROFILE_ID = RELEASE_PROFILE_ID

# Under FULL there is no Apple-signed and no simulator output, so neither
# scheme is an admitted description of a selected output.
FULL_ALLOWED_SIGNATURE_SCHEMES = (
    "ANDROID_APK_V2_OR_V3_SYNTHETIC",
    "COSIGN_DSSE",
)

# The explicit unit-to-component allocation. Each key is one deduplicated
# execution-unit name; each value maps an active component identifier to the
# task that produces its contribution. The inventory derives exactly one OCI
# image row per key, so a second image for the same unit is unrepresentable.
FULL_EXECUTION_UNIT_COMPONENTS: dict[str, dict[str, str]] = {
    "adapter-worker": {
        "ADP-IDPROOF": "BGOW-001.133",
        "ADP-INCIDENT-NOTIF": "BGOW-001.136",
        "ADP-PROVIDER-NOTIF": "BGOW-001.105",
        "ADP-REG": "BGOW-001.133",
        "ADP-RP-ACCESS-CA": "BGOW-001.135",
        "ADP-SCA": "BGOW-001.119",
        "ADP-SUPPORT": "BGOW-001.136",
    },
    "assurance-service": {"SVC-TRUST": "BGOW-001.134", "SVC-VAL": "BGOW-001.134"},
    "catalog-source-worker": {"SVC-CATALOG": "BGOW-001.104"},
    "evidence-service": {"OPS-EVIDENCE": "BGOW-001.153"},
    "iam-controller": {"OPS-IAM": "BGOW-001.153"},
    "issuer-service": {
        "ADP-MATCH": "BGOW-001.121",
        "SVC-ATTEST": "BGOW-001.133",
        "SVC-PID": "BGOW-001.133",
    },
    "key-broker": {"OPS-KEYS": "BGOW-001.151"},
    "operations-service": {"OPS-OBS": "BGOW-001.153", "SVC-INCIDENT": "BGOW-001.136"},
    "registry-service": {
        "SVC-CATALOG": "BGOW-001.104",
        "SVC-PREG": "BGOW-001.103",
        "SVC-RPREG": "BGOW-001.135",
        "SVC-STATUS": "BGOW-001.134",
    },
    "selfcare-service": {"APP-SELFCARE": "BGOW-001.89"},
    "transparency-log": {"SVC-TLOG": "BGOW-001.134"},
    "transparency-witness": {"SVC-WIT": "BGOW-001.134"},
    "validation-worker": {"SVC-VAL": "BGOW-001.134"},
    "verifier-service": {"APP-VERIFIER": "BGOW-001.92", "SVC-VERIFIER": "BGOW-001.135"},
    "wallet-provider": {"SVC-WP": "BGOW-001.136"},
}

# Selected outputs that are not OCI execution units: the native mobile
# families, the operator portal artefacts and the three separately inventoried
# platform-extension families.
FULL_NON_UNIT_COMPONENTS: dict[str, dict[str, str]] = {
    "android-verifier": {"APP-AND": "BGOW-001.110"},
    "android-wallet": {"APP-AND": "BGOW-001.109"},
    "extension-abca-keycloak": {"OPS-IAM": "BGOW-001.154"},
    "extension-keycloak-ops-keys-provider": {"OPS-KEYS": "BGOW-001.84"},
    "extension-spire-keymanager": {"OPS-IAM": "BGOW-001.152"},
    "ios-wallet": {"APP-IOS": "BGOW-001.141"},
    "operator-portal": {"APP-OPERATOR": "BGOW-001.100"},
}

# Active components that produce no release artefact of their own: shared
# contract, policy, SDK and test packages, and the platform component whose
# outputs are the run's own controls. Naming them keeps the partition total,
# so a component that silently lost its unit is detectable.
FULL_NON_ARTEFACT_COMPONENTS: dict[str, str] = {
    "OPS-PLATFORM": "RUN_CONTROL_PLANE_NOT_A_RELEASE_ARTEFACT",
    "PKG-CONTRACTS": "SHARED_CONTRACT_PACKAGE_BUILT_INTO_ITS_CONSUMERS",
    "PKG-POLICY": "SHARED_POLICY_PACKAGE_BUILT_INTO_ITS_CONSUMERS",
    "PKG-RP-SDK": "FRAMEWORK_NEUTRAL_SDK_PACKAGE_NOT_A_DEPLOYED_UNIT",
    "PKG-TESTKIT": "TEST_ONLY_PACKAGE_NOT_A_RELEASE_ARTEFACT",
}

_IOS_CORE_WEB_MEDIA_TYPE = "application/vnd.bg-open-wallet.ios-core-web-bundle"
FULL_IOS_ARTIFACT_ID = "ios-wallet-core-web-bundle"


def _full_oci(unit: str) -> dict[str, str]:
    return _oci(f"oci-{unit}", unit)


def _full_templates() -> tuple[dict[str, str], ...]:
    """Derive the FULL template table from the declared selected outputs."""

    rows = [_full_oci(unit) for unit in FULL_EXECUTION_UNIT_COMPONENTS]
    rows.append(TEMPLATE_BY_ARTIFACT_ID["android-verifier-apk"])
    rows.append(TEMPLATE_BY_ARTIFACT_ID["android-wallet-apk"])
    rows.append(TEMPLATE_BY_ARTIFACT_ID["extension-abca-keycloak-jar"])
    rows.append(TEMPLATE_BY_ARTIFACT_ID["extension-keycloak-ops-keys-provider-jar"])
    rows.append(TEMPLATE_BY_ARTIFACT_ID["extension-spire-keymanager-plugin"])
    rows.append(
        {
            # DEC-030 clause 6 caps iOS at web rendering over IOSWalletCore.
            # This row represents that core/web deliverable and nothing else:
            # no IPA, no simulator bundle, no Apple qualification input and no
            # platform-assurance claim. Its packaging is a content-addressed
            # project-signed bundle, which leaves the bridge choice to the iOS
            # tasks that own it.
            "artifact_id": FULL_IOS_ARTIFACT_ID,
            "artifact_family_id": IOS_WALLET_FAMILY_ID,
            "channel": _OCI_CHANNEL,
            "media_type": _IOS_CORE_WEB_MEDIA_TYPE,
            "signature_scheme": "COSIGN_DSSE",
            "signature_identity_source": _PROVENANCE_SIGNER,
        }
    )
    rows.append(
        {
            "artifact_id": "oci-operator-portal",
            "artifact_family_id": "operator-portal",
            "channel": _OCI_CHANNEL,
            "media_type": _OCI_MEDIA_TYPE,
            "signature_scheme": "COSIGN_DSSE",
            "signature_identity_source": _PROVENANCE_SIGNER,
        }
    )
    rows.sort(key=lambda row: row["artifact_id"])
    return tuple(rows)


FULL_ARTIFACT_TEMPLATES = _full_templates()
FULL_TEMPLATE_BY_ARTIFACT_ID = {row["artifact_id"]: row for row in FULL_ARTIFACT_TEMPLATES}
FULL_REQUIRED_ARTIFACT_IDS = tuple(row["artifact_id"] for row in FULL_ARTIFACT_TEMPLATES)
FULL_ARTIFACT_ROW_CARDINALITY = len(FULL_ARTIFACT_TEMPLATES)
FULL_ARTIFACT_FAMILY_CARDINALITY = len(
    {row["artifact_family_id"] for row in FULL_ARTIFACT_TEMPLATES}
)


@dataclass(frozen=True)
class ArtifactSetProfile:
    """One explicitly selected release artifact-set inventory."""

    profile_id: str
    execution_overlay: str
    release_profile_id: str
    templates: tuple[dict[str, str], ...]
    allowed_signature_schemes: tuple[str, ...]
    multi_row_families: tuple[str, ...]

    @property
    def by_artifact_id(self) -> dict[str, dict[str, str]]:
        return {row["artifact_id"]: row for row in self.templates}

    @property
    def required_artifact_ids(self) -> tuple[str, ...]:
        return tuple(row["artifact_id"] for row in self.templates)

    @property
    def row_cardinality(self) -> int:
        return len(self.templates)

    @property
    def family_cardinality(self) -> int:
        return len({row["artifact_family_id"] for row in self.templates})


E2E_ARTIFACT_SET = ArtifactSetProfile(
    PROFILE_ID,
    EXECUTION_OVERLAY,
    RELEASE_PROFILE_ID,
    ARTIFACT_TEMPLATES,
    ALLOWED_SIGNATURE_SCHEMES,
    (IOS_WALLET_FAMILY_ID,),
)
FULL_ARTIFACT_SET = ArtifactSetProfile(
    FULL_PROFILE_ID,
    FULL_EXECUTION_OVERLAY,
    FULL_RELEASE_PROFILE_ID,
    FULL_ARTIFACT_TEMPLATES,
    FULL_ALLOWED_SIGNATURE_SCHEMES,
    (),
)
ARTIFACT_SET_PROFILES = {
    E2E_ARTIFACT_SET.profile_id: E2E_ARTIFACT_SET,
    FULL_ARTIFACT_SET.profile_id: FULL_ARTIFACT_SET,
}


def check_full_template_table(active_component_ids: frozenset[str]) -> None:
    """Assert the FULL inventory is exactly the derivation of its inputs.

    ``active_component_ids`` comes from the component registry, so a component
    that gains or loses activation without an artefact allocation fails here
    rather than at the next release.
    """

    identifiers = [row["artifact_id"] for row in FULL_ARTIFACT_TEMPLATES]
    if sorted(identifiers) != identifiers or len(set(identifiers)) != len(identifiers):
        raise CanonicalError("FULL template table is not artifact-identifier ascending unique")
    for row in FULL_ARTIFACT_TEMPLATES:
        if set(row) != set(ARTIFACT_TEMPLATE_EXACT_FIELDS):
            raise CanonicalError(f"FULL template {row.get('artifact_id')!r} has the wrong field set")
        if row["signature_scheme"] not in FULL_ALLOWED_SIGNATURE_SCHEMES:
            raise CanonicalError(
                f"FULL template {row['artifact_id']!r} carries a scheme this selection does not admit"
            )
    families = [row["artifact_family_id"] for row in FULL_ARTIFACT_TEMPLATES]
    if len(set(families)) != len(families):
        raise CanonicalError(
            "the FULL selection admits exactly one row per family; a second row is refused"
        )
    # Exactly one OCI image row per deduplicated execution-unit name.
    unit_rows = {
        row["artifact_family_id"]
        for row in FULL_ARTIFACT_TEMPLATES
        if row["artifact_id"].startswith("oci-") and row["artifact_family_id"] != "operator-portal"
    }
    if unit_rows != set(FULL_EXECUTION_UNIT_COMPONENTS):
        missing = sorted(set(FULL_EXECUTION_UNIT_COMPONENTS) - unit_rows)
        unknown = sorted(unit_rows - set(FULL_EXECUTION_UNIT_COMPONENTS))
        raise CanonicalError(
            f"FULL execution-unit image rows differ from the unit allocation; "
            f"missing={missing}, unknown={unknown}"
        )
    for unit, components in FULL_EXECUTION_UNIT_COMPONENTS.items():
        if not components:
            raise CanonicalError(f"FULL execution unit {unit!r} allocates no component")
        unknown = sorted(set(components) - active_component_ids)
        if unknown:
            raise CanonicalError(
                f"FULL execution unit {unit!r} allocates inactive or unknown components {unknown}"
            )
    non_unit_families = set(FULL_NON_UNIT_COMPONENTS)
    if non_unit_families != set(families) - unit_rows:
        raise CanonicalError("FULL non-unit families differ from their declared allocation")
    # The partition over active components is total: every active component is
    # in an execution unit, in a non-unit family, or declared non-artefact.
    allocated: set[str] = set()
    for components in FULL_EXECUTION_UNIT_COMPONENTS.values():
        allocated.update(components)
    for components in FULL_NON_UNIT_COMPONENTS.values():
        allocated.update(components)
    allocated.update(FULL_NON_ARTEFACT_COMPONENTS)
    if allocated != set(active_component_ids):
        missing = sorted(set(active_component_ids) - allocated)
        unknown = sorted(allocated - set(active_component_ids))
        raise CanonicalError(
            f"FULL artefact allocation is not total over the active set; "
            f"unallocated={missing}, not-active={unknown}"
        )
    ios_rows = [
        row["artifact_id"]
        for row in FULL_ARTIFACT_TEMPLATES
        if row["artifact_family_id"] == IOS_WALLET_FAMILY_ID
    ]
    if ios_rows != [FULL_IOS_ARTIFACT_ID]:
        raise CanonicalError(f"the FULL iOS family rows changed: {ios_rows}")


SIMULATOR_EVIDENCE_LITERAL = "NONE"

RUN_SUFFIX_PREFIX = "r"
ANDROID_APPLICATION_ID_TEMPLATE = "bg.openwallet.synthetic.{suffix}.{role}"
ANDROID_ROLES = ("verifier", "wallet")
IOS_EXECUTABLE = "BGOpenWallet"
VERSION_COMPONENT_MAXIMUM = 999
BUILD_ID_MINIMUM = 1
BUILD_ID_MAXIMUM = 2100000000

_VERSION_COMPONENT = re.compile(r"\A(?:0|[1-9][0-9]{0,2})\Z")
_BUILD_ID = re.compile(r"\A(?:[1-9][0-9]*)\Z")

CYCLONEDX_SCHEMA_STANDARD_ID = "cyclonedx-1.6-json-schema"
CYCLONEDX_SCHEMA_SHA256 = (
    "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d"
)
CYCLONEDX_MEDIA_TYPE = "application/vnd.cyclonedx+json"
CYCLONEDX_REQUIRED_TOP_LEVEL = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
}

NATIVE_EVIDENCE_MEDIA_TYPE = (
    "application/vnd.bg-open-wallet.native-signature-verification-evidence.v1+jcs"
)
NATIVE_EVIDENCE_EXACT_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "artifact_id",
    "artifact_digest",
    "signature_scheme",
    "verifier_tool_id",
    "verifier_tool_digest",
    "signer_identity",
    "signer_certificate_der_sha256",
    "signer_spki_sha256",
    "qualification_result_dsse_sha256",
    "verified_checks",
    "verified_at",
    "outcome",
)
NATIVE_EVIDENCE_REQUIRED_CHECKS = {
    "ANDROID_APK_V2_OR_V3_SYNTHETIC": (
        "APK_V2_OR_V3_SIGNATURE_VALID",
        "EXACT_APPLICATION_ID_VERSION_CODE_AND_VERSION_NAME",
        "EXACT_SIGNER_CERTIFICATE_DER_SHA256",
    ),
    "APPLE_DEVELOPMENT_OR_AD_HOC": (
        "APPLE_CHAIN_VALIDITY_AND_CODE_SIGNING_EKU",
        "BUNDLE_VERSION_BUILD_EXECUTABLE_AND_NESTED_CODE_SIGNATURES",
        "EXACT_SIGNER_CERTIFICATE_DER_SHA256",
        "PROVISIONING_PROFILE_TEAM_DEVICE_SCOPE_AND_ENTITLEMENTS",
    ),
}


def run_suffix(run_id: str) -> str:
    """Return ``r`` plus all 32 lowercase hex nybbles of the decoded run id.

    The profile requires every nybble, so a truncated or uppercase spelling is
    a different application identifier and must not be produced here.
    """

    canonical.require_run_id(run_id, "run_id")
    decoded = base64.urlsafe_b64decode(run_id + "==")
    if len(decoded) != 16:
        raise CanonicalError("run_id must decode to exactly 16 octets")
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != run_id:
        raise CanonicalError("run_id is not the canonical unpadded base64url spelling")
    return RUN_SUFFIX_PREFIX + decoded.hex()


def android_application_id(run_id: str, role: str) -> str:
    if role not in ANDROID_ROLES:
        raise CanonicalError(f"unknown Android application role: {role!r}")
    return ANDROID_APPLICATION_ID_TEMPLATE.format(suffix=run_suffix(run_id), role=role)


def ios_bundle_identifier(run_id: str) -> str:
    return ANDROID_APPLICATION_ID_TEMPLATE.format(suffix=run_suffix(run_id), role="wallet")


def require_release_version(value: Any, label: str) -> tuple[int, int, int]:
    """Require the exact three-component canonical grammar and return its value."""

    if not isinstance(value, str):
        raise CanonicalError(f"{label}: release version must be a string")
    parts = value.split(".")
    if len(parts) != 3:
        raise CanonicalError(f"{label}: release version needs exactly three components")
    numbers = []
    for index, part in enumerate(parts):
        if _VERSION_COMPONENT.fullmatch(part) is None:
            raise CanonicalError(
                f"{label}: component {index} is not canonical decimal without a leading zero"
            )
        number = int(part)
        if number > VERSION_COMPONENT_MAXIMUM:
            raise CanonicalError(f"{label}: component {index} exceeds {VERSION_COMPONENT_MAXIMUM}")
        numbers.append(number)
    return (numbers[0], numbers[1], numbers[2])


def require_build_id(value: Any, label: str) -> int:
    """Require the canonical decimal build identifier and return its value."""

    if not isinstance(value, str):
        raise CanonicalError(f"{label}: build_id must be a canonical decimal string")
    if _BUILD_ID.fullmatch(value) is None:
        raise CanonicalError(f"{label}: build_id is not canonical decimal without a leading zero")
    number = int(value)
    if not BUILD_ID_MINIMUM <= number <= BUILD_ID_MAXIMUM:
        raise CanonicalError(
            f"{label}: build_id must lie in {BUILD_ID_MINIMUM}..{BUILD_ID_MAXIMUM}"
        )
    return number


def android_version_code(build_id: str) -> int:
    return require_build_id(build_id, "build_id")


def ios_cf_bundle_version(build_id: str) -> str:
    require_build_id(build_id, "build_id")
    return build_id


def require_ascending_unique_versions(values: Any, label: str) -> list[tuple[int, int, int]]:
    if not isinstance(values, list):
        raise CanonicalError(f"{label}: expected an array of release versions")
    parsed = [require_release_version(value, f"{label}[{index}]") for index, value in enumerate(values)]
    if parsed != sorted(set(parsed)):
        raise CanonicalError(f"{label}: versions are not numerically ascending unique")
    return parsed


def validate_artifact_set(
    raw: bytes, profile: ArtifactSetProfile | None = None
) -> dict[str, Any]:
    """Validate exact stored artifact-set octets and return the parsed object.

    The byte-identity check runs before any field is read, which is the order
    the retrieval contract requires: a caller that parsed first would already
    have accepted a non-canonical object.

    ``profile`` selects the inventory explicitly. It defaults to the parent
    E2E selection so the existing release tail keeps its exact bindings; a
    FULL-selected release passes ``FULL_ARTIFACT_SET``.
    """

    profile = E2E_ARTIFACT_SET if profile is None else profile
    if len(raw) > ARTIFACT_SET_MAXIMUM_BYTES:
        raise CanonicalError(
            f"artifact set exceeds {ARTIFACT_SET_MAXIMUM_BYTES} stored octets"
        )
    value = canonical.load_canonical(raw, "artifact set")
    obj = canonical.require_exact_fields(value, ARTIFACT_SET_EXACT_FIELDS, "artifact set")
    canonical.require_const(obj["schema_version"], 1, "artifact set.schema_version")
    canonical.require_const(obj["profile_id"], profile.profile_id, "artifact set.profile_id")
    canonical.require_const(
        obj["release_profile_id"], profile.release_profile_id, "artifact set.release_profile_id"
    )
    canonical.require_const(
        obj["execution_overlay"], profile.execution_overlay, "artifact set.execution_overlay"
    )
    canonical.require_run_id(obj["run_id"], "artifact set.run_id")
    canonical.require_source_commit(obj["source_commit"], "artifact set.source_commit")

    rows = obj["artifacts"]
    if not isinstance(rows, list):
        raise CanonicalError("artifact set.artifacts: expected an array")
    if len(rows) != profile.row_cardinality:
        raise CanonicalError(
            f"artifact set.artifacts: expected exactly {profile.row_cardinality} rows, got {len(rows)}"
        )
    identifiers = []
    for index, row in enumerate(rows):
        identifiers.append(_validate_row(row, f"artifact set.artifacts[{index}]", profile))
    canonical.require_ascending_unique(identifiers, "artifact set.artifacts")
    required = profile.required_artifact_ids
    if tuple(identifiers) != tuple(sorted(required)):
        missing = sorted(set(required) - set(identifiers))
        unknown = sorted(set(identifiers) - set(required))
        raise CanonicalError(
            f"artifact set.artifacts: required identifier set mismatch; missing={missing}, unknown={unknown}"
        )
    # The family count is deliberately NOT recomputed here. Each row's family
    # is pinned by its template and the identifier set is exact, so an instance
    # cannot carry a different count -- `check_template_table` is where that
    # invariant can actually fail.
    return obj


def _validate_row(row: Any, label: str, profile: ArtifactSetProfile | None = None) -> str:
    profile = E2E_ARTIFACT_SET if profile is None else profile
    obj = canonical.require_exact_fields(row, ARTIFACT_ROW_EXACT_FIELDS, label)
    artifact_id = obj["artifact_id"]
    template = profile.by_artifact_id.get(artifact_id)
    if template is None:
        raise CanonicalError(f"{label}: unknown artifact identifier {artifact_id!r}")
    for field in ("artifact_family_id", "channel", "media_type", "signature_scheme"):
        canonical.require_const(obj[field], template[field], f"{label}.{field}")
    scheme = obj["signature_scheme"]
    if scheme not in profile.allowed_signature_schemes:
        raise CanonicalError(f"{label}.signature_scheme: {scheme!r} is not an allowed scheme")
    canonical.require_bare_digest(obj["artifact_digest"], f"{label}.artifact_digest")
    canonical.require_bare_digest(obj["sbom_digest"], f"{label}.sbom_digest")
    canonical.require_bare_digest(obj["provenance_digest"], f"{label}.provenance_digest")

    identity = obj["signature_identity"]
    evidence = obj["signature_evidence_digest"]
    if scheme == "NONE_SIMULATOR_DIGEST_BOUND":
        canonical.require_const(identity, "NONE", f"{label}.signature_identity")
        canonical.require_const(
            evidence, SIMULATOR_EVIDENCE_LITERAL, f"{label}.signature_evidence_digest"
        )
    else:
        if not isinstance(identity, str) or not identity or identity == "NONE":
            raise CanonicalError(f"{label}.signature_identity: a signed row needs a real identity")
        canonical.require_bare_digest(evidence, f"{label}.signature_evidence_digest")
        if scheme == "APPLE_DEVELOPMENT_OR_AD_HOC":
            canonical.require_bare_digest(identity, f"{label}.signature_identity")
    if scheme == "COSIGN_DSSE" and evidence != obj["provenance_digest"]:
        # The Cosign evidence object IS the provenance envelope, so an
        # independent digest here would name a second envelope that no
        # retrieval contract publishes.
        raise CanonicalError(
            f"{label}.signature_evidence_digest: a Cosign row must equal its provenance digest"
        )
    return artifact_id


def canonical_artifact_set(value: Any, profile: ArtifactSetProfile | None = None) -> bytes:
    """Serialize an artifact-set value and prove the result validates."""

    raw = canonical.canonicalize(value)
    validate_artifact_set(raw, profile)
    return raw


def artifact_set_digest(raw: bytes) -> str:
    """Return the manifest-bound digest over exact stored artifact-set octets."""

    validate_artifact_set(raw)
    return canonical.sha256_hex(raw)


def validate_native_signature_evidence(
    raw: bytes, *, artifact_row: dict[str, Any], run_id: str
) -> dict[str, Any]:
    """Validate Android or Apple native signature-verification evidence.

    The evidence binds forward only: it names the qualification-result DSSE
    digest, and no qualification result or artifact row names an evidence
    digest. That direction is why no cycle detector appears anywhere in this
    package -- see ``evidence.BINDING_EDGES``.
    """

    value = canonical.load_canonical(raw, "native signature evidence")
    obj = canonical.require_exact_fields(
        value, NATIVE_EVIDENCE_EXACT_FIELDS, "native signature evidence"
    )
    canonical.require_const(obj["schema_version"], 1, "native evidence.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "native evidence.profile_id")
    canonical.require_const(obj["run_id"], run_id, "native evidence.run_id")
    canonical.require_const(obj["outcome"], "PASS", "native evidence.outcome")
    canonical.require_rfc3339_utc(obj["verified_at"], "native evidence.verified_at")

    scheme = obj["signature_scheme"]
    required = NATIVE_EVIDENCE_REQUIRED_CHECKS.get(scheme)
    if required is None:
        raise CanonicalError(
            f"native evidence.signature_scheme: {scheme!r} has no native evidence profile"
        )
    canonical.require_const(
        obj["artifact_id"], artifact_row["artifact_id"], "native evidence.artifact_id"
    )
    canonical.require_const(
        obj["artifact_digest"], artifact_row["artifact_digest"], "native evidence.artifact_digest"
    )
    canonical.require_const(
        scheme, artifact_row["signature_scheme"], "native evidence.signature_scheme"
    )
    checks = obj["verified_checks"]
    if not isinstance(checks, list) or any(not isinstance(item, str) for item in checks):
        raise CanonicalError("native evidence.verified_checks: expected an array of strings")
    canonical.require_ascending_unique(checks, "native evidence.verified_checks")
    if tuple(checks) != required:
        raise CanonicalError(
            f"native evidence.verified_checks: expected exactly {list(required)}"
        )
    for field in (
        "verifier_tool_digest",
        "signer_certificate_der_sha256",
        "signer_spki_sha256",
        "qualification_result_dsse_sha256",
    ):
        canonical.require_bare_digest(obj[field], f"native evidence.{field}")
    if scheme == "APPLE_DEVELOPMENT_OR_AD_HOC":
        canonical.require_const(
            obj["signer_identity"],
            obj["signer_certificate_der_sha256"],
            "native evidence.signer_identity",
        )
    canonical.require_const(
        obj["signer_identity"],
        artifact_row["signature_identity"],
        "native evidence.signer_identity",
    )
    return obj


def validate_sbom(raw: bytes, *, artifact_row: dict[str, Any], release_version: str) -> dict[str, Any]:
    """Validate a CycloneDX 1.6 SBOM against its artifact-set row.

    The pinned schema bytes are named by digest and never resolved over the
    network; this checks the profile-required structural bindings that make an
    SBOM belong to exactly one row.
    """

    value = canonical.parse_strict(raw, "sbom")
    obj = canonical.require_object(value, "sbom")
    for name, expected in CYCLONEDX_REQUIRED_TOP_LEVEL.items():
        if name not in obj:
            raise CanonicalError(f"sbom.{name}: required CycloneDX member is absent")
        canonical.require_const(obj[name], expected, f"sbom.{name}")
    metadata = canonical.require_object(obj.get("metadata"), "sbom.metadata")
    component = canonical.require_object(metadata.get("component"), "sbom.metadata.component")
    canonical.require_const(
        component.get("name"), artifact_row["artifact_id"], "sbom.metadata.component.name"
    )
    canonical.require_const(
        component.get("version"), release_version, "sbom.metadata.component.version"
    )
    hashes = component.get("hashes")
    if not isinstance(hashes, list) or len(hashes) != 1:
        raise CanonicalError("sbom.metadata.component.hashes: expected exactly one hash row")
    row = canonical.require_object(hashes[0], "sbom.metadata.component.hashes[0]")
    canonical.require_const(row.get("alg"), "SHA-256", "sbom.metadata.component.hashes[0].alg")
    canonical.require_const(
        row.get("content"),
        artifact_row["artifact_digest"],
        "sbom.metadata.component.hashes[0].content",
    )
    properties = metadata.get("properties")
    expected_properties = [
        {"name": "bgow:profile_id", "value": PROFILE_ID},
        {"name": "bgow:execution_overlay", "value": EXECUTION_OVERLAY},
        {"name": "bgow:schema_sha256", "value": CYCLONEDX_SCHEMA_SHA256},
        {"name": "bgow:media_type", "value": CYCLONEDX_MEDIA_TYPE},
    ]
    canonical.require_const(
        properties,
        expected_properties,
        "sbom.metadata.properties immutable schema/profile binding",
    )
    from . import evidence

    expected_components = [
        {
            "type": "library",
            "name": dependency["component_id"],
            "version": dependency["version"],
            "properties": [
                {"name": "bgow:ecosystem", "value": dependency["ecosystem"]},
                {"name": "bgow:pin", "value": dependency["pin"]},
                {
                    "name": "bgow:licence_disposition",
                    "value": dependency["licence_disposition"],
                },
            ],
        }
        for dependency in evidence.locked_closure()
    ]
    canonical.require_const(
        obj.get("components"),
        expected_components,
        "sbom.components complete locked dependency closure",
    )
    return obj


def validate_sbom_against_pinned_schema(
    raw: bytes,
    *,
    cyclonedx_schema_raw: bytes,
    artifact_row: dict[str, Any],
    release_version: str,
) -> dict[str, Any]:
    """Validate the BOM with exact caller-supplied immutable schema bytes."""

    digest = canonical.sha256_hex(cyclonedx_schema_raw)
    canonical.require_const(
        digest,
        CYCLONEDX_SCHEMA_SHA256,
        "CycloneDX schema exact-byte SHA-256 pin",
    )
    schema = canonical.parse_strict(cyclonedx_schema_raw, "CycloneDX 1.6 schema")
    schema = canonical.require_object(schema, "CycloneDX 1.6 schema")
    canonical.require_const(
        schema.get("$schema"),
        "http://json-schema.org/draft-07/schema#",
        "CycloneDX schema dialect",
    )
    canonical.require_const(
        schema.get("$id"),
        "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "CycloneDX schema identifier",
    )
    obj = canonical.parse_strict(raw, "sbom")
    from . import supply_chain

    supply_chain._validate_json_schema(  # type: ignore[attr-defined]
        obj, schema, schema, "sbom"
    )
    return validate_sbom(
        raw, artifact_row=artifact_row, release_version=release_version
    )
