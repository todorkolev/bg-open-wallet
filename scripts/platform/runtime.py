"""Static validation for the isolated nonstandard-basename Compose topology."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .common import ROOT, PolicyError
from .client_qualification import Lane, ResolverPlan


COMPOSE_PATH = Path("infra/platform/local/runtime.synthetic.yml")
ALLOWED_SERVICES = frozenset({"run-coredns", "tls-edge"})
ALLOWED_SECRETS = frozenset({"edge-pin"})
ALLOWED_CONFIGS = frozenset({"coredns-corefile", "coredns-zone", "edge-config", "edge-public-chain"})
COREDNS_ADDRESS_INPUT = "${BGOW_COREDNS_ADDRESS:?exact run CoreDNS address required}"


def validate_compose(path: Path | None = None, *, root: Path = ROOT) -> dict[str, Any]:
    compose_path = root / (path or COMPOSE_PATH)
    value = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    return validate_compose_document(value)


def validate_compose_document(value: Any) -> dict[str, Any]:
    """Validate a parsed Compose document, including isolated failure fixtures."""

    if not isinstance(value, dict):
        raise PolicyError("COMPOSE-SHAPE", "Compose document is not an object")
    if set(value) != {
        "name", "x-bgow-client-resolution", "x-bgow-client-lanes", "services",
        "networks", "volumes", "configs", "secrets",
    }:
        raise PolicyError("COMPOSE-SHAPE", "Compose top-level field set drift")
    if value["name"] != "${BGOW_COMPOSE_PROJECT_NAME:?manager-owned unique run-scoped project name required}":
        raise PolicyError("COMPOSE-PROJECT", "project name is not manager-owned and run-scoped")
    networks = value["networks"]
    if set(networks) != {"dns-edge", "static-upstream"} or any(
        network != {"internal": True} for network in networks.values()
    ):
        raise PolicyError("COMPOSE-NETWORK", "all and only declared networks must be internal")
    volumes = value["volumes"]
    if not isinstance(volumes, dict) or set(volumes) != {"edge-token-state"}:
        raise PolicyError("COMPOSE-VOLUME", "volume inventory drift")
    if volumes["edge-token-state"] not in ({}, None):
        raise PolicyError("COMPOSE-VOLUME", "edge-token-state volume must not declare custom driver or host options")
    if set(value["configs"]) != ALLOWED_CONFIGS or set(value["secrets"]) != ALLOWED_SECRETS:
        raise PolicyError("COMPOSE-INPUT", "config or secret inventory drift")
    services = value["services"]
    if set(services) != ALLOWED_SERVICES:
        raise PolicyError("COMPOSE-SERVICE", "service inventory drift")
    exact_service_fields = {
        "run-coredns": {
            "image", "command", "read_only", "cap_drop", "security_opt", "user",
            "pids_limit", "ports", "configs", "networks",
        },
        "tls-edge": {
            "image", "read_only", "cap_drop", "security_opt", "user", "pids_limit",
            "ports", "x-bgow-split-resolver", "tmpfs", "configs", "secrets", "volumes", "networks",
        },
    }
    for name, service in services.items():
        if not isinstance(service, dict):
            raise PolicyError("COMPOSE-SERVICE", f"{name} is not an object")
        image = service.get("image")
        if not isinstance(image, str) or not image.startswith("${BGOW_") or ":?" not in image:
            raise PolicyError("COMPOSE-IMAGE", f"{name} image does not fail closed on an unresolved exact input")
        if service.get("read_only") is not True:
            raise PolicyError("COMPOSE-READONLY", f"{name} root filesystem is writable")
        if service.get("cap_drop") != ["ALL"]:
            raise PolicyError("COMPOSE-CAPABILITY", f"{name} does not drop every capability")
        if service.get("security_opt") != ["no-new-privileges:true"]:
            raise PolicyError("COMPOSE-PRIVILEGE", f"{name} may gain privileges")
        if service.get("privileged", False) or service.get("pid") == "host" or service.get("network_mode") == "host":
            raise PolicyError("COMPOSE-HOST", f"{name} has host or privileged access")
        for mount in service.get("volumes", []):
            if isinstance(mount, str):
                if "docker.sock" in mount or mount.startswith("/"):
                    raise PolicyError("COMPOSE-HOST", f"{name} receives a host path or Docker socket")
                if name != "tls-edge" or mount != "edge-token-state:/var/lib/softhsm/tokens":
                    raise PolicyError("COMPOSE-HOST", f"{name} declares an unauthorized volume mount")
            else:
                raise PolicyError("COMPOSE-HOST", f"{name} declares a non-canonical or host volume mount")
        if set(service) != exact_service_fields[name]:
            raise PolicyError("COMPOSE-SERVICE", f"{name} field set creates an undeclared input or escape")
        service_networks = set(service.get("networks", []))
        if not service_networks or not service_networks <= set(networks):
            raise PolicyError("COMPOSE-EGRESS", f"{name} has undeclared egress")
        service_configs = {
            item["source"] if isinstance(item, dict) else item
            for item in service.get("configs", [])
        }
        if not service_configs <= ALLOWED_CONFIGS:
            raise PolicyError("COMPOSE-INPUT", f"{name} receives undeclared config")
        service_secrets = {
            item["source"] if isinstance(item, dict) else item
            for item in service.get("secrets", [])
        }
        if not service_secrets <= ALLOWED_SECRETS:
            raise PolicyError("COMPOSE-INPUT", f"{name} receives undeclared secret")
    if services["run-coredns"].get("networks") != ["dns-edge"]:
        raise PolicyError("COMPOSE-DNS", "CoreDNS network placement drift")
    if services["run-coredns"]["image"] != "${BGOW_COREDNS_IMAGE:?exact official CoreDNS 1.14.6 digest input required}":
        raise PolicyError("COMPOSE-IMAGE", "CoreDNS image input is not exact")
    if services["run-coredns"].get("ports") != [
        "${BGOW_COREDNS_ADDRESS:?exact run CoreDNS address required}:53:53/tcp",
        "${BGOW_COREDNS_ADDRESS:?exact run CoreDNS address required}:53:53/udp",
    ]:
        raise PolicyError("COMPOSE-DNS", "CoreDNS is not bound only to its exact run address")
    edge = services["tls-edge"]
    if edge.get("networks") != ["dns-edge", "static-upstream"]:
        raise PolicyError("COMPOSE-EDGE", "edge network placement drift")
    if edge["image"] != "${BGOW_EDGE_IMAGE:?exact accepted Nginx OpenSSL3 edge manifest input required}":
        raise PolicyError("COMPOSE-IMAGE", "edge image input is not exact")
    if edge.get("ports") != [
        "${BGOW_EDGE_ADDRESS:?exact one run-scoped edge address required}:443:443/tcp"
    ]:
        raise PolicyError("COMPOSE-EDGE", "edge is not bound once at TCP 443")
    if edge.get("x-bgow-split-resolver") != {
        "zone": "bg-open-wallet.test",
        "eligible_zone_resolvers": [COREDNS_ADDRESS_INPUT],
        "out_of_zone_resolution": "CONTAINER_DEFAULT_UNCHANGED",
    }:
        raise PolicyError(
            "COMPOSE-CLIENT-RESOLVER",
            "Compose client does not carry the exact split-zone resolver",
        )
    secret_mounts = edge.get("secrets", [])
    if secret_mounts != [{"source": "edge-pin", "target": "transport-edge-pin", "uid": "65532", "gid": "65532", "mode": 0o600}]:
        raise PolicyError("COMPOSE-PIN", "edge PIN is not the sole 0600 transport-edge-pin secret")
    required_tmpfs = [
        "/run/bgow-secrets:rw,noexec,nosuid,nodev,size=64k,mode=0700,uid=65532,gid=65532",
        "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65532,gid=65532",
        "/var/cache/nginx:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65532,gid=65532",
        "/var/lib/softhsm:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65532,gid=65532",
    ]
    if edge.get("tmpfs") != required_tmpfs:
        raise PolicyError("COMPOSE-PIN", "edge tmpfs mounts for PIN staging, nginx runtime, and SoftHSM drifted")
    validate_client_resolver_declarations(value)
    return value


def validate_client_resolver_declarations(value: dict[str, Any]) -> ResolverPlan:
    declaration = value.get("x-bgow-client-resolution")
    expected = {
        "zone": "bg-open-wallet.test",
        "run_coredns_address": COREDNS_ADDRESS_INPUT,
        "eligible_zone_resolvers": [COREDNS_ADDRESS_INPUT],
        "public_fallback": False,
        "out_of_zone_resolution": "UNCHANGED",
        "scope": "ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY",
        "outside_scope_inventory": [],
    }
    if not isinstance(declaration, dict) or set(declaration) != set(expected):
        raise PolicyError(
            "COMPOSE-CLIENT-RESOLUTION", "client resolution declaration drifted"
        )
    if declaration["run_coredns_address"] != COREDNS_ADDRESS_INPUT:
        raise PolicyError(
            "COMPOSE-CLIENT-WRONG-RESOLVER", "run CoreDNS address input drifted"
        )
    if declaration["eligible_zone_resolvers"] != [COREDNS_ADDRESS_INPUT]:
        raise PolicyError(
            "COMPOSE-CLIENT-OTHER-RESOLVER",
            "another resolver can answer the split zone",
        )
    if declaration["public_fallback"] is not False:
        raise PolicyError(
            "COMPOSE-CLIENT-PUBLIC-FALLBACK", "split-zone public fallback is enabled"
        )
    if declaration["outside_scope_inventory"] != []:
        raise PolicyError(
            "COMPOSE-CLIENT-OUTSIDE-SCOPE", "resolver configuration escaped run scope"
        )
    for name in (
        "zone", "out_of_zone_resolution", "scope",
    ):
        if declaration[name] != expected[name]:
            raise PolicyError(
                "COMPOSE-CLIENT-RESOLUTION", f"{name} declaration drifted"
            )
    lane_rows = value.get("x-bgow-client-lanes")
    expected_lanes = {
        lane.value.lower(): {
            "lane": lane.value,
            "zone_resolvers": [COREDNS_ADDRESS_INPUT],
        }
        for lane in Lane
    }
    if lane_rows != expected_lanes:
        raise PolicyError(
            "COMPOSE-CLIENT-LANE-RESOLVER",
            "every lane must carry exactly one run-zone resolver",
        )
    return ResolverPlan(
        zone=expected["zone"],
        resolver=COREDNS_ADDRESS_INPUT,
        eligible_zone_resolvers=(COREDNS_ADDRESS_INPUT,),
        public_fallback=False,
        out_of_zone_resolution="UNCHANGED",
        scope="ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY",
        outside_scope_inventory=(),
    )
