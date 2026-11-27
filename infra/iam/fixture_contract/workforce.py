"""Materialize the selected workforce realm without changing the E2E artefact."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .artifacts import TEMPLATE_ROOT

E2E = "SYNTHETIC_E2E_V1"
FULL = "SYNTHETIC_FULL_V1"
FULL_REALM = "bgow-synthetic-full-workforce"
E2E_ROLES = ("MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR")
FULL_ROLES = (*E2E_ROLES, "REGISTRAR")
MODULES = {
    "incident": ("incident-review", ("MAKER", "CHECKER")),
    "approval": ("approval", ("MAKER", "CHECKER", "KEY_CUSTODIAN")),
    "audit": ("audit", ("AUDITOR",)),
    "provider-registrar": ("provider-registrar", ("REGISTRAR",)),
    "rp-registrar": ("rp-registrar", ("REGISTRAR",)),
}
BROWSER = "bgow-workforce-webauthn"
DENY = "bgow-workforce-denied"


def role_catalogue(profile: str) -> tuple[str, ...]:
    if profile == FULL:
        return FULL_ROLES
    if profile == E2E:
        return E2E_ROLES
    raise ValueError("unknown workforce profile")


def _mapper(name: str, provider: str, **config: str) -> dict:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": provider,
        "config": config,
    }


def _flow(alias: str, *providers: str) -> dict:
    return {
        "alias": alias,
        "providerId": "basic-flow",
        "topLevel": True,
        "builtIn": False,
        "authenticationExecutions": [
            {"authenticator": provider, "authenticatorFlow": False, "requirement": "REQUIRED", "priority": index * 10}
            for index, provider in enumerate(providers, 1)
        ],
    }


def _full_realm() -> dict:
    clients = []
    for module, (host, _) in MODULES.items():
        client_id = f"app-operator-{module}"
        scope = f"operator:{module}"
        origin = f"https://{host}.operator.bg-open-wallet.test"
        mappers = [
            _mapper("module audience", "oidc-audience-mapper", **{
                "included.custom.audience": client_id, "access.token.claim": "true",
            }),
            _mapper("verified workforce session", "bgow-workforce-session-claims", **{
                "access.token.claim": "true", "id.token.claim": "true",
            }),
        ]
        clients.append({
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "fullScopeAllowed": False,
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": [f"{origin}/modules/{module}/callback"],
            "webOrigins": [origin],
            "defaultClientScopes": [scope],
            "optionalClientScopes": [],
            "attributes": {
                "pkce.code.challenge.method": "S256",
                "use.refresh.tokens": "false",
                "client.session.max.lifespan": "900",
                "access.token.lifespan": "900",
                "acr.loa.map": '{"urn:bg-open-wallet:synthetic:phishing-resistant":2}',
            },
            "protocolMappers": mappers,
        })
    return {
        "realm": FULL_REALM,
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "rememberMe": False,
        "bruteForceProtected": True,
        "accessTokenLifespan": 900,
        "ssoSessionIdleTimeout": 900,
        "ssoSessionMaxLifespan": 900,
        "clientSessionMaxLifespan": 900,
        "accessCodeLifespan": 30,
        "accessCodeLifespanLogin": 120,
        "defaultSignatureAlgorithm": "ES256",
        "roles": {"realm": [{"name": role} for role in FULL_ROLES]},
        "scopeMappings": [{"client": f"app-operator-{module}", "roles": list(roles)} for module, (_, roles) in MODULES.items()],
        "defaultDefaultClientScopes": [],
        "defaultOptionalClientScopes": [],
        "clientScopes": [
            {"name": name, "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"}}
            for name in sorted(f"operator:{module}" for module in MODULES)
        ],
        "clients": clients,
        "browserFlow": BROWSER,
        "directGrantFlow": DENY,
        "resetCredentialsFlow": DENY,
        "authenticationFlows": [
            _flow(BROWSER, "auth-username-password-form", "webauthn-authenticator", "bgow-workforce-module-gate"),
            _flow(DENY, "deny-access-authenticator"),
        ],
        "webAuthnPolicyRpEntityName": "BG Open Wallet workforce",
        "webAuthnPolicyRpId": "identity.bg-open-wallet.test",
        "webAuthnPolicySignatureAlgorithms": ["ES256"],
        "webAuthnPolicyUserVerificationRequirement": "required",
        "webAuthnPolicyCreateTimeout": 120,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "name": "brokered workforce signing",
                "providerId": "bgow-ops-keys",
                "config": {"algorithm": ["ES256"], "priority": ["100"]},
            }],
        },
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": False,
    }


def materialize_workforce_realm(profile: str) -> bytes:
    role_catalogue(profile)
    if profile == E2E:
        return (TEMPLATE_ROOT / "keycloak-realm.json").read_bytes()
    return (json.dumps(_full_realm(), indent=2, sort_keys=True) + "\n").encode("utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=(E2E, FULL))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_bytes(materialize_workforce_realm(args.profile))
