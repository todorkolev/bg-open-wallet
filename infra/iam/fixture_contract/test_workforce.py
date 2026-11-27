import json
import unittest

from .artifacts import TEMPLATE_ROOT
from .workforce import BROWSER, E2E, FULL, MODULES, materialize_workforce_realm, role_catalogue


class WorkforceRealmTest(unittest.TestCase):
    def test_profile_scopes_registrar_and_preserves_e2e_materialisation(self):
        e2e = materialize_workforce_realm(E2E)
        self.assertEqual(e2e, (TEMPLATE_ROOT / "keycloak-realm.json").read_bytes())
        self.assertNotIn("REGISTRAR", [role["name"] for role in json.loads(e2e)["roles"]["realm"]])
        self.assertEqual(len(role_catalogue(E2E)), 4)
        full = json.loads(materialize_workforce_realm(FULL))
        self.assertEqual([role["name"] for role in full["roles"]["realm"]], list(role_catalogue(FULL)))
        self.assertEqual(len(role_catalogue(FULL)), 5)
        self.assertNotEqual(json.loads(e2e)["realm"], full["realm"])
        with self.assertRaises(ValueError):
            materialize_workforce_realm("SYNTHETIC_UNKNOWN")

    def test_full_requires_webauthn_and_only_broker_key_provider(self):
        realm = json.loads(materialize_workforce_realm(FULL))
        browser = next(flow for flow in realm["authenticationFlows"] if flow["alias"] == BROWSER)
        self.assertEqual(realm["browserFlow"], BROWSER)
        self.assertEqual([step["authenticator"] for step in browser["authenticationExecutions"]],
                         ["auth-username-password-form", "webauthn-authenticator", "bgow-workforce-module-gate"])
        self.assertTrue(all(step["requirement"] == "REQUIRED" for step in browser["authenticationExecutions"]))
        self.assertEqual(realm["webAuthnPolicyUserVerificationRequirement"], "required")
        self.assertEqual(realm["webAuthnPolicyRpId"], "identity.bg-open-wallet.test")
        self.assertEqual(realm["defaultSignatureAlgorithm"], "ES256")
        self.assertEqual([row["providerId"] for row in realm["components"]["org.keycloak.keys.KeyProvider"]],
                         ["bgow-ops-keys"])
        self.assertNotIn("users", realm)

    def test_clients_are_exactly_bound_to_one_module(self):
        realm = json.loads(materialize_workforce_realm(FULL))
        clients = {client["clientId"]: client for client in realm["clients"]}
        self.assertEqual(set(clients), {f"app-operator-{module}" for module in MODULES})
        for module, (host, roles) in MODULES.items():
            client_id = f"app-operator-{module}"
            client = clients[client_id]
            self.assertFalse(client["fullScopeAllowed"])
            self.assertFalse(client["directAccessGrantsEnabled"])
            self.assertFalse(client["serviceAccountsEnabled"])
            self.assertEqual(client["defaultClientScopes"], [f"operator:{module}"])
            self.assertEqual(client["optionalClientScopes"], [])
            self.assertEqual(client["redirectUris"], [f"https://{host}.operator.bg-open-wallet.test/modules/{module}/callback"])
            self.assertEqual(client["protocolMappers"][0]["config"]["included.custom.audience"], client_id)
            self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
            self.assertEqual(client["attributes"]["use.refresh.tokens"], "false")
            self.assertLessEqual(int(client["attributes"]["access.token.lifespan"]), 900)
            mapping = next(mapping for mapping in realm["scopeMappings"] if mapping["client"] == client_id)
            self.assertEqual(mapping["roles"], list(roles))
