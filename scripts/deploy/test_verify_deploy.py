import copy
import unittest
from pathlib import Path

from verify_deploy import (
    CI_FIXTURE,
    PLATFORM_POLICIES,
    PRODUCTION_VALUES,
    TERRAFORM,
    VALUES,
    cross_module_witness_rule_failures,
    deep_merge,
    helm_headless_service_name,
    helm_suffixed_name,
    load_yaml,
    load_yaml_documents,
    permits_tcp_port,
    platform_policy_failures,
    render_guard_failures,
    rendered_deployment_failures,
    terraform_reference_failures,
    tier_subnets,
    vpc_resolver,
)


ROOT = Path("/terraform-test")
WITNESS_INGRESS = """
resource "aws_security_group_rule" "witness_pod_ingress" {
  type                     = "ingress"
  from_port                = var.witness_service_port
  to_port                  = var.witness_service_port
  protocol                 = "tcp"
  security_group_id        = aws_security_group.witness_pod.id
  source_security_group_id = aws_security_group.kubernetes.id
}
"""
NETWORK = """
resource "aws_security_group" "witness_pod" {}
resource "aws_security_group" "data" {}
output "witness_id" { value = aws_security_group.witness_pod.id }
output "data_id" { value = aws_security_group.data.id }
"""
NETWORK_CALL = 'module "network" { source = "./modules/network" }\n'
RULE = """
resource "aws_vpc_security_group_ingress_rule" "extra" {
  security_group_id            = TARGET
  referenced_security_group_id = PEER
  ip_protocol                  = "tcp"
  from_port                    = 1234
  to_port                      = 1234
}
"""


class WitnessGroupTests(unittest.TestCase):
    def failures(self, parent, child, ingress=WITNESS_INGRESS):
        return cross_module_witness_rule_failures({
            ROOT / "main.tf": NETWORK_CALL + parent,
            ROOT / "modules/network/main.tf": NETWORK + ingress,
            ROOT / "relay/main.tf": child,
        }, ROOT)

    def test_witness_pod_ingress_must_exist(self):
        failures = self.failures("", "", ingress="")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("missing aws_security_group_rule.witness_pod_ingress", failures[0])

    def test_witness_ingress_cannot_be_replaced_with_an_ordinary_rule(self):
        wrong_ingress = WITNESS_INGRESS.replace("aws_security_group.witness_pod.id", "aws_security_group.data.id")
        failures = self.failures("", "", ingress=wrong_ingress)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("witness_pod_ingress must allow TCP on witness_service_port", failures[0])

    def test_child_data_lookups_by_id_and_group_id_filter(self):
        lookups = (
            "id = var.sg_id",
            'filter {\n    name = "group-id"\n    values = [var.sg_id]\n  }',
        )
        for lookup in lookups:
            for output, rejected in (("witness_id", True), ("data_id", False)):
                for endpoint in ("TARGET", "PEER"):
                    with self.subTest(lookup=lookup, output=output, endpoint=endpoint):
                        call = f'''
module "relay" {{
  source = "./relay"
  sg_id  = module.network.{output}
  peer   = module.network.data_id
}}
'''
                        child = f'''
variable "sg_id" {{ type = string }}
variable "peer" {{ type = string }}
data "aws_security_group" "lookup" {{
  {lookup}
}}
'''
                        rule = RULE.replace(endpoint, "data.aws_security_group.lookup.id")
                        child += rule.replace("PEER", "var.peer").replace("TARGET", "var.peer")
                        failures = self.failures(call, child)
                        if rejected:
                            self.assertEqual(len(failures), 1, failures)
                            self.assertIn("unreviewed rule aws_vpc_security_group_ingress_rule.extra", failures[0])
                            self.assertNotIn("unresolved", failures[0])
                        else:
                            self.assertEqual(failures, [])

    def test_unknown_data_lookup_is_rejected_when_used_in_a_rule(self):
        for constraint in (
            'filter {\n    name = "group-name"\n    values = ["fixture"]\n  }',
            'dynamic "filter" {\n    for_each = []\n    content {}\n  }',
            'id = "sg-0123456789abcdef0"',
        ):
            with self.subTest(constraint=constraint):
                lookup = f'data "aws_security_group" "lookup" {{\n  {constraint}\n}}\n'
                self.assertEqual(self.failures(lookup, ""), [])
                rule = RULE.replace("TARGET", "module.network.data_id").replace("PEER", "data.aws_security_group.lookup.id")
                failures = self.failures(lookup + rule, "")
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("unresolved security group endpoint", failures[0])

    def test_group_lookup_remains_resolved_with_an_additional_filter(self):
        lookup = '''
data "aws_security_group" "lookup" {
  filter {
    name   = "group-id"
    values = [module.network.GROUP]
  }
  filter {
    name   = "vpc-id"
    values = ["vpc-fixture"]
  }
}
'''
        rule = RULE.replace("TARGET", "module.network.data_id").replace("PEER", "data.aws_security_group.lookup.id")
        self.assertEqual(self.failures(lookup.replace("GROUP", "data_id") + rule, ""), [])
        failures = self.failures(lookup.replace("GROUP", "witness_id") + rule, "")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule", failures[0])
        self.assertNotIn("unresolved", failures[0])

    def test_module_calls_keep_their_own_input_and_output_identities(self):
        calls = """
module "mod_a" {
  source = "./relay"
  sg_id  = module.network.witness_id
}
module "mod_b" {
  source = "./relay"
  sg_id  = module.network.data_id
}
"""
        child = """
variable "sg_id" { type = string }
locals { selected = var.sg_id }
data "aws_security_group" "selected" { id = local.selected }
output "group" { value = data.aws_security_group.selected.id }
"""
        rule = RULE.replace("PEER", "module.network.data_id")
        self.assertEqual(self.failures(calls + rule.replace("TARGET", "module.mod_b.group"), child), [])
        failures = self.failures(calls + rule.replace("TARGET", "module.mod_a.group"), child)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule aws_vpc_security_group_ingress_rule.extra", failures[0])
        self.assertNotIn("unresolved", failures[0])

    def test_for_each_module_outputs_keep_instance_keys(self):
        calls = """
module "relay" {
  source = "./relay"
  for_each = {
    ordinary = { group = module.network.data_id }
    witness = { group = module.network.witness_id }
  }
  sg_id = each.value.group
}
"""
        child = """
variable "sg_id" { type = string }
output "group" { value = var.sg_id }
"""
        rule = RULE.replace("PEER", "module.network.data_id")
        self.assertEqual(self.failures(calls + rule.replace("TARGET", 'module.relay["ordinary"].group'), child), [])
        failures = self.failures(calls + rule.replace("TARGET", 'module.relay["witness"].group'), child)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule", failures[0])
        self.assertNotIn("unresolved", failures[0])

    def test_set_module_instances_can_select_group_by_each_key(self):
        calls = """
locals {
  groups = {
    ordinary = module.network.data_id
    witness = module.network.witness_id
  }
}
module "relay" {
  source = "./relay"
  for_each = toset(["ordinary", "witness"])
  sg_id = local.groups[each.key]
}
"""
        child = """
variable "sg_id" { type = string }
output "group" { value = var.sg_id }
"""
        rule = RULE.replace("PEER", "module.network.data_id")
        self.assertEqual(self.failures(calls + rule.replace("TARGET", 'module.relay["ordinary"].group'), child), [])
        failures = self.failures(calls + rule.replace("TARGET", 'module.relay["witness"].group'), child)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule", failures[0])
        self.assertNotIn("unresolved", failures[0])

    def test_wrapper_module_for_each_var_inputs_preserves_sg_identity(self):
        wrapper_call = """
module "wrapper" {
  source = "./wrapper"
  inputs = {
    ordinary = module.network.data_id
    witness  = module.network.witness_id
  }
}
"""
        wrapper = """
variable "inputs" { type = map(string) }
module "relay" {
  source   = "../relay"
  for_each = var.inputs
  sg_id    = each.value
}
output "ordinary" { value = module.relay["ordinary"].group }
output "witness"  { value = module.relay["witness"].group }
"""
        leaf = """
variable "sg_id" { type = string }
output "group" { value = var.sg_id }
"""
        rule = RULE.replace("PEER", "module.network.data_id")
        base_files = {
            ROOT / "modules/network/main.tf": NETWORK + WITNESS_INGRESS,
            ROOT / "wrapper/main.tf": wrapper,
            ROOT / "relay/main.tf": leaf,
        }
        self.assertEqual(
            cross_module_witness_rule_failures({
                **base_files,
                ROOT / "main.tf": NETWORK_CALL + wrapper_call + rule.replace("TARGET", "module.wrapper.ordinary"),
            }, ROOT),
            [],
        )
        failures = cross_module_witness_rule_failures({
            **base_files,
            ROOT / "main.tf": NETWORK_CALL + wrapper_call + rule.replace("TARGET", "module.wrapper.witness"),
        }, ROOT)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule", failures[0])
        self.assertNotIn("unresolved", failures[0])

    def test_nested_wrapper_module_for_each_var_inputs_preserves_sg_identity(self):
        outer_call = """
module "outer" {
  source = "./outer"
  inputs = {
    ordinary = { group = module.network.data_id }
    witness  = { group = module.network.witness_id }
  }
}
"""
        outer = """
variable "inputs" { type = map(object({ group = string })) }
module "inner" {
  source = "../inner"
  inputs = var.inputs
}
output "ordinary" { value = module.inner.ordinary }
output "witness"  { value = module.inner.witness }
"""
        inner = """
variable "inputs" { type = map(object({ group = string })) }
locals { forwarded = var.inputs }
module "relay" {
  source   = "../relay"
  for_each = local.forwarded
  sg_id    = each.value.group
}
output "ordinary" { value = module.relay["ordinary"].group }
output "witness"  { value = module.relay["witness"].group }
"""
        leaf = """
variable "sg_id" { type = string }
output "group" { value = var.sg_id }
"""
        rule = RULE.replace("PEER", "module.network.data_id")
        base_files = {
            ROOT / "modules/network/main.tf": NETWORK + WITNESS_INGRESS,
            ROOT / "outer/main.tf": outer,
            ROOT / "inner/main.tf": inner,
            ROOT / "relay/main.tf": leaf,
        }
        self.assertEqual(
            cross_module_witness_rule_failures({
                **base_files,
                ROOT / "main.tf": NETWORK_CALL + outer_call + rule.replace("TARGET", "module.outer.ordinary"),
            }, ROOT),
            [],
        )
        failures = cross_module_witness_rule_failures({
            **base_files,
            ROOT / "main.tf": NETWORK_CALL + outer_call + rule.replace("TARGET", "module.outer.witness"),
        }, ROOT)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("unreviewed rule", failures[0])
        self.assertNotIn("unresolved", failures[0])


class ImportAddressTests(unittest.TestCase):
    def failures(self, address, identifier="each.value.id"):
        return terraform_reference_failures({
            ROOT / "main.tf": f'''
module "child" {{
  source   = "./child"
  for_each = {{ example = true }}
}}
resource "aws_s3_bucket" "fixture" {{}}
resource "aws_s3_bucket" "counted" {{ count = 1 }}
resource "aws_s3_bucket" "keyed" {{ for_each = {{ example = true }} }}
import {{
  for_each = {{ example = {{ index = 0, id = "test-bucket" }} }}
  to       = {address}
  id       = {identifier}
}}
''',
            ROOT / "child/main.tf": 'resource "aws_s3_bucket" "fixture" { count = 1 }',
        }, ROOT)

    def test_indices_are_allowed_on_module_call_and_resource_instance_names(self):
        self.assertEqual(self.failures("module.child[each.key].aws_s3_bucket.fixture[each.value.index]"), [])

    def test_indices_are_rejected_on_module_keyword_and_resource_type(self):
        for address in ("module[0].child.aws_s3_bucket.fixture", "aws_s3_bucket[0].fixture"):
            with self.subTest(address=address):
                failures = self.failures(address)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("import.to is not a resource address", failures[0])

    def test_each_members_are_checked_in_target_and_id(self):
        for address, identifier in (
            ("aws_s3_bucket.keyed[each.index]", "each.value.id"),
            ("aws_s3_bucket.keyed[each.key]", "each.index"),
            ("aws_s3_bucket.keyed[each.key]", "each.unknown"),
        ):
            with self.subTest(address=address, identifier=identifier):
                failures = self.failures(address, identifier)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("import may reference only each.key or each.value", failures[0])

    def test_import_address_must_match_resource_repetition(self):
        for address, error in (
            ("fixture[0]", "singleton resource"),
            ("counted", "requires an integer index"),
            ("counted[true]", "requires an integer index"),
            ("counted[(true)]", "requires an integer index"),
            ("counted[0.5]", "requires an integer index"),
            ('counted["example"]', "requires an integer index"),
            ("counted[each.key]", "requires an integer index"),
            ("keyed", "requires a string key"),
            ("keyed[true]", "requires a string key"),
            ("keyed[0]", "requires a string key"),
        ):
            with self.subTest(address=address):
                failures = self.failures(f"aws_s3_bucket.{address}")
                self.assertEqual(len(failures), 1, failures)
                self.assertIn(error, failures[0])

    def test_valid_singleton_counted_and_keyed_import_addresses(self):
        for address in ("fixture", "counted[0]", "counted[0.0]", "counted[0 + 0]", 'keyed["example"]', "keyed[each.key]"):
            with self.subTest(address=address):
                self.assertEqual(self.failures(f"aws_s3_bucket.{address}"), [])

    def test_literal_each_key_and_attribute_are_not_iterator_references(self):
        self.assertEqual(self.failures("aws_s3_bucket.fixture", "({ each = each.value }).each"), [])
        failures = self.failures("aws_s3_bucket.fixture", "({ each = each.index }).each")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("import may reference only each.key or each.value", failures[0])

    def test_import_module_indices_are_validated_against_module_repetition(self):
        def run(address, for_each='{ example = "test-bucket" }'):
            return terraform_reference_failures({
                ROOT / "main.tf": f'''
module "singleton" {{
  source = "./child"
}}
module "counted" {{
  source = "./child"
  count  = 1
}}
module "keyed" {{
  source   = "./child"
  for_each = {{ example = true }}
}}
import {{
  for_each = {for_each}
  to       = {address}
  id       = each.value
}}
''',
                ROOT / "child/main.tf": 'resource "aws_s3_bucket" "fixture" { count = 1 }',
            }, ROOT)

        for valid in (
            "module.singleton.aws_s3_bucket.fixture[0]",
            "module.counted[0].aws_s3_bucket.fixture[0]",
            'module.keyed["example"].aws_s3_bucket.fixture[0]',
            "module.keyed[each.key].aws_s3_bucket.fixture[0]",
        ):
            with self.subTest(valid=valid):
                self.assertEqual(run(valid), [])
        for invalid, error in (
            ('module.singleton["unused"].aws_s3_bucket.fixture[0]', "singleton module module.singleton"),
            ("module.singleton[0].aws_s3_bucket.fixture[0]", "singleton module module.singleton"),
            ("module.keyed[0].aws_s3_bucket.fixture[0]", "for_each module module.keyed"),
            ("module.keyed.aws_s3_bucket.fixture[0]", "for_each module module.keyed"),
            ('module.counted["example"].aws_s3_bucket.fixture[0]', "count module module.counted"),
            ("module.counted.aws_s3_bucket.fixture[0]", "count module module.counted"),
        ):
            with self.subTest(invalid=invalid):
                failures = run(invalid)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn(error, failures[0])

    def test_list_for_each_import_allows_each_key_on_counted_resource(self):
        def run(for_each, target):
            return terraform_reference_failures({
                ROOT / "main.tf": f'''
locals {{
  ids = ["id-0", "id-1"]
}}
resource "terraform_data" "counted" {{ count = 2 }}
resource "aws_s3_bucket" "keyed" {{ for_each = {{ a = true }} }}
import {{
  for_each = {for_each}
  to       = {target}
  id       = each.value
}}
''',
            }, ROOT)

        self.assertEqual(run('["id-0", "id-1"]', "terraform_data.counted[each.key]"), [])
        self.assertEqual(run("local.ids", "terraform_data.counted[each.key]"), [])
        failures = run('["id-0", "id-1"]', "aws_s3_bucket.keyed[each.key]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])
        failures = run('{ a = "id-0" }', "terraform_data.counted[each.key]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])

    def test_numeric_toset_and_list_variable_import_for_each(self):
        def run(for_each, target, extra_decls=""):
            return terraform_reference_failures({
                ROOT / "main.tf": f'''
{extra_decls}
resource "terraform_data" "counted" {{ count = 2 }}
resource "aws_s3_bucket" "keyed" {{ for_each = {{ "0" = true, a = true }} }}
import {{
  for_each = {for_each}
  to       = {target}
  id       = each.value
}}
''',
            }, ROOT)

        # Numeric sets like toset([0]) and numeric string sets are valid for count resources in Terraform.
        self.assertEqual(run("toset([0])", "terraform_data.counted[each.key]"), [])
        self.assertEqual(run('toset(["0", "1"])', "terraform_data.counted[each.key]"), [])
        failures = run('toset(["a"])', "terraform_data.counted[each.key]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])

        # list(string) and tuple([...]) variables iterate with numeric indices ("count"), not map keys.
        list_var = 'variable "ids" {\n  type = list(string)\n}\n'
        self.assertEqual(run("var.ids", "terraform_data.counted[each.key]", list_var), [])
        failures = run("var.ids", "aws_s3_bucket.keyed[each.key]", list_var)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        tuple_var = 'variable "ids" {\n  type = tuple([string])\n}\n'
        self.assertEqual(run("var.ids", "terraform_data.counted[each.key]", tuple_var), [])
        failures = run("var.ids", "aws_s3_bucket.keyed[each.key]", tuple_var)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])


class RenderedDeploymentChecksTests(unittest.TestCase):
    def _witness_values(self, prefix="bgow", external_https=None, metrics_port=None):
        return {
            "fullnameOverride": prefix,
            "global": {
                "networkPolicy": {
                    "enabled": True,
                    "externalHttpsCidrs": external_https if external_https is not None else [],
                },
            },
            "services": {
                "witness-service": {
                    "enabled": True,
                    "statefulSet": True,
                    "port": 8080,
                    "metricsPort": metrics_port,
                },
            },
        }

    def _witness_docs(
        self, sts_name, headless_name, svc_name, *,
        init_args=None, egress_rules=None, listen_value="0.0.0.0:8080",
        metrics_port=None, annotations=None,
    ):
        svc_ports = [{"name": "http", "port": 8080, "targetPort": "http"}]
        ctr_ports = [{"name": "http", "containerPort": 8080}]
        pod_annotations = annotations if annotations is not None else (
            {"prometheus.io/scrape": "true", "prometheus.io/port": str(metrics_port), "prometheus.io/path": "/metrics"}
            if metrics_port is not None else {"prometheus.io/scrape": "false"}
        )
        if metrics_port is not None:
            svc_ports.append({"name": "metrics", "port": metrics_port, "targetPort": "metrics"})
            ctr_ports.append({"name": "metrics", "containerPort": metrics_port})
        return [
            {
                "kind": "Service",
                "metadata": {"name": svc_name, "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {"ports": svc_ports},
            },
            {
                "kind": "Service",
                "metadata": {"name": headless_name, "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {"clusterIP": "None", "ports": [{"name": "http", "port": 8080, "targetPort": "http"}]},
            },
            {
                "kind": "StatefulSet",
                "metadata": {"name": sts_name, "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {
                    "serviceName": headless_name,
                    "template": {
                        "metadata": {"annotations": pod_annotations},
                        "spec": {
                            "initContainers": [
                                {"name": "hsm-client-stage", "args": init_args or ['cp -RP "$entry" /staging/']},
                            ],
                            "containers": [{
                                "name": "witness-service",
                                "ports": ctr_ports,
                                "env": [{"name": "BGOW_WITNESS_LISTEN", "value": listen_value}],
                                "startupProbe": {"tcpSocket": {"port": "http"}},
                                "readinessProbe": {"tcpSocket": {"port": "http"}},
                                "livenessProbe": {"tcpSocket": {"port": "http"}},
                            }],
                        },
                    },
                },
            },
            {
                "kind": "NetworkPolicy",
                "metadata": {"name": f"{svc_name}-netpol", "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {"egress": egress_rules or []},
            },
        ]

    def test_statefulset_52_char_cap_and_ec63c49b_upgrade_compatibility(self):
        # Default and short <= 52-char names stay unhashed; 37/39/49/63-char prefixes hash to <= 52 chars
        # matching ec63c49b so controller-revision-hash (<sts>-<10-char-hash>) stays <= 63 chars.
        for prefix in ("bgow", "a" * 36, "a" * 37, "bgow-" + "a" * 34, "bgow-" + "a" * 44, "bgow-" + "a" * 44 + "b" * 14):
            with self.subTest(prefix_len=len(prefix)):
                sts = helm_suffixed_name(prefix, "witness-service", limit=52)
                headless = helm_headless_service_name(prefix, "witness-service")
                svc = helm_suffixed_name(prefix, "witness-service")
                self.assertLessEqual(len(sts), 52)
                self.assertLessEqual(len(f"{sts}-{'a' * 10}"), 63)
                self.assertEqual(headless, f"{sts}-headless")
                self.assertLessEqual(len(headless), 63)
                if len(f"{prefix}-witness-service") <= 52:
                    self.assertEqual(sts, f"{prefix}-witness-service")
                docs = self._witness_docs(sts, headless, svc)
                self.assertEqual(rendered_deployment_failures(docs, self._witness_values(prefix)), [])
        # A 53-char unhashed StatefulSet name (e.g. limit=60 at 37 chars) exceeds the 52-char cap
        # needed for Kubernetes 1.33's 63-char controller-revision-hash Pod label and breaks ec63c49b.
        too_long = helm_suffixed_name("a" * 37, "witness-service", limit=60)
        self.assertEqual(len(too_long), 53)
        docs = self._witness_docs(too_long, f"{too_long[:54]}-headless", helm_suffixed_name("a" * 37, "witness-service"))
        failures = rendered_deployment_failures(docs, self._witness_values("a" * 37))
        self.assertTrue(any("invalid StatefulSet name" in f and "<= 52" in f for f in failures), failures)

    def test_cloudhsm_init_container_forbids_cp_a_on_staging(self):
        docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            init_args=["cp -a /opt/cloudhsm/. /staging/"],
        )
        failures = rendered_deployment_failures(docs, self._witness_values())
        self.assertTrue(any("hsm-client-stage" in f for f in failures), failures)

    def test_empty_external_https_allows_internal_extra_egress_and_catches_unrestricted_ports(self):
        self.assertFalse(permits_tcp_port({"ports": [{"protocol": "TCP", "port": "https"}]}, 443))
        self.assertTrue(permits_tcp_port({}, 443))
        self.assertTrue(permits_tcp_port({"ports": None}, 443))
        self.assertTrue(permits_tcp_port({"ports": []}, 443))
        docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            egress_rules=[
                {"to": [{"ipBlock": {"cidr": "10.50.20.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
                {"to": [{"podSelector": {"matchLabels": {"app": "proxy"}}}], "ports": [{"protocol": "TCP", "port": "https"}]},
            ],
        )
        self.assertEqual(rendered_deployment_failures(docs, self._witness_values(external_https=[])), [])
        for label, egress_rule in (
            ("explicit TCP 443", {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"protocol": "TCP", "port": 443}]}),
            ("omitted ports", {"to": [{"ipBlock": {"cidr": "203.0.113.0/24"}}]}),
            ("empty ports list", {"to": [{"ipBlock": {"cidr": "203.0.113.0/24"}}], "ports": []}),
        ):
            with self.subTest(label=label):
                leaked = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    egress_rules=[egress_rule],
                )
                failures = rendered_deployment_failures(leaked, self._witness_values(external_https=[]))
                self.assertTrue(any("external TCP 443 egress" in f for f in failures), failures)

    def test_ipblock_except_must_be_strict_subset_of_cidr(self):
        invalid = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            egress_rules=[{
                "to": [{"ipBlock": {"cidr": "203.0.113.0/24", "except": ["10.0.0.0/8"]}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            }],
        )
        failures = rendered_deployment_failures(invalid, self._witness_values(external_https=["203.0.113.0/24"]))
        self.assertTrue(any("not a strict subset" in f for f in failures), failures)
        valid = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            egress_rules=[{
                "to": [{"ipBlock": {"cidr": "203.0.113.0/24"}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            }],
        )
        self.assertEqual(rendered_deployment_failures(valid, self._witness_values(external_https=["203.0.113.0/24"])), [])

    def test_listener_accepts_go_wildcards_and_rejects_loopback(self):
        for valid_listen in (":8080", "0.0.0.0:8080", "[::]:8080"):
            with self.subTest(valid_listen=valid_listen):
                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    listen_value=valid_listen,
                )
                self.assertEqual(rendered_deployment_failures(docs, self._witness_values()), [])
        for bad_listen in ("127.0.0.1:8080", "[::1]:8080", "localhost:8080", "10.0.0.5:8080"):
            with self.subTest(bad_listen=bad_listen):
                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    listen_value=bad_listen,
                )
                failures = rendered_deployment_failures(docs, self._witness_values())
                self.assertTrue(any("BGOW_WITNESS_LISTEN" in f for f in failures), failures)

    def test_digit_leading_service_name_and_numeric_env_value_rejected(self):
        docs = self._witness_docs(
            "2026-bgow-witness-service", "2026-bgow-witness-service-headless", "2026-bgow-witness-service",
        )
        failures = rendered_deployment_failures(docs, self._witness_values(prefix="2026-bgow"))
        self.assertTrue(any("invalid or colliding Service names" in f for f in failures), failures)

        numeric_env = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            listen_value=8080,
        )
        failures = rendered_deployment_failures(numeric_env, self._witness_values())
        self.assertTrue(any("value must be a string" in f for f in failures), failures)

    def test_metrics_port_validation_and_no_dead_metrics_advertisement(self):
        # Fractional metricsPort must fail rendered validation.
        docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            metrics_port=9090.5,
        )
        failures = rendered_deployment_failures(docs, self._witness_values(metrics_port=9090.5))
        self.assertTrue(any("metricsPort must be an integer" in f for f in failures), failures)

        # Advertising prometheus.io/scrape=true when metricsPort is unset/null must fail.
        dead_metrics = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            annotations={"prometheus.io/scrape": "true", "prometheus.io/port": "9090", "prometheus.io/path": "/metrics"},
        )
        failures = rendered_deployment_failures(dead_metrics, self._witness_values(metrics_port=None))
        self.assertTrue(any("must not advertise Prometheus /metrics" in f for f in failures), failures)

        # Explicit integer metricsPort with matching container, Service, and annotations passes.
        valid_metrics = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            metrics_port=9090,
        )
        self.assertEqual(rendered_deployment_failures(valid_metrics, self._witness_values(metrics_port=9090)), [])

    def test_platform_policy_ingress_alignment_expands_end_port(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        self.assertEqual(platform_policy_failures(documents, values, subnets, control_plane, resolver), [])

        for end_port in (8081, 8079, "8081"):
            with self.subTest(end_port=end_port):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == "ingress-nginx-controller":
                        for rule in doc["spec"].get("egress", []):
                            for port_entry in rule.get("ports", []):
                                if port_entry.get("port") == 8080:
                                    port_entry["endPort"] = end_port
                failures = platform_policy_failures(mutated, values, subnets, control_plane, resolver)
                self.assertTrue(bool(failures), f"endPort={end_port!r} was not reported")

    def test_render_guard_rejects_round12_invalid_inputs(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        self.assertEqual(render_guard_failures(production), [])
        cases = (
            ("loopback witness listen", {"services": {"witness-service": {"env": {"BGOW_WITNESS_LISTEN": "127.0.0.1:8080"}}}}),
            ("digit-leading fullnameOverride", {"fullnameOverride": "2026-bgow"}),
            ("fractional metricsPort", {"services": {"witness-service": {"metricsPort": 9090.5}}}),
            ("invalid HSM CIDR", {"global": {"hsm": {"clusterCidrs": ["999.0.0.0/8"]}}}),
            ("invalid PostgreSQL CIDR", {"global": {"postgres": {"cidrs": ["999.0.0.0/8"]}}}),
            ("numeric extraEnv value", {"services": {"operator-portal": {"extraEnv": [{"name": "EXTRA_NUM", "value": 8080}]}}}),
        )
        for label, override in cases:
            with self.subTest(label=label):
                failures = render_guard_failures(deep_merge(production, override))
                self.assertTrue(bool(failures), f"{label} did not fail closed")
        # Wildcard Go listener :8080 passes offline render guard.
        wildcard = deep_merge(production, {"services": {"witness-service": {"env": {"BGOW_WITNESS_LISTEN": ":8080"}}}})
        self.assertEqual(render_guard_failures(wildcard), [])


if __name__ == "__main__":
    unittest.main()
