import copy
import re
import shutil
import unittest
from fractions import Fraction
from pathlib import Path

import yaml

from verify_deploy import (
    CANONICAL_OPERATOR_AUTHORITIES,
    CANONICAL_OPERATOR_MODULES,
    CATALOGUE_WITNESS_DOMAINS,
    CHART,
    CHART_README,
    CI_FIXTURE,
    EBS_CSI_IAM_KMS_PROFILE,
    Findings,
    HSM_SLOTS,
    HSM_WITNESS_BROKER_SERVICES,
    HclEvaluator,
    HclFailure,
    HclUnknown,
    PLATFORM_POLICIES,
    PRODUCTION_VALUES,
    TERRAFORM,
    VALUES,
    _check_nginx_controller_data,
    _declared_ingress_failures,
    _expected_backend_tls_policy_api_version,
    _gateway_api_session_persistence_capability_valid,
    _has_operator_backend_egress,
    _range_analysis,
    _rendered_ingress_failures,
    _resolved_ingress_rule_ports,
    _trust_reader_rendered_failures,
    check_hsm_manifest,
    check_platform_policies,
    check_render_guards,
    cross_module_witness_rule_failures,
    deep_merge,
    efs_csi_policy_valid,
    helm_headless_service_name,
    helm_suffixed_name,
    helm_template,
    helm_template_source_failures,
    hsm_manifest_failures,
    iam_role_failures,
    infrastructure_failures,
    is_internal_ip_block,
    kms_policy_valid,
    load_yaml,
    load_yaml_documents,
    permits_external_https,
    permits_tcp_port,
    pick_unlisted_port,
    platform_policy_failures,
    pod_selectors_overlap,
    render_guard_failures,
    rendered_deployment_failures,
    rule_ports,
    runtime_env_failures,
    terraform_files,
    terraform_reference_failures,
    tier_subnets,
    vpc_resolver,
    witness_security_group_policy_matches,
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

        # Per Terraform 1.10.5: toset([0]) -> set(number) (count-only), toset(["0"]) -> set(string) (for_each-only).
        self.assertEqual(run("toset([0])", "terraform_data.counted[each.key]"), [])
        failures = run("toset([0])", "aws_s3_bucket.keyed[each.key]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        self.assertEqual(run('toset(["0"])', "aws_s3_bucket.keyed[each.key]"), [])
        self.assertEqual(run('toset(["0", "1"])', "aws_s3_bucket.keyed[each.key]"), [])
        for str_set in ('toset(["0"])', 'toset(["0", "1"])', 'toset(["a"])', 'toset([0, "1"])'):
            with self.subTest(str_set=str_set):
                failures = run(str_set, "terraform_data.counted[each.key]")
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("requires an integer index", failures[0])

        # local.ids = [0] -> toset(local.ids) resolves to set(number) (count-only).
        local_nums = "locals {\n  ids = [0]\n}\n"
        self.assertEqual(run("toset(local.ids)", "terraform_data.counted[each.key]", local_nums), [])
        failures = run("toset(local.ids)", "aws_s3_bucket.keyed[each.key]", local_nums)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        local_strs = 'locals {\n  strs = ["0"]\n}\n'
        self.assertEqual(run("toset(local.strs)", "aws_s3_bucket.keyed[each.key]", local_strs), [])
        failures = run("toset(local.strs)", "terraform_data.counted[each.key]", local_strs)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])

        # var.x with list(number)/set(number) vs list(string)/set(string) inside toset(...) and direct set(number).
        for num_type in ("list(number)", "set(number)"):
            with self.subTest(num_type=num_type):
                num_var = f'variable "nums" {{\n  type = {num_type}\n}}\n'
                self.assertEqual(run("toset(var.nums)", "terraform_data.counted[each.key]", num_var), [])
                failures = run("toset(var.nums)", "aws_s3_bucket.keyed[each.key]", num_var)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("requires a string key", failures[0])
        set_num_var = 'variable "nums" {\n  type = set(number)\n}\n'
        self.assertEqual(run("var.nums", "terraform_data.counted[each.key]", set_num_var), [])
        failures = run("var.nums", "aws_s3_bucket.keyed[each.key]", set_num_var)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        for str_type in ("list(string)", "set(string)"):
            with self.subTest(str_type=str_type):
                str_var = f'variable "strs" {{\n  type = {str_type}\n}}\n'
                self.assertEqual(run("toset(var.strs)", "aws_s3_bucket.keyed[each.key]", str_var), [])
                failures = run("toset(var.strs)", "terraform_data.counted[each.key]", str_var)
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

    def test_toset_each_value_and_heterogeneous_sets_rejected(self):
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

        # For sets, each.key == each.value, so string sets reject each.value on count resources
        # and numeric sets reject each.value on for_each resources.
        failures = run('toset(["0"])', "terraform_data.counted[each.value]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])
        self.assertEqual(run('toset(["0"])', "aws_s3_bucket.keyed[each.value]"), [])

        self.assertEqual(run("toset([0])", "terraform_data.counted[each.value]"), [])
        failures = run("toset([0])", "aws_s3_bucket.keyed[each.value]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        set_str_var = 'variable "strs" {\n  type = set(string)\n}\n'
        failures = run("var.strs", "terraform_data.counted[each.value]", set_str_var)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])

        # Heterogeneous sets without a common Terraform set type (number+bool, string+object) are rejected.
        for bad_set in ("toset([0, true])", "toset([0, false])", 'toset(["a", { b = 1 }])', "toset([0, [1]])"):
            for target in ("terraform_data.counted[each.key]", "aws_s3_bucket.keyed[each.key]", "terraform_data.counted[each.value]"):
                with self.subTest(bad_set=bad_set, target=target):
                    failures = run(bad_set, target)
                    self.assertEqual(len(failures), 1, failures)

        mixed_tuple_var = 'variable "mixed" {\n  type = tuple([number, bool])\n}\n'
        failures = run("toset(var.mixed)", "terraform_data.counted[each.key]", mixed_tuple_var)
        self.assertEqual(len(failures), 1, failures)

    def test_heterogeneous_import_for_each_rejected_unconditionally(self):
        def run(for_each, target, extra_decls=""):
            return terraform_reference_failures({
                ROOT / "main.tf": f'''
{extra_decls}
resource "aws_s3_bucket" "fixture" {{}}
resource "terraform_data" "counted" {{ count = 2 }}
import {{
  for_each = {for_each}
  to       = {target}
  id       = "fixed-id"
}}
''',
            }, ROOT)

        for bad_set in ("toset([0, true])", 'toset(["a", { b = 1 }])', "toset([0, [1]])"):
            for target in ("terraform_data.counted[0]", "aws_s3_bucket.fixture"):
                with self.subTest(bad_set=bad_set, target=target):
                    failures = run(bad_set, target)
                    self.assertEqual(len(failures), 1, failures)
                    self.assertIn("import.for_each", failures[0])

        mixed_tuple_var = 'variable "mixed" {\n  type = tuple([number, bool])\n}\n'
        for target in ("terraform_data.counted[0]", "aws_s3_bucket.fixture"):
            with self.subTest(mixed=target):
                failures = run("toset(var.mixed)", target, mixed_tuple_var)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("import.for_each", failures[0])

    def test_list_literal_and_fractional_range_each_value_rejected_on_count(self):
        def run(for_each, target):
            return terraform_reference_failures({
                ROOT / "main.tf": f'''
resource "terraform_data" "counted" {{ count = 2 }}
resource "aws_s3_bucket" "keyed" {{ for_each = {{ zero = true, "0" = true }} }}
import {{
  for_each = {for_each}
  to       = {target}
  id       = "fixed-id"
}}
''',
            }, ROOT)

        # List literal ["zero"]: each.key is numeric index (valid for count), each.value is string (invalid for count, valid for for_each).
        self.assertEqual(run('["zero"]', "terraform_data.counted[each.key]"), [])
        self.assertEqual(run('["zero"]', "aws_s3_bucket.keyed[each.value]"), [])
        failures = run('["zero"]', "terraform_data.counted[each.value]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires an integer index", failures[0])

        # Numeric list literal [0]: each.value is integer (valid for count, invalid for for_each).
        self.assertEqual(run("[0]", "terraform_data.counted[each.value]"), [])
        failures = run("[0]", "aws_s3_bucket.keyed[each.value]")
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("requires a string key", failures[0])

        # Non-integer / boolean list elements cannot index count resources via each.value.
        for bad_list in ("[0.5]", "[true]", '[0, "zero"]'):
            with self.subTest(bad_list=bad_list):
                failures = run(bad_list, "terraform_data.counted[each.value]")
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("requires an integer index", failures[0])

        # Fractional range(...) produces non-integer numbers and must be rejected for count indices.
        for bad_range, target in (
            ("toset(range(0.5, 1))", "terraform_data.counted[each.value]"),
            ("toset(range(0.5, 1))", "terraform_data.counted[each.key]"),
            ("toset(range(0, 2, 0.5))", "terraform_data.counted[each.value]"),
            ("range(0.5, 1)", "terraform_data.counted[each.value]"),
            ("toset(range(-1, 2))", "terraform_data.counted[each.value]"),
        ):
            with self.subTest(bad_range=bad_range, target=target):
                failures = run(bad_range, target)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("requires an integer index", failures[0])

        # Integer range(...) remains valid for count resources (including fractional exclusive limit).
        self.assertEqual(run("toset(range(2))", "terraform_data.counted[each.value]"), [])
        self.assertEqual(run("toset(range(0, 2))", "terraform_data.counted[each.key]"), [])
        self.assertEqual(run("range(2)", "terraform_data.counted[each.value]"), [])
        self.assertEqual(run("range(0, 1.5)", "terraform_data.counted[each.value]"), [])
        self.assertEqual(run("toset(range(0, 1.5))", "terraform_data.counted[each.value]"), [])
        self.assertEqual(run("toset(range(0, 1.5))", "terraform_data.counted[each.key]"), [])
        for valid_call in (
            'range("2")', 'range(0, 2, "1")', "range(0, 2, 1 + 1)", "range(2, 0, -(1 + 1))",
            "range(0, 2, (10000000000000000000000000000 + 1) - 10000000000000000000000000000)",
        ):
            with self.subTest(valid_call=valid_call):
                self.assertEqual(run(valid_call, "terraform_data.counted[each.value]"), [])
        # range(0, 1.5) still produces numbers, so keying a map/for_each resource fails.
        keyed_failures = run("range(0, 1.5)", "aws_s3_bucket.keyed[each.value]")
        self.assertEqual(len(keyed_failures), 1, keyed_failures)
        self.assertIn("requires a string key", keyed_failures[0])

        # Invalid range(...) calls (zero step, wrong-sign step, empty args) are collection errors
        # unconditionally regardless of whether each.key or each.value is referenced.
        for bad_call in (
            "range(0, 2, 0)", "toset(range(0, 2, 0))", "range(0, 2, -1)", "range()",
            "range(0, 2, (1-1))", "toset(range(0, 2, 2 - 2))", 'range("two")', 'range(0, "two" + 1)',
        ):
            for target in ("terraform_data.counted[each.key]", "terraform_data.counted[each.value]"):
                with self.subTest(bad_call=bad_call, target=target):
                    failures = run(bad_call, target)
                    self.assertEqual(len(failures), 1, failures)
                    self.assertIn("import.for_each", failures[0])

    def test_range_arithmetic_uses_cty_precision_and_checks_recursive_operand_types(self):
        source = '''
variable "enabled" { type = bool }
variable "limit" { type = number }
variable "limits" { type = list(number) }
locals { invalid_limit = var.enabled + 1 }
resource "terraform_data" "counted" { count = 2 }
import {
  for_each = CALL
  to       = terraform_data.counted[each.value]
  id       = "fixed-id"
}
'''
        for call, error in (
            ("range(0, 2, (1e28 + 1) - 1e28)", None),
            ("range(0, 2, (1e160 + 1) - 1e160)", "step cannot be zero"),
            ("range(0, var.enabled + 1)", "cannot evaluate numeric argument"),
            ("range(0, var . enabled + 1)", "cannot evaluate numeric argument"),
            ("range(0, var.enabled + length([]))", "cannot evaluate numeric argument"),
            ("range(0, length([]) + (var . enabled * 2))", "cannot evaluate numeric argument"),
            ("range(0, var.limits[0] + var . enabled)", "cannot evaluate numeric argument"),
            ("range(0, (var.limits)[0] + (var . enabled * 2))", "cannot evaluate numeric argument"),
            ("range(0, var.limits[0] + var.limit)", None),
            ("range(0, local.invalid_limit)", "cannot evaluate numeric argument"),
            ("range(0, var.limit + 1)", None),
            ("range(0, var . limit + length([]))", None),
        ):
            with self.subTest(call=call):
                failures = terraform_reference_failures({ROOT / "main.tf": source.replace("CALL", call)}, ROOT)
                if error is None:
                    self.assertEqual(failures, [])
                else:
                    self.assertEqual(len(failures), 1, failures)
                    self.assertIn(error, failures[0])

    def test_terraform_infrastructure_drift_hsm_fips_vpc_rc_role_and_kms_create_grant(self):
        tf_files = {path: path.read_text(encoding="utf-8") for path in sorted(TERRAFORM.rglob("*.tf"))}
        self.assertEqual(infrastructure_failures(tf_files, TERRAFORM), [])

        hsm_main = TERRAFORM / "modules/hsm-pkcs11/main.tf"
        k8s_main = TERRAFORM / "modules/kubernetes/main.tf"

        # (a1) CloudHSM main cluster NON_FIPS fails closed.
        non_fips = dict(tf_files)
        non_fips[hsm_main] = tf_files[hsm_main].replace('mode       = "FIPS"', 'mode       = "NON_FIPS"', 1)
        self.assertNotEqual(non_fips[hsm_main], tf_files[hsm_main])
        failures = infrastructure_failures(non_fips, TERRAFORM)
        self.assertTrue(any('mode = "FIPS"' in f for f in failures), failures)

        # (a2) CloudHSM witness cluster missing mode fails closed.
        missing_witness_mode = dict(tf_files)
        parts = tf_files[hsm_main].rsplit('mode       = "FIPS"', 1)
        self.assertEqual(len(parts), 2)
        missing_witness_mode[hsm_main] = "".join(parts)
        failures = infrastructure_failures(missing_witness_mode, TERRAFORM)
        self.assertTrue(any('mode = "FIPS"' in f for f in failures), failures)

        # (b) Binding AmazonEKSVPCResourceController to node role instead of cluster role fails closed.
        wrong_role = dict(tf_files)
        wrong_role[k8s_main] = tf_files[k8s_main].replace(
            '  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"\n  role       = aws_iam_role.cluster.name',
            '  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"\n  role       = aws_iam_role.nodes.name',
            1,
        )
        self.assertNotEqual(wrong_role[k8s_main], tf_files[k8s_main])
        failures = infrastructure_failures(wrong_role, TERRAFORM)
        self.assertTrue(any("AmazonEKSVPCResourceController" in f for f in failures), failures)

        # (c) Replacing kms:CreateGrant with kms:DescribeKey in node_ebs KMS policy fails closed.
        no_create_grant = dict(tf_files)
        no_create_grant[k8s_main] = tf_files[k8s_main].replace('"kms:CreateGrant"', '"kms:DescribeKey"', 1)
        self.assertNotEqual(no_create_grant[k8s_main], tf_files[k8s_main])
        failures = infrastructure_failures(no_create_grant, TERRAFORM)
        self.assertTrue(any("kms:CreateGrant" in f for f in failures), failures)

    def test_root_cloudhsm_cluster_requires_fips(self):
        files = {path: path.read_text(encoding="utf-8") for path in TERRAFORM.rglob("*.tf")}
        path = TERRAFORM / "extra.tf"
        files[path] = 'resource "aws_cloudhsm_v2_cluster" "extra" { mode = "FIPS" }\n'
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        files[path] = files[path].replace('"FIPS"', '"NON_FIPS"')
        self.assertTrue(any('mode = "FIPS"' in f for f in infrastructure_failures(files, TERRAFORM)))

    def test_pod_resource_controller_attachment_must_be_unconditional(self):
        files = {path: path.read_text(encoding="utf-8") for path in TERRAFORM.rglob("*.tf")}
        path = TERRAFORM / "modules/kubernetes/main.tf"
        baseline = files[path]
        opening = 'resource "aws_iam_role_policy_attachment" "pod_resource_controller" {'
        for attribute in ("count = 0", "for_each = {}"):
            with self.subTest(attribute=attribute):
                files[path] = baseline.replace(opening, f"{opening}\n  {attribute}", 1)
                self.assertNotEqual(files[path], baseline)
                self.assertTrue(any("AmazonEKSVPCResourceController" in f for f in infrastructure_failures(files, TERRAFORM)))

    def test_every_node_ebs_grant_needs_aws_resource_condition(self):
        files = {path: path.read_text(encoding="utf-8") for path in TERRAFORM.rglob("*.tf")}
        path = TERRAFORM / "modules/kubernetes/main.tf"
        baseline = files[path]
        for action in ("kms:CreateGrant", "kms:Create*", "kms:*", "KMS:CREAT?GRANT"):
            with self.subTest(action=action):
                files[path] = baseline.replace('"kms:DescribeKey"\n', f'"kms:DescribeKey",\n          "{action}"\n', 1)
                self.assertNotEqual(files[path], baseline)
                self.assertTrue(any("kms:CreateGrant" in f for f in infrastructure_failures(files, TERRAFORM)))

    def test_node_ebs_key_preserves_only_the_reviewed_account_delegation(self):
        files = {path: path.read_text(encoding="utf-8") for path in TERRAFORM.rglob("*.tf")}
        path = TERRAFORM / "modules/kubernetes/main.tf"
        baseline = files[path]
        root = re.search(r'      \{\n        Sid    = "EnableRootAccountPermissions".*?\n      \},\n', baseline, re.S)[0]
        for replacement in (
            root + root,
            root + root.replace("EnableRootAccountPermissions", "ExtraRootAccess").replace("kms:*", "kms:CreateGrant"),
            root.replace('Resource = "*"', 'Resource = "other"'),
        ):
            with self.subTest(replacement=replacement):
                files[path] = baseline.replace(root, replacement, 1)
                self.assertTrue(any("reviewed account delegation" in f for f in infrastructure_failures(files, TERRAFORM)))

    def test_ebs_csi_role_create_grant_requires_aws_resource_condition(self):
        files = {path: path.read_text(encoding="utf-8") for path in TERRAFORM.rglob("*.tf")}
        path = TERRAFORM / "modules/kubernetes/main.tf"
        head, csi = files[path].split('resource "aws_iam_role_policy" "ebs_csi_kms"', 1)
        opening = 'resource "aws_iam_role_policy" "ebs_csi_kms"'
        condition = re.search(r'        Condition = \{\n.*?\n        \}\n', csi, re.S)[0]
        variants = [csi.replace(condition, "", 1)] + [
            csi.replace('"kms:DescribeKey"]', f'"kms:DescribeKey", "{action}"]', 1)
            for action in ("kms:CreateGrant", "kms:*", "KMS:CREAT?GRANT")
        ]
        for index, variant in enumerate(variants):
            with self.subTest(variant=index):
                self.assertNotEqual(csi, variant)
                files[path] = head + opening + variant
                failures = infrastructure_failures(files, TERRAFORM)
                self.assertTrue(any("EBS CSI role" in f and "GrantIsForAWSResource=true" in f for f in failures), failures)

        files[path] = head + opening + csi
        files[path.with_name("extra.tf")] = '''
resource "aws_iam_role_policy" "extra_csi_kms" {
  role = aws_iam_role.ebs_csi.id
  policy = jsonencode({
    Statement = [{
      Effect = "Allow"
      Action = "kms:CreateGrant"
      Resource = aws_kms_key.pv_ebs.arn
    }]
  })
}
'''
        self.assertTrue(any("extra_csi_kms" in f for f in infrastructure_failures(files, TERRAFORM)))

    def test_ebs_csi_managed_policy_attachments_must_pin_the_driver_policy(self):
        files = terraform_files(TERRAFORM)
        path = TERRAFORM / "modules/kubernetes/main.tf"
        arn = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"
        admin = "arn:aws:iam::aws:policy/AdministratorAccess"
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        replacement = {**files, path: files[path].replace(arn, admin, 1)}
        failures = infrastructure_failures(replacement, TERRAFORM)
        self.assertTrue(any("EBS CSI role" in f and "AmazonEBSCSIDriverPolicy" in f for f in failures), failures)
        for target in ("aws_iam_role.ebs_csi.name", "local.driver_role"):
            with self.subTest(target=target):
                extra = f'''
locals {{ driver_role = aws_iam_role.ebs_csi.id }}
resource "aws_iam_role_policy_attachment" "extra_csi" {{
  role       = {target}
  policy_arn = "{admin}"
}}
'''
                failures = infrastructure_failures({**files, path.with_name("extra.tf"): extra}, TERRAFORM)
                self.assertTrue(any("extra_csi" in f and "AmazonEBSCSIDriverPolicy" in f for f in failures), failures)

    def test_pinned_iam_roles_reject_extra_managed_policy_attachments(self):
        files = terraform_files(TERRAFORM)
        path = TERRAFORM / "modules/kubernetes/extra.tf"
        for role, description in (("ebs_csi", "EBS CSI"), ("cluster", "EKS cluster"), ("nodes", "EKS node")):
            for kind, field, target in (
                ("aws_iam_policy_attachment", "roles", f"[aws_iam_role.{role}.name]"),
                ("aws_iam_policy_attachment", "roles", "local.targets"),
                ("aws_iam_role_policy_attachment", "role", f"aws_iam_role.{role}.name"),
            ):
                with self.subTest(role=role, kind=kind, target=target):
                    extra = f'''
locals {{ targets = [aws_iam_role . {role} . id] }}
resource "{kind}" "extra_managed_policy" {{
  {field} = {target}
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}}
'''
                    failures = infrastructure_failures({**files, path: extra}, TERRAFORM)
                    self.assertTrue(any("extra_managed_policy" in failure and description in failure
                                        for failure in failures), failures)

    def test_role_level_managed_policy_arns_conflicts_with_standalone_attachments(self):
        files = terraform_files(TERRAFORM)
        path = TERRAFORM / "modules/kubernetes/main.tf"
        for role, policies in (
            ("ebs_csi", '[]'),
            ("nodes", '["arn:aws:iam::aws:policy/ReadOnlyAccess"]'),
            ("cluster", '["arn:aws:iam::aws:policy/AmazonEKSClusterPolicy", "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"]'),
        ):
            with self.subTest(role=role, policies=policies):
                opening = f'resource "aws_iam_role" "{role}" {{'
                changed = files[path].replace(opening, f"{opening}\n  managed_policy_arns = {policies}", 1)
                self.assertNotEqual(changed, files[path])
                failures = infrastructure_failures({**files, path: changed}, TERRAFORM)
                self.assertTrue(any(f"{role} must omit exclusive managed_policy_arns" in failure for failure in failures), failures)

    def test_ebs_kms_requires_key_use_and_grant_actions_and_rejects_denies(self):
        files = terraform_files(TERRAFORM)
        path = TERRAFORM / "modules/kubernetes/main.tf"
        source = files[path]
        resources = {
            "node_ebs": ('resource "aws_kms_key" "node_ebs" {', "node EBS KMS policy"),
            "pv_ebs": ('resource "aws_kms_key" "pv_ebs" {', "EBS CSI PV KMS key"),
            "ebs_csi_kms": ('resource "aws_iam_role_policy" "ebs_csi_kms" {', "EBS CSI role must unconditionally allow only the exact reviewed"),
        }
        for resource, (opening, expected) in resources.items():
            header, block = source.split(opening, 1)
            body, trailer = block.split("\n}\n", 1)
            for action, accepted in (
                ('Action = "kms:CreateGrant"', False),
                ('Action = ["kms:ReEncryptTo", "KMS:GeneratedataKEY*"]', False),
                ('NotAction = "kms:ScheduleKeyDeletion"', False),
                ('Action = "kms:ScheduleKeyDeletion"', True),
            ):
                with self.subTest(resource=resource, action=action):
                    principal = '' if resource == "ebs_csi_kms" else 'Principal = "*"\n'
                    addition = f'        {{\nEffect = "Deny"\n{principal}{action}\nResource = "*"\n}},'
                    changed = body.replace("Statement = [", f"Statement = [\n{addition}", 1)
                    failures = infrastructure_failures({**files, path: header + opening + changed + "\n}\n" + trailer}, TERRAFORM)
                    self.assertEqual(not any(expected in failure for failure in failures), accepted, failures)
            for required in ('"kms:Encrypt"', '"kms:Decrypt"', '"kms:GenerateDataKey*"', '"kms:ListGrants"', '"kms:RevokeGrant"'):
                if required in body:
                    with self.subTest(resource=resource, missing=required):
                        changed = body.replace(required, '"kms:ScheduleKeyDeletion"', 1)
                        failures = infrastructure_failures({**files, path: header + opening + changed + "\n}\n" + trailer}, TERRAFORM)
                        self.assertTrue(any(expected in failure for failure in failures), failures)

    def test_vpc_flow_log_field_allowlist_retention_and_archive_hsm_identity(self):
        files = terraform_files(TERRAFORM)
        network = TERRAFORM / "modules/network/main.tf"
        hsm = TERRAFORM / "modules/hsm-pkcs11/main.tf"
        for path, old, new, expected in (
            (network, "$${flow-direction}", "$${srcaddr} $${dstaddr} $${bytes}", "minimised field allowlist"),
            (network, "retention_in_days = 7", "retention_in_days = 365", "seven-day retention"),
            (hsm, '    "ops-keys",', '    "ops-keys",\n    "trust-publication",', "trust-publication must have no HSM client identity"),
        ):
            with self.subTest(old=old):
                changed = files[path].replace(old, new, 1)
                self.assertNotEqual(changed, files[path])
                failures = infrastructure_failures({**files, path: changed}, TERRAFORM)
                self.assertTrue(any(expected in failure for failure in failures), failures)


class DeploymentConvergenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helm = shutil.which("helm")
        if not cls.helm:
            raise unittest.SkipTest("Helm is required for rendered convergence regressions")
        cls.base = load_yaml(VALUES)
        cls.production = deep_merge(deep_merge(cls.base, load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        cls.production = deep_merge(cls.production, {"global": {"ingress": {"manageControllerConfigMap": True}}})
        cls.production_values = [PRODUCTION_VALUES, CI_FIXTURE]
        ok, output = helm_template(cls.helm, cls.production_values, extra_args=["--set", "global.ingress.manageControllerConfigMap=true"])
        if not ok:
            raise AssertionError(output)
        cls.documents = [doc for doc in yaml.safe_load_all(output) if doc]

    @staticmethod
    def component(documents, kind, name):
        return next(doc for doc in documents if doc["kind"] == kind
                    and (doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == name)

    def assert_rejects(self, docs, expected):
        failures = rendered_deployment_failures(docs, self.production)
        self.assertTrue(any(expected in failure for failure in failures), failures)

    def test_trust_archive_is_read_only_without_hsm_or_external_egress(self):
        self.assertEqual(rendered_deployment_failures(self.documents, self.production), [])
        docs = copy.deepcopy(self.documents)
        pod = self.component(docs, "Deployment", "trust-publication")["spec"]["template"]["spec"]
        env = pod["containers"][0]["env"]
        next(entry for entry in env if entry["name"] == "BGOW_TRUST_READ_ONLY")["value"] = "false"
        self.assert_rejects(docs, "must set BGOW_TRUST_READ_ONLY=true")
        pod["volumes"].append({"name": "publisher", "secret": {"secretName": "archive-hsm-pin"}})
        self.assert_rejects(docs, "must have no HSM client, credentials or PIN mounts")
        netpol = self.component(docs, "NetworkPolicy", "trust-publication")["spec"]
        netpol["egress"].append({"to": [{"ipBlock": {"cidr": "203.0.113.0/24"}}], "ports": [{"port": 8443}]})
        self.assert_rejects(docs, "must permit only cluster DNS egress")

    def test_operator_portal_origin_and_scoped_keycloak_egress(self):
        ok, output = helm_template(self.helm, [])
        self.assertTrue(ok, output)
        staging_docs = [doc for doc in yaml.safe_load_all(output) if doc]
        staging_values = load_yaml(VALUES)
        # Production disables operator-portal completely (zero Deployments, Services, or routes).
        self.assertFalse(any(
            str((doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") or "").startswith("operator-portal")
            for doc in self.documents
        ))
        # Staging/FULL renders 5 isolated per-module Deployments, Services, and Ingresses matching the 5 canonical authorities.
        routed_services: dict[str, str] = {}
        for mod_key, (exp_mod, exp_host, exp_writes) in CANONICAL_OPERATOR_MODULES.items():
            comp = f"operator-portal-{mod_key}"
            ing = self.component(staging_docs, "Ingress", comp)
            rule = ing["spec"]["rules"][0]
            self.assertEqual(rule["host"], exp_host)
            routed_services[exp_host] = rule["http"]["paths"][0]["backend"]["service"]["name"]
            pod = self.component(staging_docs, "Deployment", comp)["spec"]["template"]["spec"]
            self.assertIn({"name": "OPERATOR_MODULE", "value": exp_mod}, pod["containers"][0]["env"])
            self.assertIn({"name": "OPERATOR_ORIGIN", "value": f"https://{exp_host}"}, pod["containers"][0]["env"])
            self.assertIn({"name": "OPERATOR_BACKEND_WRITES", "value": exp_writes}, pod["containers"][0]["env"])
            self.assertIn("--serve-static=true", pod["containers"][0].get("args") or [])
            self.assertIn("--tls=true", pod["containers"][0].get("args") or [])
        self.assertEqual(set(routed_services), CANONICAL_OPERATOR_AUTHORITIES)
        self.assertEqual(len(set(routed_services.values())), 5)
        self.assertEqual(rendered_deployment_failures(staging_docs, staging_values), [])

        docs = copy.deepcopy(staging_docs)
        pod = self.component(docs, "Deployment", "operator-portal-audit")["spec"]["template"]["spec"]
        next(entry for entry in pod["containers"][0]["env"] if entry["name"] == "OPERATOR_ORIGIN")["value"] = "https://ops.staging.wallet.egov.bg"
        failures = rendered_deployment_failures(docs, staging_values)
        self.assertTrue(any("OPERATOR_ORIGIN must match the isolated synthetic .test HTTPS ingress host" in f for f in failures), failures)
        netpol = self.component(docs, "NetworkPolicy", "operator-portal-audit")["spec"]
        rule = next(rule for rule in netpol["egress"] if any(
            peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/name") == "keycloak" for peer in rule["to"]
        ))
        rule["to"][0].pop("namespaceSelector")
        failures = rendered_deployment_failures(docs, staging_values)
        self.assertTrue(any("needs Keycloak HTTPS egress on TCP 8443" in f for f in failures), failures)

    def test_https_ingress_rejects_unverified_wrong_name_or_missing_client_identity(self):
        for service in ("trust-publication", "rp-registry"):
            for name in ("proxy-ssl-verify", "proxy-ssl-name", "proxy-ssl-secret", "proxy-ssl-server-name"):
                with self.subTest(service=service, annotation=name):
                    docs = copy.deepcopy(self.documents)
                    ingress = self.component(docs, "Ingress", service)
                    del ingress["metadata"]["annotations"][f"nginx.ingress.kubernetes.io/{name}"]
                    self.assert_rejects(docs, f"{service}: HTTPS Ingress must authenticate its backend")

    def test_ingress_controller_access_log_has_only_status(self):
        for extra in ("$remote_addr", "$http_user_agent", "$request_uri", "$req_id", "$body_bytes_sent", "$time_local"):
            with self.subTest(extra=extra):
                docs = copy.deepcopy(self.documents)
                config = self.component(docs, "ConfigMap", "ingress-controller-config")
                config["data"]["log-format-upstream"] += f" {extra}"
                self.assert_rejects(docs, "allowlisted HTTP response status")

    def test_bootstrap_renders_adoptable_storage_class_before_workloads(self):
        ok, output = helm_template(self.helm, self.production_values, extra_args=["--show-only", "templates/storageclass.yaml"])
        self.assertTrue(ok, output)
        docs = [doc for doc in yaml.safe_load_all(output) if doc]
        self.assertEqual(docs, [doc for doc in self.documents if doc["kind"] == "StorageClass"])
        by_name = {doc["metadata"]["name"]: doc for doc in docs}
        self.assertEqual(set(by_name), {"bgow-encrypted-gp3", "bgow-efs-encrypted"})
        self.assertEqual(by_name["bgow-encrypted-gp3"]["provisioner"], "ebs.csi.aws.com")
        self.assertEqual(by_name["bgow-encrypted-gp3"]["volumeBindingMode"], "WaitForFirstConsumer")
        self.assertEqual(by_name["bgow-efs-encrypted"]["provisioner"], "efs.csi.aws.com")
        self.assertIn("tls", by_name["bgow-efs-encrypted"].get("mountOptions") or [])
        damaged = copy.deepcopy(self.documents)
        target = next(doc for doc in damaged if doc["kind"] == "StorageClass" and doc["metadata"]["name"] == "bgow-encrypted-gp3")
        del target["metadata"]["annotations"]["meta.helm.sh/release-name"]
        self.assert_rejects(damaged, "must be ready for volume bootstrap and Helm adoption")

    def test_rendered_policy_requires_declared_caller_on_listener_port(self):
        # Production disables operator-portal; verify absence in production and exercise caller drift
        # on an active production edge (rp-registry -> trust-publication) plus on the staging/FULL fixture
        # (operator-portal-rp-registrar -> rp-registry).
        self.assertFalse(any(
            doc["kind"] == "Deployment"
            and str((doc["metadata"].get("labels") or {}).get("app.kubernetes.io/component") or "").startswith("operator-portal")
            for doc in self.documents
        ))
        for mutate in ("missing", "wrong port", "wrong namespace", "caller drift", "egress only"):
            with self.subTest(env="production", mutate=mutate):
                docs = copy.deepcopy(self.documents)
                policy = self.component(docs, "NetworkPolicy", "trust-publication")["spec"]
                rule = next(rule for rule in policy["ingress"] if any(
                    peer["podSelector"]["matchLabels"].get("app.kubernetes.io/component") == "rp-registry"
                    for peer in rule["from"]
                ))
                if mutate == "missing":
                    policy["ingress"].remove(rule)
                elif mutate == "wrong port":
                    rule["ports"][0]["port"] = 8443
                elif mutate == "wrong namespace":
                    rule["from"][0]["namespaceSelector"] = {"matchLabels": {"kubernetes.io/metadata.name": "other"}}
                elif mutate == "caller drift":
                    caller = self.component(docs, "StatefulSet", "rp-registry")
                    caller["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/instance"] = "other"
                else:
                    policy["policyTypes"] = ["Egress"]
                self.assert_rejects(docs, "trust-publication: rendered NetworkPolicy must admit rp-registry ingress on TCP 8080")
        ok, output = helm_template(self.helm, [])
        self.assertTrue(ok, output)
        staging_docs = [doc for doc in yaml.safe_load_all(output) if doc]
        staging_values = load_yaml(VALUES)
        caller_drift = copy.deepcopy(staging_docs)
        op_caller = self.component(caller_drift, "Deployment", "operator-portal-rp-registrar")
        op_caller["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/instance"] = "other"
        failures = rendered_deployment_failures(caller_drift, staging_values)
        self.assertTrue(
            any("rp-registry: rendered NetworkPolicy must admit operator-portal-rp-registrar ingress on TCP 8080" in f for f in failures),
            failures,
        )


class RenderedDeploymentChecksTests(unittest.TestCase):
    def _witness_values(
        self, prefix="bgow", external_https=None, metrics_port=None, metrics_allowed_ports=None,
        environment=None, mount_path="/var/lib/bgow/witness-service", stateful_set=True,
        network_policy_enabled=True, default_deny_all=True, hsm_provider=None, hsm_access=False,
        witness_sg="sg-0123456789abcdef0",
    ):
        global_cfg = {
            "networkPolicy": {
                "enabled": network_policy_enabled,
                "defaultDenyAll": default_deny_all,
                "externalHttpsCidrs": external_https if external_https is not None else [],
                "metricsAllowedPorts": metrics_allowed_ports if metrics_allowed_ports is not None else [9090],
            },
        }
        if environment is not None:
            global_cfg["environment"] = environment
        if hsm_provider is not None:
            global_cfg["hsm"] = {
                "provider": hsm_provider,
                "witness": {"podSecurityGroupId": witness_sg},
            }
        return {
            "fullnameOverride": prefix,
            "global": global_cfg,
            "services": {
                "witness-service": {
                    "enabled": True,
                    "statefulSet": stateful_set,
                    "hsmAccess": hsm_access,
                    "port": 8080,
                    "metricsPort": metrics_port,
                    "persistence": {"mountPath": mount_path, "size": "20Gi"},
                },
            },
        }

    def _witness_docs(
        self, sts_name, headless_name, svc_name, *,
        init_args=None, egress_rules=None, listen_value="0.0.0.0:8080",
        metrics_port=None, annotations=None, vct_names=("data",), volume_mounts=None,
        archive_root="/var/lib/bgow/witness-service/archive",
        include_default_deny=True, include_workload_netpol=True, include_sgp=False,
        witness_sg="sg-0123456789abcdef0",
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
        mounts = volume_mounts if volume_mounts is not None else [
            {"name": "tmp", "mountPath": "/tmp"},
            {"name": "data", "mountPath": "/var/lib/bgow/witness-service"},
        ]
        env_entries = [{"name": "BGOW_WITNESS_LISTEN", "value": listen_value}]
        if archive_root is not None:
            env_entries.append({"name": "BGOW_WITNESS_ARCHIVE_ROOT", "value": archive_root})
        docs = [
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
                    "selector": {"matchLabels": {"app.kubernetes.io/component": "witness-service"}},
                    "serviceName": headless_name,
                    "volumeClaimTemplates": [{"metadata": {"name": name}} for name in vct_names],
                    "template": {
                        "metadata": {
                            "annotations": pod_annotations,
                            "labels": {"app.kubernetes.io/component": "witness-service"},
                        },
                        "spec": {
                            **({"initContainers": [
                                {"name": "hsm-client-stage", "args": init_args},
                            ]} if init_args is not None else {}),
                            "containers": [{
                                "name": "witness-service",
                                "ports": ctr_ports,
                                "env": env_entries,
                                "volumeMounts": mounts,
                                "startupProbe": {"tcpSocket": {"port": "http"}},
                                "readinessProbe": {"tcpSocket": {"port": "http"}},
                                "livenessProbe": {"tcpSocket": {"port": "http"}},
                            }],
                        },
                    },
                },
            },
        ]
        if include_default_deny:
            docs.append({
                "kind": "NetworkPolicy",
                "metadata": {"name": "bgow-default-deny-all"},
                "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
            })
        if include_workload_netpol:
            docs.append({
                "kind": "NetworkPolicy",
                "metadata": {"name": f"{svc_name}-netpol", "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {
                    "podSelector": {"matchLabels": {"app.kubernetes.io/component": "witness-service"}},
                    "policyTypes": ["Ingress", "Egress"],
                    "egress": egress_rules or [],
                },
            })
        if include_sgp:
            docs.append({
                "kind": "SecurityGroupPolicy",
                "metadata": {"name": svc_name},
                "spec": {
                    "podSelector": {"matchLabels": {"app.kubernetes.io/component": "witness-service"}},
                    "securityGroups": {"groupIds": [witness_sg]},
                },
            })
        return docs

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
            ("numeric extraEnv value", {"services": {"rp-registry": {"extraEnv": [{"name": "EXTRA_NUM", "value": 8080}]}}}),
        )
        for label, override in cases:
            with self.subTest(label=label):
                failures = render_guard_failures(deep_merge(production, override))
                self.assertTrue(bool(failures), f"{label} did not fail closed")
        # Wildcard Go listener :8080 passes offline render guard.
        wildcard = deep_merge(production, {"services": {"witness-service": {"env": {"BGOW_WITNESS_LISTEN": ":8080"}}}})
        self.assertEqual(render_guard_failures(wildcard), [])

    def test_extra_egress_external_443_blocked_when_external_https_empty_and_except_respected(self):
        self.assertTrue(permits_external_https({"ports": [{"protocol": "TCP", "port": "https"}]}))
        self.assertTrue(permits_external_https({"ports": [{"protocol": "TCP", "port": 440, "endPort": 445}]}))
        self.assertTrue(is_internal_ip_block({"cidr": "10.0.0.0/7", "except": ["11.0.0.0/8"]}))
        self.assertFalse(is_internal_ip_block({"cidr": "10.0.0.0/7"}))
        self.assertFalse(is_internal_ip_block({"cidr": "10.0.0.0/7", "except": ["11.0.0.0/9"]}))
        self.assertFalse(is_internal_ip_block({"cidr": "192.0.2.10/32"}))

        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # 10.0.0.0/7 minus 11.0.0.0/8 equals pure private 10.0.0.0/8 -> allowed with empty externalHttpsCidrs.
        internal_rule = {
            "to": [{"ipBlock": {"cidr": "10.0.0.0/7", "except": ["11.0.0.0/8"]}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        }
        internal_values = deep_merge(production, {
            "global": {"networkPolicy": {"externalHttpsCidrs": []}},
            "services": {"transparency-service": {"extraEgress": [internal_rule]}},
        })
        self.assertEqual(render_guard_failures(internal_values), [])
        docs_internal = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            egress_rules=[internal_rule],
        )
        self.assertEqual(rendered_deployment_failures(docs_internal, self._witness_values(external_https=[])), [])

        # External TCP 443 (explicit, omitted/empty ports, named "https", range, or 10.0.0.0/7 without except) fails closed.
        for label, egress_rule in (
            ("explicit 443", {"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}], "ports": [{"protocol": "TCP", "port": 443}]}),
            ("omitted ports", {"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}]}),
            ("empty ports", {"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}], "ports": []}),
            ("named https", {"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}], "ports": [{"protocol": "TCP", "port": "https"}]}),
            ("range covering 443", {"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}], "ports": [{"protocol": "TCP", "port": 440, "endPort": 445}]}),
            ("10.0.0.0/7 without except", {"to": [{"ipBlock": {"cidr": "10.0.0.0/7"}}], "ports": [{"protocol": "TCP", "port": 443}]}),
        ):
            with self.subTest(label=label):
                variant = deep_merge(production, {
                    "global": {"networkPolicy": {"externalHttpsCidrs": []}},
                    "services": {"transparency-service": {"extraEgress": [egress_rule]}},
                })
                guard_failures = render_guard_failures(variant)
                self.assertTrue(any("externalHttpsCidrs" in f for f in guard_failures), guard_failures)
                leaked_docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    egress_rules=[egress_rule],
                )
                rendered_failures = rendered_deployment_failures(leaked_docs, self._witness_values(external_https=[]))
                self.assertTrue(any("external TCP 443 egress" in f for f in rendered_failures), rendered_failures)

    def test_custom_metrics_port_must_match_metrics_allowed_ports_and_platform_policy(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # Custom metricsPort 9191 rejected against default metricsAllowedPorts [9090] in both pre-render and rendered checks.
        custom_variant = deep_merge(production, {"services": {"witness-service": {"metricsPort": 9191}}})
        guard_failures = render_guard_failures(custom_variant)
        self.assertTrue(any("metricsAllowedPorts" in f for f in guard_failures), guard_failures)

        docs_9191 = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            metrics_port=9191,
        )
        rendered_failures = rendered_deployment_failures(docs_9191, self._witness_values(metrics_port=9191))
        self.assertTrue(any("metricsAllowedPorts" in f for f in rendered_failures), rendered_failures)

        # Explicitly adding 9191 to metricsAllowedPorts allows it in Helm/rendered checks.
        allowed_variant = deep_merge(custom_variant, {"global": {"networkPolicy": {"metricsAllowedPorts": [9090, 9191]}}})
        self.assertEqual(render_guard_failures(allowed_variant), [])
        self.assertEqual(
            rendered_deployment_failures(docs_9191, self._witness_values(metrics_port=9191, metrics_allowed_ports=[9090, 9191])),
            [],
        )

        # Platform policy verifier rejects Prometheus egress port mismatch and endPort expansion.
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        mismatch_values = deep_merge(values, {"global": {"networkPolicy": {"metricsAllowedPorts": [9191]}}})
        failures = platform_policy_failures(documents, mismatch_values, subnets, control_plane, resolver)
        self.assertTrue(any("metricsAllowedPorts" in f for f in failures), failures)

        widened = copy.deepcopy(documents)
        for doc in widened:
            if (doc.get("metadata") or {}).get("name") == "prometheus":
                for rule in doc["spec"].get("egress", []):
                    for peer in rule.get("to", []):
                        if peer == {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}:
                            rule["ports"][0]["endPort"] = 9091
        failures = platform_policy_failures(widened, values, subnets, control_plane, resolver)
        self.assertTrue(any("metricsAllowedPorts" in f for f in failures), failures)

    def test_statefulset_pvc_template_and_volume_mount_rename_rejected(self):
        # Renaming volumeClaimTemplates[0].metadata.name data -> journal (even with matching mount rename) breaks PVC continuity.
        renamed_both = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            vct_names=("journal",),
            volume_mounts=[{"name": "tmp", "mountPath": "/tmp"}, {"name": "journal", "mountPath": "/var/lib/bgow/witness-service"}],
        )
        failures = rendered_deployment_failures(renamed_both, self._witness_values())
        self.assertTrue(any("volumeClaimTemplates" in f and "journal" in f for f in failures), failures)
        self.assertTrue(any("volumeMounts" in f and "data" in f for f in failures), failures)

        # Renaming only volumeClaimTemplates[0].metadata.name data -> journal is caught.
        renamed_vct = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            vct_names=("journal",),
        )
        failures = rendered_deployment_failures(renamed_vct, self._witness_values())
        self.assertTrue(any("volumeClaimTemplates" in f for f in failures), failures)

        # Renaming only container volumeMount data -> journal is caught.
        renamed_mount = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            volume_mounts=[{"name": "tmp", "mountPath": "/tmp"}, {"name": "journal", "mountPath": "/var/lib/bgow/witness-service"}],
        )
        failures = rendered_deployment_failures(renamed_mount, self._witness_values())
        self.assertTrue(any("volumeMounts" in f for f in failures), failures)

    def test_coredns_ingress_port_range_expansion_rejected(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        for proto in ("TCP", "UDP"):
            with self.subTest(proto=proto):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == "coredns":
                        for rule in doc["spec"].get("ingress", []):
                            if {"namespaceSelector": {}} in (rule.get("from") or []):
                                for port_entry in rule.get("ports", []):
                                    if port_entry.get("protocol") == proto and port_entry.get("port") == 53:
                                        port_entry["endPort"] = 54
                failures = platform_policy_failures(mutated, values, subnets, control_plane, resolver)
                self.assertTrue(any("CoreDNS ingress" in f for f in failures), failures)

    def test_platform_selector_overlap_evaluates_match_expressions(self):
        prom_sel = {"matchLabels": {"app.kubernetes.io/name": "prometheus"}}
        self.assertFalse(pod_selectors_overlap(prom_sel, {
            "matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "In", "values": ["scrape-helper"]}],
        }))
        self.assertTrue(pod_selectors_overlap(prom_sel, {
            "matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "In", "values": ["prometheus", "scrape-helper"]}],
        }))
        self.assertFalse(pod_selectors_overlap(prom_sel, {
            "matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "NotIn", "values": ["prometheus"]}],
        }))
        self.assertFalse(pod_selectors_overlap(prom_sel, {
            "matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "DoesNotExist"}],
        }))
        self.assertFalse(pod_selectors_overlap(prom_sel, {
            "matchExpressions": [{"key": "app.kubernetes.io/name", "operator": "In", "values": []}],
        }))
        self.assertFalse(pod_selectors_overlap(
            {"matchExpressions": [{"key": "role", "operator": "Exists"}]},
            {"matchExpressions": [{"key": "role", "operator": "DoesNotExist"}]},
        ))

        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        disjoint_policy = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "scrape-helper", "namespace": "monitoring"},
            "spec": {
                "podSelector": {
                    "matchExpressions": [
                        {"key": "app.kubernetes.io/name", "operator": "In", "values": ["scrape-helper"]},
                    ],
                },
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{"ipBlock": {"cidr": str(subnets[0])}}],
                    "ports": [{"protocol": "TCP", "port": 9090}],
                }],
            },
        }
        self.assertEqual(platform_policy_failures(documents + [disjoint_policy], values, subnets, control_plane, resolver), [])

        overlapping_policy = copy.deepcopy(disjoint_policy)
        overlapping_policy["spec"]["podSelector"]["matchExpressions"][0]["values"] = ["prometheus", "scrape-helper"]
        failures = platform_policy_failures(documents + [overlapping_policy], values, subnets, control_plane, resolver)
        self.assertTrue(any("scrape-helper also admits TCP 9090 to pods selected by prometheus" in f for f in failures), failures)

    def test_quoted_yaml_labels_and_boolean_label_rejection(self):
        templates = {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted((CHART / "templates").iterdir())
            if path.is_file()
        }
        self.assertEqual(helm_template_source_failures(templates), [])
        unquoted = templates["_helpers.tpl"].replace(
            'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root | quote }}',
            'app.kubernetes.io/name: {{ include "bg-open-wallet.name" .root }}',
            1,
        )
        failures = helm_template_source_failures({**templates, "_helpers.tpl": unquoted})
        self.assertIn("Helm source: quoted string labels and metadata", failures)

        # Rendered check rejects YAML-decoded boolean labels (e.g. unquoted nameOverride=true or release=yes).
        bool_docs = self._witness_docs(
            "yes-true-witness-service", "yes-true-witness-service-headless", "yes-true-witness-service",
        )
        bool_docs[0]["metadata"]["labels"]["app.kubernetes.io/name"] = True
        bool_docs[0]["metadata"]["labels"]["app.kubernetes.io/instance"] = True
        bool_values = {
            "nameOverride": "true",
            "global": {"networkPolicy": {"enabled": True, "externalHttpsCidrs": [], "metricsAllowedPorts": [9090]}},
            "services": {"witness-service": {"enabled": True, "statefulSet": True, "port": 8080, "metricsPort": None}},
        }
        failures = rendered_deployment_failures(bool_docs, bool_values, release="yes")
        self.assertTrue(any("metadata.labels must contain only string" in f for f in failures), failures)

        # Quoted strings "true" and "yes" pass cleanly.
        bool_docs[0]["metadata"]["labels"]["app.kubernetes.io/name"] = "true"
        bool_docs[0]["metadata"]["labels"]["app.kubernetes.io/instance"] = "yes"
        self.assertEqual(rendered_deployment_failures(bool_docs, bool_values, release="yes"), [])

    def test_production_stateful_archive_services_require_statefulset_and_forbid_emptydir(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        for svc in ("witness-service", "transparency-service", "rp-registry"):
            with self.subTest(service=svc):
                mutated = deep_merge(production, {"services": {svc: {"statefulSet": False}}})
                failures = render_guard_failures(mutated)
                self.assertTrue(any("stateful archive service" in f for f in failures), failures)

        # Rendered production witness Deployment with emptyDir at archive path fails closed.
        prod_values = self._witness_values()
        prod_values["global"]["environment"] = "production"
        prod_values["services"]["witness-service"]["statefulSet"] = False
        deployment_docs = [
            {
                "kind": "Service",
                "metadata": {"name": "bgow-witness-service", "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {"ports": [{"name": "http", "port": 8080, "targetPort": "http"}]},
            },
            {
                "kind": "Deployment",
                "metadata": {"name": "bgow-witness-service", "labels": {"app.kubernetes.io/component": "witness-service"}},
                "spec": {
                    "template": {
                        "metadata": {"annotations": {"prometheus.io/scrape": "false"}},
                        "spec": {
                            "containers": [{
                                "name": "witness-service",
                                "ports": [{"name": "http", "containerPort": 8080}],
                                "env": [
                                    {"name": "BGOW_WITNESS_LISTEN", "value": "0.0.0.0:8080"},
                                    {"name": "BGOW_WITNESS_ARCHIVE_ROOT", "value": "/var/lib/bgow/witness-service/archive"},
                                ],
                                "volumeMounts": [
                                    {"name": "tmp", "mountPath": "/tmp"},
                                    {"name": "work", "mountPath": "/var/lib/bgow/witness-service"},
                                ],
                                "startupProbe": {"tcpSocket": {"port": "http"}},
                                "readinessProbe": {"tcpSocket": {"port": "http"}},
                                "livenessProbe": {"tcpSocket": {"port": "http"}},
                            }],
                            "volumes": [
                                {"name": "tmp", "emptyDir": {"medium": "Memory"}},
                                {"name": "work", "emptyDir": {"sizeLimit": "1Gi"}},
                            ],
                        },
                    },
                },
            },
        ]
        failures = rendered_deployment_failures(deployment_docs, prod_values)
        self.assertTrue(any("statefulSet=true" in f for f in failures), failures)
        self.assertTrue(any("Deployment" in f and "StatefulSet" in f for f in failures), failures)
        self.assertTrue(any("emptyDir" in f for f in failures), failures)

        # Even a production StatefulSet mounting an emptyDir over its archive path is rejected.
        sts_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            volume_mounts=[
                {"name": "tmp", "mountPath": "/tmp"},
                {"name": "data", "mountPath": "/var/lib/bgow/witness-service"},
                {"name": "scratch", "mountPath": "/var/lib/bgow/witness-service/archive"},
            ],
        )
        sts_docs[2]["spec"]["template"]["spec"]["volumes"] = [{"name": "scratch", "emptyDir": {}}]
        prod_sts_values = self._witness_values()
        prod_sts_values["global"]["environment"] = "production"
        failures = rendered_deployment_failures(sts_docs, prod_sts_values)
        self.assertTrue(any("emptyDir" in f and "scratch" in f for f in failures), failures)

    def test_statefulset_pvc_data_mount_must_belong_to_primary_container(self):
        # Moving the 'data' volumeMount from witness-service to a sidecar container must fail.
        for sidecar_first in (False, True):
            with self.subTest(sidecar_first=sidecar_first):
                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    volume_mounts=[{"name": "tmp", "mountPath": "/tmp"}],
                )
                sidecar = {
                    "name": "sidecar",
                    "volumeMounts": [{"name": "data", "mountPath": "/var/lib/bgow/witness-service"}],
                }
                containers = docs[2]["spec"]["template"]["spec"]["containers"]
                if sidecar_first:
                    containers.insert(0, sidecar)
                else:
                    containers.append(sidecar)
                failures = rendered_deployment_failures(docs, self._witness_values())
                self.assertTrue(
                    any("primary container 'witness-service'" in f and "data" in f for f in failures),
                    failures,
                )

        # Mounting 'data' at an unexpected path on the primary container also fails.
        wrong_path_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            volume_mounts=[
                {"name": "tmp", "mountPath": "/tmp"},
                {"name": "data", "mountPath": "/mnt/wrong"},
            ],
        )
        failures = rendered_deployment_failures(wrong_path_docs, self._witness_values())
        self.assertTrue(any("PVC mount 'data' must mount at" in f for f in failures), failures)

    def test_platform_policy_checks_merged_production_fixture_metrics_ports(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        base = load_yaml(VALUES)
        prod_only = load_yaml(PRODUCTION_VALUES)
        fixture_with_9192 = deep_merge(load_yaml(CI_FIXTURE), {
            "global": {"networkPolicy": {"metricsAllowedPorts": [9090, 9192]}},
            "services": {"witness-service": {"metricsPort": 9192}},
        })
        production_fixture = deep_merge(deep_merge(base, prod_only), fixture_with_9192)
        # Render guards accept 9192 because metricsAllowedPorts includes it.
        self.assertEqual(render_guard_failures(production_fixture), [])
        # Platform policy verification against TCP 9090 must reject the merged production fixture.
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        failures = platform_policy_failures(documents, production_fixture, subnets, control_plane, resolver)
        self.assertTrue(any("metricsAllowedPorts" in f for f in failures), failures)

        findings = Findings()
        check_platform_policies(findings, production_fixture, base_values=base, production_values=deep_merge(base, prod_only))
        self.assertTrue(any("metricsAllowedPorts" in f for f in findings.items), findings.items)

    def test_coredns_additive_rules_and_order_independent_policies(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        # (a) Split identical TCP/UDP 53 egress rules (one rule per resolver IP) passes.
        split_docs = copy.deepcopy(documents)
        for doc in split_docs:
            if (doc.get("metadata") or {}).get("name") == "coredns":
                new_egress = []
                for rule in doc["spec"].get("egress", []):
                    cidrs = [p["ipBlock"]["cidr"] for p in rule.get("to", []) if "ipBlock" in p]
                    if set(cidrs) == resolver:
                        for target in sorted(resolver):
                            new_egress.append({
                                "to": [{"ipBlock": {"cidr": target}}],
                                "ports": copy.deepcopy(rule["ports"]),
                            })
                    else:
                        new_egress.append(rule)
                doc["spec"]["egress"] = new_egress
        self.assertEqual(platform_policy_failures(split_docs, values, subnets, control_plane, resolver), [])

        # (b) Adding TCP 54 for one resolver IP only fails.
        one_resolver = sorted(resolver)[0]
        extra_port_docs = copy.deepcopy(split_docs)
        for doc in extra_port_docs:
            if (doc.get("metadata") or {}).get("name") == "coredns":
                doc["spec"]["egress"].append({
                    "to": [{"ipBlock": {"cidr": one_resolver}}],
                    "ports": [{"protocol": "TCP", "port": 54}],
                })
        failures = platform_policy_failures(extra_port_docs, values, subnets, control_plane, resolver)
        self.assertTrue(any("CoreDNS egress to VPC resolver" in f and one_resolver in f for f in failures), failures)

        # (c) Redundant CoreDNS policy at beginning vs end of document list is order-independent.
        benign_extra = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "coredns-redundant", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{"namespaceSelector": {}}],
                    "ports": [{"protocol": "UDP", "port": 53}],
                }],
                "egress": [{
                    "to": [{"ipBlock": {"cidr": one_resolver}}],
                    "ports": [{"protocol": "TCP", "port": 53}],
                }],
            },
        }
        self.assertEqual(platform_policy_failures([benign_extra] + documents, values, subnets, control_plane, resolver), [])
        self.assertEqual(platform_policy_failures(documents + [benign_extra], values, subnets, control_plane, resolver), [])

        widening_extra = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "coredns-extra-port", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{"namespaceSelector": {}}],
                    "ports": [{"protocol": "TCP", "port": 54}],
                }],
                "egress": [{
                    "to": [{"ipBlock": {"cidr": one_resolver}}],
                    "ports": [{"protocol": "TCP", "port": 54}],
                }],
            },
        }
        for position, variant in (("beginning", [widening_extra] + documents), ("end", documents + [widening_extra])):
            with self.subTest(position=position):
                failures = platform_policy_failures(variant, values, subnets, control_plane, resolver)
                self.assertTrue(any("CoreDNS ingress" in f for f in failures), failures)
                self.assertTrue(any("CoreDNS egress to VPC resolver" in f for f in failures), failures)

        # Extra policy widening workload egress to CoreDNS (TCP 54) is also caught.
        workload_dns_extra = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "alertmanager-dns-extra", "namespace": "monitoring"},
            "spec": {
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "alertmanager"}},
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }],
                    "ports": [{"protocol": "TCP", "port": 54}],
                }],
            },
        }
        failures = platform_policy_failures(documents + [workload_dns_extra], values, subnets, control_plane, resolver)
        self.assertTrue(any("alertmanager" in f and "CoreDNS egress" in f for f in failures), failures)

    def test_legitimate_9191_metrics_allowlist_and_prometheus_policy_passes(self):
        self.assertEqual(pick_unlisted_port([9090]), 9191)
        self.assertEqual(pick_unlisted_port([9090, 9191]), 9192)
        base = load_yaml(VALUES)
        prod_only = deep_merge(load_yaml(PRODUCTION_VALUES), {
            "global": {"networkPolicy": {"metricsAllowedPorts": [9090, 9191]}},
        })
        overrides = deep_merge(load_yaml(CI_FIXTURE), {
            "services": {"witness-service": {"metricsPort": 9191}},
        })
        documents = copy.deepcopy(load_yaml_documents(PLATFORM_POLICIES))
        for doc in documents:
            if (doc.get("metadata") or {}).get("name") == "prometheus":
                for rule in doc["spec"].get("egress", []):
                    if any(
                        peer == {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}
                        for peer in rule.get("to", [])
                    ):
                        rule["ports"].append({"protocol": "TCP", "port": 9191})
        production_fixture = deep_merge(deep_merge(base, prod_only), overrides)
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        self.assertEqual(platform_policy_failures(documents, production_fixture, subnets, control_plane, resolver), [])

        findings = Findings()
        check_render_guards(findings, base, prod_only, overrides, helm=None)
        self.assertEqual(findings.items, [])

    def test_non_string_name_override_returns_diagnostic_without_type_error(self):
        base = load_yaml(VALUES)
        for field, value in (("nameOverride", True), ("nameOverride", False), ("fullnameOverride", True)):
            with self.subTest(field=field, value=value):
                variant = copy.deepcopy(base)
                variant.pop("fullnameOverride", None)
                variant[field] = value
                failures = render_guard_failures(variant)
                self.assertTrue(any(field in f and "RFC 1035 DNS label" in f for f in failures), failures)

    def test_production_persistent_paths_must_stay_inside_pvc_mount(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # Changing persistence.mountPath to /archive-disk without updating env paths fails pre-render for all 3 persistent services.
        for svc in ("witness-service", "transparency-service", "rp-registry"):
            with self.subTest(mount_drift=svc):
                variant = deep_merge(production, {"services": {svc: {"persistence": {"mountPath": "/archive-disk"}}}})
                failures = render_guard_failures(variant)
                self.assertTrue(any("must be contained within persistence.mountPath" in f for f in failures), failures)

        # Setting archive/registry env to /tmp/archive or escaping via .. fails pre-render.
        for svc, env_name, bad_path, expected in (
            ("witness-service", "BGOW_WITNESS_ARCHIVE_ROOT", "/tmp/archive", "must not point to /tmp"),
            ("witness-service", "BGOW_WITNESS_ARCHIVE_ROOT", "/var/lib/bgow/witness-service/../tmp/archive", "must be contained within persistence.mountPath"),
            ("transparency-service", "BGOW_TRANSPARENCY_ROOT", "/tmp/archive", "must not point to /tmp"),
            ("rp-registry", "BGOW_RPREG_REGISTRY_STATE_PATH", "/tmp/registry-state.json", "must not point to /tmp"),
            ("rp-registry", "BGOW_RPREG_AUDIT_STATE_PATH", "/var/lib/other/audit-state.json", "must be contained within persistence.mountPath"),
        ):
            with self.subTest(svc=svc, env_name=env_name, bad_path=bad_path):
                variant = deep_merge(production, {"services": {svc: {"env": {env_name: bad_path}}}})
                failures = render_guard_failures(variant)
                self.assertTrue(any(expected in f for f in failures), failures)

        # Consistently moving BOTH persistence.mountPath and env paths to /archive-disk passes pre-render.
        consistent = deep_merge(production, {
            "services": {
                "witness-service": {
                    "persistence": {"mountPath": "/archive-disk"},
                    "env": {"BGOW_WITNESS_ARCHIVE_ROOT": "/archive-disk/archive"},
                },
            },
        })
        self.assertEqual(render_guard_failures(consistent), [])

        # Rendered deployment checks catch persistence.mountPath=/archive-disk mismatch and /tmp/archive env.
        drift_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            volume_mounts=[{"name": "tmp", "mountPath": "/tmp"}, {"name": "data", "mountPath": "/archive-disk"}],
            archive_root="/var/lib/bgow/witness-service/archive",
        )
        drift_values = self._witness_values(environment="production", mount_path="/archive-disk")
        failures = rendered_deployment_failures(drift_docs, drift_values)
        self.assertTrue(any("must be contained within persistence.mountPath" in f for f in failures), failures)

        tmp_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            archive_root="/tmp/archive",
        )
        tmp_values = self._witness_values(environment="production")
        failures = rendered_deployment_failures(tmp_docs, tmp_values)
        self.assertTrue(any("must not point to /tmp" in f for f in failures), failures)

        # Rendered rp-registry Deployment (statefulSet=False) fails production checks.
        rp_values = {
            "fullnameOverride": "bgow",
            "global": {"environment": "production", "networkPolicy": {"enabled": True, "externalHttpsCidrs": [], "metricsAllowedPorts": [9090]}},
            "services": {
                "rp-registry": {
                    "enabled": True, "statefulSet": False, "port": 8080, "metricsPort": None,
                    "persistence": {"mountPath": "/var/lib/bgow/rp-registry", "size": "50Gi"},
                },
            },
        }
        rp_docs = [
            {
                "kind": "Service",
                "metadata": {"name": "bgow-rp-registry", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                "spec": {"ports": [{"name": "http", "port": 8080, "targetPort": "http"}]},
            },
            {
                "kind": "Deployment",
                "metadata": {"name": "bgow-rp-registry", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                "spec": {
                    "template": {
                        "metadata": {"annotations": {"prometheus.io/scrape": "false"}},
                        "spec": {
                            "containers": [{
                                "name": "rp-registry",
                                "ports": [{"name": "http", "containerPort": 8080}],
                                "env": [
                                    {"name": "SERVER_PORT", "value": "8080"},
                                    {"name": "BGOW_RPREG_ACCESS_ARTIFACTS_PATH", "value": "/var/lib/bgow/rp-registry/access-artifacts.json"},
                                    {"name": "BGOW_RPREG_REGISTRY_STATE_PATH", "value": "/var/lib/bgow/rp-registry/registry-state.json"},
                                    {"name": "BGOW_RPREG_AUDIT_STATE_PATH", "value": "/var/lib/bgow/rp-registry/audit-state.json"},
                                ],
                                "volumeMounts": [
                                    {"name": "tmp", "mountPath": "/tmp"},
                                    {"name": "work", "mountPath": "/var/lib/bgow/rp-registry"},
                                ],
                                "startupProbe": {"httpGet": {"port": "http"}},
                                "readinessProbe": {"httpGet": {"port": "http"}},
                                "livenessProbe": {"httpGet": {"port": "http"}},
                            }],
                            "volumes": [
                                {"name": "tmp", "emptyDir": {"medium": "Memory"}},
                                {"name": "work", "emptyDir": {"sizeLimit": "1Gi"}},
                            ],
                        },
                    },
                },
            },
        ]
        rp_failures = rendered_deployment_failures(rp_docs, rp_values)
        self.assertTrue(any("statefulSet=true" in f for f in rp_failures), rp_failures)
        self.assertTrue(any("Deployment" in f and "StatefulSet" in f for f in rp_failures), rp_failures)
        self.assertTrue(any("emptyDir" in f for f in rp_failures), rp_failures)

    def test_statefulset_must_be_strict_boolean(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        for bad_val in ("false", "true", 1):
            with self.subTest(bad_val=bad_val):
                variant = deep_merge(production, {"services": {"witness-service": {"statefulSet": bad_val}}})
                failures = render_guard_failures(variant)
                self.assertTrue(any("statefulSet must be a boolean" in f for f in failures), failures)

        docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
        )
        bad_rendered_values = self._witness_values(environment="production", stateful_set="false")
        failures = rendered_deployment_failures(docs, bad_rendered_values)
        self.assertTrue(any("statefulSet must be a boolean" in f for f in failures), failures)

    def test_sidecar_emptydir_mount_does_not_fail_primary_pvc_archive(self):
        docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
        )
        docs[2]["spec"]["template"]["spec"]["volumes"] = [
            {"name": "tmp", "emptyDir": {"medium": "Memory"}},
            {"name": "sidecar-scratch", "emptyDir": {}},
        ]
        docs[2]["spec"]["template"]["spec"]["containers"].append({
            "name": "metrics-sidecar",
            "volumeMounts": [{"name": "sidecar-scratch", "mountPath": "/var/lib/bgow/witness-service"}],
        })
        prod_values = self._witness_values(environment="production")
        self.assertEqual(rendered_deployment_failures(docs, prod_values), [])

    def test_coredns_canary_policy_cannot_satisfy_required_rules_and_extra_ports_still_caught(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        # Moving TCP 53 ingress to a rollout=canary policy leaves ordinary CoreDNS pods without TCP 53 -> must fail.
        canary_in = copy.deepcopy(documents)
        for doc in canary_in:
            if (doc.get("metadata") or {}).get("name") == "coredns":
                for rule in doc["spec"].get("ingress", []):
                    if {"namespaceSelector": {}} in (rule.get("from") or []):
                        rule["ports"] = [p for p in rule["ports"] if p.get("protocol") != "TCP"]
        canary_in.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "coredns-canary-in", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns", "rollout": "canary"}},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{"namespaceSelector": {}}],
                    "ports": [{"protocol": "TCP", "port": 53}],
                }],
            },
        })
        failures = platform_policy_failures(canary_in, values, subnets, control_plane, resolver)
        self.assertTrue(any("CoreDNS ingress" in f for f in failures), failures)

        # Moving TCP 53 resolver egress to a rollout=canary policy leaves ordinary CoreDNS pods without TCP 53 -> must fail.
        canary_out = copy.deepcopy(documents)
        for doc in canary_out:
            if (doc.get("metadata") or {}).get("name") == "coredns":
                for rule in doc["spec"].get("egress", []):
                    if any("ipBlock" in p and p["ipBlock"]["cidr"] in resolver for p in (rule.get("to") or [])):
                        rule["ports"] = [p for p in rule["ports"] if p.get("protocol") != "TCP"]
        canary_out.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "coredns-canary-out", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns", "rollout": "canary"}},
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{"ipBlock": {"cidr": cidr}} for cidr in sorted(resolver)],
                    "ports": [{"protocol": "TCP", "port": 53}],
                }],
            },
        })
        failures = platform_policy_failures(canary_out, values, subnets, control_plane, resolver)
        self.assertTrue(any("CoreDNS egress to VPC resolver" in f for f in failures), failures)

        # Prohibited extra port TCP 54 granted only on a rollout=canary policy is still caught.
        canary_extra = copy.deepcopy(documents) + [{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "coredns-canary-extra-port", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns", "rollout": "canary"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{"namespaceSelector": {}}],
                    "ports": [{"protocol": "TCP", "port": 54}],
                }],
                "egress": [{
                    "to": [{"ipBlock": {"cidr": sorted(resolver)[0]}}],
                    "ports": [{"protocol": "TCP", "port": 54}],
                }],
            },
        }]
        failures = platform_policy_failures(canary_extra, values, subnets, control_plane, resolver)
        self.assertTrue(any("CoreDNS ingress" in f for f in failures), failures)
        self.assertTrue(any("CoreDNS egress to VPC resolver" in f for f in failures), failures)

    def test_coredns_all_namespaces_peer_accepts_empty_pod_selector(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        for equiv_peer in (
            {"namespaceSelector": {}, "podSelector": {}},
            {"namespaceSelector": {"matchLabels": {}, "matchExpressions": []}, "podSelector": {"matchLabels": {}, "matchExpressions": []}},
        ):
            with self.subTest(equiv_peer=equiv_peer):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == "coredns":
                        for rule in doc["spec"].get("ingress", []):
                            if {"namespaceSelector": {}} in (rule.get("from") or []):
                                rule["from"] = [
                                    equiv_peer if p == {"namespaceSelector": {}} else p
                                    for p in rule["from"]
                                ]
                self.assertEqual(platform_policy_failures(mutated, values, subnets, control_plane, resolver), [])

        # Narrowed peers must still fail.
        for narrow_peer in (
            {"podSelector": {}},
            {"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "only-one"}}},
        ):
            with self.subTest(narrow_peer=narrow_peer):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == "coredns":
                        for rule in doc["spec"].get("ingress", []):
                            if {"namespaceSelector": {}} in (rule.get("from") or []):
                                rule["from"] = [
                                    narrow_peer if p == {"namespaceSelector": {}} else p
                                    for p in rule["from"]
                                ]
                failures = platform_policy_failures(mutated, values, subnets, control_plane, resolver)
                self.assertTrue(any("CoreDNS ingress" in f for f in failures), failures)

    def test_ebs_csi_dns_egress_must_target_coredns(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        for app in ("ebs-csi-controller", "ebs-csi-node"):
            with self.subTest(wrong_target=app):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == app:
                        for rule in doc["spec"].get("egress", []):
                            if any((p.get("podSelector") or {}).get("matchLabels") == {"k8s-app": "kube-dns"} for p in (rule.get("to") or [])):
                                rule["to"] = [{
                                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                    "podSelector": {"matchLabels": {"app": "ebs-csi-node"}},
                                }]
                failures = platform_policy_failures(mutated, values, subnets, control_plane, resolver)
                self.assertTrue(any(f"EBS CSI {app}" in f and "CoreDNS DNS egress" in f for f in failures), failures)

        # Extra port TCP 54 to CoreDNS on EBS CSI controller is also rejected.
        extra_port = copy.deepcopy(documents)
        for doc in extra_port:
            if (doc.get("metadata") or {}).get("name") == "ebs-csi-controller":
                for rule in doc["spec"].get("egress", []):
                    if any((p.get("podSelector") or {}).get("matchLabels") == {"k8s-app": "kube-dns"} for p in (rule.get("to") or [])):
                        rule["ports"].append({"protocol": "TCP", "port": 54})
        failures = platform_policy_failures(extra_port, values, subnets, control_plane, resolver)
        self.assertTrue(any("EBS CSI ebs-csi-controller" in f and "CoreDNS DNS egress" in f for f in failures), failures)

    def test_check_platform_policies_accepts_9090_9091_metrics_allowlist(self):
        base = deep_merge(load_yaml(VALUES), {"global": {"networkPolicy": {"metricsAllowedPorts": [9090, 9091]}}})
        prod_only = deep_merge(load_yaml(PRODUCTION_VALUES), {"global": {"networkPolicy": {"metricsAllowedPorts": [9090, 9091]}}})
        production = deep_merge(base, prod_only)
        production_fixture = deep_merge(production, load_yaml(CI_FIXTURE))
        documents = copy.deepcopy(load_yaml_documents(PLATFORM_POLICIES))
        for doc in documents:
            if (doc.get("metadata") or {}).get("name") == "prometheus":
                for rule in doc["spec"].get("egress", []):
                    if any(
                        peer == {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}
                        for peer in rule.get("to", [])
                    ):
                        rule["ports"].append({"protocol": "TCP", "port": 9091})
        findings = Findings()
        check_platform_policies(
            findings,
            production_fixture,
            base_values=base,
            production_values=production,
            documents=documents,
        )
        self.assertEqual(findings.items, [])

    def test_pick_unlisted_port_wraps_to_low_ports(self):
        self.assertEqual(pick_unlisted_port(list(range(9191, 65536))), 1)
        self.assertEqual(pick_unlisted_port(list(range(9191, 65536)) + [1, 2]), 3)

    def test_production_requires_network_policy_enabled_and_default_deny(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        self.assertEqual(render_guard_failures(production), [])

        # Setting global.networkPolicy.enabled=False fails pre-render and rendered production validation.
        disabled_np = deep_merge(production, {"global": {"networkPolicy": {"enabled": False}}})
        guard_failures = render_guard_failures(disabled_np)
        self.assertTrue(any("global.networkPolicy.enabled must be true in production" in f for f in guard_failures), guard_failures)

        no_np_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            include_default_deny=False, include_workload_netpol=False,
        )
        no_np_vals = self._witness_values(environment="production", network_policy_enabled=False)
        rendered_failures = rendered_deployment_failures(no_np_docs, no_np_vals)
        self.assertTrue(any("global.networkPolicy.enabled must be true in production" in f for f in rendered_failures), rendered_failures)
        self.assertTrue(any("default-deny NetworkPolicy" in f for f in rendered_failures), rendered_failures)
        self.assertTrue(any("workload NetworkPolicy" in f for f in rendered_failures), rendered_failures)

        # Setting defaultDenyAll=False or omitting default-deny-all policy fails production validation.
        no_deny = deep_merge(production, {"global": {"networkPolicy": {"defaultDenyAll": False}}})
        deny_guard_failures = render_guard_failures(no_deny)
        self.assertTrue(any("global.networkPolicy.defaultDenyAll must be true in production" in f for f in deny_guard_failures), deny_guard_failures)

        missing_deny_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            include_default_deny=False,
        )
        missing_deny_failures = rendered_deployment_failures(missing_deny_docs, self._witness_values(environment="production"))
        self.assertTrue(any("default-deny NetworkPolicy" in f for f in missing_deny_failures), missing_deny_failures)

    def test_persistent_paths_reject_k8s_env_expansion(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        for bad_path in (
            "/var/lib/bgow/witness-service/$(ARCHIVE_SUBDIR)",
            "/var/lib/bgow/witness-service/$$(ARCHIVE_SUBDIR)",
        ):
            with self.subTest(bad_path=bad_path):
                variant = deep_merge(production, {"services": {"witness-service": {"env": {"BGOW_WITNESS_ARCHIVE_ROOT": bad_path}}}})
                guard_failures = render_guard_failures(variant)
                self.assertTrue(any("without Kubernetes variable expansion syntax" in f for f in guard_failures), guard_failures)

                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    archive_root=bad_path,
                )
                rendered_failures = rendered_deployment_failures(docs, self._witness_values(environment="production"))
                self.assertTrue(any("without Kubernetes variable expansion syntax" in f for f in rendered_failures), rendered_failures)

    def test_non_pvc_volume_mounts_cannot_shadow_persistent_paths(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # Pre-render rejects a Secret mounted at the witness archive path.
        secret_shadow = deep_merge(production, {
            "services": {
                "witness-service": {
                    "secretMounts": [{
                        "name": "shadow",
                        "secretName": "bgow-shadow",
                        "mountPath": "/var/lib/bgow/witness-service/archive",
                    }],
                },
            },
        })
        guard_failures = render_guard_failures(secret_shadow)
        self.assertTrue(any("shadows persistent path" in f for f in guard_failures), guard_failures)

        # Rendered validator rejects Secret, ConfigMap, and hostPath mounts shadowing the archive path.
        for vol_kind, vol_spec in (
            ("secret", {"name": "shadow", "secret": {"secretName": "bgow-shadow"}}),
            ("configMap", {"name": "shadow", "configMap": {"name": "bgow-shadow"}}),
            ("hostPath", {"name": "shadow", "hostPath": {"path": "/tmp/shadow"}}),
        ):
            with self.subTest(vol_kind=vol_kind):
                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    volume_mounts=[
                        {"name": "tmp", "mountPath": "/tmp"},
                        {"name": "data", "mountPath": "/var/lib/bgow/witness-service"},
                        {"name": "shadow", "mountPath": "/var/lib/bgow/witness-service/archive"},
                    ],
                )
                docs[2]["spec"]["template"]["spec"]["volumes"] = [
                    {"name": "tmp", "emptyDir": {"medium": "Memory"}},
                    vol_spec,
                ]
                rendered_failures = rendered_deployment_failures(docs, self._witness_values(environment="production"))
                self.assertTrue(
                    any(vol_kind in f and "shadow" in f and "shadowing persistent path" in f for f in rendered_failures),
                    rendered_failures,
                )

        # Legitimate Secret mount outside persistent paths passes cleanly.
        legit_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            volume_mounts=[
                {"name": "tmp", "mountPath": "/tmp"},
                {"name": "data", "mountPath": "/var/lib/bgow/witness-service"},
                {"name": "secret-tls", "mountPath": "/etc/bgow/tls"},
            ],
        )
        legit_docs[2]["spec"]["template"]["spec"]["volumes"] = [
            {"name": "tmp", "emptyDir": {"medium": "Memory"}},
            {"name": "secret-tls", "secret": {"secretName": "bgow-witness-tls"}},
        ]
        self.assertEqual(rendered_deployment_failures(legit_docs, self._witness_values(environment="production")), [])

    def test_rp_registry_persistent_paths_require_strict_descendant_and_distinctness(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))

        def rp_rendered(access_path, registry_path, audit_path):
            rp_values = {
                "fullnameOverride": "bgow",
                "global": {
                    "environment": "production",
                    "networkPolicy": {"enabled": True, "defaultDenyAll": True, "externalHttpsCidrs": [], "metricsAllowedPorts": [9090]},
                },
                "services": {
                    "rp-registry": {
                        "enabled": True, "statefulSet": True, "port": 8080, "metricsPort": None,
                        "persistence": {"mountPath": "/var/lib/bgow/rp-registry", "size": "50Gi"},
                    },
                },
            }
            rp_docs = [
                {
                    "kind": "Service",
                    "metadata": {"name": "bgow-rp-registry", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                    "spec": {"ports": [{"name": "http", "port": 8080, "targetPort": "http"}]},
                },
                {
                    "kind": "Service",
                    "metadata": {"name": "bgow-rp-registry-headless", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                    "spec": {"clusterIP": "None", "ports": [{"name": "http", "port": 8080, "targetPort": "http"}]},
                },
                {
                    "kind": "StatefulSet",
                    "metadata": {"name": "bgow-rp-registry", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                    "spec": {
                        "serviceName": "bgow-rp-registry-headless",
                        "volumeClaimTemplates": [{"metadata": {"name": "data"}}],
                        "template": {
                            "metadata": {
                                "annotations": {"prometheus.io/scrape": "false"},
                                "labels": {"app.kubernetes.io/component": "rp-registry"},
                            },
                            "spec": {
                                "containers": [{
                                    "name": "rp-registry",
                                    "ports": [{"name": "http", "containerPort": 8080}],
                                    "env": [
                                        {"name": "SERVER_PORT", "value": "8080"},
                                        {"name": "BGOW_RPREG_ACCESS_ARTIFACTS_PATH", "value": access_path},
                                        {"name": "BGOW_RPREG_REGISTRY_STATE_PATH", "value": registry_path},
                                        {"name": "BGOW_RPREG_AUDIT_STATE_PATH", "value": audit_path},
                                    ],
                                    "volumeMounts": [
                                        {"name": "tmp", "mountPath": "/tmp"},
                                        {"name": "data", "mountPath": "/var/lib/bgow/rp-registry"},
                                    ],
                                    "startupProbe": {"httpGet": {"port": "http"}},
                                    "readinessProbe": {"httpGet": {"port": "http"}},
                                    "livenessProbe": {"httpGet": {"port": "http"}},
                                }],
                                "volumes": [{"name": "tmp", "emptyDir": {"medium": "Memory"}}],
                            },
                        },
                    },
                },
                {
                    "kind": "NetworkPolicy",
                    "metadata": {"name": "bgow-default-deny-all"},
                    "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
                },
                {
                    "kind": "NetworkPolicy",
                    "metadata": {"name": "bgow-rp-registry-netpol", "labels": {"app.kubernetes.io/component": "rp-registry"}},
                    "spec": {"podSelector": {"matchLabels": {"app.kubernetes.io/component": "rp-registry"}}, "policyTypes": ["Ingress", "Egress"]},
                },
            ]
            return rendered_deployment_failures(rp_docs, rp_values)

        # Baseline distinct strict descendants pass.
        self.assertEqual(
            rp_rendered(
                "/var/lib/bgow/rp-registry/access-artifacts.json",
                "/var/lib/bgow/rp-registry/registry-state.json",
                "/var/lib/bgow/rp-registry/audit-state.json",
            ),
            [],
        )

        # Setting any RP file path equal to persistence.mountPath fails both guards.
        for env_name in ("BGOW_RPREG_ACCESS_ARTIFACTS_PATH", "BGOW_RPREG_REGISTRY_STATE_PATH", "BGOW_RPREG_AUDIT_STATE_PATH"):
            with self.subTest(equal_root=env_name):
                variant = deep_merge(production, {"services": {"rp-registry": {"env": {env_name: "/var/lib/bgow/rp-registry"}}}})
                guard_failures = render_guard_failures(variant)
                self.assertTrue(any("strictly inside, not equal to mount root" in f for f in guard_failures), guard_failures)

        rendered_equal = rp_rendered(
            "/var/lib/bgow/rp-registry/access-artifacts.json",
            "/var/lib/bgow/rp-registry",
            "/var/lib/bgow/rp-registry/audit-state.json",
        )
        self.assertTrue(any("strictly inside, not equal to mount root" in f for f in rendered_equal), rendered_equal)

        # Duplicate normalized paths fail both guards.
        dup_variant = deep_merge(production, {
            "services": {
                "rp-registry": {
                    "env": {"BGOW_RPREG_AUDIT_STATE_PATH": "/var/lib/bgow/rp-registry/./registry-state.json"},
                },
            },
        })
        dup_guard_failures = render_guard_failures(dup_variant)
        self.assertTrue(any("must be distinct" in f for f in dup_guard_failures), dup_guard_failures)

        dup_rendered = rp_rendered(
            "/var/lib/bgow/rp-registry/access-artifacts.json",
            "/var/lib/bgow/rp-registry/registry-state.json",
            "/var/lib/bgow/rp-registry/./registry-state.json",
        )
        self.assertTrue(any("must be distinct" in f for f in dup_rendered), dup_rendered)

        mount = "/var/lib/bgow/rp-registry"
        registry = f"{mount}/registry-state.json"
        for access in (f"{registry}/access.json", f"{mount}/nested/../registry-state.json/access.json"):
            with self.subTest(nested_access=access):
                variant = deep_merge(production, {"services": {"rp-registry": {"env": {
                    "BGOW_RPREG_ACCESS_ARTIFACTS_PATH": access,
                }}}})
                for failures in (render_guard_failures(variant), rp_rendered(access, registry, f"{mount}/audit.json")):
                    self.assertTrue(any("persistent path" in f and "overlaps" in f for f in failures), failures)
        for access, audit in (
            (f"{mount}/access.json", f"{registry}.commit-intent"),
            (f"{registry}.lock", f"{mount}/audit.json"),
            (f"{registry}.lock/access.json", f"{mount}/audit.json"),
            (f"{mount}/.registry-state.json.staging", f"{mount}/audit.json"),
            (f"{registry}.commit-intent.lock", f"{mount}/audit.json"),
            (f"{mount}/.registry-state.json.commit-intent.staging", f"{mount}/audit.json"),
            (f"{mount}/audit.json.lock", f"{mount}/audit.json"),
            (f"{mount}/.audit.json.staging", f"{mount}/audit.json"),
        ):
            with self.subTest(access=access, audit=audit):
                variant = deep_merge(production, {"services": {"rp-registry": {"env": {
                    "BGOW_RPREG_ACCESS_ARTIFACTS_PATH": access,
                    "BGOW_RPREG_REGISTRY_STATE_PATH": registry,
                    "BGOW_RPREG_AUDIT_STATE_PATH": audit,
                }}}})
                for failures in (render_guard_failures(variant), rp_rendered(access, registry, audit)):
                    self.assertTrue(any("companion path" in f and "collides" in f for f in failures), failures)

    def test_production_network_policies_must_select_pods_in_the_workload_namespace(self):
        docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
        values = self._witness_values(environment="production")
        self.assertEqual(rendered_deployment_failures(docs, values), [])
        for name, changes, expected in (
            ("bgow-default-deny-all", {"namespace": "staging"}, "default-deny NetworkPolicy"),
            ("bgow-witness-service-netpol", {"namespace": "staging"}, "workload NetworkPolicy"),
            ("bgow-witness-service-netpol", {"stage": "canary"}, "workload NetworkPolicy"),
        ):
            with self.subTest(name=name, changes=changes):
                variant = copy.deepcopy(docs)
                policy = next(doc for doc in variant if doc["metadata"]["name"] == name)
                if "namespace" in changes:
                    policy["metadata"].update(changes)
                else:
                    policy["spec"]["podSelector"]["matchLabels"].update(changes)
                failures = rendered_deployment_failures(variant, values)
                self.assertTrue(any(expected in failure for failure in failures), failures)

    def test_production_workload_policy_needs_component_and_cannot_select_another_workload(self):
        docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
        values = self._witness_values(environment="production")
        witness = next(doc for doc in docs if doc["kind"] == "StatefulSet")
        policy = next(doc for doc in docs if doc["metadata"]["name"] == "bgow-witness-service-netpol")
        labels = witness["spec"]["template"]["metadata"]["labels"]
        labels["app.kubernetes.io/name"] = "bg-open-wallet"
        labels["app.kubernetes.io/instance"] = "bgow"
        selector = policy["spec"]["podSelector"]["matchLabels"]
        selector["app.kubernetes.io/instance"] = "bgow"
        other_labels = {**labels, "app.kubernetes.io/component": "other-service"}
        docs.append({
            "kind": "Deployment",
            "metadata": {"name": "bgow-other-service", "labels": {"app.kubernetes.io/component": "other-service"}},
            "spec": {"template": {"metadata": {"labels": other_labels}, "spec": {}}},
        })
        self.assertEqual(rendered_deployment_failures(docs, values), [])

        selector.pop("app.kubernetes.io/component")
        failures = rendered_deployment_failures(docs, values)
        self.assertTrue(any("selects only its workload by component" in f for f in failures), failures)

        selector["app.kubernetes.io/component"] = "witness-service"
        other_labels["app.kubernetes.io/component"] = "witness-service"
        failures = rendered_deployment_failures(docs, values)
        self.assertTrue(any("selects only its workload by component" in f for f in failures), failures)

    def test_unlabelled_rendered_allow_policy_must_select_exactly_one_enabled_workload(self):
        docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
        values = self._witness_values(environment="production")
        values["services"]["witness-service"]["allowedIngressServices"] = ["witness-service"]
        witness = next(doc for doc in docs if doc["kind"] == "StatefulSet")
        labels = witness["spec"]["template"]["metadata"]["labels"]
        labels["app.kubernetes.io/name"] = "bg-open-wallet"
        labels["app.kubernetes.io/instance"] = "bgow"
        docs.append({
            "kind": "Deployment",
            "metadata": {"name": "bgow-other-service", "labels": {"app.kubernetes.io/component": "other-service"}},
            "spec": {"template": {"metadata": {"labels": {**labels, "app.kubernetes.io/component": "other-service"}}, "spec": {}}},
        })
        extra_allow = {
            "kind": "NetworkPolicy", "metadata": {"name": "extra-allow"},
            "spec": {
                "podSelector": {"matchLabels": {"app.kubernetes.io/component": "witness-service"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {"matchLabels": dict(labels)}}],
                             "ports": [{"port": 8080}]}],
            },
        }
        self.assertEqual(rendered_deployment_failures([*docs, extra_allow], values), [])
        for selector in ({"app.kubernetes.io/instance": "bgow"}, {"app.kubernetes.io/component": "other-service"},
                         {"app.kubernetes.io/component": "absent"}):
            with self.subTest(selector=selector):
                extra_allow["spec"]["podSelector"]["matchLabels"] = selector
                failures = rendered_deployment_failures([*docs, extra_allow], values)
                self.assertTrue(any("extra-allow: allow NetworkPolicy must select exactly one" in f for f in failures), failures)

    def test_unlabelled_rendered_allow_policy_in_unexpected_namespace(self):
        docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
        values = self._witness_values(environment="production")
        self.assertEqual(rendered_deployment_failures(docs, values), [])
        docs.append({
            "kind": "NetworkPolicy", "metadata": {"name": "extra-allow", "namespace": "monitoring"},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {}}], "ports": [{"port": 8080}]}],
            },
        })
        self.assertIn("extra-allow: NetworkPolicy in unexpected namespace 'monitoring'",
                      rendered_deployment_failures(docs, values))

    def test_witness_ingress_requires_an_explicit_source_on_every_rule(self):
        values = self._witness_values(environment="production")
        for fields in ({}, {"from": []}):
            with self.subTest(fields=fields):
                docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
                self.assertEqual(rendered_deployment_failures(docs, values), [])
                policy = next(doc for doc in docs if doc["metadata"]["name"] == "bgow-witness-service-netpol")
                policy["spec"].setdefault("ingress", []).append({**fields, "ports": [{"port": 8080}]})
                self.assertIn("bgow-witness-service-netpol: ingress rule has no explicit sources",
                              rendered_deployment_failures(docs, values))

    def test_empty_peer_fails_rendered_policy_and_extra_egress_on_allowed_port(self):
        docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
        values = self._witness_values(environment="production")
        policy = next(doc for doc in docs if doc["metadata"]["name"] == "bgow-witness-service-netpol")
        for direction, key in (("ingress", "from"), ("egress", "to")):
            with self.subTest(direction=direction):
                variant = copy.deepcopy(docs)
                target = next(doc for doc in variant if doc["metadata"]["name"] == policy["metadata"]["name"])
                target["spec"][direction] = [{key: [{}], "ports": [{"port": 8080}]}]
                failures = rendered_deployment_failures(variant, values)
                self.assertTrue(any(f"{direction} has invalid NetworkPolicy peer {{}}" in f for f in failures), failures)
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        invalid = deep_merge(production, {"services": {"trust-publication": {
            "extraEgress": [{"to": [{}], "ports": [{"port": 8080}]}],
        }}})
        self.assertTrue(any("extraEgress has invalid NetworkPolicy peer {}" in f for f in render_guard_failures(invalid)))

    def test_ipblock_cannot_be_combined_with_selectors_before_or_after_render(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        for selector in ("podSelector", "namespaceSelector"):
            with self.subTest(selector=selector):
                peer = {"ipBlock": {"cidr": "10.40.32.0/24"}, selector: {}}
                rule = {"to": [peer], "ports": [{"port": 8080}]}
                invalid = deep_merge(production, {"services": {"transparency-service": {"extraEgress": [rule]}}})
                self.assertTrue(any("transparency-service: extraEgress has invalid NetworkPolicy peer" in f
                                    for f in render_guard_failures(invalid)))

                docs = self._witness_docs("bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service")
                values = self._witness_values(environment="production")
                policy = next(doc for doc in docs if doc["metadata"]["name"] == "bgow-witness-service-netpol")
                for direction, field in (("ingress", "from"), ("egress", "to")):
                    policy["spec"].setdefault(direction, []).append({field: [peer], "ports": [{"port": 8080}]})
                failures = rendered_deployment_failures(docs, values)
                for direction in ("ingress", "egress"):
                    self.assertIn(f"bgow-witness-service-netpol: {direction} has invalid NetworkPolicy peer {peer!r}",
                                  failures)

    def test_statefulset_baseline_pvc_requires_full_writable_mount(self):
        for mutation in ({"readOnly": True}, {"subPath": "new-state"}, {"subPathExpr": "$(POD_NAME)"}):
            with self.subTest(mutation=mutation):
                docs = self._witness_docs(
                    "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
                    volume_mounts=[{"name": "data", "mountPath": "/var/lib/bgow/witness-service", **mutation}],
                )
                failures = rendered_deployment_failures(docs, self._witness_values(environment="production"))
                self.assertTrue(any("must be writable and use the full volume" in f for f in failures), failures)

    def test_helm_source_rejects_rebinding_dot_for_root_values(self):
        templates = {path.name: path.read_text(encoding="utf-8") for path in (CHART / "templates").iterdir()}
        self.assertEqual(helm_template_source_failures(templates), [])
        for template, original, replacement in (
            ("_helpers.tpl", "$.Values.global.hsm.client", ".Values.global.hsm.client"),
            ("_podtemplate.tpl", "{{- with $svc.extraEnv }}", "{{- with $svc.extraEnv }}{{ .Values.global.hsm }}"),
            ("networkpolicy.yaml", "$.Values.global.networkPolicy.dnsNamespace", ".Values.global.networkPolicy.dnsNamespace"),
        ):
            with self.subTest(template=template):
                variant = {**templates, template: templates[template].replace(original, replacement, 1)}
                self.assertNotEqual(variant, templates)
                failures = helm_template_source_failures(variant)
                self.assertTrue(any(f"{template} uses root .Values in a range/with body" in f for f in failures), failures)

    def test_production_cloudhsm_witness_requires_hsm_access_and_security_group_policy(self):
        production = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # Direct HSM access on witness-service (or rp-registry / transparency-service) is forbidden.
        for app_svc in ("witness-service", "transparency-service", "rp-registry"):
            with self.subTest(service=app_svc):
                direct_hsm = deep_merge(production, {"services": {app_svc: {"hsmAccess": True}}})
                guard_failures = render_guard_failures(direct_hsm)
                self.assertTrue(any("application workload and may not mount direct HSM" in f for f in guard_failures), guard_failures)

        # Rendered witness-service application pod must have no direct HSM mounts and must not be
        # selected by the CloudHSM witness SecurityGroupPolicies (which target the 3 witness brokers).
        clean_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            include_sgp=False,
            egress_rules=[
                {
                    "to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/component": wb}}}],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                }
                for wb in sorted(HSM_WITNESS_BROKER_SERVICES)
            ],
        )
        for wb in sorted(HSM_WITNESS_BROKER_SERVICES):
            clean_docs.append({
                "kind": "SecurityGroupPolicy",
                "metadata": {"name": f"bgow-{wb}"},
                "spec": {
                    "podSelector": {"matchLabels": {"app.kubernetes.io/component": wb}},
                    "securityGroups": {"groupIds": ["sg-0123456789abcdef0"]},
                },
            })
        valid_vals = self._witness_values(environment="production", hsm_provider="cloudhsm", hsm_access=False)
        self.assertEqual(rendered_deployment_failures(clean_docs, valid_vals), [])

        # Attaching the witness CloudHSM SecurityGroupPolicy to witness-service pods must be rejected.
        bad_sgp_docs = self._witness_docs(
            "bgow-witness-service", "bgow-witness-service-headless", "bgow-witness-service",
            include_sgp=True,
        )
        failures = rendered_deployment_failures(bad_sgp_docs, valid_vals)
        self.assertTrue(any("must target ops-keys-witness" in f for f in failures), failures)

        # Mounting an HSM volume/PIN onto witness-service must be rejected.
        hsm_pin_docs = copy.deepcopy(clean_docs)
        witness_pod = next(doc for doc in hsm_pin_docs if doc["kind"] == "StatefulSet")["spec"]["template"]["spec"]
        witness_pod["volumes"] = [{"name": "hsm-pin", "secret": {"secretName": "bgow-witness-hsm-pin"}}]
        failures = rendered_deployment_failures(hsm_pin_docs, valid_vals)
        self.assertTrue(any("must have no direct HSM" in f for f in failures), failures)

    def test_ebs_csi_dns_considers_driver_and_unmodeled_selectors(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        for labels in (
            {"app.kubernetes.io/name": "aws-ebs-csi-driver"},
            {"app.kubernetes.io/component": "csi-driver"},
            {"stage": "canary"},
        ):
            with self.subTest(labels=labels):
                policy = {
                    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                    "metadata": {"namespace": "kube-system", "name": "other-dns-egress"},
                    "spec": {
                        "podSelector": {"matchLabels": labels}, "policyTypes": ["Egress"],
                        "egress": [{
                            "to": [{"podSelector": {"matchLabels": {"app": "rogue-dns"}}}],
                            "ports": [{"protocol": "UDP", "port": 53}],
                        }],
                    },
                }
                failures = platform_policy_failures(documents + [policy], values, subnets, control_plane, resolver)
                self.assertTrue(any("EBS CSI ebs-csi-controller DNS port-53 egress permits non-CoreDNS" in f for f in failures), failures)

    def test_ebs_csi_dns_egress_rejects_broad_selectors_and_extra_port53_peers(self):
        documents = load_yaml_documents(PLATFORM_POLICIES)
        values = deep_merge(deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(net) for net in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)

        # (1) Broad k8s-app Exists selector in kube-system must be rejected.
        for app in ("ebs-csi-controller", "ebs-csi-node"):
            with self.subTest(broad_exists=app):
                mutated = copy.deepcopy(documents)
                for doc in mutated:
                    if (doc.get("metadata") or {}).get("name") == app:
                        for rule in doc["spec"].get("egress", []):
                            if any((p.get("podSelector") or {}).get("matchLabels") == {"k8s-app": "kube-dns"} for p in (rule.get("to") or [])):
                                rule["to"] = [{
                                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                    "podSelector": {
                                        "matchExpressions": [{"key": "k8s-app", "operator": "Exists"}],
                                    },
                                }]
                failures = platform_policy_failures(mutated, values, subnets, control_plane, resolver)
                self.assertTrue(any(f"EBS CSI {app}" in f for f in failures), failures)

        # (2) Canonical CoreDNS rule PLUS an extra port-53 egress rule to an unrelated pod (same policy OR additive policy) must be rejected.
        extra_same_policy = copy.deepcopy(documents)
        for doc in extra_same_policy:
            if (doc.get("metadata") or {}).get("name") == "ebs-csi-controller":
                doc["spec"]["egress"].append({
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"app": "unrelated-dns"}},
                    }],
                    "ports": [{"protocol": "UDP", "port": 53}],
                })
        failures = platform_policy_failures(extra_same_policy, values, subnets, control_plane, resolver)
        self.assertTrue(any("EBS CSI ebs-csi-controller" in f and "non-CoreDNS destination" in f for f in failures), failures)

        extra_additive_policy = copy.deepcopy(documents) + [{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "ebs-csi-extra-dns", "namespace": "kube-system"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "ebs-csi-node"}},
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"app": "unrelated-dns"}},
                    }],
                    "ports": [{"protocol": "TCP", "port": 53}],
                }],
            },
        }]
        failures = platform_policy_failures(extra_additive_policy, values, subnets, control_plane, resolver)
        self.assertTrue(any("EBS CSI ebs-csi-node" in f and "non-CoreDNS destination" in f for f in failures), failures)

    def test_check_platform_policies_accepts_8080_8081_ingress_allowlist(self):
        base = deep_merge(load_yaml(VALUES), {"global": {"networkPolicy": {"ingressAllowedPorts": [8080, 8081, 8443]}}})
        prod_only = deep_merge(load_yaml(PRODUCTION_VALUES), {"global": {"networkPolicy": {"ingressAllowedPorts": [8080, 8081, 8443]}}})
        production = deep_merge(base, prod_only)
        production_fixture = deep_merge(production, load_yaml(CI_FIXTURE))
        documents = copy.deepcopy(load_yaml_documents(PLATFORM_POLICIES))
        for doc in documents:
            if (doc.get("metadata") or {}).get("name") == "ingress-nginx-controller":
                for rule in doc["spec"].get("egress", []):
                    if any(
                        peer == {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}
                        for peer in rule.get("to", [])
                    ):
                        rule["ports"].append({"protocol": "TCP", "port": 8081})
        findings = Findings()
        check_platform_policies(
            findings,
            production_fixture,
            base_values=base,
            production_values=production,
            documents=documents,
        )
        self.assertEqual(findings.items, [])

    def test_platform_port_allowlists_include_combined_peers_and_overlapping_ipblocks(self):
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        for policy in ("ingress-nginx-controller", "prometheus"):
            for peer, port in (
                ({
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/component": "operator-portal"}},
                }, 9091),
                ({"ipBlock": {"cidr": str(subnets[0])}}, 9100),
                ({"ipBlock": {"cidr": "0.0.0.0/0", "except": [str(subnets[1]), str(subnets[2])]}}, 10250),
            ):
                with self.subTest(policy=policy, peer=peer):
                    documents = load_yaml_documents(PLATFORM_POLICIES)
                    target = next(doc for doc in documents if doc["metadata"]["name"] == policy)
                    target["spec"]["egress"].append({"to": [peer], "ports": [{"protocol": "TCP", "port": port}]})
                    failures = platform_policy_failures(documents, values, subnets, control_plane, resolver)
                    self.assertTrue(any(f"{policy} egress to bg-open-wallet" in f and str(port) in f for f in failures), failures)

        documents = load_yaml_documents(PLATFORM_POLICIES)
        prometheus = next(doc for doc in documents if doc["metadata"]["name"] == "prometheus")
        node_exporter_peer = {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "prometheus-node-exporter"}}}
        self.assertIn({"to": [node_exporter_peer], "ports": [{"protocol": "TCP", "port": 9100}]}, prometheus["spec"]["egress"])
        prometheus["spec"]["egress"].append({
            "to": [{"ipBlock": {"cidr": str(subnets[0]), "except": [str(net) for net in subnets[0].subnets()]}}],
            "ports": [{"port": 9100}],
        })
        self.assertEqual(platform_policy_failures(documents, values, subnets, control_plane, resolver), [])

    def test_platform_workload_port_allowlists_include_replica_subset_policies(self):
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        for policy, instance in (("ingress-nginx-controller", "ingress-nginx"), ("prometheus", "kube-prometheus-stack")):
            with self.subTest(policy=policy):
                docs = load_yaml_documents(PLATFORM_POLICIES)
                additive = copy.deepcopy(next(doc for doc in docs if doc["metadata"]["name"] == policy))
                additive["metadata"]["name"] = "replica-subset"
                additive["spec"]["policyTypes"] = ["Egress"]
                additive["spec"].pop("ingress", None)
                additive["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"] = instance
                additive["spec"]["egress"] = [{
                    "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}],
                    "ports": [{"port": 9091}],
                }]
                failures = platform_policy_failures([*docs, additive], values, subnets, control_plane, resolver)
                self.assertTrue(any(f"{policy} egress to bg-open-wallet" in f and "9091" in f for f in failures), failures)
                additive["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"] = "unrelated"
                self.assertEqual(platform_policy_failures([*docs, additive], values, subnets, control_plane, resolver), [])

    def test_platform_audits_admission_egress_when_chart_selector_includes_admission(self):
        values = load_yaml(VALUES)
        labels = values["global"]["networkPolicy"]["ingressControllerPodSelector"]
        self.assertEqual(labels, {"app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller"})
        docs = load_yaml_documents(PLATFORM_POLICIES)
        admission = next(doc for doc in docs if doc["metadata"]["name"] == "ingress-nginx-admission-jobs")
        additive = {
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "admission-egress-extra", "namespace": "ingress-nginx"},
            "spec": {
                "podSelector": admission["spec"]["podSelector"],
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}],
                    "ports": [{"port": 9091}],
                }],
            },
        }
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        self.assertEqual(platform_policy_failures([*docs, additive], values, subnets, control_plane, resolver), [])

        del labels["app.kubernetes.io/component"]
        failures = platform_policy_failures([*docs, additive], values, subnets, control_plane, resolver)
        self.assertTrue(any("egress to bg-open-wallet" in f and "9091" in f for f in failures), failures)

    def test_platform_node_exporter_tcp_9100_is_scoped_in_both_directions(self):
        values = load_yaml(VALUES)
        for mutation, expected in (
            ("missing ingress", "'prometheus-node-exporter') ingress TCP 9100 must use scoped peers"),
            ("wide egress", "'prometheus') egress TCP 9100 must use scoped peers"),
            ("wide additive ingress", "widens ('monitoring', 'prometheus-node-exporter') ingress TCP 9100"),
            ("wide additive egress", "widens ('monitoring', 'prometheus') egress TCP 9100"),
        ):
            with self.subTest(mutation=mutation):
                docs = load_yaml_documents(PLATFORM_POLICIES)
                if mutation == "missing ingress":
                    docs = [doc for doc in docs if doc["metadata"]["name"] != "prometheus-node-exporter"]
                else:
                    direction, field, name = ("ingress", "from", "prometheus-node-exporter") if mutation.endswith("ingress") else (
                        "egress", "to", "prometheus",
                    )
                    policy = next(doc for doc in docs if doc["metadata"]["name"] == name)
                    if "additive" in mutation:
                        docs.append({
                            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                            "metadata": {"name": "unscoped-scrape", "namespace": "monitoring"},
                            "spec": {"podSelector": {}, "policyTypes": [direction.capitalize()],
                                     direction: [{field: [{"podSelector": {}}], "ports": [{"port": 9100}]}]},
                        })
                    else:
                        rule = next(rule for rule in policy["spec"][direction] if permits_tcp_port(rule, 9100))
                        rule[field] = [{"podSelector": {}}]
                findings = Findings()
                check_platform_policies(findings, values, documents=docs)
                self.assertTrue(any(expected in finding for finding in findings.items), findings.items)

    def test_prometheus_operator_10250_scrape_requires_both_policy_directions(self):
        for workload, direction, peer_field in (("prometheus", "egress", "to"), ("prometheus-operator", "ingress", "from")):
            with self.subTest(workload=workload):
                docs = load_yaml_documents(PLATFORM_POLICIES)
                policy = next(doc["spec"] for doc in docs if doc["metadata"]["name"] == workload)
                policy[direction] = [rule for rule in policy[direction] if not (
                    permits_tcp_port(rule, 10250) and any("podSelector" in peer for peer in rule[peer_field])
                )]
                findings = Findings()
                check_platform_policies(findings, load_yaml(VALUES), documents=docs)
                self.assertTrue(any(f"'{workload}') {direction} TCP 10250 must use scoped peers" in item
                                    for item in findings.items), findings.items)

    def test_scalar_ports_produce_diagnostics_without_hiding_valid_entries(self):
        self.assertFalse(permits_tcp_port({"ports": [9100]}, 9100))
        self.assertFalse(permits_tcp_port({"ports": 9100}, 9100))
        self.assertFalse(permits_tcp_port({"ports": [9100, {"port": 10250}]}, 10250))
        self.assertFalse(permits_tcp_port({"ports": [{"protocol": "TCP", "port": "443"}]}, 443))
        self.assertFalse(permits_tcp_port({"ports": [{"protocol": "TCP", "port": "²"}]}, 2))
        self.assertFalse(permits_tcp_port({"ports": [{"protocol": "TCP", "port": True}]}, 1))
        self.assertTrue(permits_tcp_port({"ports": [{"protocol": "TCP", "port": 443}]}, 443))
        self.assertTrue(permits_tcp_port({"ports": [{"protocol": "TCP", "port": "https"}]}, 443, named_ports=frozenset({"https"})))
        docs = load_yaml_documents(PLATFORM_POLICIES)
        policy = next(doc["spec"] for doc in docs if doc["metadata"]["name"] == "prometheus")
        node_scrape = next(rule for rule in policy["egress"] if permits_tcp_port(rule, 9100))
        node_scrape["ports"] = [9100]
        api_access = next(rule for rule in policy["egress"] if permits_tcp_port(rule, 443))
        api_access["ports"].append(443)
        findings = Findings()
        check_platform_policies(findings, load_yaml(VALUES), documents=docs)
        self.assertTrue(any("malformed port entry 9100" in item and "malformed port entry 443" in item
                            and "use scoped peers" in item for item in findings.items), findings.items)

    def test_platform_missing_workload_egress_ports_returns_every_baseline_finding(self):
        values = load_yaml(VALUES)
        docs = load_yaml_documents(PLATFORM_POLICIES)
        controller = next(doc for doc in docs if doc["metadata"]["name"] == "ingress-nginx-controller")
        for rule in controller["spec"]["egress"]:
            if any(peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                   == "bg-open-wallet" for peer in rule["to"]):
                del rule["ports"]
                break
        else:
            self.fail("controller has no workload-egress rule to mutate")
        findings = Findings()
        check_platform_policies(findings, values, base_values=values, production_values=values, documents=docs)
        self.assertEqual(len(findings.items), 3, findings.items)
        for finding in findings.items:
            self.assertIn("ingress-nginx-controller", finding)
            self.assertIn("egress rule without explicit peers and ports", finding)

    def test_gateway_migration_requires_configured_dataplane_egress(self):
        values = load_yaml(VALUES)
        values["global"]["ingress"]["gatewayApi"]["enabled"] = True
        labels = {"app.kubernetes.io/name": "replacement-proxy", "gateway": "bgow"}
        values["global"]["networkPolicy"].update(
            ingressControllerNamespace="bgow-gateway", ingressControllerPodSelector=labels,
        )
        docs = load_yaml_documents(PLATFORM_POLICIES)
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        gateway = {
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "proxy", "namespace": "bgow-gateway"},
            "spec": {
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "wrong-proxy", "gateway": "bgow"}},
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}}],
                    "ports": [{"port": 8080}, {"port": 8443}],
                }],
            },
        }
        documents = [*docs, gateway]
        failures = platform_policy_failures(documents, values, subnets, control_plane, resolver)
        self.assertTrue(any("gateway egress to bg-open-wallet for bgow-gateway" in f for f in failures), failures)
        gateway["spec"]["podSelector"]["matchLabels"] = labels
        findings = Findings()
        check_platform_policies(findings, values, documents=documents)
        self.assertEqual(findings.items, [])

    def test_platform_rejects_empty_network_policy_peer_on_allowed_port(self):
        values = load_yaml(VALUES)
        documents = load_yaml_documents(PLATFORM_POLICIES)
        target = next(doc for doc in documents if doc["metadata"]["name"] == "ingress-nginx-controller")
        target["spec"]["egress"].append({"to": [{}], "ports": [{"port": 8080}]})
        failures = platform_policy_failures(
            documents, values, tier_subnets(TERRAFORM, "services"),
            {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}, vpc_resolver(TERRAFORM),
        )
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("egress has invalid NetworkPolicy peer {}", failures[0])

    def test_ebs_csi_privatelink_requires_full_effective_cidr_coverage(self):
        values = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        documents = load_yaml_documents(PLATFORM_POLICIES)
        controller = next(doc for doc in documents if doc["metadata"]["name"] == "ebs-csi-controller")
        target = subnets[0]
        halves = [str(half) for half in target.subnets(prefixlen_diff=1)]
        rule = next(rule for rule in controller["spec"]["egress"] if {"ipBlock": {"cidr": str(target)}} in rule["to"])
        block = next(peer["ipBlock"] for peer in rule["to"] if peer.get("ipBlock", {}).get("cidr") == str(target))
        block["except"] = halves
        failures = platform_policy_failures(documents, values, subnets, control_plane, resolver)
        self.assertTrue(any("EBS CSI ebs-csi-controller" in f and "PrivateLink" in f for f in failures), failures)
        block["except"] = halves[:1]
        rule["to"].append({"ipBlock": {"cidr": str(target), "except": halves[1:]}})
        self.assertEqual(platform_policy_failures(documents, values, subnets, control_plane, resolver), [])

    def test_ebs_csi_privatelink_can_split_across_policies_but_cannot_widen(self):
        values = load_yaml(VALUES)
        subnets = tier_subnets(TERRAFORM, "services")
        control_plane = {str(cidr) for cidr in tier_subnets(TERRAFORM, "control_plane")}
        resolver = vpc_resolver(TERRAFORM)
        for app in ("ebs-csi-controller", "ebs-csi-node"):
            with self.subTest(app=app):
                documents = load_yaml_documents(PLATFORM_POLICIES)
                original = next(doc for doc in documents if doc["metadata"]["name"] == app)
                target = subnets[0]
                rule = next(rule for rule in original["spec"]["egress"] if {"ipBlock": {"cidr": str(target)}} in rule["to"])
                public = {"ipBlock": {"cidr": "0.0.0.0/0"}}
                rule["to"].append(public)
                failures = platform_policy_failures(documents, values, subnets, control_plane, resolver)
                self.assertTrue(any(app in f and "unauthorized" in f and "0.0.0.0/0" in f for f in failures), failures)
                rule["to"].remove(public)

                first, second = target.subnets()
                next(peer["ipBlock"] for peer in rule["to"] if peer["ipBlock"]["cidr"] == str(target))["cidr"] = str(first)
                split = copy.deepcopy(original)
                split["metadata"]["name"] = f"{app}-extra-endpoint"
                split["spec"].pop("ingress")
                split["spec"]["policyTypes"] = ["Egress"]
                split["spec"]["egress"] = [{"to": [{"ipBlock": {"cidr": str(second)}}], "ports": [{"port": 443}]}]
                self.assertEqual(platform_policy_failures([split, *documents], values, subnets, control_plane, resolver), [])
                split["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"] = "canary"
                split["spec"]["egress"][0]["to"].append(public)
                failures = platform_policy_failures([split, *documents], values, subnets, control_plane, resolver)
                self.assertTrue(any(f"{app}-extra-endpoint" in f and "unauthorized" in f for f in failures), failures)
                self.assertTrue(any(app in f and "has no egress" in f for f in failures), failures)

    def test_check_platform_policies_accepts_single_ingress_port_including_one(self):
        for port in (8443, 1):
            with self.subTest(port=port):
                values = deep_merge(load_yaml(VALUES), {"global": {"networkPolicy": {"ingressAllowedPorts": [port]}}})
                documents = load_yaml_documents(PLATFORM_POLICIES)
                for doc in documents:
                    if doc["metadata"]["name"] == "ingress-nginx-controller":
                        for rule in doc["spec"]["egress"]:
                            if {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}}} in rule["to"]:
                                rule["ports"] = [{"protocol": "TCP", "port": port}]
                findings = Findings()
                check_platform_policies(findings, values, documents=documents)
                self.assertEqual(findings.items, [])

    def test_check_platform_policies_mutates_endport_for_range_starting_at_one(self):
        values = deep_merge(load_yaml(VALUES), {"global": {"networkPolicy": {"ingressAllowedPorts": [1, 2]}}})
        documents = load_yaml_documents(PLATFORM_POLICIES)
        controller = next(doc for doc in documents if doc["metadata"]["name"] == "ingress-nginx-controller")
        rule = next(rule for rule in controller["spec"]["egress"] if {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "bg-open-wallet"}},
        } in rule["to"])
        rule["ports"] = [{"port": 1, "endPort": 2}]
        findings = Findings()
        check_platform_policies(findings, values, documents=documents)
        self.assertEqual(findings.items, [])


class Round22ConvergenceTests(unittest.TestCase):
    def test_f1_trust_reader_requires_subpath_secret_mounts(self):
        netpol = {"dnsNamespace": "kube-system", "dnsPodSelector": {"k8s-app": "kube-dns"}}
        dns_policy = {
            "kind": "NetworkPolicy",
            "spec": {
                "policyTypes": ["Ingress", "Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                }],
            },
        }
        archive_files = {
            "BGOW_TRUST_BOOTSTRAP_PATH": ("/etc/bgow/trust-archive/bootstrap.jws", "bootstrap.jws"),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH": ("/etc/bgow/trust-archive/bootstrap-signer.spki", "bootstrap-signer.spki"),
            "BGOW_TRUST_PROJECTION_CHAIN_PATH": ("/etc/bgow/trust-archive/projection-chain.json", "projection-chain.json"),
            "BGOW_TRUST_TIME_CHAIN_PATH": ("/etc/bgow/trust-archive/time-chain.json", "time-chain.json"),
        }
        env = [{"name": "BGOW_TRUST_READ_ONLY", "value": "true"}] + [
            {"name": k, "value": path} for k, (path, _) in archive_files.items()
        ]
        valid_mounts = [
            {"name": "trust-archive", "mountPath": path, "subPath": sub, "readOnly": True}
            for path, sub in archive_files.values()
        ] + [
            {
                "name": "trust-archive",
                "mountPath": "/etc/bgow/trust-archive/time-chain.json.prepared-final",
                "subPath": "time-chain.json.prepared-final",
                "readOnly": True,
            }
        ]
        pod = {
            "volumes": [{"name": "trust-archive", "persistentVolumeClaim": {"claimName": "bgow-trust-publication-archive", "readOnly": True}}],
            "containers": [{"name": "trust-publication", "env": env, "volumeMounts": valid_mounts}],
        }
        pvc_doc = {
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "bgow-trust-publication-archive", "namespace": "bg-open-wallet"},
            "spec": {"accessModes": ["ReadWriteMany"], "storageClassName": "bgow-efs-encrypted"},
        }
        efs_sc_doc = {
            "kind": "StorageClass",
            "metadata": {"name": "bgow-efs-encrypted"},
            "provisioner": "efs.csi.aws.com",
            "parameters": {
                "provisioningMode": "efs-ap",
                "fileSystemId": "fs-0123456789abcdef0",
                "gidRangeStart": "10001",
                "gidRangeEnd": "10100",
            },
            "mountOptions": ["tls"],
        }
        vals = {
            "global": {
                "persistence": {"storageClassName": "bgow-encrypted-gp3"},
                "trustArchiveStorageClass": "bgow-efs-encrypted",
            },
        }
        self.assertEqual(_trust_reader_rendered_failures(pod, pod["containers"][0], [dns_policy], netpol, documents=[pvc_doc, efs_sc_doc], values=vals), [])

        # ReadOnlyMany trust archive bound to EBS gp3 must fail closed (Round 24 F2).
        ebs_pvc_doc = copy.deepcopy(pvc_doc)
        ebs_pvc_doc["spec"]["storageClassName"] = "bgow-encrypted-gp3"
        failures = _trust_reader_rendered_failures(pod, pod["containers"][0], [dns_policy], netpol, documents=[ebs_pvc_doc], values=vals)
        self.assertTrue(any("EBS/gp3" in f for f in failures), failures)

        # Missing time-chain.json.prepared-final must fail closed (Round 23 F2).
        missing_prepared = copy.deepcopy(pod)
        missing_prepared["containers"][0]["volumeMounts"] = valid_mounts[:-1]
        failures = _trust_reader_rendered_failures(missing_prepared, missing_prepared["containers"][0], [dns_policy], netpol, documents=[pvc_doc, efs_sc_doc], values=vals)
        self.assertTrue(any("time-chain.json.prepared-final" in f for f in failures), failures)

        # Mounting a Kubernetes Secret instead of a read-only PVC must fail closed (Round 23 F3).
        secret_pod = copy.deepcopy(pod)
        secret_pod["volumes"] = [{"name": "secret-archive", "secret": {"secretName": "bgow-trust-publication-archive"}}]
        secret_pod["containers"][0]["volumeMounts"] = [
            {**m, "name": "secret-archive"} for m in valid_mounts
        ]
        failures = _trust_reader_rendered_failures(secret_pod, secret_pod["containers"][0], [dns_policy], netpol, documents=[pvc_doc, efs_sc_doc], values=vals)
        self.assertTrue(any("PersistentVolumeClaim" in f for f in failures), failures)

    def test_f2_direct_hsm_blocked_on_application_workloads_and_terraform_hsm_module(self):
        files = terraform_files(TERRAFORM)
        hsm = TERRAFORM / "modules/hsm-pkcs11/main.tf"
        for app_svc in ("rp-registry", "transparency-service", "witness-service"):
            with self.subTest(service=app_svc):
                mutated = files[hsm].replace(
                    '"ops-keys",', f'"ops-keys",\n    "{app_svc}",', 1,
                )
                failures = infrastructure_failures({**files, hsm: mutated}, TERRAFORM)
                self.assertTrue(any("only OPS-KEYS brokers" in f for f in failures), failures)

    def test_f3_tls13_aes_gcm_only_and_hsm_edge_custody_rendered_checks(self):
        base = load_yaml(VALUES)
        prod = deep_merge(deep_merge(base, load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        prod_cm = deep_merge(prod, {"global": {"ingress": {"manageControllerConfigMap": True}}})
        valid_docs = [
            {
                "kind": "ConfigMap",
                "metadata": {
                    "name": "ingress-nginx-controller",
                    "namespace": "ingress-nginx",
                    "annotations": {"bgow.eudi.bg/edge-tls-min-nginx-version": "1.29.0"},
                },
                "data": {
                    "log-format-upstream": "status=$status",
                    "allow-snippet-annotations": "false",
                    "ssl-protocols": "TLSv1.3",
                    "ssl-reject-handshake": "true",
                    "http-snippet": "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;",
                    "server-snippet": 'ssl_certificate /etc/bgow/edge-tls/fullchain.pem; ssl_certificate_key "store:pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private";',
                },
            },
            {
                "kind": "Ingress",
                "metadata": {
                    "name": "bgow-trust-publication-ingress",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": "trust-publication"},
                    "annotations": {
                        "bgow.eudi.bg/edge-tls-custody": "hsm-edge",
                        "bgow.eudi.bg/edge-tls-provider": "openssl-pkcs11-provider",
                        "bgow.eudi.bg/edge-tls-min-nginx-version": "1.29.0",
                        "bgow.eudi.bg/edge-tls-cert-path": "/etc/bgow/edge-tls/fullchain.pem",
                        "bgow.eudi.bg/edge-tls-pkcs11-key-uri": "pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private",
                        "bgow.eudi.bg/edge-tls-reject-default-cert": "true",
                        "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                        "nginx.ingress.kubernetes.io/proxy-ssl-secret": "bg-open-wallet/bgow-trust-publication-ingress-client",
                        "nginx.ingress.kubernetes.io/proxy-ssl-verify": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-name": "bgow-trust-publication.bg-open-wallet.svc.cluster.local",
                        "nginx.ingress.kubernetes.io/proxy-ssl-server-name": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-protocols": "TLSv1.3",
                    },
                },
                "spec": {
                    "tls": [{"hosts": ["trust.wallet.egov.bg"]}],
                    "rules": [{"host": "trust.wallet.egov.bg", "http": {"paths": [{
                        "path": "/",
                        "backend": {"service": {"name": "bgow-trust-publication", "port": {"number": 8080}}},
                    }]}}],
                },
            },
            {
                "kind": "Ingress",
                "metadata": {
                    "name": "bgow-rp-registry-ingress",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": "rp-registry"},
                    "annotations": {
                        "bgow.eudi.bg/edge-tls-custody": "hsm-edge",
                        "bgow.eudi.bg/edge-tls-provider": "openssl-pkcs11-provider",
                        "bgow.eudi.bg/edge-tls-min-nginx-version": "1.29.0",
                        "bgow.eudi.bg/edge-tls-cert-path": "/etc/bgow/edge-tls/fullchain.pem",
                        "bgow.eudi.bg/edge-tls-pkcs11-key-uri": "pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private",
                        "bgow.eudi.bg/edge-tls-reject-default-cert": "true",
                        "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                        "nginx.ingress.kubernetes.io/proxy-ssl-secret": "bg-open-wallet/bgow-rp-registry-ingress-client",
                        "nginx.ingress.kubernetes.io/proxy-ssl-verify": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-name": "bgow-rp-registry.bg-open-wallet.svc.cluster.local",
                        "nginx.ingress.kubernetes.io/proxy-ssl-server-name": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-protocols": "TLSv1.3",
                    },
                },
                "spec": {
                    "tls": [{"hosts": ["rp-registry.wallet.egov.bg"]}],
                    "rules": [{"host": "rp-registry.wallet.egov.bg", "http": {"paths": [
                        {"path": "/rp-registry/", "backend": {"service": {"name": "bgow-rp-registry", "port": {"number": 8080}}}},
                        {"path": "/v1/lookups/contact", "backend": {"service": {"name": "bgow-rp-registry", "port": {"number": 8080}}}},
                    ]}}],
                },
            },
        ]
        self.assertEqual(_rendered_ingress_failures(valid_docs, prod_cm, "bgow", "bg-open-wallet"), [])

        # Bare pkcs11: without nginx OpenSSL 3 "store:" prefix must fail closed (Round 24 F1).
        bare_pkcs11_docs = copy.deepcopy(valid_docs)
        bare_pkcs11_docs[0]["data"]["server-snippet"] = (
            'ssl_certificate /etc/bgow/edge-tls/fullchain.pem; '
            'ssl_certificate_key "pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private";'
        )
        failures = _rendered_ingress_failures(bare_pkcs11_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("store:pkcs11:" in f for f in failures), failures)

        # Omitting spec.tls on an hsm-edge Ingress must fail closed (Round 23 F1).
        no_tls_docs = copy.deepcopy(valid_docs)
        del no_tls_docs[1]["spec"]["tls"]
        failures = _rendered_ingress_failures(no_tls_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("without omitting spec.tls" in f for f in failures), failures)

        # Disabling ssl-reject-handshake in controller ConfigMap must fail closed (Round 23 F1/F9).
        no_reject_docs = copy.deepcopy(valid_docs)
        no_reject_docs[0]["data"]["ssl-reject-handshake"] = "false"
        failures = _rendered_ingress_failures(no_reject_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("ssl-reject-handshake=true" in f for f in failures), failures)

        # ChaCha20-Poly1305 in ConfigMap must fail.
        chacha_docs = copy.deepcopy(valid_docs)
        chacha_docs[0]["data"]["http-snippet"] = "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;"
        failures = _rendered_ingress_failures(chacha_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("TLS 1.3 cipher suites" in f for f in failures), failures)

        # Exportable Kubernetes TLS secretName on a production Ingress must fail.
        exportable_docs = copy.deepcopy(valid_docs)
        exportable_docs[1]["spec"]["tls"] = [{"hosts": ["trust.wallet.egov.bg"], "secretName": "prod-trust-publication-tls"}]
        failures = _rendered_ingress_failures(exportable_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("exportable Kubernetes spec.tls[].secretName" in f for f in failures), failures)

        # Exposing /v1/admin/ or / on rp-registry Ingress must fail (F5).
        admin_docs = copy.deepcopy(valid_docs)
        admin_docs[2]["spec"]["rules"][0]["http"]["paths"].append({"path": "/v1/admin/"})
        failures = _rendered_ingress_failures(admin_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("/v1/admin/" in f for f in failures), failures)

        # Rendering a production Ingress for operator-portal must fail (F4).
        op_docs = copy.deepcopy(valid_docs)
        op_docs.append({
            "kind": "Ingress",
            "metadata": {
                "name": "bgow-operator-portal-ingress",
                "namespace": "bg-open-wallet",
                "labels": {"app.kubernetes.io/component": "operator-portal"},
                "annotations": {"bgow.eudi.bg/edge-tls-custody": "hsm-edge"},
            },
            "spec": {"rules": [{"host": "operator.bg-open-wallet.test", "http": {"paths": [{"path": "/"}]}}]},
        })
        failures = _rendered_ingress_failures(op_docs, prod_cm, "bgow", "bg-open-wallet")
        self.assertTrue(any("operator-portal: must not render a public Ingress in production" in f for f in failures), failures)

    def test_f8_operator_portal_sticky_affinity_rendered_check(self):
        base = load_yaml(VALUES)
        # Keep only operator-portal enabled for a focused staging Ingress check across all 5 modules.
        staging = copy.deepcopy(base)
        for name, cfg in staging["services"].items():
            cfg["enabled"] = (name == "operator-portal")
        ings = []
        for mod_key, (_exp_mod, exp_host, _exp_writes) in sorted(CANONICAL_OPERATOR_MODULES.items()):
            comp = f"operator-portal-{mod_key}"
            svc_name = f"bgow-{comp}"
            ings.append({
                "kind": "Ingress",
                "metadata": {
                    "name": f"{svc_name}-ingress",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": comp},
                    "annotations": {
                        "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                        "nginx.ingress.kubernetes.io/proxy-ssl-secret": f"bg-open-wallet/{svc_name}-ingress-client",
                        "nginx.ingress.kubernetes.io/proxy-ssl-verify": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-name": f"{svc_name}.bg-open-wallet.svc.cluster.local",
                        "nginx.ingress.kubernetes.io/proxy-ssl-server-name": "on",
                        "nginx.ingress.kubernetes.io/proxy-ssl-protocols": "TLSv1.3",
                        "nginx.ingress.kubernetes.io/affinity": "cookie",
                        "nginx.ingress.kubernetes.io/affinity-mode": "persistent",
                        "nginx.ingress.kubernetes.io/session-cookie-name": f"__Host-bgow-operator-{mod_key}-affinity",
                        "nginx.ingress.kubernetes.io/session-cookie-secure": "true",
                        "nginx.ingress.kubernetes.io/session-cookie-httponly": "true",
                        "nginx.ingress.kubernetes.io/session-cookie-samesite": "Strict",
                    },
                },
                "spec": {"rules": [{"host": exp_host, "http": {"paths": [{
                    "path": "/",
                    "backend": {"service": {"name": svc_name, "port": {"number": 8080}}},
                }]}}]},
            })
        self.assertEqual(_rendered_ingress_failures(ings, staging, "bgow", "bg-open-wallet"), [])
        no_affinity = copy.deepcopy(ings)
        del no_affinity[0]["metadata"]["annotations"]["nginx.ingress.kubernetes.io/affinity"]
        failures = _rendered_ingress_failures(no_affinity, staging, "bgow", "bg-open-wallet")
        self.assertTrue(any("sticky cookie session affinity" in f for f in failures), failures)

    def test_f6_f7_terraform_firewall_and_pgaudit_hardening(self):
        files = terraform_files(TERRAFORM)
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        net = TERRAFORM / "modules/network/main.tf"
        pg = TERRAFORM / "modules/postgres-ha/main.tf"

        # F6 / Round 23 F12: raw direct AWS Network Firewall ALERT or FLOW export to CloudWatch must fail.
        for label, extra in (
            ("direct ALERT logging", '\nresource "aws_networkfirewall_logging_configuration" "egress" {\n  firewall_arn = aws_networkfirewall_firewall.egress.arn\n  logging_configuration {\n    log_destination_config {\n      log_destination      = { logGroup = "/aws/network-firewall/raw" }\n      log_destination_type = "CloudWatchLogs"\n      log_type             = "ALERT"\n    }\n  }\n}\n'),
            ("direct FLOW logging", '\nresource "aws_networkfirewall_logging_configuration" "egress" {\n  firewall_arn = aws_networkfirewall_firewall.egress.arn\n  logging_configuration {\n    log_destination_config {\n      log_destination      = { logGroup = "/aws/network-firewall/raw" }\n      log_destination_type = "CloudWatchLogs"\n      log_type             = "FLOW"\n    }\n  }\n}\n'),
        ):
            with self.subTest(case=label):
                changed = files[net] + extra
                failures = infrastructure_failures({**files, net: changed}, TERRAFORM)
                self.assertTrue(any("Network Firewall" in f for f in failures), failures)

        # F7 / Round 23 F13: business-write pgAudit, parameter logging, pgaudit.log_statement, or log_statement must fail.
        for label, old, new in (
            ("pgaudit write", 'value        = "ddl,role"', 'value        = "ddl,role,write"'),
            ("pgaudit log_parameter", 'name         = "pgaudit.log_parameter"\n    value        = "0"',
             'name         = "pgaudit.log_parameter"\n    value        = "1"'),
            ("pgaudit log_statement", 'name         = "pgaudit.log_statement"\n    value        = "off"',
             'name         = "pgaudit.log_statement"\n    value        = "on"'),
            ("log_statement", 'name         = "log_statement"\n    value        = "none"',
             'name         = "log_statement"\n    value        = "all"'),
        ):
            with self.subTest(case=label):
                changed = files[pg].replace(old, new, 1)
                self.assertNotEqual(changed, files[pg])
                failures = infrastructure_failures({**files, pg: changed}, TERRAFORM)
                self.assertTrue(any("pgAudit" in f for f in failures), failures)

    def test_f10_f21_rp_registry_maker_checker_and_attestation_wp_internal_url(self):
        base = load_yaml(VALUES)
        readme = CHART_README.read_text(encoding="utf-8")
        self.assertEqual(runtime_env_failures(base, readme), [])

        # Removing any MAKER/CHECKER requiredEnv from rp-registry must fail.
        for var in (
            "BGOW_RPREG_MAKER_KEY_ID",
            "BGOW_RPREG_MAKER_PUBLIC_KEY_X509",
            "BGOW_RPREG_MAKER_SUBJECT",
            "BGOW_RPREG_CHECKER_KEY_ID",
            "BGOW_RPREG_CHECKER_PUBLIC_KEY_X509",
            "BGOW_RPREG_CHECKER_SUBJECT",
        ):
            with self.subTest(missing=var):
                variant = copy.deepcopy(base)
                variant["services"]["rp-registry"]["requiredEnv"].remove(var)
                failures = runtime_env_failures(variant, readme)
                self.assertTrue(any(var in f for f in failures), failures)

        # Removing BGOW_WP_INTERNAL_BASE_URL or wallet-provider NetworkPolicy link from attestation-provider must fail.
        missing_url = copy.deepcopy(base)
        missing_url["services"]["attestation-provider"]["env"].pop("BGOW_WP_INTERNAL_BASE_URL")
        self.assertTrue(any("BGOW_WP_INTERNAL_BASE_URL" in f for f in runtime_env_failures(missing_url, readme)))
        missing_egress = copy.deepcopy(base)
        missing_egress["services"]["attestation-provider"]["egressTargets"] = [
            t for t in missing_egress["services"]["attestation-provider"]["egressTargets"] if t["service"] != "wallet-provider"
        ]
        self.assertTrue(any("BGOW_WP_INTERNAL_BASE_URL" in f for f in runtime_env_failures(missing_egress, readme)))

    def test_f12_omitted_policy_types_defaults_to_egress_when_nonempty(self):
        netpol = {"dnsNamespace": "kube-system", "dnsPodSelector": {"k8s-app": "kube-dns"}}
        archive_files = {
            "BGOW_TRUST_BOOTSTRAP_PATH": ("/etc/bgow/trust-archive/bootstrap.jws", "bootstrap.jws"),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH": ("/etc/bgow/trust-archive/bootstrap-signer.spki", "bootstrap-signer.spki"),
            "BGOW_TRUST_PROJECTION_CHAIN_PATH": ("/etc/bgow/trust-archive/projection-chain.json", "projection-chain.json"),
            "BGOW_TRUST_TIME_CHAIN_PATH": ("/etc/bgow/trust-archive/time-chain.json", "time-chain.json"),
        }
        env = [{"name": "BGOW_TRUST_READ_ONLY", "value": "true"}] + [
            {"name": k, "value": path} for k, (path, _) in archive_files.items()
        ]
        mounts = [
            {"name": "secret-archive", "mountPath": path, "subPath": sub, "readOnly": True}
            for path, sub in archive_files.values()
        ]
        pod = {
            "volumes": [{"name": "secret-archive", "secret": {"secretName": "bgow-trust-publication-archive"}}],
            "containers": [{"name": "trust-publication", "env": env, "volumeMounts": mounts}],
        }
        dns_policy = {
            "kind": "NetworkPolicy",
            "spec": {
                "policyTypes": ["Ingress", "Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                }],
            },
        }
        # Omitted policyTypes with nonempty egress defaults to ["Ingress", "Egress"] in Kubernetes.
        rogue_egress_omitted_types = {
            "kind": "NetworkPolicy",
            "spec": {
                "egress": [{"to": [{"ipBlock": {"cidr": "203.0.113.0/24"}}], "ports": [{"protocol": "TCP", "port": 443}]}],
            },
        }
        failures = _trust_reader_rendered_failures(
            pod, pod["containers"][0], [dns_policy, rogue_egress_omitted_types], netpol,
        )
        self.assertTrue(any("only cluster DNS egress" in f for f in failures), failures)

    def test_f13_exclusive_iam_role_policy_attachments_checked(self):
        files = terraform_files(TERRAFORM)
        extra_path = TERRAFORM / "modules/kubernetes/exclusive.tf"
        for label, body in (
            ("empty exclusive set", 'role_name = aws_iam_role.ebs_csi.name\n  policy_arns = []'),
            ("unapproved exclusive ARN", 'role_name = aws_iam_role.ebs_csi.name\n  policy_arns = ["arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy", "arn:aws:iam::aws:policy/AdministratorAccess"]'),
            ("partial exclusive set", 'role_name = aws_iam_role.nodes.name\n  policy_arns = ["arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"]'),
            ("dynamic exclusive set", 'role_name = aws_iam_role.cluster.name\n  policy_arns = var.extra_arns'),
        ):
            with self.subTest(case=label):
                tf = f'resource "aws_iam_role_policy_attachments_exclusive" "override" {{\n  {body}\n}}\n'
                failures = infrastructure_failures({**files, extra_path: tf}, TERRAFORM)
                self.assertTrue(any("exclusive policy_arns" in f for f in failures), failures)

    def test_f14_csi_kms_rejects_extra_destructive_actions_and_count_zero(self):
        files = terraform_files(TERRAFORM)
        k8s = TERRAFORM / "modules/kubernetes/main.tf"
        for destructive in ("kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:PutKeyPolicy", "kms:*"):
            with self.subTest(action=destructive):
                changed = files[k8s].replace('"kms:DescribeKey"]', f'"kms:DescribeKey", "{destructive}"]', 1)
                self.assertNotEqual(changed, files[k8s])
                failures = infrastructure_failures({**files, k8s: changed}, TERRAFORM)
                self.assertTrue(any("EBS CSI role must unconditionally allow only the exact reviewed" in f for f in failures), failures)
        for disable_attr in ("count = 0", "for_each = toset([])"):
            with self.subTest(disable=disable_attr):
                changed = files[k8s].replace(
                    'resource "aws_iam_role_policy" "ebs_csi_kms" {',
                    f'resource "aws_iam_role_policy" "ebs_csi_kms" {{\n  {disable_attr}',
                    1,
                )
                failures = infrastructure_failures({**files, k8s: changed}, TERRAFORM)
                self.assertTrue(any("EBS CSI role must unconditionally allow only the exact reviewed" in f for f in failures), failures)

    def test_f15_rendered_ingress_rejects_undeclared_and_overly_broad_callers(self):
        values = {
            "global": {
                "networkPolicy": {
                    "ingressControllerNamespace": "ingress-nginx",
                    "ingressControllerPodSelector": {"app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller"},
                    "monitoringNamespace": "monitoring",
                    "monitoringPodSelector": {"app.kubernetes.io/name": "prometheus"},
                },
            },
        }
        config = {"port": 8080, "allowedIngressServices": ["operator-portal"], "ingress": {"exposed": False}}
        container = {"ports": [{"name": "http", "containerPort": 8080}]}
        op_labels = {
            "app.kubernetes.io/name": "bg-open-wallet",
            "app.kubernetes.io/instance": "bgow",
            "app.kubernetes.io/component": "operator-portal",
        }
        source_pods = {"operator-portal": ("bg-open-wallet", op_labels)}
        valid_policy = {
            "spec": {
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{"from": [{"podSelector": {"matchLabels": op_labels}}], "ports": [{"protocol": "TCP", "port": 8080}]}],
            },
        }
        self.assertEqual(
            _declared_ingress_failures(config, values, "rp-registry", "bgow", "bg-open-wallet", [valid_policy], container, source_pods),
            [],
        )
        for label, bad_rule in (
            ("empty podSelector", {"from": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8080}]}),
            ("broad partial podSelector", {"from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "bg-open-wallet"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}),
            ("empty namespaceSelector", {"from": [{"namespaceSelector": {}, "podSelector": {"matchLabels": op_labels}}], "ports": [{"protocol": "TCP", "port": 8080}]}),
            ("undeclared caller", {"from": [{"podSelector": {"matchLabels": {**op_labels, "app.kubernetes.io/component": "rogue-pod"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}),
            ("ipBlock peer", {"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}], "ports": [{"protocol": "TCP", "port": 8080}]}),
            ("undeclared port", {"from": [{"podSelector": {"matchLabels": op_labels}}], "ports": [{"protocol": "TCP", "port": 9090}]}),
        ):
            with self.subTest(case=label):
                pol = copy.deepcopy(valid_policy)
                pol["spec"]["ingress"].append(bad_rule)
                failures = _declared_ingress_failures(
                    config, values, "rp-registry", "bgow", "bg-open-wallet", [pol], container, source_pods,
                )
                self.assertTrue(any("undeclared or overly broad" in f for f in failures), failures)

    def test_f17_range_type_checking_preserves_indexed_list_element_type(self):
        var_types = {
            "switches": "list(bool)",
            "matrix": "list(list(bool))",
            "nums": "list(number)",
            "cfg": "object({ flag = bool, count = number })",
        }
        kind_bool, err_bool = _range_analysis("var.switches[0] + 1", variable_types=var_types)
        self.assertEqual(kind_bool, "invalid")
        self.assertIsNotNone(err_bool)
        kind_nested, err_nested = _range_analysis("var.matrix[0][0] + 1", variable_types=var_types)
        self.assertEqual(kind_nested, "invalid")
        self.assertIsNotNone(err_nested)
        kind_obj, err_obj = _range_analysis("var.cfg.flag + 1", variable_types=var_types)
        self.assertEqual(kind_obj, "invalid")
        self.assertIsNotNone(err_obj)
        _, err_num = _range_analysis("var.nums[0] + 1", variable_types=var_types)
        self.assertIsNone(err_num)


class Round23ConvergenceTests(unittest.TestCase):
    def test_f5_operator_portal_canonical_authorities_and_disabled_in_production(self):
        base = load_yaml(VALUES)
        prod_only = load_yaml(PRODUCTION_VALUES)
        self.assertIs(prod_only["services"]["operator-portal"]["enabled"], False)
        self.assertEqual(len(CANONICAL_OPERATOR_AUTHORITIES), 5)
        op_hosts = base["services"]["operator-portal"]["ingress"]["hosts"]
        self.assertEqual(set(op_hosts), CANONICAL_OPERATOR_AUTHORITIES)
        self.assertNotIn("operator.bg-open-wallet.test", op_hosts)

        prod = deep_merge(deep_merge(base, prod_only), load_yaml(CI_FIXTURE))
        enabled_in_prod = deep_merge(prod, {"services": {"operator-portal": {
            "enabled": True,
            "productionReady": True,
            "image": {"digest": "sha256:c5bd55d3c249fdb1820750be4e00e0158a6809c6373568d2c1ea8489a432a1d0"},
        }}})
        failures = render_guard_failures(enabled_in_prod)
        self.assertTrue(any("must remain disabled in production" in f for f in failures), failures)

        unregistered = deep_merge(base, {"services": {"operator-portal": {"ingress": {"host": "operator.bg-open-wallet.test"}}}})
        failures = render_guard_failures(unregistered)
        self.assertTrue(any("canonical SYNTHETIC_FULL_V1" in f for f in failures), failures)

    def test_f6_f7_hsm_per_domain_cus_and_three_independent_witness_domains(self):
        manifest = load_yaml(HSM_SLOTS)
        slots = manifest["slots"]
        cus = [slot["cloudhsm_crypto_users"][0] for slot in slots]
        self.assertEqual(len(cus), len(set(cus)), f"shared CloudHSM CUs detected: {cus}")
        witness_slots = [slot for slot in slots if slot.get("hsm_cluster") == "witness"]
        self.assertEqual(
            {slot["witness_domain"] for slot in witness_slots},
            {"witness-release-operator", "witness-independent-review", "witness-audit"},
        )
        for slot in witness_slots:
            key_algs = {(k["algorithm"], k["curve"], k["pkcs11_mechanism"]) for k in slot["keys"]}
            self.assertEqual(
                key_algs,
                {("ECDSA", "secp256r1", "CKM_ECDSA"), ("EdDSA", "Ed25519", "CKM_CLOUDHSM_EDDSA")},
            )
        # All 3 independent witness brokers render cleanly under render_guard_failures when enabled on witness cluster.
        base = load_yaml(VALUES)
        self.assertEqual(render_guard_failures(base), [])
        for wb in sorted(HSM_WITNESS_BROKER_SERVICES):
            wrong_cluster = deep_merge(base, {"services": {wb: {"hsmCluster": "main"}}})
            failures = render_guard_failures(wrong_cluster)
            self.assertTrue(any(f"{wb}: must use the witness cluster" in f for f in failures), failures)

    def test_f8_wallet_provider_public_ingress_excludes_root_and_internal_routes(self):
        base = load_yaml(VALUES)
        for bad_path in ("/", "/internal/v1/issuer-nonces", "/internal/v1/lifecycle-receipts", "/v1/selfcare/"):
            with self.subTest(path=bad_path):
                bad = deep_merge(base, {"services": {"wallet-provider": {"ingress": {"paths": ["/v1/bootstrap", bad_path]}}}})
                failures = render_guard_failures(bad)
                self.assertTrue(any("wallet-provider: public ingress paths" in f for f in failures), failures)
        # Also verify rendered Ingress check rejects /internal/ routes.
        wp_only = copy.deepcopy(base)
        for svc_name, cfg in wp_only["services"].items():
            cfg["enabled"] = (svc_name == "wallet-provider")
        ing = {
            "kind": "Ingress",
            "metadata": {
                "name": "bgow-wallet-provider-ingress",
                "namespace": "bg-open-wallet",
                "labels": {"app.kubernetes.io/component": "wallet-provider"},
            },
            "spec": {"rules": [{"host": "wallet-provider.staging.wallet.egov.bg", "http": {"paths": [{"path": "/"}]}}]},
        }
        failures = _rendered_ingress_failures([ing], wp_only, "bgow", "bg-open-wallet")
        self.assertTrue(any("wallet-provider: rendered Ingress paths" in f for f in failures), failures)

    def test_f10_gateway_api_httproute_operator_session_persistence(self):
        base = load_yaml(VALUES)
        gw = deep_merge(base, {"global": {"ingress": {"gatewayApi": {"enabled": True}}}})
        for name, cfg in gw["services"].items():
            cfg["enabled"] = (name == "operator-portal")
        docs = []
        for mod_key, (_exp_mod, exp_host, _exp_writes) in sorted(CANONICAL_OPERATOR_MODULES.items()):
            comp = f"operator-portal-{mod_key}"
            svc_name = f"bgow-{comp}"
            docs.append({
                "kind": "HTTPRoute",
                "metadata": {
                    "name": f"{svc_name}-route",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": comp},
                    "annotations": {
                        "bgow.eudi.bg/gateway-api-crd-version": "v1.2.1",
                        "bgow.eudi.bg/gateway-api-channel": "experimental",
                        "bgow.eudi.bg/gateway-backend-mtls-client-cert-ref": "bgow-gateway/bgow-operator-backend-client",
                    },
                },
                "spec": {
                    "hostnames": [exp_host],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "sessionPersistence": {
                            "sessionName": f"__Host-bgow-operator-{mod_key}-affinity",
                            "type": "Cookie",
                            "absoluteTimeout": "900s",
                            "cookieConfig": {"lifetimeType": "Permanent"},
                        },
                        "backendRefs": [{"name": svc_name, "port": 8080}],
                    }],
                },
            })
            docs.append({
                "apiVersion": "gateway.networking.k8s.io/v1alpha3",
                "kind": "BackendTLSPolicy",
                "metadata": {
                    "name": f"{svc_name}-backend-tls",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": comp},
                    "annotations": {
                        "bgow.eudi.bg/gateway-api-crd-version": "v1.2.1",
                        "bgow.eudi.bg/gateway-api-channel": "experimental",
                        "bgow.eudi.bg/gateway-backend-mtls-client-cert-ref": "bgow-gateway/bgow-operator-backend-client",
                    },
                },
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": svc_name}],
                    "validation": {
                        "hostname": f"{svc_name}.bg-open-wallet.svc.cluster.local",
                        "caCertificateRefs": [{"group": "", "kind": "Secret", "name": f"{svc_name}-tls"}],
                    },
                },
            })
        self.assertEqual(_rendered_ingress_failures(docs, gw, "bgow", "bg-open-wallet"), [])
        no_sp = copy.deepcopy(docs)
        del no_sp[0]["spec"]["rules"][0]["sessionPersistence"]
        failures = _rendered_ingress_failures(no_sp, gw, "bgow", "bg-open-wallet")
        self.assertTrue(any("sessionPersistence" in f for f in failures), failures)

    def test_f11_f14_attestation_https_callback_and_rpreg_profile_id(self):
        base = load_yaml(VALUES)
        readme = CHART_README.read_text(encoding="utf-8")
        http_cb = deep_merge(base, {"services": {"attestation-provider": {
            "enabled": True,
            "env": {"BGOW_WP_INTERNAL_BASE_URL": 'http://{{ include "bg-open-wallet.serviceAuthority" (dict "root" . "serviceName" "wallet-provider") }}'},
        }}})
        self.assertTrue(any("https://" in f for f in runtime_env_failures(http_cb, readme)))
        self.assertTrue(any("must use https://" in f for f in render_guard_failures(http_cb)))
        bad_profile = deep_merge(base, {"services": {"rp-registry": {"env": {"BGOW_RPREG_PROFILE_ID": "onboarding-synthetic-v1"}}}})
        self.assertTrue(any("BGOW_RPREG_PROFILE_ID=synthetic-full-v1" in f for f in runtime_env_failures(bad_profile, readme)))
        self.assertTrue(any("BGOW_RPREG_PROFILE_ID=synthetic-full-v1" in f for f in render_guard_failures(bad_profile)))

    def test_f15_reject_unrelated_inline_and_standalone_policies_on_pinned_iam_roles(self):
        files = terraform_files(TERRAFORM)
        k8s = TERRAFORM / "modules/kubernetes/main.tf"
        self.assertEqual(iam_role_failures(files, TERRAFORM), [])

        # 1. Inline policy with unrelated s3:ListAllMyBuckets on * inside pinned nodes role.
        inline_snippet = '''
  inline_policy {
    name = "rogue-s3"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "s3:ListAllMyBuckets"
        Resource = "*"
      }]
    })
  }
'''
        mutated_inline = files[k8s].replace('resource "aws_iam_role" "nodes" {\n', 'resource "aws_iam_role" "nodes" {\n' + inline_snippet, 1)
        failures = iam_role_failures({**files, k8s: mutated_inline}, TERRAFORM)
        self.assertTrue(any("inline_policy is prohibited on pinned IAM roles" in f for f in failures), failures)

        # 2. Standalone aws_iam_role_policy targeting pinned cluster role with unrelated action.
        standalone_role_policy = '''
resource "aws_iam_role_policy" "rogue_s3" {
  name = "rogue-s3"
  role = aws_iam_role.cluster.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}
'''
        failures = iam_role_failures({**files, k8s: files[k8s] + standalone_role_policy}, TERRAFORM)
        self.assertTrue(any("unreviewed role policy on pinned IAM role" in f for f in failures), failures)

        # 3. Standalone aws_iam_policy attached to pinned ebs_csi role.
        standalone_attached = '''
resource "aws_iam_policy" "rogue_s3_managed" {
  name = "rogue-s3-managed"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}
resource "aws_iam_role_policy_attachment" "rogue_s3_attach" {
  role       = aws_iam_role.ebs_csi.name
  policy_arn = aws_iam_policy.rogue_s3_managed.arn
}
'''
        failures = iam_role_failures({**files, k8s: files[k8s] + standalone_attached}, TERRAFORM)
        self.assertTrue(any("may attach only AmazonEBSCSIDriverPolicy" in f for f in failures), failures)

    def test_f16_kms_evaluator_distinguishes_reference_from_quoted_string_literal(self):
        valid_body = '''
  role = aws_iam_role.ebs_csi.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"]
        Resource = aws_kms_key.pv_ebs.arn
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } }
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource = aws_kms_key.pv_ebs.arn
      }
    ]
  })
'''
        self.assertTrue(kms_policy_valid(valid_body, EBS_CSI_IAM_KMS_PROFILE))
        quoted_body = valid_body.replace("Resource = aws_kms_key.pv_ebs.arn", 'Resource = "aws_kms_key.pv_ebs.arn"')
        self.assertFalse(kms_policy_valid(quoted_body, EBS_CSI_IAM_KMS_PROFILE))

    def test_f17_hcl_evaluator_conditional_coercion_and_distinct_bounds(self):
        ev = HclEvaluator(variable_types={"flag": "bool"})
        self.assertEqual(ev.evaluate('true ? 1 : "2"'), "1")
        self.assertEqual(ev.evaluate('false ? "2" : 1'), "1")
        self.assertEqual(ev.evaluate('false ? "a" : true'), "true")
        self.assertEqual(ev.evaluate('var.flag ? 1 : "2"'), HclUnknown("string"))
        self.assertIsInstance(ev.evaluate('true ? 1 : false'), HclFailure)
        self.assertEqual(ev.evaluate("distinct([1, 1, 2])[1]"), Fraction(2))
        self.assertIsInstance(ev.evaluate("distinct([1, 1, 2])[2]"), HclFailure)
        self.assertIsInstance(ev.evaluate('distinct([1, "1"])[1]'), HclFailure)

    def test_f18_gateway_api_httproute_omitted_matches_catch_all_rejected(self):
        base = load_yaml(VALUES)
        gw = deep_merge(base, {"global": {"ingress": {"gatewayApi": {"enabled": True}}}})
        for label, extra_rule in (
            ("omitted matches", {"backendRefs": [{"name": "bgow-rp-registry", "port": 8080}]}),
            ("empty matches", {"matches": [], "backendRefs": [{"name": "bgow-rp-registry", "port": 8080}]}),
            ("match without path", {"matches": [{"headers": [{"name": "X-Foo", "value": "bar"}]}], "backendRefs": [{"name": "bgow-rp-registry", "port": 8080}]}),
        ):
            with self.subTest(case=label):
                route = {
                    "kind": "HTTPRoute",
                    "metadata": {
                        "name": "bgow-rp-registry-route",
                        "namespace": "bg-open-wallet",
                        "labels": {"app.kubernetes.io/component": "rp-registry"},
                    },
                    "spec": {
                        "hostnames": ["rp-registry.staging.wallet.egov.bg"],
                        "rules": [
                            {
                                "matches": [{"path": {"type": "PathPrefix", "value": "/rp-registry/"}}],
                                "backendRefs": [{"name": "bgow-rp-registry", "port": 8080}],
                            },
                            extra_rule,
                        ],
                    },
                }
                failures = _rendered_ingress_failures([route], gw, "bgow", "bg-open-wallet")
                self.assertTrue(any("rp-registry: rendered HTTPRoute paths" in f and "'/'" in f for f in failures), failures)

    def test_f20_reject_uppercase_networkpolicy_named_ports(self):
        for bad_port in ("HTTP", "HTTPS", "Http", "app--1", "-http", "http-", "12345"):
            with self.subTest(port=bad_port):
                rp = rule_ports({"ports": [{"protocol": "TCP", "port": bad_port}]}, {"http": 8080, "https": 443})
                self.assertTrue(bool(rp.errors), f"uppercase/invalid port name {bad_port!r} was not rejected")
                self.assertFalse(permits_tcp_port({"ports": [{"protocol": "TCP", "port": bad_port}]}, 443, named_ports=frozenset({"https"})))
        good = rule_ports({"ports": [{"protocol": "TCP", "port": "https"}]}, {"https": 443})
        self.assertEqual(good.errors, ())
        self.assertTrue(good.permits("TCP", 443))
        admitted, errs = _resolved_ingress_rule_ports(
            {"ports": [{"protocol": "TCP", "port": "HTTP"}]},
            {"ports": [{"name": "http", "containerPort": 8080}]},
        )
        self.assertEqual(admitted, set())
        self.assertTrue(bool(errs))


class Round24ConvergenceTests(unittest.TestCase):
    def test_f1_nginx_store_pkcs11_prefix_required(self):
        good = {
            "log-format-upstream": "status=$status",
            "allow-snippet-annotations": "false",
            "ssl-protocols": "TLSv1.3",
            "ssl-reject-handshake": "true",
            "http-snippet": "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;",
            "server-snippet": 'ssl_certificate /etc/bgow/edge-tls/fullchain.pem; ssl_certificate_key "store:pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private";',
        }
        self.assertEqual(_check_nginx_controller_data(good, hsm_edge=True, label="test"), [])
        bare = {
            **good,
            "server-snippet": 'ssl_certificate /etc/bgow/edge-tls/fullchain.pem; ssl_certificate_key "pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private";',
        }
        failures = _check_nginx_controller_data(bare, hsm_edge=True, label="test")
        self.assertTrue(any("store:pkcs11:" in f for f in failures), failures)

    def test_f3_f4_cloudhsm_cu_validation_and_witness_non_fips(self):
        manifest = load_yaml(HSM_SLOTS)
        production = deep_merge(load_yaml(VALUES), load_yaml(PRODUCTION_VALUES))
        self.assertEqual(hsm_manifest_failures(manifest, production), [])

        # Hyphenated CU name must be rejected by AWS CloudHSM ^[A-Za-z0-9_]{1,31}$ check.
        hyphen_manifest = copy.deepcopy(manifest)
        hyphen_manifest["slots"][0]["cloudhsm_crypto_users"] = ["cu-bgow-pid-issuer"]
        failures = hsm_manifest_failures(hyphen_manifest, production)
        self.assertTrue(any("[A-Za-z0-9_]{1,31}" in f for f in failures), failures)

        # >31-char CU name must be rejected.
        long_manifest = copy.deepcopy(manifest)
        long_manifest["slots"][0]["cloudhsm_crypto_users"] = ["cu_bgow_" + "x" * 24]
        failures = hsm_manifest_failures(long_manifest, production)
        self.assertTrue(any("[A-Za-z0-9_]{1,31}" in f for f in failures), failures)

        # Duplicate CU name across slots must be rejected.
        dup_manifest = copy.deepcopy(manifest)
        dup_manifest["slots"][1]["cloudhsm_crypto_users"] = dup_manifest["slots"][0]["cloudhsm_crypto_users"]
        failures = hsm_manifest_failures(dup_manifest, production)
        self.assertTrue(any("is shared with slot" in f for f in failures), failures)

        # Terraform witness HSM cluster in FIPS mode must be rejected (cannot sign Ed25519).
        files = terraform_files(TERRAFORM)
        hsm = TERRAFORM / "modules/hsm-pkcs11/main.tf"
        fips_witness = files[hsm].replace('mode       = "NON_FIPS"', 'mode       = "FIPS"', 1)
        failures = infrastructure_failures({**files, hsm: fips_witness}, TERRAFORM)
        self.assertTrue(any("NON_FIPS" in f and "Ed25519" in f for f in failures), failures)

    def test_f10_postgres_disables_connection_metadata_and_raw_cloudwatch_export(self):
        files = terraform_files(TERRAFORM)
        pg = TERRAFORM / "modules/postgres-ha/main.tf"
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        for label, old, new, expected in (
            ("log_connections=1", 'name         = "log_connections"\n    value        = "0"',
             'name         = "log_connections"\n    value        = "1"', "log_connections=0"),
            ("log_disconnections=1", 'name         = "log_disconnections"\n    value        = "0"',
             'name         = "log_disconnections"\n    value        = "1"', "log_disconnections=0"),
            ("log_min_error_statement=error", 'name         = "log_min_error_statement"\n    value        = "panic"',
             'name         = "log_min_error_statement"\n    value        = "error"', "log_min_error_statement=panic"),
            ("postgresql cloudwatch export", 'enabled_cloudwatch_logs_exports = ["upgrade"]',
             'enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]', "enabled_cloudwatch_logs_exports"),
        ):
            with self.subTest(case=label):
                changed = files[pg].replace(old, new, 1)
                self.assertNotEqual(changed, files[pg])
                failures = infrastructure_failures({**files, pg: changed}, TERRAFORM)
                self.assertTrue(any(expected in f for f in failures), failures)

    def test_f13_iam_verifier_tracks_pinned_role_across_child_module_inputs(self):
        files = terraform_files(TERRAFORM)
        k8s = TERRAFORM / "modules/kubernetes/main.tf"
        child_dir = TERRAFORM / "modules/extra-iam"
        child_tf = child_dir / "main.tf"

        # Pass pinned EBS CSI role into a child module that attaches a harmless Deny policy.
        caller_snippet = '''
module "extra_iam" {
  source  = "../extra-iam"
  role_id = aws_iam_role.ebs_csi.id
}
'''
        child_source = '''
variable "role_id" {
  type = string
}

resource "aws_iam_role_policy" "extra_deny" {
  name = "extra-deny-describe"
  role = var.role_id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "ec2:DescribeRegions"
      Resource = "*"
    }]
  })
}
'''
        mutated = {**files, k8s: files[k8s] + caller_snippet, child_tf: child_source}
        failures = iam_role_failures(mutated, TERRAFORM)
        self.assertTrue(any("unreviewed role policy on pinned IAM role" in f and "ebs_csi" in f for f in failures), failures)

    def test_f14_f15_f9_gateway_missing_wallet_provider_route_and_capabilities(self):
        base = load_yaml(VALUES)
        gw = deep_merge(base, {"global": {"ingress": {"gatewayApi": {"enabled": True}}}})
        # Keep only wallet-provider and operator-portal enabled for a focused Gateway check.
        for name, cfg in gw["services"].items():
            cfg["enabled"] = name in {"wallet-provider", "operator-portal"}
        wp_route = {
            "kind": "HTTPRoute",
            "metadata": {
                "name": "bgow-wallet-provider-route",
                "namespace": "bg-open-wallet",
                "labels": {"app.kubernetes.io/component": "wallet-provider"},
            },
            "spec": {
                "hostnames": ["wallet-provider.staging.wallet.egov.bg"],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": p}} for p in (
                        "/v1/bootstrap", "/v1/unit/", "/v1/device-evidence/",
                        "/v1/w2w/verifier-provisioning", "/proof-of-age/v1/", "/v1/lifecycle/",
                    )],
                    "backendRefs": [{"name": "bgow-wallet-provider", "port": 8080}],
                }],
            },
        }
        op_docs = []
        for mod_key, (_exp_mod, exp_host, _exp_writes) in sorted(CANONICAL_OPERATOR_MODULES.items()):
            comp = f"operator-portal-{mod_key}"
            svc_name = f"bgow-{comp}"
            op_docs.append({
                "kind": "HTTPRoute",
                "metadata": {
                    "name": f"{svc_name}-route",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": comp},
                    "annotations": {
                        "bgow.eudi.bg/gateway-api-crd-version": "v1.2.1",
                        "bgow.eudi.bg/gateway-api-channel": "experimental",
                        "bgow.eudi.bg/gateway-backend-mtls-client-cert-ref": "bgow-gateway/bgow-operator-backend-client",
                    },
                },
                "spec": {
                    "hostnames": [exp_host],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "sessionPersistence": {
                            "sessionName": f"__Host-bgow-operator-{mod_key}-affinity",
                            "type": "Cookie",
                            "absoluteTimeout": "900s",
                            "cookieConfig": {"lifetimeType": "Permanent"},
                        },
                        "backendRefs": [{"name": svc_name, "port": 8080}],
                    }],
                },
            })
            op_docs.append({
                "apiVersion": "gateway.networking.k8s.io/v1alpha3",
                "kind": "BackendTLSPolicy",
                "metadata": {
                    "name": f"{svc_name}-backend-tls",
                    "namespace": "bg-open-wallet",
                    "labels": {"app.kubernetes.io/component": comp},
                    "annotations": {
                        "bgow.eudi.bg/gateway-api-crd-version": "v1.2.1",
                        "bgow.eudi.bg/gateway-api-channel": "experimental",
                        "bgow.eudi.bg/gateway-backend-mtls-client-cert-ref": "bgow-gateway/bgow-operator-backend-client",
                    },
                },
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": svc_name}],
                    "validation": {
                        "hostname": f"{svc_name}.bg-open-wallet.svc.cluster.local",
                        "caCertificateRefs": [{"group": "", "kind": "Secret", "name": f"{svc_name}-tls"}],
                    },
                },
            })
        all_docs = [wp_route, *op_docs]
        self.assertEqual(_rendered_ingress_failures(all_docs, gw, "bgow", "bg-open-wallet"), [])

        # F14: Removing wallet-provider's HTTPRoute MUST fail (never silently return []).
        without_wp = list(op_docs)
        failures = _rendered_ingress_failures(without_wp, gw, "bgow", "bg-open-wallet")
        self.assertTrue(any("wallet-provider: expected exactly one rendered HTTPRoute (got 0)" in f for f in failures), failures)

        # F15: Using sessionPersistence on Gateway API v1.2 standard channel (without experimental) MUST fail.
        std_docs = copy.deepcopy(all_docs)
        std_docs[1]["metadata"]["annotations"]["bgow.eudi.bg/gateway-api-channel"] = "standard"
        failures = _rendered_ingress_failures(std_docs, gw, "bgow", "bg-open-wallet")
        self.assertTrue(any("experimental channel" in f for f in failures), failures)

        # F9: Missing backend mTLS client cert reference on operator BFF BackendTLSPolicy MUST fail.
        no_mtls = copy.deepcopy(all_docs)
        del no_mtls[2]["metadata"]["annotations"]["bgow.eudi.bg/gateway-backend-mtls-client-cert-ref"]
        failures = _rendered_ingress_failures(no_mtls, gw, "bgow", "bg-open-wallet")
        self.assertTrue(any("OPERATOR_TLS_CLIENT_CA_FILE" in f for f in failures), failures)

    def test_f16_hcl_evaluator_matches_terraform_1_10_5_semantics(self):
        ev = HclEvaluator()
        # 1. Recursive element type unification across tuple/list conditional branches.
        self.assertEqual(ev.evaluate('(true ? [1] : ["2"])[0]'), "1")
        self.assertEqual(ev.evaluate('(true ? [1, 2] : ["3"])[0]'), "1")
        # 2. Recursive collection element conversion before distinct deduplication -> index 1 out of bounds.
        self.assertIsInstance(ev.evaluate('distinct([[1], ["1"]])[1]'), HclFailure)
        self.assertEqual(ev.evaluate('distinct([[1], ["1"]])[0]').items, ("1",))
        # 3. Lazy / selected-branch conditional evaluation does not abort on unselected index error.
        self.assertEqual(ev.evaluate('true ? 1 : [1][2]'), Fraction(1))
        self.assertEqual(ev.evaluate('false ? [1][2] : 1'), Fraction(1))
        self.assertEqual(ev.evaluate('true ? 1 : (["2"])[2]'), Fraction(1))
        # 4. toset deduplicates before tolist -> index 1 out of bounds.
        self.assertIsInstance(ev.evaluate('tolist(toset(["a", "a"]))[1]'), HclFailure)
        self.assertEqual(ev.evaluate('tolist(toset(["b", "a", "a"]))[0]'), "a")
        self.assertEqual(ev.evaluate('tolist(toset(["b", "a", "a"]))[1]'), "b")


class Round25Zone4BlockerTests(unittest.TestCase):
    def test_z4_1_efs_pvc_readwritemany_readonly_mount_and_gid_range(self):
        base = load_yaml(VALUES)
        prod = deep_merge(deep_merge(base, load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        self.assertEqual(render_guard_failures(prod), [])
        # ReadOnlyMany PVC must be rejected on EFS CSI.
        rwx_to_rox = deep_merge(prod, {"services": {"trust-publication": {"archivePvc": {"accessMode": "ReadOnlyMany"}}}})
        failures = render_guard_failures(rwx_to_rox)
        self.assertTrue(any("ReadWriteMany" in f for f in failures), failures)
        # Equal or reversed gidRangeStart/gidRangeEnd must be rejected.
        for bad_end in ("10001", "10000", "0"):
            with self.subTest(gidRangeEnd=bad_end):
                bad_gid = deep_merge(prod, {"global": {"trustArchiveStorage": {"gidRangeEnd": bad_end}}})
                failures = render_guard_failures(bad_gid)
                self.assertTrue(any("gidRangeEnd" in f for f in failures), failures)
        # Rendered check rejects ReadOnlyMany PVC and gidRangeEnd <= gidRangeStart on EFS StorageClass.
        netpol = {"dnsNamespace": "kube-system", "dnsPodSelector": {"k8s-app": "kube-dns"}}
        dns_policy = {
            "kind": "NetworkPolicy",
            "spec": {
                "policyTypes": ["Ingress", "Egress"],
                "egress": [{
                    "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                }],
            },
        }
        archive_files = {
            "BGOW_TRUST_BOOTSTRAP_PATH": ("/etc/bgow/trust-archive/bootstrap.jws", "bootstrap.jws"),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH": ("/etc/bgow/trust-archive/bootstrap-signer.spki", "bootstrap-signer.spki"),
            "BGOW_TRUST_PROJECTION_CHAIN_PATH": ("/etc/bgow/trust-archive/projection-chain.json", "projection-chain.json"),
            "BGOW_TRUST_TIME_CHAIN_PATH": ("/etc/bgow/trust-archive/time-chain.json", "time-chain.json"),
        }
        env = [{"name": "BGOW_TRUST_READ_ONLY", "value": "true"}] + [
            {"name": k, "value": path} for k, (path, _) in archive_files.items()
        ]
        mounts = [
            {"name": "trust-archive", "mountPath": path, "subPath": sub, "readOnly": True}
            for path, sub in archive_files.values()
        ] + [{
            "name": "trust-archive",
            "mountPath": "/etc/bgow/trust-archive/time-chain.json.prepared-final",
            "subPath": "time-chain.json.prepared-final",
            "readOnly": True,
        }]
        pod = {
            "volumes": [{"name": "trust-archive", "persistentVolumeClaim": {"claimName": "bgow-trust-publication-archive", "readOnly": True}}],
            "containers": [{"name": "trust-publication", "env": env, "volumeMounts": mounts}],
        }
        vals = {"global": {"persistence": {"storageClassName": "bgow-encrypted-gp3"}, "trustArchiveStorageClass": "bgow-efs-encrypted"}}
        bad_rox_pvc = {
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "bgow-trust-publication-archive", "namespace": "bg-open-wallet"},
            "spec": {"accessModes": ["ReadOnlyMany"], "storageClassName": "bgow-efs-encrypted"},
        }
        bad_gid_sc = {
            "kind": "StorageClass",
            "metadata": {"name": "bgow-efs-encrypted"},
            "provisioner": "efs.csi.aws.com",
            "parameters": {"provisioningMode": "efs-ap", "fileSystemId": "fs-0123456789abcdef0", "gidRangeStart": "10001", "gidRangeEnd": "10001"},
            "mountOptions": ["tls"],
        }
        failures = _trust_reader_rendered_failures(pod, pod["containers"][0], [dns_policy], netpol, documents=[bad_rox_pvc, bad_gid_sc], values=vals)
        self.assertTrue(any("ReadWriteMany" in f for f in failures), failures)
        self.assertTrue(any("gidRangeEnd > gidRangeStart" in f for f in failures), failures)

    def test_z4_2_terraform_efs_csi_addon_and_least_privilege_iam(self):
        files = terraform_files(TERRAFORM)
        k8s = TERRAFORM / "modules/kubernetes/main.tf"
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        self.assertEqual(iam_role_failures(files, TERRAFORM), [])

        # Removing aws-efs-csi-driver add-on must fail.
        no_addon = files[k8s].replace('addon_name                  = "aws-efs-csi-driver"', 'addon_name                  = "other"', 1)
        failures = infrastructure_failures({**files, k8s: no_addon}, TERRAFORM)
        self.assertTrue(any("aws-efs-csi-driver" in f for f in failures), failures)

        # Wildcard elasticfilesystem:* on EFS CSI policy must fail.
        wildcard_efs = files[k8s].replace('"elasticfilesystem:DeleteAccessPoint"', '"elasticfilesystem:*"', 1)
        failures = iam_role_failures({**files, k8s: wildcard_efs}, TERRAFORM)
        self.assertTrue(any("EFS CSI role" in f for f in failures), failures)

        # Attaching any managed policy to pinned efs_csi role must fail.
        managed_attach = '''
resource "aws_iam_role_policy_attachment" "efs_csi_broad" {
  role       = aws_iam_role.efs_csi.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEFSCSIDriverPolicy"
}
'''
        failures = iam_role_failures({**files, k8s: files[k8s] + managed_attach}, TERRAFORM)
        self.assertTrue(any("EFS CSI role" in f for f in failures), failures)

        # Passing wrong service_account in Pod Identity association must fail.
        wrong_sa = files[k8s].replace('service_account = "efs-csi-controller-sa"', 'service_account = "default"', 1)
        failures = infrastructure_failures({**files, k8s: wrong_sa}, TERRAFORM)
        self.assertTrue(any("efs-csi-controller-sa" in f for f in failures), failures)

    def test_z4_3_nginx_1_29_compatibility_with_store_pkcs11(self):
        base = load_yaml(VALUES)
        prod = deep_merge(deep_merge(base, load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        # Stock ingress-nginx v1.15.1 ships NGINX 1.27.1 which rejects store:pkcs11:.
        bad_ver = deep_merge(prod, {"global": {"ingress": {"hsmEdge": {"nginxVersion": "1.27.1"}}}})
        failures = render_guard_failures(bad_ver)
        self.assertTrue(any("1.29.0" in f for f in failures), failures)

        good_data = {
            "log-format-upstream": "status=$status",
            "allow-snippet-annotations": "false",
            "ssl-protocols": "TLSv1.3",
            "ssl-reject-handshake": "true",
            "http-snippet": "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;",
            "server-snippet": 'ssl_certificate /etc/bgow/edge-tls/fullchain.pem; ssl_certificate_key "store:pkcs11:token=bgow-edge-tls;object=edge-tls-key;type=private";',
        }
        self.assertEqual(
            _check_nginx_controller_data(good_data, hsm_edge=True, label="test", annotations={"bgow.eudi.bg/edge-tls-min-nginx-version": "1.29.0"}),
            [],
        )
        old_nginx_failures = _check_nginx_controller_data(
            good_data, hsm_edge=True, label="test", annotations={"bgow.eudi.bg/edge-tls-min-nginx-version": "1.27.1"},
        )
        self.assertTrue(any("1.29.0" in f for f in old_nginx_failures), old_nginx_failures)

    def test_z4_4_and_6_witness_catalogue_domains_and_cloudhsm_eddsa(self):
        self.assertEqual(CATALOGUE_WITNESS_DOMAINS, {"witness-release-operator", "witness-independent-review", "witness-audit"})
        base = load_yaml(VALUES)
        # Unprefixed domain ("release-operator") mismatches catalogue.json and must fail.
        bad_domain = deep_merge(base, {"services": {"ops-keys-witness-release-operator": {"env": {"BGOW_BROKER_DOMAIN": "release-operator"}}}})
        failures = render_guard_failures(bad_domain)
        self.assertTrue(any("witness-release-operator" in f for f in failures), failures)

        # hsm-slots.yaml using standard CKM_EDDSA on CloudHSM witness slot must fail.
        manifest = load_yaml(HSM_SLOTS)
        production = deep_merge(base, load_yaml(PRODUCTION_VALUES))
        self.assertEqual(hsm_manifest_failures(manifest, production), [])
        std_eddsa = copy.deepcopy(manifest)
        for slot in std_eddsa["slots"]:
            if slot.get("hsm_cluster") == "witness":
                for k in slot["keys"]:
                    if k.get("algorithm") == "EdDSA":
                        k["pkcs11_mechanism"] = "CKM_EDDSA"
        failures = hsm_manifest_failures(std_eddsa, production)
        self.assertTrue(any("CKM_CLOUDHSM_EDDSA" in f for f in failures), failures)

    def test_z4_5_staging_cloudhsm_witness_security_group_policy(self):
        base = load_yaml(VALUES)
        staging_sg = deep_merge(base, {"global": {"hsm": {"witness": {"podSecurityGroupId": "sg-0123456789abcdef0"}}}})
        # Malformed podSecurityGroupId in staging must fail closed too.
        bad_sg = deep_merge(base, {"global": {"hsm": {"witness": {"podSecurityGroupId": "bad-sg"}}}})
        self.assertTrue(any("podSecurityGroupId" in f for f in render_guard_failures(bad_sg)))
        # Missing SecurityGroupPolicies in staging CloudHSM when podSecurityGroupId is configured must fail.
        failures = rendered_deployment_failures([], staging_sg)
        self.assertTrue(any("CloudHSM must render SecurityGroupPolicy for all 3 witness brokers" in f for f in failures), failures)

    def test_z4_7_gateway_api_v1_4_standard_vs_experimental(self):
        self.assertEqual(_expected_backend_tls_policy_api_version("v1.4.0", "standard"), "gateway.networking.k8s.io/v1")
        self.assertEqual(_expected_backend_tls_policy_api_version("v1.4.0", "experimental"), "gateway.networking.k8s.io/v1")
        self.assertEqual(_expected_backend_tls_policy_api_version("v1.2.1", "experimental"), "gateway.networking.k8s.io/v1alpha3")
        self.assertIsNone(_expected_backend_tls_policy_api_version("v1.2.1", "standard"))
        # sessionPersistence is ALWAYS experimental even on v1.4.0.
        self.assertFalse(_gateway_api_session_persistence_capability_valid("v1.4.0", "standard"))
        self.assertTrue(_gateway_api_session_persistence_capability_valid("v1.4.0", "experimental"))

        base = load_yaml(VALUES)
        # v1.4.0 standard with enabled multi-replica operator-portal (needs sessionPersistence) must fail.
        bad_gw = deep_merge(base, {"global": {"ingress": {"gatewayApi": {"enabled": True, "crdVersion": "v1.4.0", "channel": "standard"}}}})
        failures = render_guard_failures(bad_gw)
        self.assertTrue(any("experimental" in f for f in failures), failures)

        # Rendered v1alpha3 BackendTLSPolicy under v1.4.0 standard must fail.
        prod = deep_merge(deep_merge(base, load_yaml(PRODUCTION_VALUES)), load_yaml(CI_FIXTURE))
        prod_gw = deep_merge(prod, {"global": {"ingress": {"gatewayApi": {"enabled": True, "crdVersion": "v1.4.0", "channel": "standard"}}}})
        for svc_name, cfg in prod_gw["services"].items():
            cfg["enabled"] = (svc_name == "trust-publication")
        route = {
            "kind": "HTTPRoute",
            "metadata": {
                "name": "bgow-trust-publication-route",
                "namespace": "bg-open-wallet",
                "labels": {"app.kubernetes.io/component": "trust-publication"},
            },
            "spec": {
                "hostnames": ["trust.wallet.egov.bg"],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                    "backendRefs": [{"name": "bgow-trust-publication", "port": 8080}],
                }],
            },
        }
        btp_v1 = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {
                "name": "bgow-trust-publication-backend-tls",
                "namespace": "bg-open-wallet",
                "labels": {"app.kubernetes.io/component": "trust-publication"},
                "annotations": {"bgow.eudi.bg/gateway-api-crd-version": "v1.4.0", "bgow.eudi.bg/gateway-api-channel": "standard"},
            },
            "spec": {
                "targetRefs": [{"group": "", "kind": "Service", "name": "bgow-trust-publication"}],
                "validation": {"hostname": "bgow-trust-publication.bg-open-wallet.svc.cluster.local", "caCertificateRefs": [{"group": "", "kind": "Secret", "name": "bgow-trust-publication-tls"}]},
            },
        }
        self.assertEqual(_rendered_ingress_failures([route, btp_v1], prod_gw, "bgow", "bg-open-wallet"), [])
        btp_v1alpha3 = {**btp_v1, "apiVersion": "gateway.networking.k8s.io/v1alpha3"}
        failures = _rendered_ingress_failures([route, btp_v1alpha3], prod_gw, "bgow", "bg-open-wallet")
        self.assertTrue(any("gateway.networking.k8s.io/v1" in f for f in failures), failures)

    def test_z4_8_operator_portal_backend_8444_egress(self):
        base = load_yaml(VALUES)
        self.assertEqual(render_guard_failures(base), [])
        for mod_key in CANONICAL_OPERATOR_MODULES:
            with self.subTest(module=mod_key):
                missing_8444 = deep_merge(base, {"services": {"operator-portal": {"modules": {mod_key: {"extraEgress": []}}}}})
                failures = render_guard_failures(missing_8444)
                self.assertTrue(any("8444" in f for f in failures), failures)
        # Wildcard podSelector {} or 0.0.0.0/0 must not satisfy _has_operator_backend_egress.
        self.assertFalse(_has_operator_backend_egress([{"to": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8444}]}]))
        self.assertFalse(_has_operator_backend_egress([{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"protocol": "TCP", "port": 8444}]}]))
        self.assertTrue(_has_operator_backend_egress([{"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "operator-backend"}}}], "ports": [{"protocol": "TCP", "port": 8444}]}]))

    def test_z4_9_postgres_log_line_prefix_strips_connection_metadata(self):
        files = terraform_files(TERRAFORM)
        pg = TERRAFORM / "modules/postgres-ha/main.tf"
        self.assertEqual(infrastructure_failures(files, TERRAFORM), [])
        # Missing log_line_prefix must fail.
        no_prefix = re.sub(r'\s*parameter\s*\{\s*name\s*=\s*"log_line_prefix"[^}]*\}', "", files[pg], count=1)
        self.assertNotEqual(no_prefix, files[pg])
        failures = infrastructure_failures({**files, pg: no_prefix}, TERRAFORM)
        self.assertTrue(any("log_line_prefix" in f for f in failures), failures)
        # Any prefix containing %r, %h, %u, or %d must fail.
        for bad_prefix in ("%t:%r:%u@%d:[%p]:", "%m [%p] %r ", "%m [%p] %h ", "%m [%p] %u ", "%m [%p] %d "):
            with self.subTest(prefix=bad_prefix):
                mutated = files[pg].replace('value        = "%m [%p] "', f'value        = "{bad_prefix}"', 1)
                self.assertNotEqual(mutated, files[pg])
                failures = infrastructure_failures({**files, pg: mutated}, TERRAFORM)
                self.assertTrue(any("log_line_prefix" in f for f in failures), failures)


if __name__ == "__main__":
    unittest.main()
