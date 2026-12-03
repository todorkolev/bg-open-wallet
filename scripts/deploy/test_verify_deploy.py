import unittest
from pathlib import Path

from verify_deploy import (
    cross_module_witness_rule_failures,
    terraform_reference_failures,
)


ROOT = Path("/terraform-test")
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
    def failures(self, parent, child):
        return cross_module_witness_rule_failures({
            ROOT / "main.tf": NETWORK_CALL + parent,
            ROOT / "modules/network/main.tf": NETWORK,
            ROOT / "relay/main.tf": child,
        }, ROOT)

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


class ImportAddressTests(unittest.TestCase):
    def failures(self, address, identifier="each.value.id"):
        return terraform_reference_failures({
            ROOT / "main.tf": f'''
module "child" {{
  source   = "./child"
  for_each = {{ example = true }}
}}
resource "aws_s3_bucket" "fixture" {{}}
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
            ("aws_s3_bucket.fixture[each.index]", "each.value.id"),
            ("aws_s3_bucket.fixture[each.key]", "each.index"),
            ("aws_s3_bucket.fixture[each.key]", "each.unknown"),
        ):
            with self.subTest(address=address, identifier=identifier):
                failures = self.failures(address, identifier)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn("import may reference only each.key or each.value", failures[0])


if __name__ == "__main__":
    unittest.main()
