# Production FIPS 140-3 Level 3 / Common Criteria EAL4+ Hardware HSM Module
# Provisions a dedicated AWS CloudHSM v2 cluster for PKCS#11 signing partitions
# (TCP 2223-2225, /opt/cloudhsm/lib/libcloudhsm_pkcs11.so).
# SoftHSM is strictly prohibited and rejected by input validation.
#
# Two-step AWS CloudHSM v2 bootstrap:
#   1. Initial apply uses hsm_node_count = 1 so AWS CloudHSM v2 creates the initial
#      uninitialized HSM and emits the cluster CSR.
#   2. Sign the CSR under dual-control key ceremony (see infra/deploy/hsm/README.md)
#      and activate the cluster out-of-band.
#   3. Raise hsm_node_count to >= 2 (2 or 3 across AZs) and re-apply for production HA.
#
# Per-service mTLS Workload Identity (Zero Private Keys in terraform.tfstate):
#   Private keys are NEVER generated in Terraform. Each HSM-authorized microservice
#   authenticates with its own SPIRE X.509-SVID identity (matching authorized_spiffe_ids
#   in infra/deploy/hsm/hsm-slots.yaml) mounted via its dedicated per-service Kubernetes
#   Secret (<release>-<service>-hsm-mtls, defaultMode: 0440).
#
# Independent witness HSM cluster:
#   AWS CloudHSM v2 exposes a single PKCS#11 slot per cluster, so per-service isolation inside
#   the main cluster is by distinct Crypto User (CU) credentials and CU key ownership, not by
#   partitions. The transparency witness must remain independent of the log operator, so
#   witness-service is bound to a SEPARATE CloudHSM v2 cluster ("witness") with its own
#   cluster CSR, activation ceremony, Crypto Officer and CU credentials, and security group.
#   Neither cluster's credentials or keys are ever shared with the other.

variable "name_prefix" {
  type = string
}

variable "hsm_subnet_ids" {
  type = list(string)
}

variable "witness_hsm_subnet_ids" {
  type = list(string)
}

variable "witness_pod_security_group_id" {
  type = string
}

variable "kubernetes_security_group_id" {
  type = string
}

variable "eks_cluster_security_group_id" {
  type = string
}

variable "hsm_type" {
  type = string

  validation {
    condition     = !can(regex("(?i)soft", var.hsm_type))
    error_message = "SoftHSM is prohibited; hsm_type must specify a certified hardware HSM appliance."
  }
}

variable "hsm_node_count" {
  type    = number
  default = 1

  validation {
    condition     = var.hsm_node_count >= 1 && var.hsm_node_count <= 3
    error_message = "hsm_node_count must be between 1 (initial CloudHSM v2 cluster bootstrap prior to CSR signing and activation) and 3 (multi-AZ HA)."
  }
}

variable "witness_hsm_node_count" {
  type    = number
  default = 1

  validation {
    condition     = var.witness_hsm_node_count >= 1 && var.witness_hsm_node_count <= 3
    error_message = "witness_hsm_node_count must be between 1 (initial witness cluster bootstrap) and 3."
  }
}

variable "spiffe_trust_domain" {
  type = string
}

variable "workload_namespace" {
  type    = string
  default = "bg-open-wallet"
}

variable "release_fullname" {
  type    = string
  default = "bgow"
}

locals {
  # Direct HSM PKCS#11 access is reserved exclusively for the typed OPS-KEYS brokers
  # (main cluster broker and the 3 independent per-domain witness brokers); application
  # workloads never hold HSM client credentials, PINs, or PKCS#11 sessions.
  hsm_authorized_services = [
    "ops-keys",
    "ops-keys-witness-release-operator",
    "ops-keys-witness-independent-review",
    "ops-keys-witness-audit",
  ]

  # Mirror Helm's bg-open-wallet.suffixedName (limit = 63) so long release prefixes produce the
  # exact ServiceAccount (SPIFFE ID) and mTLS Secret names rendered by the chart.
  hsm_service_account_names = {
    for svc in local.hsm_authorized_services :
    svc => (
      length("${var.release_fullname}-${svc}") > 63
      ? "${trim(substr(var.release_fullname, 0, 53 - length(svc)), "-")}-${substr(sha256("${var.release_fullname}-${svc}"), 0, 8)}-${svc}"
      : "${var.release_fullname}-${svc}"
    )
  }

  hsm_spiffe_client_identities = {
    for svc in local.hsm_authorized_services :
    svc => "spiffe://${var.spiffe_trust_domain}/ns/${var.workload_namespace}/sa/${local.hsm_service_account_names[svc]}"
  }

  hsm_mtls_secret_names = {
    for svc in local.hsm_authorized_services :
    svc => (
      length("${var.release_fullname}-${svc}-hsm-mtls") > 63
      ? "${trim(substr(var.release_fullname, 0, 53 - length("${svc}-hsm-mtls")), "-")}-${substr(sha256("${var.release_fullname}-${svc}-hsm-mtls"), 0, 8)}-${svc}-hsm-mtls"
      : "${var.release_fullname}-${svc}-hsm-mtls"
    )
  }

  witness_hsm_services = [
    "ops-keys-witness-release-operator",
    "ops-keys-witness-independent-review",
    "ops-keys-witness-audit",
  ]

  hsm_service_cluster_assignment = {
    for svc in local.hsm_authorized_services :
    svc => contains(local.witness_hsm_services, svc) ? "witness" : "main"
  }
}

resource "aws_cloudhsm_v2_cluster" "this" {
  hsm_type   = var.hsm_type
  subnet_ids = var.hsm_subnet_ids
  mode       = "FIPS"

  # Backup retention is NOT a Terraform argument of aws_cloudhsm_v2_cluster (the
  # aws provider rejects backup_retention_policy). It is set out-of-band after
  # cluster creation: see infra/deploy/hsm/README.md section 4.

  tags = {
    Name          = "${var.name_prefix}-fips-hsm-cluster"
    Certification = "FIPS-140-3-L3-CC-EAL4+"
    SoftHsmBanned = "true"
  }
}

resource "aws_cloudhsm_v2_hsm" "nodes" {
  count      = var.hsm_node_count
  cluster_id = aws_cloudhsm_v2_cluster.this.cluster_id
  subnet_id  = var.hsm_subnet_ids[count.index % length(var.hsm_subnet_ids)]
}

# Independent witness cluster: separate cluster CSR, activation, CO/CU credentials and SG.
# AWS CloudHSM v2 supports Ed25519 (CKM_CLOUDHSM_EDDSA in AWS CloudHSM Client SDK 5 for C2SP
# tlog-cosignature v1.0.1 type-0x04, docs/components/svc-wit.md) ONLY on hsm2m.medium clusters
# configured in NON_FIPS mode; FIPS-mode CloudHSM clusters do not expose Ed25519 signing
# mechanisms. The main cluster (ECDSA P-256/P-384 only) remains mode = "FIPS".
resource "aws_cloudhsm_v2_cluster" "witness" {
  hsm_type   = "hsm2m.medium"
  subnet_ids = var.witness_hsm_subnet_ids
  mode       = "NON_FIPS"

  # Backup retention is NOT a Terraform argument of aws_cloudhsm_v2_cluster (the
  # aws provider rejects backup_retention_policy). It is set out-of-band after
  # cluster creation: see infra/deploy/hsm/README.md section 4.

  tags = {
    Name           = "${var.name_prefix}-hsm-witness-cluster"
    Mode           = "NON_FIPS"
    Ed25519Capable = "true"
    SoftHsmBanned  = "true"
    Role           = "transparency-witness"
  }
}

resource "aws_cloudhsm_v2_hsm" "witness_nodes" {
  count      = var.witness_hsm_node_count
  cluster_id = aws_cloudhsm_v2_cluster.witness.cluster_id
  subnet_id  = var.witness_hsm_subnet_ids[(count.index + 1) % length(var.witness_hsm_subnet_ids)]
}

# Wire the AWS CloudHSM v2 cluster-managed security group to accept PKCS#11 client
# traffic on TCP 2223-2225 from both the Kubernetes worker SG and EKS cluster SG.
resource "aws_security_group_rule" "cloudhsm_ingress_from_k8s_workers" {
  type                     = "ingress"
  description              = "AWS CloudHSM v2 PKCS#11 mTLS (TCP 2223-2225) from Kubernetes worker nodes"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = aws_cloudhsm_v2_cluster.this.security_group_id
  source_security_group_id = var.kubernetes_security_group_id
}

resource "aws_security_group_rule" "cloudhsm_ingress_from_eks_cluster" {
  type                     = "ingress"
  description              = "AWS CloudHSM v2 PKCS#11 mTLS (TCP 2223-2225) from EKS cluster-managed security group"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = aws_cloudhsm_v2_cluster.this.security_group_id
  source_security_group_id = var.eks_cluster_security_group_id
}

resource "aws_security_group_rule" "k8s_workers_egress_to_cloudhsm_cluster" {
  type                     = "egress"
  description              = "AWS CloudHSM v2 PKCS#11 mTLS egress (TCP 2223-2225) to CloudHSM cluster SG"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = var.kubernetes_security_group_id
  source_security_group_id = aws_cloudhsm_v2_cluster.this.security_group_id
}

# CloudHSM creates a separate group per cluster with self-only synchronization rules.
# The witness client has a branch ENI with its own SG, attached by a SecurityGroupPolicy.
resource "aws_security_group_rule" "witness_cloudhsm_ingress_from_witness_pods" {
  type                     = "ingress"
  description              = "PKCS#11 mTLS from the witness workload"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = aws_cloudhsm_v2_cluster.witness.security_group_id
  source_security_group_id = var.witness_pod_security_group_id
}

resource "aws_security_group_rule" "witness_pods_egress_to_witness_cloudhsm" {
  type                     = "egress"
  description              = "PKCS#11 mTLS exclusively to the witness cluster"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = var.witness_pod_security_group_id
  source_security_group_id = aws_cloudhsm_v2_cluster.witness.security_group_id
}

output "hsm_cluster_id" {
  value = aws_cloudhsm_v2_cluster.this.cluster_id
}

output "hsm_security_group_id" {
  value = aws_cloudhsm_v2_cluster.this.security_group_id
}

output "hsm_eni_ips" {
  value = aws_cloudhsm_v2_hsm.nodes[*].ip_address
}

output "hsm_spiffe_client_identities" {
  description = "Per-service SPIRE X.509-SVID SPIFFE IDs authorized for HSM partitions (zero private keys in Terraform state)."
  value       = local.hsm_spiffe_client_identities
}

output "hsm_mtls_secret_names" {
  description = "Per-service Kubernetes Secret names (<release>-<service>-hsm-mtls) matching Helm Deployment mounts."
  value       = local.hsm_mtls_secret_names
}

output "witness_hsm_cluster_id" {
  value = aws_cloudhsm_v2_cluster.witness.cluster_id
}

output "witness_hsm_security_group_id" {
  value = aws_cloudhsm_v2_cluster.witness.security_group_id
}

output "witness_hsm_eni_ips" {
  value = aws_cloudhsm_v2_hsm.witness_nodes[*].ip_address
}

output "hsm_service_cluster_assignment" {
  description = "HSM cluster (main or witness) each HSM-authorized service is bound to."
  value       = local.hsm_service_cluster_assignment
}
