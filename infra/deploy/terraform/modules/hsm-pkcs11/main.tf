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

variable "name_prefix" {
  type = string
}

variable "hsm_subnet_ids" {
  type = list(string)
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
  hsm_authorized_services = [
    "pid-provider",
    "attestation-provider",
    "wallet-provider",
    "wallet-unit-services",
    "trust-publication",
    "rp-registry",
    "status-service",
    "transparency-service",
    "witness-service",
  ]

  hsm_spiffe_client_identities = {
    for svc in local.hsm_authorized_services :
    svc => "spiffe://${var.spiffe_trust_domain}/ns/${var.workload_namespace}/sa/${var.release_fullname}-${svc}"
  }

  hsm_mtls_secret_names = {
    for svc in local.hsm_authorized_services :
    svc => "${var.release_fullname}-${svc}-hsm-mtls"
  }
}

resource "aws_cloudhsm_v2_cluster" "this" {
  hsm_type   = var.hsm_type
  subnet_ids = var.hsm_subnet_ids
  mode       = "FIPS"

  backup_retention_policy {
    type  = "DAYS"
    value = 90
  }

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
