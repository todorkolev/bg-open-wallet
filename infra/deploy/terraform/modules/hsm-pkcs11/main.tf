# Production FIPS 140-3 Level 3 / Common Criteria EAL4+ Hardware HSM Module
# Provisions a dedicated multi-AZ hardware HSM cluster for PKCS#11 signing partitions
# and generates the mTLS client PKI authenticating BGOW Kubernetes services to the HSM.
# SoftHSM is strictly prohibited and rejected by input validation.

variable "name_prefix" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "hsm_subnet_ids" {
  type = list(string)
}

variable "hsm_security_group_id" {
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
  default = 2

  validation {
    condition     = var.hsm_node_count >= 2
    error_message = "At least 2 hardware HSM nodes are required for HA PKCS#11 partition resilience."
  }
}

variable "spiffe_trust_domain" {
  type = string
}

resource "aws_cloudhsm_v2_cluster" "this" {
  hsm_type                   = var.hsm_type
  subnet_ids                 = var.hsm_subnet_ids
  mode                       = "FIPS"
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

# Dedicated internal mTLS CA used exclusively to authenticate PKCS#11 client pods to the HSM cluster.
resource "tls_private_key" "hsm_mtls_ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "hsm_mtls_ca" {
  private_key_pem = tls_private_key.hsm_mtls_ca.private_key_pem
  is_ca_certificate = true

  subject {
    common_name  = "${var.name_prefix}-hsm-pkcs11-mtls-ca"
    organization = "Bulgarian Open Wallet Trust Operations"
    country      = "BG"
  }

  validity_period_hours = 43800
  allowed_uses = [
    "cert_signing",
    "crl_signing",
    "digital_signature",
  ]
}

# mTLS client certificate for PKCS#11 cluster authentication (ECDSA P-384).
resource "tls_private_key" "hsm_mtls_client" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_cert_request" "hsm_mtls_client" {
  private_key_pem = tls_private_key.hsm_mtls_client.private_key_pem

  subject {
    common_name  = "pkcs11-client.${var.spiffe_trust_domain}"
    organization = "Bulgarian Open Wallet"
    country      = "BG"
  }

  uris = [
    "spiffe://${var.spiffe_trust_domain}/ns/bg-open-wallet/hsm-client"
  ]
}

resource "tls_locally_signed_cert" "hsm_mtls_client" {
  cert_request_pem      = tls_cert_request.hsm_mtls_client.cert_request_pem
  ca_private_key_pem    = tls_private_key.hsm_mtls_ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.hsm_mtls_ca.cert_pem
  validity_period_hours = 8760

  allowed_uses = [
    "client_auth",
    "digital_signature",
  ]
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

output "hsm_mtls_ca_cert_pem" {
  value = tls_self_signed_cert.hsm_mtls_ca.cert_pem
}

output "hsm_mtls_client_cert_pem" {
  value = tls_locally_signed_cert.hsm_mtls_client.cert_pem
}
