output "vpc_id" {
  description = "Isolated sovereign VPC identifier."
  value       = module.network.vpc_id
}

output "service_subnet_ids" {
  description = "Private subnets hosting Kubernetes application workloads."
  value       = module.network.service_subnet_ids
}

output "data_subnet_ids" {
  description = "Isolated private subnets hosting PostgreSQL 18 HA nodes."
  value       = module.network.data_subnet_ids
}

output "hsm_subnet_ids" {
  description = "Air-gapped private subnets hosting FIPS 140-3 Level 3 hardware HSM nodes."
  value       = module.network.hsm_subnet_ids
}

output "kubernetes_cluster_name" {
  description = "Sovereign Kubernetes cluster name."
  value       = module.kubernetes.cluster_name
}

output "kubernetes_private_endpoint" {
  description = "Private-only Kubernetes API server endpoint."
  value       = module.kubernetes.cluster_endpoint
}

output "kubernetes_etcd_kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting Kubernetes etcd secrets."
  value       = module.kubernetes.etcd_kms_key_arn
}

output "postgres_endpoint" {
  description = "HA PostgreSQL 18 TLS 1.3-only writer endpoint."
  value       = module.postgres_ha.db_endpoint
}

output "postgres_kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting PostgreSQL storage and automated backups."
  value       = module.postgres_ha.kms_key_arn
}

output "hsm_cluster_id" {
  description = "Hardware PKCS#11 HSM cluster identifier."
  value       = module.hsm_pkcs11.hsm_cluster_id
}

output "hsm_pkcs11_endpoints" {
  description = "Private IP addresses of hardware HSM cluster appliances for PKCS#11 HA."
  value       = module.hsm_pkcs11.hsm_eni_ips
}

output "hsm_mtls_client_ca_pem" {
  description = "Internal mTLS CA certificate PEM authenticating Kubernetes workloads to the HSM cluster."
  value       = module.hsm_pkcs11.hsm_mtls_ca_cert_pem
}
