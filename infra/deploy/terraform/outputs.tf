output "service_ipv4_cidr" {
  value = module.kubernetes.service_ipv4_cidr
}

output "witness_pod_security_group_id" {
  description = "Set global.hsm.witness.podSecurityGroupId in the production chart."
  value       = module.network.witness_pod_security_group_id
}

output "vpc_id" {
  description = "Isolated sovereign VPC identifier."
  value       = module.network.vpc_id
}

output "nat_subnet_ids" {
  description = "Public NAT gateway subnets for symmetric inspected egress via Network Firewall (never used for ALB/NLB)."
  value       = module.network.nat_subnet_ids
}

output "ingress_lb_subnet_ids" {
  description = "Dedicated public ALB/NLB ingress subnets tagged kubernetes.io/role/elb=1 routing directly to services via VPC local route."
  value       = module.network.ingress_lb_subnet_ids
}

output "interface_vpc_endpoint_ids" {
  description = "PrivateLink VPC Interface Endpoint IDs for EKS bootstrap, ECR, STS, EC2, CloudWatch Logs, and Secrets Manager."
  value       = module.network.interface_vpc_endpoint_ids
}

output "s3_vpc_endpoint_id" {
  description = "S3 Gateway VPC Endpoint ID attached to services route tables for private ECR layer pulls."
  value       = module.network.s3_vpc_endpoint_id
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

output "kubernetes_workload_namespace" {
  description = "Target Kubernetes namespace for Helm/Kubernetes deployment stage."
  value       = module.kubernetes.workload_namespace
}

output "kubernetes_network_policy_enforcing_mode" {
  description = "VPC CNI network policy enforcing mode: \"standard\" until platform_network_policies_installed = true, then \"strict\"."
  value       = module.kubernetes.network_policy_enforcing_mode
}

output "postgres_endpoint" {
  description = "HA PostgreSQL 18 TLS 1.3-only writer endpoint."
  value       = module.postgres_ha.db_endpoint
}

output "postgres_kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting PostgreSQL storage, master secret, and automated backups."
  value       = module.postgres_ha.kms_key_arn
}

output "postgres_master_user_secret_arn" {
  description = "AWS Secrets Manager ARN holding the RDS-managed PostgreSQL master credentials."
  value       = module.postgres_ha.master_user_secret_arn
}

output "hsm_cluster_id" {
  description = "Main hardware PKCS#11 HSM cluster identifier (all HSM-authorized services except witness-service)."
  value       = module.hsm_pkcs11.hsm_cluster_id
}

output "hsm_cluster_security_group_id" {
  description = "AWS CloudHSM v2 cluster security group identifier wired to Kubernetes workers on TCP 2223-2225."
  value       = module.hsm_pkcs11.hsm_security_group_id
}

output "hsm_pkcs11_endpoints" {
  description = "Private IP addresses of hardware HSM cluster appliances for PKCS#11 HA."
  value       = module.hsm_pkcs11.hsm_eni_ips
}

output "witness_hsm_cluster_id" {
  description = "Independent witness hardware HSM cluster identifier (separate CloudHSM v2 cluster, own CSR/activation and credentials)."
  value       = module.hsm_pkcs11.witness_hsm_cluster_id
}

output "witness_hsm_cluster_security_group_id" {
  description = "Witness AWS CloudHSM v2 cluster security group identifier wired to Kubernetes workers on TCP 2223-2225."
  value       = module.hsm_pkcs11.witness_hsm_security_group_id
}

output "witness_hsm_pkcs11_endpoints" {
  description = "Private IP addresses of the witness HSM appliances (set Helm global.hsm.witness.clusterCidrs to these /32s)."
  value       = module.hsm_pkcs11.witness_hsm_eni_ips
}

output "hsm_service_cluster_assignment" {
  description = "Which HSM cluster (main or witness) each HSM-authorized service is bound to."
  value       = module.hsm_pkcs11.hsm_service_cluster_assignment
}

output "kubernetes_vpc_cni_addon_version" {
  description = "Pinned Amazon VPC CNI add-on version (network policy enforcement enabled)."
  value       = module.kubernetes.vpc_cni_addon_version
}

output "hsm_spiffe_client_identities" {
  description = "Per-service SPIRE X.509-SVID SPIFFE IDs authorized for HSM partitions (zero private keys stored in Terraform state)."
  value       = module.hsm_pkcs11.hsm_spiffe_client_identities
}

output "hsm_mtls_secret_names" {
  description = "Per-service Kubernetes Secret names (<release>-<service>-hsm-mtls) populated out-of-band by SPIRE/PKI."
  value       = module.hsm_pkcs11.hsm_mtls_secret_names
}

output "kubernetes_pv_kms_key_arn" {
  description = "Customer-managed KMS key ARN for encrypted StatefulSet volumes (Helm global.persistence.storageClass.kmsKeyId)."
  value       = module.kubernetes.pv_kms_key_arn
}

output "kubernetes_ebs_csi_addon_version" {
  description = "Pinned Amazon EBS CSI driver managed add-on version."
  value       = module.kubernetes.ebs_csi_addon_version
}

output "kubernetes_efs_csi_addon_version" {
  description = "Pinned Amazon EFS CSI driver managed add-on version."
  value       = module.kubernetes.efs_csi_addon_version
}

output "trust_archive_efs_id" {
  description = "KMS-encrypted Amazon EFS filesystem ID for the sealed trust archive (Helm global.trustArchiveStorage.fileSystemId, ReadWriteMany PVC mounted readOnly: true)."
  value       = module.kubernetes.trust_archive_efs_id
}
