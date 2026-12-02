provider "aws" {
  region = var.sovereign_region

  default_tags {
    tags = {
      Project     = "bg-open-wallet"
      Environment = var.environment
      ManagedBy   = "terraform"
      Compliance  = "eIDAS2-ARF-BGOW"
    }
  }
}

locals {
  name_prefix = "bgow-${var.environment}"
}

module "network" {
  source = "./modules/network"

  name_prefix               = local.name_prefix
  vpc_cidr                  = var.vpc_cidr
  availability_zones        = var.availability_zones
  allowed_egress_domains    = var.allowed_egress_domains
  container_registry_domain = var.container_registry_domain
}

module "kubernetes" {
  source = "./modules/kubernetes"

  name_prefix              = local.name_prefix
  kubernetes_version       = var.kubernetes_version
  service_subnet_ids       = module.network.service_subnet_ids
  cluster_security_grp     = module.network.kubernetes_security_group_id
  worker_network_ready_ids = module.network.worker_network_ready_ids
  workload_namespace       = var.workload_namespace
}

module "postgres_ha" {
  source = "./modules/postgres-ha"

  name_prefix           = local.name_prefix
  engine_version        = var.postgres_engine_version
  instance_class        = var.postgres_instance_class
  data_subnet_ids       = module.network.data_subnet_ids
  db_security_group_id  = module.network.data_security_group_id
  backup_retention_days = 35
  deletion_protection   = var.environment == "production"
  final_snapshot_suffix = var.postgres_final_snapshot_suffix
}

module "hsm_pkcs11" {
  source = "./modules/hsm-pkcs11"

  name_prefix                   = local.name_prefix
  hsm_subnet_ids                = module.network.hsm_subnet_ids
  kubernetes_security_group_id  = module.network.kubernetes_security_group_id
  eks_cluster_security_group_id = module.kubernetes.cluster_security_group_id
  hsm_type                      = var.hsm_vendor_type
  hsm_node_count                = var.hsm_node_count
  spiffe_trust_domain           = var.environment == "production" ? "prod.bgow.eudi.bg" : "staging.bgow.eudi.bg"
  workload_namespace            = var.workload_namespace
  release_fullname              = var.helm_release_fullname
}

# Permit the EKS cluster-managed security group in addition to the launch-template
# worker security group so pods and control-plane ENIs can reach PostgreSQL and HSM tiers.
resource "aws_security_group_rule" "data_ingress_from_eks_cluster_sg" {
  type                     = "ingress"
  description              = "PostgreSQL TLS 1.3 from EKS cluster-managed security group"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = module.network.data_security_group_id
  source_security_group_id = module.kubernetes.cluster_security_group_id
}

resource "aws_security_group_rule" "hsm_cloudhsm_ingress_from_eks_cluster_sg" {
  type                     = "ingress"
  description              = "AWS CloudHSM v2 PKCS#11 mTLS from EKS cluster-managed security group"
  from_port                = 2223
  to_port                  = 2225
  protocol                 = "tcp"
  security_group_id        = module.network.hsm_security_group_id
  source_security_group_id = module.kubernetes.cluster_security_group_id
}

resource "aws_security_group_rule" "hsm_luna_ingress_from_eks_cluster_sg" {
  type                     = "ingress"
  description              = "On-premises sovereign HSM PKCS#11 mTLS (TCP 1792) from EKS cluster-managed security group"
  from_port                = 1792
  to_port                  = 1792
  protocol                 = "tcp"
  security_group_id        = module.network.hsm_security_group_id
  source_security_group_id = module.kubernetes.cluster_security_group_id
}

resource "aws_security_group_rule" "vpc_endpoints_ingress_from_eks_cluster_sg" {
  type                     = "ingress"
  description              = "HTTPS (TCP 443) to AWS PrivateLink VPC Interface Endpoints from EKS cluster-managed security group"
  from_port                = 443
  to_port                  = 443
  protocol                 = "tcp"
  security_group_id        = module.network.vpc_endpoints_security_group_id
  source_security_group_id = module.kubernetes.cluster_security_group_id
}
