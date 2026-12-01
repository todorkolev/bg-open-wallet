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

  name_prefix            = local.name_prefix
  vpc_cidr               = var.vpc_cidr
  availability_zones     = var.availability_zones
  allowed_egress_domains = var.allowed_egress_domains
}

module "kubernetes" {
  source = "./modules/kubernetes"

  name_prefix          = local.name_prefix
  kubernetes_version   = var.kubernetes_version
  vpc_id               = module.network.vpc_id
  service_subnet_ids   = module.network.service_subnet_ids
  cluster_security_grp = module.network.kubernetes_security_group_id
}

module "postgres_ha" {
  source = "./modules/postgres-ha"

  name_prefix             = local.name_prefix
  engine_version          = var.postgres_engine_version
  instance_class          = var.postgres_instance_class
  vpc_id                  = module.network.vpc_id
  data_subnet_ids         = module.network.data_subnet_ids
  db_security_group_id    = module.network.data_security_group_id
  backup_retention_days   = 35
  deletion_protection     = var.environment == "production"
}

module "hsm_pkcs11" {
  source = "./modules/hsm-pkcs11"

  name_prefix           = local.name_prefix
  vpc_id                = module.network.vpc_id
  hsm_subnet_ids        = module.network.hsm_subnet_ids
  hsm_security_group_id = module.network.hsm_security_group_id
  hsm_type              = var.hsm_vendor_type
  hsm_node_count        = var.hsm_node_count
  spiffe_trust_domain   = var.environment == "production" ? "prod.bgow.eudi.bg" : "staging.bgow.eudi.bg"
}
