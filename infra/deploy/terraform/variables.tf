variable "environment" {
  description = "Deployment environment identifier (staging or production)."
  type        = string
  default     = "production"

  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be either 'staging' or 'production'."
  }
}

variable "sovereign_region" {
  description = "EU/EEA sovereign cloud region hosting BG Open Wallet (Bulgaria/EU data residency)."
  type        = string
  default     = "eu-central-1"

  validation {
    condition     = startswith(var.sovereign_region, "eu-")
    error_message = "sovereign_region must be an EU region (eu-*) to satisfy Bulgarian/EU eIDAS 2.0 data residency."
  }
}

variable "availability_zones" {
  description = "At least three availability zones for HA Kubernetes, PostgreSQL 18, and HSM cluster nodes."
  type        = list(string)
  default     = ["eu-central-1a", "eu-central-1b", "eu-central-1c"]

  validation {
    condition     = length(var.availability_zones) >= 3
    error_message = "At least 3 availability zones are required for production HA."
  }
}

variable "vpc_cidr" {
  description = "Primary VPC CIDR block partitioned into isolated services, data, HSM, firewall, public NAT, and public ingress LB subnets."
  type        = string
  default     = "10.50.0.0/16"
}

variable "kubernetes_version" {
  description = "Target Kubernetes control plane version (EKS standard support; >= 1.30 with PodSecurity Admission restricted). AL2023 node AMIs are required from 1.33 onward."
  type        = string
  default     = "1.33"

  validation {
    condition     = can(regex("^1\\.(3[0-9]|[4-9][0-9])$", var.kubernetes_version))
    error_message = "kubernetes_version must be a 1.MINOR string >= 1.30."
  }
}

variable "vpc_cni_addon_version" {
  description = "Pinned Amazon VPC CNI managed add-on version deployed with enableNetworkPolicy=true (NetworkPolicy enforcement)."
  type        = string
  default     = "v1.19.5-eksbuild.1"
}

variable "ebs_csi_addon_version" {
  description = "Pinned Amazon EBS CSI driver managed add-on version (encrypted StatefulSet volumes)."
  type        = string
  default     = "v1.44.0-eksbuild.1"
}

variable "efs_csi_addon_version" {
  description = "Pinned Amazon EFS CSI driver managed add-on version (encrypted multi-replica sealed trust archive)."
  type        = string
  default     = "v2.1.8-eksbuild.1"
}

variable "pod_identity_agent_addon_version" {
  description = "Pinned Amazon EKS Pod Identity Agent managed add-on version."
  type        = string
  default     = "v1.3.7-eksbuild.2"
}

variable "platform_network_policies_installed" {
  description = "Two-step NetworkPolicy bootstrap: leave false on the first apply (VPC CNI enforcing mode \"standard\"), apply infra/deploy/k8s/platform-network-policies.yaml, then set true to switch the VPC CNI to \"strict\" enforcing mode (see infra/deploy/README.md)."
  type        = bool
  default     = false
}

variable "postgres_engine_version" {
  description = "PostgreSQL 18 major/minor engine version."
  type        = string
  default     = "18.4"

  validation {
    condition     = startswith(var.postgres_engine_version, "18.")
    error_message = "BG Open Wallet requires PostgreSQL 18.x."
  }
}

variable "postgres_instance_class" {
  description = "Database instance class for HA primary and synchronous standby."
  type        = string
  default     = "db.m7g.xlarge"
}

variable "postgres_final_snapshot_suffix" {
  description = "Optional explicit suffix appended to the RDS final snapshot identifier (defaults to a generated random hex suffix)."
  type        = string
  default     = ""
}

variable "hsm_vendor_type" {
  description = "FIPS 140-3 Level 3 / Common Criteria EAL4+ hardware HSM appliance family. SoftHSM is forbidden."
  type        = string
  default     = "hsm2m.medium"

  validation {
    condition     = !can(regex("(?i)soft", var.hsm_vendor_type))
    error_message = "SoftHSM is strictly prohibited in production infrastructure; specify a certified hardware HSM."
  }
}

variable "hsm_node_count" {
  description = "Number of hardware HSM appliances in the AWS CloudHSM v2 cluster (1 for initial uninitialized cluster bootstrap before out-of-band CSR signing and cluster activation; raise to 2 or 3 across AZs for production HA)."
  type        = number
  default     = 1

  validation {
    condition     = var.hsm_node_count >= 1 && var.hsm_node_count <= 3
    error_message = "hsm_node_count must be between 1 (initial CloudHSM v2 bootstrap) and 3 (multi-AZ HA after cluster activation)."
  }
}

variable "witness_hsm_node_count" {
  description = "Number of hardware HSM appliances in the independent witness AWS CloudHSM v2 cluster (1 for bootstrap before its own CSR signing and activation; 2 for HA)."
  type        = number
  default     = 1

  validation {
    condition     = var.witness_hsm_node_count >= 1 && var.witness_hsm_node_count <= 3
    error_message = "witness_hsm_node_count must be between 1 and 3."
  }
}

variable "allow_single_hsm_bootstrap" {
  description = "Explicit, temporary opt-in for the AWS CloudHSM v2 two-step bootstrap: production may run a single HSM in the main or witness cluster ONLY while this is true (before CSR signing and cluster activation). Reset to false and raise hsm_node_count / witness_hsm_node_count to >= 2 before production traffic."
  type        = bool
  default     = false

  validation {
    condition     = var.environment != "production" || var.allow_single_hsm_bootstrap || (var.hsm_node_count >= 2 && var.witness_hsm_node_count >= 2)
    error_message = "Production requires hsm_node_count >= 2 and witness_hsm_node_count >= 2; a single-HSM cluster is allowed only during the documented bootstrap with allow_single_hsm_bootstrap = true."
  }
}

variable "helm_release_fullname" {
  description = "Helm release fullname prefix matching fullnameOverride in values-production.yaml (used for SPIFFE IDs and per-service HSM mTLS Secret names)."
  type        = string
  default     = "bgow"
}

variable "witness_service_port" {
  description = "Witness OPS-KEYS broker pod TCP listener port. Set to the Helm witness broker port (8443)."
  type        = number
  default     = 8443
  nullable    = false

  validation {
    condition     = var.witness_service_port >= 1 && var.witness_service_port <= 65535 && floor(var.witness_service_port) == var.witness_service_port
    error_message = "witness_service_port must be an integer between 1 and 65535."
  }
}

variable "workload_namespace" {
  description = "Kubernetes namespace hosting BG Open Wallet workloads (created with PodSecurity Admission restricted in the Kubernetes/Helm deployment stage)."
  type        = string
  default     = "bg-open-wallet"
}

variable "allowed_egress_domains" {
  description = "Explicit egress firewall allowlist (FCM, APNs, EU Trusted Lists, CRL/OCSP endpoints)."
  type        = list(string)
  default = [
    ".fcm.googleapis.com",
    ".oauth2.googleapis.com",
    ".api.push.apple.com",
    ".ec.europa.eu",
  ]
}

variable "container_registry_domain" {
  description = "Sovereign OCI container registry hostname (matching global.imageRegistry in Helm values) allowlisted in the egress Network Firewall for digest-pinned BGOW release image pulls."
  type        = string
  default     = "registry.wallet.egov.bg"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", var.container_registry_domain))
    error_message = "container_registry_domain must be a valid lowercase FQDN (e.g., registry.wallet.egov.bg)."
  }
}
