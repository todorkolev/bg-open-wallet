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
  description = "Primary VPC CIDR block partitioned into isolated services, data, and HSM subnets."
  type        = string
  default     = "10.50.0.0/16"
}

variable "kubernetes_version" {
  description = "Target Kubernetes control plane version (>= 1.30 with PodSecurity Admission restricted)."
  type        = string
  default     = "1.31"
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
  description = "Number of hardware HSM cluster appliances across availability zones (>= 2 for HA)."
  type        = number
  default     = 2

  validation {
    condition     = var.hsm_node_count >= 2
    error_message = "hsm_node_count must be at least 2 for hardware HSM high availability."
  }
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
