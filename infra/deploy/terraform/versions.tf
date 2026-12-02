terraform {
  required_version = ">= 1.9.0, < 2.0.0"

  # Supply the regional bucket, key and state locking settings to terraform init.
  backend "s3" {}

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.84.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.6.3"
    }
  }
}
