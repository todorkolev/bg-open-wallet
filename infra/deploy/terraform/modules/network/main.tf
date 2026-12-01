# Isolated Sovereign Network Module
# Partitions the VPC into three strictly segmented private tiers:
#   1. Services tier (Kubernetes worker nodes & pods)
#   2. Data tier     (PostgreSQL 18 HA — no internet route)
#   3. HSM tier      (Hardware PKCS#11 HSM cluster — no internet route, explicit SG allow only)
# Outbound internet egress from the services tier passes through an explicit domain-allowlist firewall.

variable "name_prefix" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "availability_zones" {
  type = list(string)
}

variable "allowed_egress_domains" {
  type = list(string)
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "${var.name_prefix}-vpc"
  }
}

resource "aws_subnet" "services" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 10 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name                              = "${var.name_prefix}-services-${var.availability_zones[count.index]}"
    Tier                              = "private-services"
    "kubernetes.io/role/internal-elb" = "1"
  }
}

resource "aws_subnet" "data" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 20 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-data-${var.availability_zones[count.index]}"
    Tier = "isolated-data"
  }
}

resource "aws_subnet" "hsm" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 30 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-hsm-${var.availability_zones[count.index]}"
    Tier = "isolated-hsm"
  }
}

resource "aws_subnet" "firewall" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 40 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-egress-fw-${var.availability_zones[count.index]}"
    Tier = "egress-firewall"
  }
}

# Isolated route tables for data & HSM subnets (no 0.0.0.0/0 route at all).
resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-isolated-rt"
  }
}

resource "aws_route_table_association" "data" {
  count          = length(aws_subnet.data)
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.isolated.id
}

resource "aws_route_table_association" "hsm" {
  count          = length(aws_subnet.hsm)
  subnet_id      = aws_subnet.hsm[count.index].id
  route_table_id = aws_route_table.isolated.id
}

# Egress domain-allowlist firewall (strictly blocks arbitrary outbound internet access).
resource "aws_networkfirewall_rule_group" "egress_domain_allowlist" {
  capacity = 100
  name     = "${var.name_prefix}-egress-allowlist"
  type     = "STATEFUL"

  rule_group {
    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["TLS_SNI"]
        targets              = var.allowed_egress_domains
      }
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }
}

resource "aws_networkfirewall_firewall_policy" "egress" {
  name = "${var.name_prefix}-egress-policy"

  firewall_policy {
    stateless_default_actions          = ["aws:forward_to_sfe"]
    stateless_fragment_default_actions = ["aws:drop"]
    stateful_default_actions           = ["aws:drop_strict", "aws:alert_strict"]

    stateful_engine_options {
      rule_order = "STRICT_ORDER"
    }

    stateful_rule_group_reference {
      priority     = 1
      resource_arn = aws_networkfirewall_rule_group.egress_domain_allowlist.arn
    }
  }
}

resource "aws_networkfirewall_firewall" "egress" {
  name                = "${var.name_prefix}-egress-firewall"
  firewall_policy_arn = aws_networkfirewall_firewall_policy.egress.arn
  vpc_id              = aws_vpc.this.id

  dynamic "subnet_mapping" {
    for_each = aws_subnet.firewall
    content {
      subnet_id = subnet_mapping.value.id
    }
  }
}

# Strict tier security groups.
resource "aws_security_group" "kubernetes" {
  name        = "${var.name_prefix}-k8s-sg"
  description = "Security group for BGOW Kubernetes control plane and private worker nodes"
  vpc_id      = aws_vpc.this.id

  egress {
    description = "Allow TLS 1.3 egress via network firewall"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.name_prefix}-k8s-sg"
  }
}

resource "aws_security_group" "data" {
  name        = "${var.name_prefix}-postgres-sg"
  description = "Restrict PostgreSQL 18 port 5432 exclusively to Kubernetes workload security group"
  vpc_id      = aws_vpc.this.id

  ingress {
    description     = "PostgreSQL TLS 1.3 from Kubernetes workloads only"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.kubernetes.id]
  }

  tags = {
    Name = "${var.name_prefix}-postgres-sg"
  }
}

resource "aws_security_group" "hsm" {
  name        = "${var.name_prefix}-hsm-sg"
  description = "Restrict PKCS#11 HSM port 1792 exclusively to Kubernetes workload security group"
  vpc_id      = aws_vpc.this.id

  ingress {
    description     = "PKCS#11 mTLS from Kubernetes HSM-authorized workloads only"
    from_port       = 1792
    to_port         = 1792
    protocol        = "tcp"
    security_groups = [aws_security_group.kubernetes.id]
  }

  ingress {
    description = "Inter-HSM cluster synchronization"
    from_port   = 2223
    to_port     = 2225
    protocol    = "tcp"
    self        = true
  }

  egress {
    description = "Inter-HSM cluster synchronization"
    from_port   = 2223
    to_port     = 2225
    protocol    = "tcp"
    self        = true
  }

  tags = {
    Name = "${var.name_prefix}-hsm-sg"
  }
}

output "vpc_id" {
  value = aws_vpc.this.id
}

output "service_subnet_ids" {
  value = aws_subnet.services[*].id
}

output "data_subnet_ids" {
  value = aws_subnet.data[*].id
}

output "hsm_subnet_ids" {
  value = aws_subnet.hsm[*].id
}

output "kubernetes_security_group_id" {
  value = aws_security_group.kubernetes.id
}

output "data_security_group_id" {
  value = aws_security_group.data.id
}

output "hsm_security_group_id" {
  value = aws_security_group.hsm.id
}

output "egress_firewall_arn" {
  value = aws_networkfirewall_firewall.egress.arn
}
