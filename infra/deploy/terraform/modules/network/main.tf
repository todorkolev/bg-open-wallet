# Isolated Sovereign Network Module
# Partitions the VPC into strictly segmented tiers:
#   1. Services tier    (Kubernetes worker nodes & pods — PrivateLink VPC Endpoints for AWS APIs/ECR/S3;
#                        internet egress routed via Network Firewall -> NAT GW -> IGW)
#   2. Data tier        (PostgreSQL 18 HA — isolated route table, zero internet route)
#   3. HSM tier         (Hardware PKCS#11 HSM cluster — isolated route table, zero internet route)
#   4. Firewall tier    (AWS Network Firewall VPC endpoints — domain-allowlist stateful inspection)
#   5. Public NAT tier  (NAT Gateways ONLY — symmetric return route through Network Firewall; no ELB tag)
#   6. Ingress LB tier  (Dedicated public ALB/NLB subnets tagged kubernetes.io/role/elb=1 —
#                        0.0.0.0/0 -> IGW and direct VPC local route to services, never blackholed by firewall)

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

variable "container_registry_domain" {
  type    = string
  default = "registry.wallet.egov.bg"
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "${var.name_prefix}-vpc"
  }
}

resource "aws_default_security_group" "locked" {
  vpc_id  = aws_vpc.this.id
  ingress = []
  egress  = []
}

# KMS-encrypted VPC Flow Logs retained for 365 days.
resource "aws_kms_key" "flow_logs" {
  description             = "${var.name_prefix} VPC Flow Logs encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccountPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogsEncryption"
        Effect = "Allow"
        Principal = {
          Service = "logs.${data.aws_region.current.name}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = [
              "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/vpc/${var.name_prefix}/flow-logs",
              "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/network-firewall/${var.name_prefix}/egress",
            ]
          }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "flow_logs" {
  name          = "alias/${var.name_prefix}-vpc-flow-logs"
  target_key_id = aws_kms_key.flow_logs.key_id
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${var.name_prefix}/flow-logs"
  retention_in_days = 7
  kms_key_id        = aws_kms_key.flow_logs.arn
}

resource "aws_iam_role" "vpc_flow_logs" {
  name = "${var.name_prefix}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "vpc-flow-logs.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "${var.name_prefix}-vpc-flow-logs-policy"
  role = aws_iam_role.vpc_flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams"
        ]
        Resource = "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"
      }
    ]
  })
}

resource "aws_flow_log" "this" {
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn
  # Retain only coarse direction, protocol, action and delivery status.
  log_format               = "$${flow-direction} $${protocol} $${action} $${log-status}"
  max_aggregation_interval = 600

  tags = {
    Name = "${var.name_prefix}-vpc-flow-log"
  }

  depends_on = [aws_iam_role_policy.vpc_flow_logs]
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

resource "aws_subnet" "control_plane" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 70 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-control-plane-${var.availability_zones[count.index]}"
    Tier = "isolated-control-plane"
  }
}

resource "aws_subnet" "witness_hsm" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 80 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-witness-hsm-${var.availability_zones[count.index]}"
    Tier = "isolated-witness-hsm"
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

# Dedicated NAT-only public subnets (NO kubernetes.io/role/elb tag) for symmetric
# egress inspection through AWS Network Firewall.
resource "aws_subnet" "nat" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 50 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-nat-${var.availability_zones[count.index]}"
    Tier = "public-nat"
  }
}

# Dedicated public ALB/NLB ingress subnets tagged kubernetes.io/role/elb=1.
# Uses the VPC local route directly to services and 0.0.0.0/0 -> IGW so inbound
# load balancer traffic to ingress-nginx is never blackholed by the egress firewall.
resource "aws_subnet" "ingress_lb" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 60 + count.index)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name                     = "${var.name_prefix}-ingress-lb-${var.availability_zones[count.index]}"
    Tier                     = "public-ingress-lb"
    "kubernetes.io/role/elb" = "1"
  }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-igw"
  }
}

resource "aws_eip" "nat" {
  count  = length(var.availability_zones)
  domain = "vpc"

  tags = {
    Name = "${var.name_prefix}-nat-eip-${var.availability_zones[count.index]}"
  }

  depends_on = [aws_internet_gateway.this]
}

resource "aws_nat_gateway" "this" {
  count         = length(var.availability_zones)
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.nat[count.index].id

  tags = {
    Name = "${var.name_prefix}-nat-${var.availability_zones[count.index]}"
  }

  depends_on = [aws_internet_gateway.this]
}

# Isolated route table for data, HSMs and private control-plane ENIs.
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

resource "aws_route_table_association" "control_plane" {
  count          = length(aws_subnet.control_plane)
  subnet_id      = aws_subnet.control_plane[count.index].id
  route_table_id = aws_route_table.isolated.id
}

resource "aws_route_table_association" "witness_hsm" {
  count          = length(aws_subnet.witness_hsm)
  subnet_id      = aws_subnet.witness_hsm[count.index].id
  route_table_id = aws_route_table.isolated.id
}

locals {
  egress_allowlist_targets = distinct(concat(
    var.allowed_egress_domains,
    [var.container_registry_domain],
  ))

  ecr_repository_arn = "arn:aws:ecr:${data.aws_region.current.name}:*:repository/*"
  ecr_pull = [
    { Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
    { Action = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], Resource = local.ecr_repository_arn },
  ]

  interface_vpc_endpoint_permissions = {
    "ecr.api" = local.ecr_pull
    "ecr.dkr" = local.ecr_pull
    sts = [
      { Action = ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:TagSession"], Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*" },
      { Action = ["sts:GetCallerIdentity"], Resource = "*" },
    ]
    ec2 = [
      # VPC CNI networking and EBS CSI volume/snapshot operations also require caller IAM permissions.
      { Action = [
        "ec2:DescribeAvailabilityZones", "ec2:DescribeInstances", "ec2:DescribeInstanceTypes",
        "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:DescribeTags",
        "ec2:DescribeVolumes", "ec2:DescribeVolumesModifications", "ec2:DescribeSnapshots",
        "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
        "ec2:CreateNetworkInterface", "ec2:AttachNetworkInterface", "ec2:DetachNetworkInterface",
        "ec2:DeleteNetworkInterface", "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:CreateTags", "ec2:DeleteTags", "ec2:CreateVolume", "ec2:DeleteVolume",
        "ec2:AttachVolume", "ec2:DetachVolume", "ec2:ModifyVolume", "ec2:EnableFastSnapshotRestores",
        "ec2:CreateSnapshot", "ec2:DeleteSnapshot", "ec2:LockSnapshot",
      ], Resource = "*" },
    ]
    logs = [
      { Action = ["logs:DescribeLogGroups"], Resource = "*" },
      { Action = ["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents"], Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:*" },
    ]
    secretsmanager = [
      { Action = ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"], Resource = "arn:aws:secretsmanager:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:secret:*" },
    ]
    # EKS Pod Identity Agent on private nodes.
    "eks-auth" = [
      { Action = ["eks-auth:AssumeRoleForPodIdentity"], Resource = "arn:aws:eks:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:cluster/${var.name_prefix}-cluster" },
    ]
  }
}

# Egress domain-allowlist firewall (strictly blocks arbitrary outbound internet access;
# AWS EKS/ECR/Logs/Secrets Manager APIs stay private over VPC Endpoints below).
#
# Limitation: TLS_SNI allowlisting matches only the client-asserted ClientHello SNI. It does
# not validate the destination IP against the name, cannot inspect ECH/ESNI or non-TLS flows,
# and a compromised workload can present an allowlisted SNI to an arbitrary IP (domain
# fronting). Treat it as COARSE defense-in-depth only; the primary egress controls are the
# Kubernetes default-deny NetworkPolicies (enforced by the VPC CNI network policy agent),
# workload mTLS/SPIFFE identity, and per-service egress allowlists in the Helm chart.
resource "aws_networkfirewall_rule_group" "egress_domain_allowlist" {
  capacity = 100
  name     = "${var.name_prefix}-egress-allowlist"
  type     = "STATEFUL"

  rule_group {
    rules_source {
      rules_source_list {
        generated_rules_type = "ALLOWLIST"
        target_types         = ["TLS_SNI"]
        targets              = local.egress_allowlist_targets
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
    stateful_default_actions           = ["aws:drop_established", "aws:alert_established"]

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

resource "aws_cloudwatch_log_group" "firewall" {
  name              = "/aws/network-firewall/${var.name_prefix}/egress"
  retention_in_days = 7
  kms_key_id        = aws_kms_key.flow_logs.arn
}

resource "aws_networkfirewall_logging_configuration" "egress" {
  firewall_arn = aws_networkfirewall_firewall.egress.arn

  # Emit only minimized security ALERT telemetry with short 7-day retention (docs/components/ops-obs.md);
  # unrestricted raw FLOW traffic metadata is prohibited.
  logging_configuration {
    log_destination_config {
      log_destination      = { logGroup = aws_cloudwatch_log_group.firewall.name }
      log_destination_type = "CloudWatchLogs"
      log_type             = "ALERT"
    }
  }
}

locals {
  firewall_endpoints = {
    for ss in aws_networkfirewall_firewall.egress.firewall_status[0].sync_states :
    ss.availability_zone => ss.attachment[0].endpoint_id
  }
}

# Per-AZ services route tables: services -> Network Firewall VPC endpoint.
resource "aws_route_table" "services" {
  count  = length(var.availability_zones)
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-services-rt-${var.availability_zones[count.index]}"
  }
}

resource "aws_route" "services_to_firewall" {
  count                  = length(var.availability_zones)
  route_table_id         = aws_route_table.services[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  vpc_endpoint_id        = local.firewall_endpoints[var.availability_zones[count.index]]
}

resource "aws_route_table_association" "services" {
  count          = length(aws_subnet.services)
  subnet_id      = aws_subnet.services[count.index].id
  route_table_id = aws_route_table.services[count.index].id
}

# Per-AZ firewall route tables: Network Firewall -> NAT Gateway.
resource "aws_route_table" "firewall" {
  count  = length(var.availability_zones)
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-firewall-rt-${var.availability_zones[count.index]}"
  }
}

resource "aws_route" "firewall_to_nat" {
  count                  = length(var.availability_zones)
  route_table_id         = aws_route_table.firewall[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[count.index].id
}

resource "aws_route_table_association" "firewall" {
  count          = length(aws_subnet.firewall)
  subnet_id      = aws_subnet.firewall[count.index].id
  route_table_id = aws_route_table.firewall[count.index].id
}

# Per-AZ public NAT route tables: NAT Gateway -> IGW, with symmetric return route to Network Firewall.
resource "aws_route_table" "nat" {
  count  = length(var.availability_zones)
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-nat-rt-${var.availability_zones[count.index]}"
  }
}

resource "aws_route" "nat_to_igw" {
  count                  = length(var.availability_zones)
  route_table_id         = aws_route_table.nat[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route" "nat_return_to_firewall" {
  count                  = length(var.availability_zones)
  route_table_id         = aws_route_table.nat[count.index].id
  destination_cidr_block = aws_subnet.services[count.index].cidr_block
  vpc_endpoint_id        = local.firewall_endpoints[var.availability_zones[count.index]]
}

resource "aws_route_table_association" "nat" {
  count          = length(aws_subnet.nat)
  subnet_id      = aws_subnet.nat[count.index].id
  route_table_id = aws_route_table.nat[count.index].id
}

# Public ingress LB route table: 0.0.0.0/0 -> IGW and implicit VPC local route to services
# (never overrides services CIDR to the egress-only Network Firewall).
resource "aws_route_table" "ingress_lb" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-ingress-lb-rt"
  }
}

resource "aws_route" "ingress_lb_to_igw" {
  route_table_id         = aws_route_table.ingress_lb.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "ingress_lb" {
  count          = length(aws_subnet.ingress_lb)
  subnet_id      = aws_subnet.ingress_lb[count.index].id
  route_table_id = aws_route_table.ingress_lb.id
}

# Strict tier security groups (managed exclusively via standalone aws_security_group_rule resources).
resource "aws_security_group" "kubernetes" {
  name        = "${var.name_prefix}-k8s-sg"
  description = "Security group for BGOW Kubernetes control plane and private worker nodes"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-k8s-sg"
  }
}

resource "aws_security_group" "witness_pod" {
  name        = "${var.name_prefix}-witness-pod"
  description = "Branch ENI for the witness workload"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group_rule" "witness_pod_ingress" {
  type                     = "ingress"
  description              = "Witness mTLS from workload and kubelet network"
  from_port                = var.witness_service_port
  to_port                  = var.witness_service_port
  protocol                 = "tcp"
  security_group_id        = aws_security_group.witness_pod.id
  source_security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "witness_pod_dns" {
  for_each                 = toset(["tcp", "udp"])
  type                     = "egress"
  description              = "CoreDNS from witness workload"
  from_port                = 53
  to_port                  = 53
  protocol                 = each.key
  security_group_id        = aws_security_group.witness_pod.id
  source_security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "workers_ingress_from_witness_dns" {
  for_each                 = toset(["tcp", "udp"])
  type                     = "ingress"
  description              = "CoreDNS queries from witness workload"
  from_port                = 53
  to_port                  = 53
  protocol                 = each.key
  security_group_id        = aws_security_group.kubernetes.id
  source_security_group_id = aws_security_group.witness_pod.id
}

resource "aws_security_group" "data" {
  name        = "${var.name_prefix}-postgres-sg"
  description = "Restrict PostgreSQL 18 port 5432 exclusively to Kubernetes workload security groups"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-postgres-sg"
  }
}

# No generic HSM-tier security group is created here: AWS CloudHSM v2 ENIs use their own
# cluster-managed security groups (main and witness), whose PKCS#11 rules are wired in
# modules/hsm-pkcs11 (output hsm_security_group_id / witness_hsm_security_group_id there).

resource "aws_security_group" "vpc_endpoints" {
  name        = "${var.name_prefix}-vpc-endpoints-sg"
  description = "Restrict AWS PrivateLink VPC Interface Endpoints (TCP 443) to Kubernetes workers and EKS cluster SG"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-vpc-endpoints-sg"
  }
}

# Kubernetes SG rules.
resource "aws_security_group_rule" "k8s_self_ingress" {
  type              = "ingress"
  description       = "Intra-cluster Kubernetes node and pod communication"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  self              = true
  security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "k8s_self_egress" {
  type              = "egress"
  description       = "Intra-cluster Kubernetes node and pod communication"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  self              = true
  security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "k8s_egress_postgres" {
  type                     = "egress"
  description              = "PostgreSQL 18 TLS 1.3 egress to data tier"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.kubernetes.id
  source_security_group_id = aws_security_group.data.id
}

# Standard pod SG mode evaluates the node and branch ENI SGs. This rule
# enables the node-side transport to the dedicated witness subnet tier.
# The destination CloudHSM SG admits only the witness branch ENI SG.
resource "aws_security_group_rule" "k8s_egress_witness_branch_transport" {
  type              = "egress"
  description       = "Node ENI leg for witness branch ENI PKCS#11 to dedicated witness subnets"
  from_port         = 2223
  to_port           = 2225
  protocol          = "tcp"
  cidr_blocks       = aws_subnet.witness_hsm[*].cidr_block
  security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "k8s_egress_dns_udp" {
  type              = "egress"
  description       = "VPC DNS resolution (UDP 53)"
  from_port         = 53
  to_port           = 53
  protocol          = "udp"
  cidr_blocks       = [var.vpc_cidr]
  security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "k8s_egress_dns_tcp" {
  type              = "egress"
  description       = "VPC DNS resolution (TCP 53)"
  from_port         = 53
  to_port           = 53
  protocol          = "tcp"
  cidr_blocks       = [var.vpc_cidr]
  security_group_id = aws_security_group.kubernetes.id
}

resource "aws_security_group_rule" "k8s_egress_https" {
  type              = "egress"
  description       = "Allow TLS 1.3 egress via Network Firewall"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.kubernetes.id
}

# Data SG rules.
resource "aws_security_group_rule" "data_ingress_postgres" {
  type                     = "ingress"
  description              = "PostgreSQL TLS 1.3 from Kubernetes worker security group"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.data.id
  source_security_group_id = aws_security_group.kubernetes.id
}

# HSM tier: AWS CloudHSM v2 ENIs use the cluster-managed security group created by the
# CloudHSM service; the PKCS#11 (TCP 2223-2225) rules live on that SG in modules/hsm-pkcs11.

# VPC Interface Endpoints SG rules (EKS cluster SG ingress rule is wired in root main.tf).
resource "aws_security_group_rule" "vpc_endpoints_ingress_from_k8s_workers" {
  type                     = "ingress"
  description              = "HTTPS (TCP 443) to AWS PrivateLink VPC Interface Endpoints from Kubernetes worker security group"
  from_port                = 443
  to_port                  = 443
  protocol                 = "tcp"
  security_group_id        = aws_security_group.vpc_endpoints.id
  source_security_group_id = aws_security_group.kubernetes.id
}

# AWS PrivateLink VPC Interface Endpoints for private EKS worker bootstrap, ECR image pulls,
# CloudWatch Logs, and Secrets Manager without traversing the egress Network Firewall.
resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_vpc_endpoint_permissions

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.services[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
  private_dns_enabled = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [for permission in each.value : merge(permission, {
      Effect    = "Allow"
      Principal = "*"
    })]
  })

  tags = {
    Name = "${var.name_prefix}-vpce-${replace(each.key, ".", "-")}"
  }
}

# S3 Gateway VPC Endpoint attached to services route tables for private ECR layer pulls.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::prod-${data.aws_region.current.name}-starport-layer-bucket/*"
    }]
  })
  route_table_ids = aws_route_table.services[*].id

  tags = {
    Name = "${var.name_prefix}-vpce-s3"
  }
}

output "vpc_id" {
  value = aws_vpc.this.id
}

output "nat_subnet_ids" {
  value = aws_subnet.nat[*].id
}

output "ingress_lb_subnet_ids" {
  value = aws_subnet.ingress_lb[*].id
}

output "service_subnet_ids" {
  value = aws_subnet.services[*].id
}

output "control_plane_subnet_ids" {
  value = aws_subnet.control_plane[*].id
}

output "witness_hsm_subnet_ids" {
  value = aws_subnet.witness_hsm[*].id
}

output "witness_pod_security_group_id" {
  value = aws_security_group.witness_pod.id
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

output "vpc_endpoints_security_group_id" {
  value = aws_security_group.vpc_endpoints.id
}

output "interface_vpc_endpoint_ids" {
  value = { for k, v in aws_vpc_endpoint.interface : k => v.id }
}

output "s3_vpc_endpoint_id" {
  value = aws_vpc_endpoint.s3.id
}

output "egress_firewall_arn" {
  value = aws_networkfirewall_firewall.egress.arn
}

output "worker_network_ready_ids" {
  description = "Network resource IDs (PrivateLink interface endpoints, S3 gateway endpoint, worker/endpoint SG rules, and services/firewall/NAT routes) required before EKS worker bootstrap and preserved until worker teardown."
  value = concat(
    [for k in sort(keys(aws_vpc_endpoint.interface)) : aws_vpc_endpoint.interface[k].id],
    [
      aws_vpc_endpoint.s3.id,
      aws_security_group_rule.vpc_endpoints_ingress_from_k8s_workers.id,
      aws_security_group_rule.k8s_self_ingress.id,
      aws_security_group_rule.k8s_self_egress.id,
      aws_security_group_rule.k8s_egress_postgres.id,
      aws_security_group_rule.k8s_egress_dns_udp.id,
      aws_security_group_rule.k8s_egress_dns_tcp.id,
      aws_security_group_rule.k8s_egress_https.id,
    ],
    aws_route_table_association.services[*].id,
    aws_route.services_to_firewall[*].id,
    aws_route_table_association.firewall[*].id,
    aws_route.firewall_to_nat[*].id,
    aws_route_table_association.nat[*].id,
    aws_route.nat_to_igw[*].id,
    aws_route.nat_return_to_firewall[*].id,
  )
}
