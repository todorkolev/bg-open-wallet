# Sovereign EU/BG Kubernetes Cluster Module
# Enforces:
#   - Private API endpoint ONLY (endpoint_public_access = false)
#   - Customer-managed KMS envelope encryption of Kubernetes etcd secrets
#   - Pre-created KMS-encrypted CloudWatch control-plane audit log group (365-day retention)
#   - ARM64 AL2023 Graviton worker nodes (m7g.xlarge) with KMS-encrypted EBS root volumes,
#     IMDSv2-only metadata options, ECR pull access, and explicit worker security group binding
#
# Note on Kubernetes Namespace & PodSecurity Admission:
#   The bg-open-wallet workload namespace with PodSecurity Admission 'restricted' labels
#   (pod-security.kubernetes.io/enforce=restricted, enforce-version=v1.30) is intentionally
#   managed in the Kubernetes/Helm deployment stage (--create-namespace / namespace manifest)
#   rather than inside this AWS bootstrap module, avoiding an unconfigured kubernetes provider.

variable "name_prefix" {
  type = string
}

variable "kubernetes_version" {
  type = string
}

variable "service_subnet_ids" {
  type = list(string)
}

variable "cluster_security_grp" {
  type = string
}

variable "worker_network_ready_ids" {
  description = "Network resource IDs (PrivateLink endpoints, S3 gateway, worker/endpoint SG rules, and services/firewall/NAT routes) that must exist before worker bootstrap and remain intact until worker destroy."
  type        = list(string)
  default     = []
}

variable "workload_namespace" {
  type    = string
  default = "bg-open-wallet"
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

resource "aws_kms_key" "etcd" {
  description             = "${var.name_prefix} Kubernetes etcd secret encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "etcd" {
  name          = "alias/${var.name_prefix}-k8s-etcd"
  target_key_id = aws_kms_key.etcd.key_id
}

resource "aws_kms_key" "node_ebs" {
  description             = "${var.name_prefix} Kubernetes worker EBS root volume encryption key"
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
        Sid    = "AllowAutoScalingServiceLinkedRoleUseOfKey"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowAutoScalingAttachmentOfPersistentResources"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
        }
        Action = [
          "kms:CreateGrant"
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "kms:GrantIsForAWSResource" = "true"
          }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "node_ebs" {
  name          = "alias/${var.name_prefix}-k8s-node-ebs"
  target_key_id = aws_kms_key.node_ebs.key_id
}

resource "aws_kms_key" "cluster_logs" {
  description             = "${var.name_prefix} Kubernetes control-plane CloudWatch log encryption key"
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
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/eks/${var.name_prefix}-cluster/cluster"
          }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "cluster_logs" {
  name          = "alias/${var.name_prefix}-k8s-cluster-logs"
  target_key_id = aws_kms_key.cluster_logs.key_id
}

resource "aws_cloudwatch_log_group" "cluster" {
  name              = "/aws/eks/${var.name_prefix}-cluster/cluster"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cluster_logs.arn
}

resource "aws_iam_role" "cluster" {
  name = "${var.name_prefix}-k8s-cluster-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "eks.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "cluster_policy" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_iam_role" "nodes" {
  name = "${var.name_prefix}-k8s-node-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "node_worker" {
  role       = aws_iam_role.nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "node_cni" {
  role       = aws_iam_role.nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "node_ecr_readonly" {
  role       = aws_iam_role.nodes.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_eks_cluster" "this" {
  name     = "${var.name_prefix}-cluster"
  version  = var.kubernetes_version
  role_arn = aws_iam_role.cluster.arn

  vpc_config {
    subnet_ids              = var.service_subnet_ids
    security_group_ids      = [var.cluster_security_grp]
    endpoint_private_access = true
    endpoint_public_access  = false
  }

  encryption_config {
    provider {
      key_arn = aws_kms_key.etcd.arn
    }
    resources = ["secrets"]
  }

  enabled_cluster_log_types = [
    "api",
    "audit",
    "authenticator",
    "controllerManager",
    "scheduler",
  ]

  depends_on = [
    aws_iam_role_policy_attachment.cluster_policy,
    aws_cloudwatch_log_group.cluster,
  ]
}

resource "aws_launch_template" "core_workers" {
  name_prefix = "${var.name_prefix}-core-workers-"

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size           = 50
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = aws_kms_key.node_ebs.arn
      delete_on_termination = true
    }
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  vpc_security_group_ids = [
    var.cluster_security_grp,
    aws_eks_cluster.this.vpc_config[0].cluster_security_group_id,
  ]

  tag_specifications {
    resource_type = "instance"
    tags = {
      Name = "${var.name_prefix}-core-worker"
    }
  }
}

# Deterministic create/destroy ordering barrier for worker nodes without coupling to eks_cluster_sg.
resource "terraform_data" "worker_network_ready" {
  input = var.worker_network_ready_ids
}

resource "aws_eks_node_group" "core" {
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "${var.name_prefix}-core-workers"
  node_role_arn   = aws_iam_role.nodes.arn
  subnet_ids      = var.service_subnet_ids
  ami_type        = "AL2023_ARM_64_STANDARD"
  instance_types  = ["m7g.xlarge"]

  launch_template {
    id      = aws_launch_template.core_workers.id
    version = aws_launch_template.core_workers.latest_version
  }

  scaling_config {
    desired_size = 3
    min_size     = 3
    max_size     = 12
  }

  update_config {
    max_unavailable = 1
  }

  depends_on = [
    aws_iam_role_policy_attachment.node_worker,
    aws_iam_role_policy_attachment.node_cni,
    aws_iam_role_policy_attachment.node_ecr_readonly,
    terraform_data.worker_network_ready,
  ]
}

output "cluster_name" {
  value = aws_eks_cluster.this.name
}

output "cluster_endpoint" {
  value = aws_eks_cluster.this.endpoint
}

output "cluster_security_group_id" {
  value = aws_eks_cluster.this.vpc_config[0].cluster_security_group_id
}

output "etcd_kms_key_arn" {
  value = aws_kms_key.etcd.arn
}

output "workload_namespace" {
  value = var.workload_namespace
}
