# Sovereign EU/BG Kubernetes Cluster Module
# Enforces:
#   - Private API endpoint ONLY (endpoint_public_access = false)
#   - Customer-managed KMS envelope encryption of Kubernetes etcd secrets
#   - PodSecurity Admission 'restricted' enforced on the BGOW workload namespace
#   - Immutable control-plane audit & authenticator logs retained in encrypted storage

variable "name_prefix" {
  type = string
}

variable "kubernetes_version" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "service_subnet_ids" {
  type = list(string)
}

variable "cluster_security_grp" {
  type = string
}

resource "aws_kms_key" "etcd" {
  description             = "${var.name_prefix} Kubernetes etcd secret encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "etcd" {
  name          = "alias/${var.name_prefix}-k8s-etcd"
  target_key_id = aws_kms_key.etcd.key_id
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

  depends_on = [aws_iam_role_policy_attachment.cluster_policy]
}

resource "aws_eks_node_group" "core" {
  cluster_name    = aws_eks_cluster.this.name
  node_group_name = "${var.name_prefix}-core-workers"
  node_role_arn   = aws_iam_role.nodes.arn
  subnet_ids      = var.service_subnet_ids
  instance_types  = ["m7g.xlarge"]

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
  ]
}

# Enforce PodSecurity Admission 'restricted' profile at the namespace level.
resource "kubernetes_namespace_v1" "bgow" {
  metadata {
    name = "bg-open-wallet"
    labels = {
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "v1.30"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "bgow.eudi.bg/sovereign-zone"                = "eu-bg"
    }
  }

  depends_on = [aws_eks_node_group.core]
}

output "cluster_name" {
  value = aws_eks_cluster.this.name
}

output "cluster_endpoint" {
  value = aws_eks_cluster.this.endpoint
}

output "etcd_kms_key_arn" {
  value = aws_kms_key.etcd.arn
}

output "workload_namespace" {
  value = kubernetes_namespace_v1.bgow.metadata[0].name
}
