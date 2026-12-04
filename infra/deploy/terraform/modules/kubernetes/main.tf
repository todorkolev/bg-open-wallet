# Sovereign EU/BG Kubernetes Cluster Module
# Enforces:
#   - Private API endpoint ONLY (endpoint_public_access = false)
#   - Customer-managed KMS envelope encryption of Kubernetes etcd secrets
#   - Pre-created KMS-encrypted CloudWatch control-plane audit log group (365-day retention)
#   - x86_64 (amd64) AL2023 worker nodes (m7i.xlarge) matching the linux/amd64 release images,
#     with KMS-encrypted EBS root volumes, IMDSv2-only metadata options, ECR pull access, and
#     explicit worker security group binding
#   - Managed Amazon VPC CNI add-on (pinned version) with enableNetworkPolicy="true" so the
#     Helm chart's Kubernetes NetworkPolicy objects are actually enforced by the VPC CNI
#     network policy agent (without it EKS silently ignores NetworkPolicy)
#   - Managed Amazon EBS CSI driver add-on (pinned, EKS Pod Identity credentials) and a
#     customer-managed KMS key for the Helm chart's encrypted StatefulSet volumes
#     (StorageClass bgow-encrypted-gp3, kmsKeyId = output pv_kms_key_arn)
#
# Note on Kubernetes Namespace & PodSecurity Admission:
#   The bg-open-wallet workload namespace with PodSecurity Admission 'restricted' labels is
#   rendered by the Helm chart (templates/namespace.yaml, validated 'restricted' in production)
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

variable "control_plane_subnet_ids" {
  type = list(string)
}

variable "service_ipv4_cidr" {
  description = "Pinned to the Kubernetes API ClusterIP allowed by the platform NetworkPolicies."
  type        = string
  default     = "172.20.0.0/16"

  validation {
    condition     = var.service_ipv4_cidr == "172.20.0.0/16"
    error_message = "The platform NetworkPolicies require the 172.20.0.0/16 service CIDR."
  }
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

variable "vpc_cni_addon_version" {
  description = "Pinned Amazon VPC CNI managed add-on version (>= v1.14 for network policy enforcement). Confirm compatibility with `aws eks describe-addon-versions --addon-name vpc-cni --kubernetes-version <version>` before upgrading."
  type        = string
  default     = "v1.19.5-eksbuild.1"

  validation {
    condition     = can(regex("^v1\\.(1[4-9]|[2-9][0-9])\\.[0-9]+-eksbuild\\.[0-9]+$", var.vpc_cni_addon_version))
    error_message = "vpc_cni_addon_version must be an exact pinned vX.Y.Z-eksbuild.N version >= v1.14 (network policy support)."
  }
}

variable "platform_network_policies_installed" {
  description = "Set to true ONLY after infra/deploy/k8s/platform-network-policies.yaml has been applied (two-step bootstrap, see infra/deploy/README.md). false keeps the VPC CNI network policy agent in \"standard\" enforcing mode; true switches it to \"strict\", which denies every pod (CoreDNS, EBS CSI controller, ingress, SPIRE, cert-manager, monitoring) that no NetworkPolicy allows."
  type        = bool
  default     = false
}

variable "ebs_csi_addon_version" {
  description = "Pinned Amazon EBS CSI driver managed add-on version. Confirm with `aws eks describe-addon-versions --addon-name aws-ebs-csi-driver --kubernetes-version <version>` before upgrading."
  type        = string
  default     = "v1.44.0-eksbuild.1"

  validation {
    condition     = can(regex("^v1\\.[0-9]+\\.[0-9]+-eksbuild\\.[0-9]+$", var.ebs_csi_addon_version))
    error_message = "ebs_csi_addon_version must be an exact pinned vX.Y.Z-eksbuild.N version."
  }
}

variable "efs_csi_addon_version" {
  description = "Pinned Amazon EFS CSI driver managed add-on version (encrypted multi-replica sealed trust archive). Confirm with `aws eks describe-addon-versions --addon-name aws-efs-csi-driver --kubernetes-version <version>` before upgrading."
  type        = string
  default     = "v2.1.8-eksbuild.1"

  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+-eksbuild\\.[0-9]+$", var.efs_csi_addon_version))
    error_message = "efs_csi_addon_version must be an exact pinned vX.Y.Z-eksbuild.N version."
  }
}

variable "pod_identity_agent_addon_version" {
  description = "Pinned Amazon EKS Pod Identity Agent managed add-on version (credentials for the EBS CSI controller). Confirm with `aws eks describe-addon-versions --addon-name eks-pod-identity-agent --kubernetes-version <version>`."
  type        = string
  default     = "v1.3.7-eksbuild.2"

  validation {
    condition     = can(regex("^v1\\.[0-9]+\\.[0-9]+-eksbuild\\.[0-9]+$", var.pod_identity_agent_addon_version))
    error_message = "pod_identity_agent_addon_version must be an exact pinned vX.Y.Z-eksbuild.N version."
  }
}

locals {
  # "strict" is only safe once the platform namespaces carry their NetworkPolicies; before that it
  # would cut CoreDNS and the EBS CSI controller off, so the default stays "standard".
  network_policy_enforcing_mode = var.platform_network_policies_installed ? "strict" : "standard"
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

  # Match the role by ARN condition so KMS can create the key before Auto Scaling creates the role.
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
        Sid       = "AllowAutoScalingServiceLinkedRoleUseOfKey"
        Effect    = "Allow"
        Principal = "*"
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "aws:PrincipalArn" = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
          }
        }
      },
      {
        Sid       = "AllowAutoScalingAttachmentOfPersistentResources"
        Effect    = "Allow"
        Principal = "*"
        Action = [
          "kms:CreateGrant"
        ]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "aws:PrincipalArn" = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
          }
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

resource "aws_iam_role_policy_attachment" "pod_resource_controller" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSVPCResourceController"
  role       = aws_iam_role.cluster.name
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
    subnet_ids              = var.control_plane_subnet_ids
    security_group_ids      = [var.cluster_security_grp]
    endpoint_private_access = true
    endpoint_public_access  = false
  }

  kubernetes_network_config {
    service_ipv4_cidr = var.service_ipv4_cidr
  }

  access_config {
    authentication_mode = "API"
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
    aws_iam_role_policy_attachment.pod_resource_controller,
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

# Managed VPC CNI with the network policy agent enabled. Created before the node group so
# workers join with NetworkPolicy enforcement already active (default-deny holds from first pod).
resource "aws_eks_addon" "vpc_cni" {
  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = "vpc-cni"
  addon_version               = var.vpc_cni_addon_version
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"

  # Enforcing mode follows the two-step bootstrap (infra/deploy/README.md):
  #   1. "standard" (default): NetworkPolicies are enforced once programmed; pods without any
  #      policy (CoreDNS, EBS CSI controller, ...) keep working while the platform policies are
  #      applied from infra/deploy/k8s/platform-network-policies.yaml.
  #   2. "strict" (platform_network_policies_installed = true): a new pod starts default-deny
  #      until its NetworkPolicies are programmed, and pods no policy allows stay isolated.
  configuration_values = jsonencode({
    enableNetworkPolicy = "true"
    env = {
      NETWORK_POLICY_ENFORCING_MODE     = local.network_policy_enforcing_mode
      ENABLE_POD_ENI                    = "true"
      POD_SECURITY_GROUP_ENFORCING_MODE = "standard"
    }
  })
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
  ami_type        = "AL2023_x86_64_STANDARD"
  instance_types  = ["m7i.xlarge"]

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
    aws_eks_addon.vpc_cni,
    terraform_data.worker_network_ready,
  ]
}

# Customer-managed KMS key for StatefulSet persistent volumes (transparency log, witness
# archive, RP registry state). Used by the EBS CSI controller through KMS grants.
resource "aws_kms_key" "pv_ebs" {
  description             = "${var.name_prefix} Kubernetes persistent volume (EBS CSI) encryption key"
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
      }
    ]
  })
}

resource "aws_kms_alias" "pv_ebs" {
  name          = "alias/${var.name_prefix}-k8s-pv-ebs"
  target_key_id = aws_kms_key.pv_ebs.key_id
}

resource "aws_iam_role" "ebs_csi" {
  name = "${var.name_prefix}-k8s-ebs-csi-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "pods.eks.amazonaws.com" }
        Action    = ["sts:AssumeRole", "sts:TagSession"]
        # Bound to THIS cluster: a Pod Identity association in any other EKS cluster of the
        # same account cannot assume the EBS CSI role.
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = aws_eks_cluster.this.arn
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ebs_csi" {
  role       = aws_iam_role.ebs_csi.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"
}

resource "aws_iam_role_policy" "ebs_csi_kms" {
  name = "${var.name_prefix}-k8s-ebs-csi-pv-kms"
  role = aws_iam_role.ebs_csi.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PersistentVolumeKeyGrants"
        Effect   = "Allow"
        Action   = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"]
        Resource = aws_kms_key.pv_ebs.arn
        Condition = {
          Bool = {
            "kms:GrantIsForAWSResource" = "true"
          }
        }
      },
      {
        Sid      = "PersistentVolumeKeyUse"
        Effect   = "Allow"
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource = aws_kms_key.pv_ebs.arn
      }
    ]
  })
}

resource "aws_eks_addon" "pod_identity_agent" {
  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = "eks-pod-identity-agent"
  addon_version               = var.pod_identity_agent_addon_version
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"

  depends_on = [aws_eks_node_group.core]
}

resource "aws_eks_pod_identity_association" "ebs_csi" {
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "kube-system"
  service_account = "ebs-csi-controller-sa"
  role_arn        = aws_iam_role.ebs_csi.arn
}

# Created after the worker nodes, Pod Identity agent, and role association exist so the CSI
# controller starts with credentials and the add-on reaches ACTIVE.
resource "aws_eks_addon" "ebs_csi" {
  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = "aws-ebs-csi-driver"
  addon_version               = var.ebs_csi_addon_version
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"

  depends_on = [
    aws_eks_node_group.core,
    aws_eks_addon.pod_identity_agent,
    aws_eks_pod_identity_association.ebs_csi,
    aws_iam_role_policy_attachment.ebs_csi,
    aws_iam_role_policy.ebs_csi_kms,
  ]
}

# Customer-managed KMS-encrypted Amazon EFS filesystem backing the sealed trust archive
# (trust-publication, 5-file run archive provisioned via EFS CSI dynamic access points as
# ReadWriteMany and mounted strictly readOnly: true across replicas with TLS in transit;
# AWS EBS gp3 supports ReadWriteOnce only).
resource "aws_efs_file_system" "trust_archive" {
  encrypted  = true
  kms_key_id = aws_kms_key.pv_ebs.arn

  tags = {
    Name = "${var.name_prefix}-trust-archive-efs"
  }
}

resource "aws_efs_mount_target" "trust_archive" {
  count           = length(var.service_subnet_ids)
  file_system_id  = aws_efs_file_system.trust_archive.id
  subnet_id       = var.service_subnet_ids[count.index]
  security_groups = [var.cluster_security_grp]
}

resource "aws_iam_role" "efs_csi" {
  name = "${var.name_prefix}-k8s-efs-csi-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "pods.eks.amazonaws.com" }
        Action    = ["sts:AssumeRole", "sts:TagSession"]
        # Bound to THIS cluster: a Pod Identity association in any other EKS cluster of the
        # same account cannot assume the EFS CSI role.
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = aws_eks_cluster.this.arn
          }
        }
      }
    ]
  })
}

# Least-privilege EFS CSI policy scoped strictly to this cluster's trust-archive EFS filesystem
# and cluster-tagged EFS access points (never wildcard elasticfilesystem:* or broad managed policies).
resource "aws_iam_role_policy" "efs_csi" {
  name = "${var.name_prefix}-k8s-efs-csi-trust-archive"
  role = aws_iam_role.efs_csi.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DescribeAvailabilityZones"
        Effect   = "Allow"
        Action   = ["ec2:DescribeAvailabilityZones"]
        Resource = "*"
      },
      {
        Sid    = "DescribeTrustArchiveEfs"
        Effect = "Allow"
        Action = [
          "elasticfilesystem:DescribeAccessPoints",
          "elasticfilesystem:DescribeFileSystems",
          "elasticfilesystem:DescribeMountTargets",
        ]
        Resource = [
          aws_efs_file_system.trust_archive.arn,
          "arn:aws:elasticfilesystem:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:access-point/*",
        ]
      },
      {
        Sid    = "CreateAndTagTrustArchiveAccessPoints"
        Effect = "Allow"
        Action = [
          "elasticfilesystem:CreateAccessPoint",
          "elasticfilesystem:TagResource",
        ]
        Resource = [
          aws_efs_file_system.trust_archive.arn,
          "arn:aws:elasticfilesystem:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:access-point/*",
        ]
        Condition = {
          StringEquals = {
            "aws:RequestTag/efs.csi.aws.com/cluster" = "true"
          }
        }
      },
      {
        Sid      = "DeleteClusterManagedAccessPoints"
        Effect   = "Allow"
        Action   = ["elasticfilesystem:DeleteAccessPoint"]
        Resource = "arn:aws:elasticfilesystem:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:access-point/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/efs.csi.aws.com/cluster" = "true"
          }
        }
      },
    ]
  })
}

resource "aws_eks_pod_identity_association" "efs_csi" {
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "kube-system"
  service_account = "efs-csi-controller-sa"
  role_arn        = aws_iam_role.efs_csi.arn
}

# Created after the worker nodes, Pod Identity agent, role association, and least-privilege
# EFS CSI policy exist so the EFS CSI controller starts with credentials and reaches ACTIVE.
resource "aws_eks_addon" "efs_csi" {
  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = "aws-efs-csi-driver"
  addon_version               = var.efs_csi_addon_version
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"

  depends_on = [
    aws_eks_node_group.core,
    aws_eks_addon.pod_identity_agent,
    aws_eks_pod_identity_association.efs_csi,
    aws_iam_role_policy.efs_csi,
  ]
}

output "service_ipv4_cidr" {
  value = aws_eks_cluster.this.kubernetes_network_config[0].service_ipv4_cidr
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

output "vpc_cni_addon_version" {
  value = aws_eks_addon.vpc_cni.addon_version
}

output "network_policy_enforcing_mode" {
  value = local.network_policy_enforcing_mode
}

output "pv_kms_key_arn" {
  value = aws_kms_key.pv_ebs.arn
}

output "ebs_csi_addon_version" {
  value = aws_eks_addon.ebs_csi.addon_version
}

output "efs_csi_addon_version" {
  value = aws_eks_addon.efs_csi.addon_version
}

output "trust_archive_efs_id" {
  description = "KMS-encrypted Amazon EFS filesystem ID for the sealed trust archive StorageClass (Helm global.trustArchiveStorage.fileSystemId, ReadWriteMany PVC mounted readOnly: true)."
  value       = aws_efs_file_system.trust_archive.id
}
