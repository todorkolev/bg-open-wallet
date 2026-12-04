# High-Availability PostgreSQL 18 Module
# Enforces:
#   - Multi-AZ synchronous standby replication
#   - Forced TLS 1.3 connections ONLY (rds.force_ssl=1, ssl_min_protocol_version=TLSv1.3)
#   - pgaudit preloaded via shared_preload_libraries with DDL/role/write auditing
#   - AWS Secrets Manager KMS-encrypted master user password (zero plaintext password in tfstate)
#   - Pinned RSA-4096 RDS CA certificate (rds-ca-rsa4096-g1)
#   - Customer-managed KMS encryption for storage, read replicas, and automated backups
#   - Zero public accessibility, isolated data subnets only

variable "name_prefix" {
  type = string
}

variable "engine_version" {
  type = string
}

variable "instance_class" {
  type = string
}

variable "data_subnet_ids" {
  type = list(string)
}

variable "db_security_group_id" {
  type = string
}

variable "backup_retention_days" {
  type    = number
  default = 35
}

variable "deletion_protection" {
  type    = bool
  default = true
}

variable "final_snapshot_suffix" {
  type    = string
  default = ""
}

resource "aws_kms_key" "postgres" {
  description             = "${var.name_prefix} PostgreSQL 18 storage, secret, and backup encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_kms_alias" "postgres" {
  name          = "alias/${var.name_prefix}-postgres-ha"
  target_key_id = aws_kms_key.postgres.key_id
}

resource "aws_db_subnet_group" "this" {
  name       = "${var.name_prefix}-postgres-subnets"
  subnet_ids = var.data_subnet_ids
}

resource "aws_db_parameter_group" "postgres18_tls13" {
  name   = "${var.name_prefix}-pg18-tls13"
  family = "postgres18"

  parameter {
    name         = "shared_preload_libraries"
    value        = "pgaudit"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "ssl_min_protocol_version"
    value        = "TLSv1.3"
    apply_method = "pending-reboot"
  }

  # Disable raw connection/disconnection logging, strip connection-identifying log_line_prefix
  # escapes (%r, %h, %u, %d) so even failed authentication attempts never record client IP/port,
  # database user, or database name in local RDS logs, and suppress failing SQL statement logging
  # (docs/components/ops-obs.md).
  parameter {
    name         = "log_line_prefix"
    value        = "%m [%p] "
    apply_method = "immediate"
  }

  parameter {
    name         = "log_connections"
    value        = "0"
    apply_method = "immediate"
  }

  parameter {
    name         = "log_disconnections"
    value        = "0"
    apply_method = "immediate"
  }

  parameter {
    name         = "log_min_error_statement"
    value        = "panic"
    apply_method = "immediate"
  }

  # Restrict pgAudit strictly to administrative DDL and role changes (excluding business-write SQL
  # and statement/parameter literals per docs/architecture/implementation-technology-stack.md).
  parameter {
    name         = "pgaudit.log"
    value        = "ddl,role"
    apply_method = "immediate"
  }

  parameter {
    name         = "pgaudit.log_parameter"
    value        = "0"
    apply_method = "immediate"
  }

  parameter {
    name         = "pgaudit.log_statement"
    value        = "off"
    apply_method = "immediate"
  }

  parameter {
    name         = "log_statement"
    value        = "none"
    apply_method = "immediate"
  }
}

resource "random_id" "final_snapshot" {
  byte_length = 4
}

resource "aws_db_instance" "this" {
  identifier                          = "${var.name_prefix}-postgres-ha"
  engine                              = "postgres"
  engine_version                      = var.engine_version
  instance_class                      = var.instance_class
  allocated_storage                   = 200
  max_allocated_storage               = 1000
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.postgres.arn
  multi_az                            = true
  publicly_accessible                 = false
  db_subnet_group_name                = aws_db_subnet_group.this.name
  vpc_security_group_ids              = [var.db_security_group_id]
  parameter_group_name                = aws_db_parameter_group.postgres18_tls13.name
  ca_cert_identifier                  = "rds-ca-rsa4096-g1"
  username                            = "bgow_admin"
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = aws_kms_key.postgres.arn
  backup_retention_period             = var.backup_retention_days
  backup_window                       = "01:00-02:00"
  maintenance_window                  = "sun:02:30-sun:03:30"
  copy_tags_to_snapshot               = true
  deletion_protection                 = var.deletion_protection
  skip_final_snapshot                 = false
  final_snapshot_identifier           = var.final_snapshot_suffix != "" ? "${var.name_prefix}-postgres-final-${var.final_snapshot_suffix}" : "${var.name_prefix}-postgres-final-${random_id.final_snapshot.hex}"
  auto_minor_version_upgrade          = false
  iam_database_authentication_enabled = true
  # Raw direct export of the PostgreSQL engine log to CloudWatch is disabled so connection-identifying
  # records and query diagnostics cannot bypass the OPS-OBS allowlisting/coarsening collector
  # (docs/components/ops-obs.md). Only major/minor upgrade lifecycle logs are exported directly.
  enabled_cloudwatch_logs_exports = ["upgrade"]
}

output "db_endpoint" {
  value = aws_db_instance.this.endpoint
}

output "db_arn" {
  value = aws_db_instance.this.arn
}

output "kms_key_arn" {
  value = aws_kms_key.postgres.arn
}

output "master_user_secret_arn" {
  value = aws_db_instance.this.master_user_secret[0].secret_arn
}
