variable "witness_service_port" {
  description = "TCP listener port of the witness workload."
  type        = number
  default     = 8080
  nullable    = false

  validation {
    condition     = var.witness_service_port >= 1 && var.witness_service_port <= 65535 && floor(var.witness_service_port) == var.witness_service_port
    error_message = "witness_service_port must be an integer between 1 and 65535."
  }
}
