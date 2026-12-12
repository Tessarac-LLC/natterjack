variable "run_id" {
  description = "Names this run's resources and tags every one of them, so a failed run can be found and destroyed."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]{1,20}$", var.run_id))
    error_message = "run_id is 1 to 20 lowercase letters, digits and hyphens."
  }
}

variable "region" {
  description = "Region to measure in. It needs four free Elastic IPs."
  type        = string
  default     = "us-east-2"
}

variable "instance_type" {
  description = "Instance type of every host. Not burstable, so throughput numbers mean something."
  type        = string
  default     = "c7i.large"
}

variable "gwlbtun_commit" {
  description = "Commit of AWS's gwlbtun (aws-samples/aws-gateway-load-balancer-tunnel-handler) the gateways build from source."
  type        = string
  default     = "fe06d56a4fef40899aa5351f71559a46d52bbb8a"
}

variable "permissions_boundary" {
  description = "ARN of the permissions boundary every IAM role this stack creates must carry; null for a person's run."
  type        = string
  default     = null
}
