variable "run_id" {
  description = "Names this run's resources and tags every one of them, so a failed run can be found and destroyed."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]{1,20}$", var.run_id))
    error_message = "run_id is 1 to 20 lowercase letters, digits and hyphens."
  }
}

variable "ip_family" {
  description = "The cluster's IP family. \"ipv6\" builds an EKS IPv6 cluster in dual-stack subnets with DNS64, the NAT64 prefix routed to the slots and an egress-only internet gateway, for the NAT64 suite."
  type        = string
  default     = "ipv4"

  validation {
    condition     = contains(["ipv4", "ipv6"], var.ip_family)
    error_message = "ip_family must be \"ipv4\" or \"ipv6\"."
  }
}

variable "node_os" {
  description = "The nodes' operating system: \"al2023\" (Amazon Linux 2023) or \"bottlerocket\", whose SELinux confines containers the agent must work under."
  type        = string
  default     = "al2023"

  validation {
    condition     = contains(["al2023", "bottlerocket"], var.node_os)
    error_message = "node_os must be \"al2023\" or \"bottlerocket\"."
  }
}

variable "region" {
  description = "Region to test in. It needs four free Elastic IPs."
  type        = string
  default     = "us-east-2"
}

variable "api_allowed_cidrs" {
  description = "Addresses allowed to reach the cluster's public API endpoint: the machine running the test."
  type        = list(string)
}

variable "kubernetes_version" {
  description = "EKS version. Null picks the newest one in standard support."
  type        = string
  default     = null
}

variable "amd64_instance_type" {
  description = "Instance type of the amd64 nodes."
  type        = string
  default     = "m7i.large"
}

variable "arm64_instance_type" {
  description = "Instance type of the arm64 nodes."
  type        = string
  default     = "m7g.large"
}

variable "permissions_boundary" {
  description = "ARN of the permissions boundary every IAM role this environment creates must carry. CI's role may create roles only with it; null for a person's run."
  type        = string
  default     = null
}

variable "bench" {
  description = "Build the throughput bench instead of the suite's nodes: bench_gateways gateway nodes and one source node of bench_instance_type, all in the first zone, and bench_receivers hosts of that type outside the VPC that run iperf3 servers. hack/eks-bench.sh measures through it."
  type        = bool
  default     = false

  validation {
    # hack/eks-bench.sh and the receivers use IPv4 only.
    condition     = !(var.bench && var.ip_family == "ipv6")
    error_message = "The bench runs on IPv4 only: set ip_family to \"ipv4\"."
  }
}

variable "bench_instance_type" {
  description = "Instance type of the bench's gateway, source and receiver hosts. Graviton (arm64) types only: the bench's AMIs are arm64. More than 32 vCPUs, so the internet gateway allows half the instance's bandwidth rather than 5 Gbps."
  type        = string
  default     = "c7gn.16xlarge"

  validation {
    # A Graviton family (a "g" after the generation: c7g, c7gn, m8g...) at
    # 12xlarge or larger, which has more than 32 vCPUs.
    condition     = can(regex("^[a-z]+[0-9]+g[a-z]*\\.(12xlarge|16xlarge|18xlarge|24xlarge|32xlarge|48xlarge|metal(-[0-9]+xl)?)$", var.bench_instance_type))
    error_message = "bench_instance_type must be a Graviton type with more than 32 vCPUs (12xlarge or larger), such as c7gn.16xlarge."
  }
}

variable "bench_gateways" {
  description = "Gateway nodes in the bench, all in the first zone."
  type        = number
  default     = 2

  validation {
    condition     = var.bench_gateways >= 1 && var.bench_gateways <= 2
    error_message = "bench_gateways is 1 or 2: the first zone has two slots."
  }
}

variable "bench_receivers" {
  description = "Hosts outside the VPC that receive the bench's traffic, 32 iperf3 clients each."
  type        = number
  default     = 2

  validation {
    # Checked only for the bench, which is the only user of receivers.
    condition     = !var.bench || (var.bench_receivers >= 1 && var.bench_receivers == floor(var.bench_receivers))
    error_message = "bench_receivers must be a whole number of at least 1."
  }
}

variable "route_mode" {
  description = "How the private route tables reach the gateways: direct (hack/eks-e2e.sh) or gatewayLoadBalancer (hack/eks-gwlb.sh)."
  type        = string
  default     = "direct"

  validation {
    condition     = contains(["direct", "gatewayLoadBalancer"], var.route_mode)
    error_message = "route_mode must be direct or gatewayLoadBalancer."
  }
}

variable "state_sync" {
  description = "Build the slots for connection state sync (the module's state_sync): each slot gets an egress address carrying its Elastic IP, the controller may move it and re-associate the Elastic IP, and the nodes reach each other on the sync port. hack/eks-statesync.sh runs against it; the pool's spec.stateSync comes from the egress_pool_route output."
  type        = bool
  default     = false
}
