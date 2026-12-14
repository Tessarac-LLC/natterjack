variable "cluster_name" {
  description = "Kubernetes cluster name. The same value as the chart's clusterName; slots are tagged with it and IAM is scoped to it."
  type        = string

  validation {
    condition     = can(regex("^[0-9A-Za-z][0-9A-Za-z_-]{0,99}$", var.cluster_name))
    error_message = "cluster_name must be a valid EKS cluster name."
  }
}

variable "slot_subnets" {
  description = "Public subnets to create slots in, keyed by zone name, at most one per zone. Each must route 0.0.0.0/0 to an internet gateway. Slot ENIs can only attach to nodes in the same zone. The keys must be known when Terraform plans, so use zone names rather than subnet IDs: subnets created in the same apply have no ID yet."
  type        = map(string)

  validation {
    condition     = length(var.slot_subnets) > 0
    error_message = "Give at least one public subnet."
  }
}

variable "route_mode" {
  description = "How the route tables reach the gateways. \"direct\" (the default) points each zone's routes at one slot ENI, which the controller repoints at another slot when its gateway stops: new flows work about 3 s after the gateway stops at the default probe settings (about 1 s after the route change), with no load balancer cost; routed traffic of a zone is carried by that one gateway. \"gatewayLoadBalancer\" points each zone's routes at a Gateway Load Balancer endpoint, which spreads routed flows over every serving gateway of the zone, for routed (non-pod) traffic that needs more than one gateway's bandwidth; when a gateway stops, its target address moves to a live gateway after the same detection, most new flows work 1 to 2 s after the move begins and a few fail for up to about 6 s after it while AWS spreads the move to the load balancer's nodes, and the load balancer is billed per hour and per GB. The module then creates the load balancer, its GENEVE target group, an endpoint per zone, and gives each slot a target address; set the pools' spec.routeMode to GatewayLoadBalancer and spec.gatewayLoadBalancer from the egress_pool_route output. Pods' steered traffic never uses these routes. Changing it on an existing install replaces every slot ENI (the Elastic IPs stay) and recreates the bootstrap and NAT64 routes."
  type        = string
  default     = "direct"

  validation {
    condition     = contains(["gatewayLoadBalancer", "direct"], var.route_mode)
    error_message = "route_mode must be \"gatewayLoadBalancer\" or \"direct\"."
  }
}

variable "health_check_port" {
  description = "TCP port each gateway answers the Gateway Load Balancer's HTTP health check on, at its target address. Must match the pools' spec.gatewayLoadBalancer.healthCheckPort (default 6088). Used only when route_mode is \"gatewayLoadBalancer\"."
  type        = number
  default     = 6088

  validation {
    condition     = var.health_check_port >= 1 && var.health_check_port <= 65535 && floor(var.health_check_port) == var.health_check_port
    error_message = "health_check_port must be a port number."
  }
}

variable "slots_per_subnet" {
  description = "Slots (ENI with an Elastic IP) per subnet. Two give a zone a warm replacement: the controller fails over by moving an attached slot or using a spare."
  type        = number
  default     = 2

  validation {
    condition     = var.slots_per_subnet >= 1 && var.slots_per_subnet == floor(var.slots_per_subnet)
    error_message = "slots_per_subnet must be a whole number of at least 1."
  }
}

variable "slot_eip_allocation_ids" {
  description = "Existing Elastic IP allocations to give slots instead of new ones, keyed by slot as zone/index (\"us-east-1a/0\" is the zone's first slot). Use it to keep addresses others allow-list, such as a NAT gateway's after deleting the gateway. Terraform never releases an adopted address."
  type        = map(string)
  default     = {}

  validation {
    condition = alltrue([for k in keys(var.slot_eip_allocation_ids) : (
      length(split("/", k)) == 2
      && contains(keys(var.slot_subnets), split("/", k)[0])
      && can(tonumber(split("/", k)[1]))
      && try(tonumber(split("/", k)[1]) >= 0 && tonumber(split("/", k)[1]) < var.slots_per_subnet && floor(tonumber(split("/", k)[1])) == tonumber(split("/", k)[1]), false)
    )])
    error_message = "Every slot_eip_allocation_ids key must name a slot: a slot_subnets key, a slash, and an index below slots_per_subnet."
  }

  validation {
    condition     = length(distinct(values(var.slot_eip_allocation_ids))) == length(var.slot_eip_allocation_ids)
    error_message = "An Elastic IP allocation can belong to only one slot."
  }
}

variable "eip_public_ipv4_pool" {
  description = "An EC2 public IPv4 pool of addresses you brought to AWS (BYOIP, ipv4pool-ec2-...) to allocate the slots' new Elastic IPs from. AWS does not charge its hourly public IPv4 fee for BYOIP addresses. Setting or changing it on an existing install replaces those Elastic IPs, so the slots' public addresses change: use slot_eip_allocation_ids to keep addresses others allow-list. Terraform releases each current address before allocating its replacement, so first confirm the pool has a free address for every slot: if it runs out, slots are left with no address. A pool ID naming no pool in the region fails the plan. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address."
  type        = string
  default     = null

  validation {
    condition     = var.eip_public_ipv4_pool == null || can(regex("^ipv4pool-ec2-[0-9a-f]+$", var.eip_public_ipv4_pool))
    error_message = "eip_public_ipv4_pool must be an EC2 public IPv4 pool ID, ipv4pool-ec2-..."
  }
}

variable "eip_ipam_pool_id" {
  description = "An Amazon VPC IPAM pool with public IPv4 space (BYOIP or Amazon-provided) to allocate the slots' new Elastic IPs from, instead of eip_public_ipv4_pool. Setting or changing it on an existing install replaces those Elastic IPs, as for eip_public_ipv4_pool. Amazon-provided IPAM space is billed for every address from provisioning, at more than the usual public IPv4 rate; AWS's pricing page does not say how it bills a BYOIP address allocated through IPAM, so confirm with AWS. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address."
  type        = string
  default     = null

  validation {
    condition     = var.eip_ipam_pool_id == null || can(regex("^ipam-pool-[0-9a-f]+$", var.eip_ipam_pool_id))
    error_message = "eip_ipam_pool_id must be an IPAM pool ID, ipam-pool-..."
  }

  validation {
    condition     = var.eip_ipam_pool_id == null || var.eip_public_ipv4_pool == null
    error_message = "Set eip_public_ipv4_pool or eip_ipam_pool_id, not both: an address comes from one pool."
  }
}

variable "bootstrap_route_table_ids" {
  description = "Private route tables, keyed by zone name as in slot_subnets, whose 0.0.0.0/0 route should point at that zone's first slot (route_mode \"direct\") or its Gateway Load Balancer endpoint (route_mode \"gatewayLoadBalancer\"). Nodes then reach the internet before their agent runs. Leave empty if the cluster keeps another default route."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for z in keys(var.bootstrap_route_table_ids) : contains(keys(var.slot_subnets), z)])
    error_message = "Every bootstrap_route_table_ids key must also be a slot_subnets key."
  }
}

variable "bootstrap_source_cidrs" {
  description = "Sources the slots admit when bootstrap_route_table_ids is set, in route_mode \"direct\" (behind a Gateway Load Balancer the slots admit only its subnets): the addresses of the nodes and pods behind those route tables. Null admits the VPC's primary CIDR; list a secondary CIDR here if nodes or pods use one."
  type        = list(string)
  default     = null

  validation {
    condition = var.bootstrap_source_cidrs == null || alltrue([
      for c in coalesce(var.bootstrap_source_cidrs, []) : can(cidrhost(c, 0)) && can(regex("^[0-9.]+/[0-9]+$", c)) && tonumber(split("/", c)[1]) >= 8
    ])
    error_message = "bootstrap_source_cidrs must be IPv4 CIDRs no wider than /8."
  }
}

variable "repoint_routes" {
  description = "Let the controller repoint the bootstrap and NAT64 routes at another of the pool's slots, in about a second, when the gateway they target stops serving: the module tags those route tables natterjack.io/routes=<cluster_name>, the only tables the controller's policy may change. Direct mode only: in gatewayLoadBalancer mode the routes target endpoints that never move. False leaves each route on its slot, which then recovers only when the slot moves to another node (tens of seconds). If Terraform also manages those route tables, give their provider ignore_tags for natterjack.io/routes and natterjack.io/routes-nat64, or its next apply removes the tags; see the README."
  type        = bool
  default     = true
}

variable "nat64_route_table_ids" {
  description = "Route tables, keyed by zone name as in slot_subnets, whose nat64_prefix route should point at that zone's first slot (or, in route_mode \"gatewayLoadBalancer\", its endpoint), for IPv6 pods and nodes (an EKS cluster with ip_family ipv6, DNS64 on its subnets) reaching IPv4-only destinations through Natterjack instead of a NAT gateway. Pools must enable NAT64 with the same prefix. Leave empty to keep another NAT64 route."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for z in keys(var.nat64_route_table_ids) : contains(keys(var.slot_subnets), z)])
    error_message = "Every nat64_route_table_ids key must also be a slot_subnets key."
  }
}

variable "nat64_prefix" {
  description = "The NAT64 prefix nat64_route_table_ids route to the slots: the /96 DNS64 synthesizes addresses in. The Route 53 Resolver uses the well-known prefix."
  type        = string
  default     = "64:ff9b::/96"

  validation {
    condition = (
      can(cidrhost(var.nat64_prefix, 0))
      && strcontains(var.nat64_prefix, ":")
      && endswith(var.nat64_prefix, "/96")
      && try(cidrhost(var.nat64_prefix, 0) == split("/", lower(var.nat64_prefix))[0], false)
    )
    error_message = "nat64_prefix must be an IPv6 /96 in canonical form, such as 64:ff9b::/96."
  }
}

variable "nat64_source_cidrs" {
  description = "IPv6 sources the slots admit when nat64_route_table_ids is set, in route_mode \"direct\": the addresses of the pods and nodes behind those route tables. Null admits the VPC's primary IPv6 CIDR; list the blocks yourself if the VPC has more than one."
  type        = list(string)
  default     = null

  validation {
    condition = var.nat64_source_cidrs == null || alltrue([
      for c in coalesce(var.nat64_source_cidrs, []) : can(cidrhost(c, 0)) && strcontains(c, ":") && can(regex("/[0-9]+$", c)) && tonumber(split("/", c)[1]) >= 32
    ])
    error_message = "nat64_source_cidrs must be IPv6 CIDRs no wider than /32."
  }
}

variable "slot_ipv6" {
  description = "Give every slot ENI an IPv6 address from its subnet, which must then have an IPv6 CIDR block. Null gives them one exactly when nat64_route_table_ids is set: AWS asks that an appliance receiving routed IPv6 traffic support IPv6."
  type        = bool
  default     = null
}

variable "node_security_group_ids" {
  description = "Security groups of the cluster's nodes. The module allows the agent tunnels (UDP) from each of these groups to each. Empty to manage the rules yourself."
  type        = list(string)
  default     = []
}

variable "tunnel_port" {
  description = "UDP port of the agent tunnel. Must match the chart's agent.tunnelPort."
  type        = number
  default     = 6081

  validation {
    condition     = var.tunnel_port >= 1 && var.tunnel_port <= 65535 && floor(var.tunnel_port) == var.tunnel_port
    error_message = "tunnel_port must be a port number."
  }
}

variable "next_tunnel_port" {
  description = "Second UDP port of the agent tunnel, which every node also receives on during the staged move off 6081 (which the AWS Gateway Load Balancer and Cilium's GENEVE also use). Must match the chart's agent.nextTunnelPort; 0 opens no second port."
  type        = number
  default     = 6181

  validation {
    condition     = var.next_tunnel_port >= 0 && var.next_tunnel_port <= 65535 && floor(var.next_tunnel_port) == var.next_tunnel_port && var.next_tunnel_port != var.tunnel_port && var.next_tunnel_port != var.wireguard_port
    error_message = "next_tunnel_port must be 0 or a port number different from tunnel_port and wireguard_port."
  }
}

variable "wireguard_port" {
  description = "UDP port of the agent WireGuard tunnel, used by pools with tunnel WireGuard. Must match the chart's agent.wireguardPort and differ from tunnel_port."
  type        = number
  default     = 51871

  validation {
    condition     = var.wireguard_port >= 1 && var.wireguard_port <= 65535 && floor(var.wireguard_port) == var.wireguard_port && var.wireguard_port != var.tunnel_port
    error_message = "wireguard_port must be a port number different from tunnel_port."
  }
}

variable "next_wireguard_port" {
  description = "Second UDP port gateways of encrypted pools also take WireGuard on, during the staged move off 51871 (which Cilium's WireGuard also uses). Must match the chart's agent.nextWireguardPort; 0 opens no second port."
  type        = number
  default     = 51881

  validation {
    condition     = var.next_wireguard_port == 0 || (var.next_wireguard_port >= 1 && var.next_wireguard_port <= 65535 && floor(var.next_wireguard_port) == var.next_wireguard_port && !contains([var.tunnel_port, var.next_tunnel_port, var.wireguard_port], var.next_wireguard_port))
    error_message = "next_wireguard_port must be 0 or a port number different from tunnel_port, next_tunnel_port and wireguard_port."
  }
}

variable "identity" {
  description = "How the controller gets AWS credentials: \"pod-identity\" (EKS Pod Identity; the eks-pod-identity-agent add-on must be installed) or \"irsa\" (IAM roles for service accounts)."
  type        = string
  default     = "pod-identity"

  validation {
    condition     = contains(["pod-identity", "irsa"], var.identity)
    error_message = "identity must be \"pod-identity\" or \"irsa\"."
  }
}

variable "oidc_provider_arn" {
  description = "ARN of the cluster's IAM OIDC provider. Required when identity is \"irsa\"."
  type        = string
  default     = null
}

variable "namespace" {
  description = "Namespace the chart is installed in."
  type        = string
  default     = "natterjack"
}

variable "service_account" {
  description = "The controller's ServiceAccount name. The chart default is `<release>-controller`, so `natterjack-controller` for a release named natterjack."
  type        = string
  default     = "natterjack-controller"
}

variable "tags" {
  description = "Tags added to every resource the module creates. Cannot override the natterjack.io and no_manage tags."
  type        = map(string)
  default     = {}
}

variable "permissions_boundary" {
  description = "ARN of a permissions boundary for the controller's IAM role, for accounts that require one on every role. Null for none."
  type        = string
  default     = null
}

variable "state_sync" {
  description = "Give each slot an egress address: a second secondary private IP, carrying the slot's Elastic IP, that the controller moves with a dead gateway's flows to a live slot of the zone (EgressPool spec.stateSync Enabled). Also grants the controller the moves and Elastic IP associations, and opens state_sync_port between node_security_group_ids. Turning it on or off on existing slots needs them replaced: the plan's check says how."
  type        = bool
  default     = false
}

variable "state_sync_zones" {
  description = "With state_sync, the zones (keys of slot_subnets) whose slots get an egress address; null for every zone. Turning state_sync on for existing slots replaces them: list one zone at a time (an empty list first turns on the controller's policy and the sync port and changes no slot), replace that zone's slots, then add the next. Turning it off goes the same way, removing a zone and replacing its slots. Slots of the other zones keep their Elastic IP on their primary address, held by Terraform, and their pool's EgressAddressMissing condition names them meanwhile."
  type        = list(string)
  default     = null

  validation {
    condition     = var.state_sync_zones == null || alltrue([for z in(var.state_sync_zones == null ? [] : var.state_sync_zones) : contains(keys(var.slot_subnets), z)])
    error_message = "state_sync_zones must name keys of slot_subnets."
  }
}

variable "state_sync_security_group_ids" {
  description = "With state_sync, the security groups of the nodes gateways run on (those matching the pool's gatewayNodeSelector); state_sync_port is opened only between them. Null opens it between all of node_security_group_ids. Pods that share a gateway node's security group (the VPC CNI's default) can still reach the port: mutual TLS and the handshake limits are what protect it."
  type        = list(string)
  default     = null
}

variable "state_sync_port" {
  description = "TCP port of the agents' state sync between gateway nodes, the chart's agent.stateSyncPort, opened between node_security_group_ids when state_sync is on."
  type        = number
  default     = 6087

  validation {
    condition     = var.state_sync_port >= 1 && var.state_sync_port <= 65535 && floor(var.state_sync_port) == var.state_sync_port
    error_message = "state_sync_port must be a TCP port, 1-65535."
  }
}
