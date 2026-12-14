data "aws_subnet" "slot" {
  for_each = var.slot_subnets
  id       = each.value
}

locals {
  vpc_ids = distinct([for s in data.aws_subnet.slot : s.vpc_id])

  slots = {
    for pair in setproduct(keys(var.slot_subnets), range(var.slots_per_subnet)) :
    "${pair[0]}/${pair[1]}" => { zone = pair[0], subnet_id = var.slot_subnets[pair[0]], index = pair[1] }
  }

  # Tags the controller and the VPC CNI read. Applied last so callers cannot
  # override them.
  slot_tags = {
    "natterjack.io/egress"             = "true"
    "natterjack.io/cluster"            = var.cluster_name
    "node.k8s.amazonaws.com/no_manage" = "true"
  }

  # The zones whose slots have an egress address (state_sync), and those
  # slots: one zone at a time while existing slots are replaced.
  sync_zones = var.state_sync ? (var.state_sync_zones == null ? keys(var.slot_subnets) : var.state_sync_zones) : []
  sync_slots = { for k, v in local.slots : k => v if contains(local.sync_zones, v.zone) }

  # The gateway nodes' groups reach each other on the state sync port.
  sync_security_group_ids = var.state_sync_security_group_ids == null ? var.node_security_group_ids : var.state_sync_security_group_ids
  sync_security_group_pairs = {
    for p in setproduct(range(length(local.sync_security_group_ids)), range(length(local.sync_security_group_ids))) :
    "${p[0]}/${p[1]}" => { from = local.sync_security_group_ids[p[0]], to = local.sync_security_group_ids[p[1]] }
  }

  # Every node group can reach every other. Keyed by position: the IDs of
  # groups created in the same apply are unknown at plan time.
  node_security_group_pairs = {
    for p in setproduct(range(length(var.node_security_group_ids)), range(length(var.node_security_group_ids))) :
    "${p[0]}/${p[1]}" => { from = var.node_security_group_ids[p[0]], to = var.node_security_group_ids[p[1]] }
  }

  oidc_issuer = var.oidc_provider_arn == null ? "" : replace(var.oidc_provider_arn, "/^.*oidc-provider\\//", "")

  # The route mode: how the route tables reach the gateways. Direct points
  # each zone's routes at one slot ENI; gatewayLoadBalancer points them at the
  # zone's Gateway Load Balancer endpoint (gwlb.tf).
  direct = var.route_mode == "direct"
  gwlb   = var.route_mode == "gatewayLoadBalancer"

  # Every slot ENI, whichever resource holds it in this mode.
  slot_enis = merge(aws_network_interface.slot, aws_network_interface.slot_gwlb)
}

# --- Slots -------------------------------------------------------------------

data "aws_vpc" "slot" {
  count = local.direct && ((length(var.bootstrap_route_table_ids) > 0 && var.bootstrap_source_cidrs == null) || (local.nat64 && var.nat64_source_cidrs == null)) ? 1 : 0
  id    = one(local.vpc_ids)
}

locals {
  # NAT64 is on when a route table sends the NAT64 prefix to the slots.
  nat64     = length(var.nat64_route_table_ids) > 0
  slot_ipv6 = coalesce(var.slot_ipv6, local.nat64)
  # Counted, as the IPv4 sources are, so it plans before a new VPC exists.
  # Only Direct mode routes client packets to the slots themselves; behind a
  # Gateway Load Balancer they arrive inside GENEVE from its own addresses.
  nat64_source_count = local.direct && local.nat64 ? (var.nat64_source_cidrs == null ? 1 : length(var.nat64_source_cidrs)) : 0
  # Without nat64_source_cidrs, the VPC's one IPv6 block.
  vpc_ipv6_blocks = local.direct && local.nat64 && var.nat64_source_cidrs == null ? sort([
    for a in data.aws_vpc.slot[0].ipv6_cidr_block_associations : a.ipv6_cidr_block if a.state == "associated"
  ]) : []
  nat64_sources = var.nat64_source_cidrs == null ? local.vpc_ipv6_blocks : var.nat64_source_cidrs
}

resource "aws_security_group" "slot" {
  name_prefix = "natterjack-${var.cluster_name}-slot-"
  description = "Natterjack egress slots: only replies from the internet return."
  vpc_id      = one(local.vpc_ids)
  # With state_sync, natterjack.io/cluster: the controller may set a slot's
  # security groups only to this cluster's, and a slot keeps this one.
  tags = merge(var.tags, { Name = "natterjack-${var.cluster_name}-slot" }, var.state_sync ? { "natterjack.io/cluster" = var.cluster_name } : {})

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = length(local.vpc_ids) == 1
      error_message = "All slot subnets must be in the cluster's VPC."
    }
  }
}

resource "aws_vpc_security_group_egress_rule" "slot_ipv4" {
  security_group_id = aws_security_group.slot.id
  description       = "Egress to the internet."
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
  tags              = var.tags
}

# Direct mode's slots. In gatewayLoadBalancer mode the same slots are
# aws_network_interface.slot_gwlb (gwlb.tf), which also hold a target address.
# Two resources, so switching modes replaces the ENIs: AWS has no
# Terraform resource for a secondary address on its own, and a slot made in
# one mode must not be half-converted to the other.
resource "aws_network_interface" "slot" {
  for_each = local.direct ? local.slots : {}

  subnet_id          = each.value.subnet_id
  security_groups    = [aws_security_group.slot.id]
  source_dest_check  = false
  ipv6_address_count = local.slot_ipv6 ? 1 : null
  # With state_sync, one secondary address: the slot's egress address.
  private_ips_count = contains(local.sync_zones, each.value.zone) ? 1 : null
  description       = "Natterjack egress slot for ${var.cluster_name}"
  tags              = merge(var.tags, { Name = "natterjack-${var.cluster_name}-${each.key}" }, local.slot_tags)

  # The controller attaches and detaches slots, and with state_sync moves
  # egress addresses between them: an attachment block here would fight it,
  # and so would Terraform "repairing" a slot whose address another holds.
  # Turning state_sync on adds no address to an existing slot: replace it
  # (statesync.tf says how).
  lifecycle {
    # With state_sync the controller adds the untracked group to a slot
    # while its gateway holds it, and takes it off otherwise (statesync.tf):
    # Terraform sets the slot's groups at creation and leaves them after.
    ignore_changes = [attachment, private_ips, private_ip_list, private_ip_list_enabled, private_ips_count, security_groups]

    # Keying by zone keeps it to one subnet per zone, as long as the key is
    # the subnet's own zone.
    precondition {
      condition     = contains([data.aws_subnet.slot[each.value.zone].availability_zone, data.aws_subnet.slot[each.value.zone].availability_zone_id], each.value.zone)
      error_message = "slot_subnets key ${each.value.zone} is not the zone of subnet ${each.value.subnet_id}."
    }
  }
}

resource "aws_eip" "slot" {
  for_each = { for k, v in local.slots : k => v if !contains(keys(var.slot_eip_allocation_ids), k) }

  domain = "vpc"
  # The customer's own addresses (BYOIP), when given; Amazon's otherwise.
  public_ipv4_pool = var.eip_public_ipv4_pool
  ipam_pool_id     = var.eip_ipam_pool_id
  # With state_sync, natterjack.io/cluster: the controller may associate
  # only this cluster's Elastic IPs. Without, the tags are as before.
  tags = merge(var.tags, { Name = "natterjack-${var.cluster_name}-${each.key}" }, var.state_sync ? { "natterjack.io/cluster" = var.cluster_name } : {})
}

# The BYOIP pool is looked up first: an ID that names no pool in this
# region fails the plan, before any slot's current address is released.
data "aws_ec2_public_ipv4_pool" "slot" {
  count   = var.eip_public_ipv4_pool == null ? 0 : 1
  pool_id = var.eip_public_ipv4_pool
}

data "aws_eip" "adopted" {
  for_each = var.slot_eip_allocation_ids
  id       = each.value
}

locals {
  slot_eips = merge(
    { for k, e in aws_eip.slot : k => { allocation_id = e.id, public_ip = e.public_ip } },
    { for k, e in data.aws_eip.adopted : k => { allocation_id = e.id, public_ip = e.public_ip } },
  )
}

# With state_sync the controller associates each Elastic IP with its slot's
# egress address, wherever that address is (statesync.tf), so Terraform
# holds no association that would fight it: only for slots of zones not
# turned over to state sync yet (state_sync_zones), which keep theirs.
resource "aws_eip_association" "slot" {
  for_each = { for k, v in local.slots : k => v if !contains(keys(local.sync_slots), k) }

  # A zone leaving state_sync_zones without its slots replaced: its egress
  # tags go first, so the controller no longer associates the Elastic IP
  # with the egress address once Terraform has put it on the primary.
  # Terraform orders this create after those destroys only through this
  # dependency; without it they run in parallel.
  depends_on = [aws_ec2_tag.slot_egress_ip, aws_ec2_tag.slot_egress_eip]

  allocation_id        = local.slot_eips[each.key].allocation_id
  network_interface_id = local.slot_enis[each.key].id
}

# In Direct mode the bootstrap route targets the zone's first slot. It stays
# valid when the controller moves that ENI between nodes. When that slot's
# gateway stops serving, the controller repoints the route at another of the
# pool's slots (repoint_routes), so Terraform creates the route but leaves its
# target to the controller afterwards.
#
# In gatewayLoadBalancer mode it targets the zone's Gateway Load Balancer
# endpoint, which spreads flows over every serving gateway of the zone. The
# controller never moves it: a dead gateway's target address moves instead.
resource "aws_route" "bootstrap" {
  for_each = var.bootstrap_route_table_ids

  route_table_id         = each.value
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = local.direct ? local.slot_enis["${each.key}/0"].id : null
  vpc_endpoint_id        = local.gwlb ? aws_vpc_endpoint.gwlb[each.key].id : null

  # In Direct mode the target is the controller's once the route exists, but
  # a replaced first slot (a new ENI ID) recreates the route on it: the
  # controller only moves routes that target a slot it knows. A change of
  # route mode changes the target the same way, so it also recreates the
  # route: deleted first, then created, since a table holds one 0.0.0.0/0.
  lifecycle {
    ignore_changes       = [network_interface_id]
    replace_triggered_by = [terraform_data.first_slot[each.key]]
  }
}

# What each zone's routes target, as a value a route can be replaced by: the
# zone's first slot in Direct mode, its endpoint in gatewayLoadBalancer mode.
# Its name predates the endpoint; renaming it would move every install's
# state for nothing.
resource "terraform_data" "first_slot" {
  for_each = toset(concat(keys(var.bootstrap_route_table_ids), keys(var.nat64_route_table_ids)))

  input = local.direct ? local.slot_enis["${each.key}/0"].id : aws_vpc_endpoint.gwlb[each.key].id
}

# The controller may repoint routes only in route tables carrying one of
# these tags with the cluster's name: its IAM policy allows ec2:ReplaceRoute
# on nothing else, and it moves no route in an untagged table. The bootstrap
# and NAT64 routes each get their own tag key, so a table holding both is
# tagged twice under different keys, and removing one never strips the
# other. In gatewayLoadBalancer mode the routes target an endpoint that never
# needs moving, so no table is tagged and the controller can change none.
resource "aws_ec2_tag" "routes" {
  for_each = var.repoint_routes && local.direct ? var.bootstrap_route_table_ids : {}

  resource_id = each.value
  key         = "natterjack.io/routes"
  value       = var.cluster_name
}

resource "aws_ec2_tag" "routes_nat64" {
  for_each = var.repoint_routes && local.direct ? var.nat64_route_table_ids : {}

  resource_id = each.value
  key         = "natterjack.io/routes-nat64"
  value       = var.cluster_name
}

# The VPC applies the slot's security group to traffic a bootstrap route sends
# through it, as for any NAT instance. Only private sources reach it that way;
# the gateway forwards them to the internet and nowhere else. Counted, not
# keyed by CIDR, so it plans before a new VPC exists. Direct mode only: behind
# a Gateway Load Balancer the slots see GENEVE from its addresses instead
# (gwlb.tf).
resource "aws_vpc_security_group_ingress_rule" "slot_routed" {
  count = local.direct && length(var.bootstrap_route_table_ids) > 0 ? (var.bootstrap_source_cidrs == null ? 1 : length(var.bootstrap_source_cidrs)) : 0

  security_group_id = aws_security_group.slot.id
  description       = "Traffic routed to the slot by a bootstrap route."
  ip_protocol       = "-1"
  cidr_ipv4         = var.bootstrap_source_cidrs == null ? data.aws_vpc.slot[0].cidr_block : var.bootstrap_source_cidrs[count.index]
  tags              = var.tags
}

# The NAT64 route sends the prefix DNS64 synthesizes addresses in to the
# zone's first slot (or, in gatewayLoadBalancer mode, the zone's endpoint), as
# the bootstrap route sends 0.0.0.0/0: IPv6 pods and nodes reach IPv4-only
# destinations through it before their agent runs, and whenever no policy
# selects them. It stays valid when the ENI moves.
resource "aws_route" "nat64" {
  for_each = var.nat64_route_table_ids

  route_table_id              = each.value
  destination_ipv6_cidr_block = var.nat64_prefix
  network_interface_id        = local.direct ? local.slot_enis["${each.key}/0"].id : null
  vpc_endpoint_id             = local.gwlb ? aws_vpc_endpoint.gwlb[each.key].id : null

  # As for the bootstrap route: in Direct mode the controller owns the target
  # afterwards, and a replaced first slot, or a change of mode, recreates the
  # route.
  lifecycle {
    ignore_changes       = [network_interface_id]
    replace_triggered_by = [terraform_data.first_slot[each.key]]
  }
}

# The IPv6 twin of slot_routed: the VPC's IPv6 blocks, and nothing wider,
# may send through a slot.
resource "aws_vpc_security_group_ingress_rule" "slot_routed6" {
  count = local.nat64_source_count

  security_group_id = aws_security_group.slot.id
  description       = "IPv6 traffic routed to the slot by a NAT64 route."
  ip_protocol       = "-1"
  cidr_ipv6         = try(local.nat64_sources[count.index], null)
  tags              = var.tags

  lifecycle {
    precondition {
      condition     = length(local.nat64_sources) == local.nat64_source_count
      error_message = "nat64_route_table_ids needs a VPC with exactly one IPv6 CIDR block, or nat64_source_cidrs listing the blocks of the pods and nodes behind those route tables."
    }
  }
}

# Replies to routed NAT64 flows leave the slot as IPv6 for the VPC. Security
# groups are stateful, so this matters only if AWS does not track routed
# IPv6 flows; it reaches no further than the routed sources.
resource "aws_vpc_security_group_egress_rule" "slot_routed6" {
  count = local.nat64_source_count

  security_group_id = aws_security_group.slot.id
  description       = "Replies to IPv6 traffic routed to the slot by a NAT64 route."
  ip_protocol       = "-1"
  cidr_ipv6         = try(local.nat64_sources[count.index], null)
  tags              = var.tags

  lifecycle {
    precondition {
      condition     = length(local.nat64_sources) == local.nat64_source_count
      error_message = "nat64_route_table_ids needs a VPC with exactly one IPv6 CIDR block, or nat64_source_cidrs."
    }
  }
}

resource "aws_vpc_security_group_ingress_rule" "tunnel" {
  for_each = local.node_security_group_pairs

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = "Natterjack agent tunnel between nodes."
  ip_protocol                  = "udp"
  from_port                    = var.tunnel_port
  to_port                      = var.tunnel_port
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "next_tunnel" {
  for_each = var.next_tunnel_port == 0 ? {} : local.node_security_group_pairs

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = "Natterjack agent tunnel between nodes, next port (staged move off 6081)."
  ip_protocol                  = "udp"
  from_port                    = var.next_tunnel_port
  to_port                      = var.next_tunnel_port
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "wireguard" {
  for_each = local.node_security_group_pairs

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = "Natterjack agent WireGuard tunnel between nodes."
  ip_protocol                  = "udp"
  from_port                    = var.wireguard_port
  to_port                      = var.wireguard_port
  tags                         = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "next_wireguard" {
  for_each = var.next_wireguard_port == 0 ? {} : local.node_security_group_pairs

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = "Natterjack agent WireGuard tunnel between nodes, next port (staged move off 51871)."
  ip_protocol                  = "udp"
  from_port                    = var.next_wireguard_port
  to_port                      = var.next_wireguard_port
  tags                         = var.tags
}

# --- Controller identity -----------------------------------------------------

locals {
  trust = {
    "pod-identity" = {
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { Service = "pods.eks.amazonaws.com" }
    }
    irsa = {
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.oidc_provider_arn }
      Condition = {
        StringEquals = {
          "${local.oidc_issuer}:sub" = "system:serviceaccount:${var.namespace}:${var.service_account}"
          "${local.oidc_issuer}:aud" = "sts.amazonaws.com"
        }
      }
    }
  }
}

resource "aws_iam_role" "controller" {
  name_prefix          = "natterjack-${substr(var.cluster_name, 0, 20)}-"
  description          = "Natterjack controller for ${var.cluster_name}: moves this cluster's egress ENIs between its nodes."
  assume_role_policy   = jsonencode({ Version = "2012-10-17", Statement = [local.trust[var.identity]] })
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary
  tags                 = var.tags

  lifecycle {
    precondition {
      condition     = var.identity != "irsa" || var.oidc_provider_arn != null
      error_message = "oidc_provider_arn is required when identity is \"irsa\"."
    }
  }
}

resource "aws_iam_role_policy" "controller" {
  name   = "natterjack-controller"
  role   = aws_iam_role.controller.id
  policy = templatefile("${path.module}/controller-policy.json.tftpl", { cluster_name = var.cluster_name })
}

resource "aws_eks_pod_identity_association" "controller" {
  count = var.identity == "pod-identity" ? 1 : 0

  cluster_name    = var.cluster_name
  namespace       = var.namespace
  service_account = var.service_account
  role_arn        = aws_iam_role.controller.arn
  tags            = var.tags
}

# --- Route mode against the slots that exist ---------------------------------
#
# route_mode defaults to "direct" (from v1.2.2; v1.1.0 to v1.2.1 defaulted to
# "gatewayLoadBalancer"). An install that never set route_mode and was built
# by one of those releases has load balancer slots: upgrading the module
# replaces them with Direct slots while its EgressPools still say routeMode:
# GatewayLoadBalancer, and routed egress stops until every pool is changed
# to the egress_pool_route output. Terraform cannot read the pools, but it can
# read the slots: a load balancer slot carries natterjack.io/route-mode, set
# with the ENI itself, and natterjack.io/target-ip, set just after (a slot
# from before the first tag has only the second); a Direct slot carries
# neither. The check below warns, in every plan and apply, when the slots
# this cluster has now are of the other mode.
data "aws_network_interfaces" "existing_slots" {
  tags = { "natterjack.io/egress" = "true", "natterjack.io/cluster" = var.cluster_name }
}

data "aws_network_interfaces" "existing_gwlb_slots" {
  tags = { "natterjack.io/egress" = "true", "natterjack.io/cluster" = var.cluster_name }

  # Either tag: the values of one filter are alternatives.
  filter {
    name   = "tag-key"
    values = ["natterjack.io/route-mode", "natterjack.io/target-ip"]
  }
}

check "route_mode_matches_existing_slots" {
  assert {
    condition = (local.gwlb
      ? length(setsubtract(data.aws_network_interfaces.existing_slots.ids, data.aws_network_interfaces.existing_gwlb_slots.ids)) == 0
    : length(data.aws_network_interfaces.existing_gwlb_slots.ids) == 0)
    error_message = (local.gwlb
      ? "route_mode is \"gatewayLoadBalancer\", but this cluster has Direct slots (${join(", ", sort(setsubtract(data.aws_network_interfaces.existing_slots.ids, data.aws_network_interfaces.existing_gwlb_slots.ids)))}). This change replaces them with Gateway Load Balancer slots and repoints the bootstrap and NAT64 routes at the load balancer's endpoints; EgressPools that still say routeMode: Direct stop carrying routed egress. To keep Direct mode, set route_mode = \"direct\". To switch, apply and then set every pool's spec from the egress_pool_route output at once."
    : "route_mode is \"direct\" (the module's default since v1.2.2), but this cluster has Gateway Load Balancer slots (${join(", ", sort(data.aws_network_interfaces.existing_gwlb_slots.ids))}). This change replaces them with Direct slots and removes the load balancer; EgressPools that still say routeMode: GatewayLoadBalancer stop carrying routed egress. To keep the load balancer, set route_mode = \"gatewayLoadBalancer\". To switch, apply and then set every pool's spec from the egress_pool_route output at once.")
  }
}

# The slots' security groups. Terraform sets them when it makes a slot and
# leaves them after (ignore_changes above): with state_sync the controller
# adds and removes the untracked group, and ignore_changes cannot depend on
# a variable. So that a change made outside both still shows, every plan
# and apply warns when a slot of this cluster carries a group that is
# neither the slot group nor, with state_sync, the untracked group.
data "aws_network_interface" "existing_slot" {
  for_each = toset(data.aws_network_interfaces.existing_slots.ids)
  id       = each.value
}

check "slot_security_groups" {
  assert {
    condition = alltrue([for id, e in data.aws_network_interface.existing_slot :
    length(setsubtract(e.security_groups, concat([aws_security_group.slot.id], aws_security_group.slot_untracked[*].id))) == 0])
    error_message = "These slots carry security groups this module did not give them: ${join("; ", [for id, e in data.aws_network_interface.existing_slot : "${id}: ${join(", ", sort(setsubtract(e.security_groups, concat([aws_security_group.slot.id], aws_security_group.slot_untracked[*].id))))}" if length(setsubtract(e.security_groups, concat([aws_security_group.slot.id], aws_security_group.slot_untracked[*].id))) > 0])}. Terraform does not change a slot's groups after making it (the controller adds and removes the untracked group). A group admitting traffic from outside the VPC quarantines the slot; with state_sync, one the controller does not know blocks it from setting the slot's groups. Remove them: aws ec2 modify-network-interface-attribute --network-interface-id <slot> --groups <the slot group, and the untracked group if the controller put it there>."
  }
}
