# --- Gateway Load Balancer route mode ----------------------------------------
#
# Everything here exists only when route_mode is "gatewayLoadBalancer". Each
# zone's route tables send 0.0.0.0/0 (and the NAT64 prefix) to that zone's
# Gateway Load Balancer (GWLB) endpoint. The GWLB hands each new flow, inside
# GENEVE, to one of the zone's serving gateways; the gateway translates it to
# its slot's public address and sends the replies back through the GWLB. The
# controller registers each serving slot's target address in the target group
# below, and moves a dead gateway's target address to a live one.
# Design: docs/design/2026-12-12-failover-gwlb-design.md.

data "aws_partition" "gwlb" {
  count = local.gwlb ? 1 : 0
}

data "aws_caller_identity" "gwlb" {
  count = local.gwlb ? 1 : 0
}

# The slots of gatewayLoadBalancer mode: the same slots as Direct mode's
# aws_network_interface.slot, plus one secondary private address each. That
# address is the slot's GWLB target: the controller registers it in the
# target group, and when the slot's gateway dies it moves the address, not
# the registration, to a live gateway of the zone, so the GWLB keeps sending
# the same flows to the same target and never notices the failure.
resource "aws_network_interface" "slot_gwlb" {
  for_each = local.gwlb ? local.slots : {}

  subnet_id          = each.value.subnet_id
  security_groups    = [aws_security_group.slot.id]
  source_dest_check  = false
  ipv6_address_count = local.slot_ipv6 ? 1 : null
  # One secondary address: the slot's target address; with state_sync, a
  # second, its egress address (statesync.tf).
  private_ips_count = contains(local.sync_zones, each.value.zone) ? 2 : 1
  description       = "Natterjack egress slot for ${var.cluster_name}"
  # natterjack.io/route-mode is set with the ENI, in the same call, so a slot
  # of this mode is known as one even if an apply stops before its
  # natterjack.io/target-ip tag below (check route_mode_matches_existing_slots
  # in main.tf reads either).
  tags = merge(var.tags, { Name = "natterjack-${var.cluster_name}-${each.key}" }, local.slot_tags, { "natterjack.io/route-mode" = "gatewayLoadBalancer" })

  lifecycle {
    # The controller attaches and detaches slots, and moves target addresses
    # between them (ec2:AssignPrivateIpAddresses with reassignment). While a
    # dead gateway's address sits on another slot, one ENI holds two
    # secondary addresses and the other none; Terraform must not "repair"
    # that by assigning a new address or removing one. The target-ip tag is
    # set by aws_ec2_tag.slot_target_ip, below.
    ignore_changes = [
      # The controller adds a state sync slot's untracked group while its
      # gateway holds it (statesync.tf).
      security_groups,
      attachment,
      private_ips,
      private_ip_list,
      private_ip_list_enabled,
      private_ips_count,
      tags["natterjack.io/target-ip"],
    ]

    precondition {
      condition     = contains([data.aws_subnet.slot[each.value.zone].availability_zone, data.aws_subnet.slot[each.value.zone].availability_zone_id], each.value.zone)
      error_message = "slot_subnets key ${each.value.zone} is not the zone of subnet ${each.value.subnet_id}."
    }
  }
}

# Each slot's own target address, as AWS assigned it at creation. Read once
# and kept: later reads of the ENI show wherever the controller has moved the
# addresses since, which is not what the tag names. A new ENI (a new ID)
# reads it again.
resource "terraform_data" "slot_target_ip" {
  for_each = local.gwlb ? local.slots : {}

  # Of two (state_sync), the lower as text; the other is the egress address.
  input = try(sort(setsubtract(aws_network_interface.slot_gwlb[each.key].private_ips, [aws_network_interface.slot_gwlb[each.key].private_ip]))[0], null)

  lifecycle {
    ignore_changes       = [input]
    replace_triggered_by = [aws_network_interface.slot_gwlb[each.key].id]

    postcondition {
      condition     = can(cidrhost("${self.output}/32", 0))
      error_message = "Slot ${each.key} has no secondary private address to use as its target address. Replace its ENI: terraform apply -replace='aws_network_interface.slot_gwlb[\"${each.key}\"]'."
    }
  }
}

# natterjack.io/target-ip names the slot's own target address, so the
# controller knows which address belongs to which slot even while another
# slot holds it.
resource "aws_ec2_tag" "slot_target_ip" {
  for_each = local.gwlb ? local.slots : {}

  resource_id = aws_network_interface.slot_gwlb[each.key].id
  key         = "natterjack.io/target-ip"
  value       = terraform_data.slot_target_ip[each.key].output
}

resource "aws_lb" "gwlb" {
  count = local.gwlb ? 1 : 0

  # A prefix (AWS allows at most 6 characters for it), not the cluster name:
  # a load balancer name allows only letters, digits and hyphens, at most 32,
  # and a cluster name may hold underscores.
  name_prefix        = "njgw-"
  load_balancer_type = "gateway"
  # One subnet per zone: the slot subnets. AWS allows the load balancer and
  # its targets in the same subnet, so no extra subnets are needed, and its
  # network interfaces sit next to the slots it sends to.
  subnets = [for z in sort(keys(var.slot_subnets)) : var.slot_subnets[z]]
  # Off, which is also AWS's default for a GWLB: each zone's endpoint then
  # sends only to that zone's gateways. A slot ENI attaches only to a node in
  # its own zone, and the controller moves a dead gateway's target address
  # only within its zone, so cross-zone spreading would add inter-zone data
  # charges and a failure domain for nothing.
  enable_cross_zone_load_balancing = false
  # IPv6 clients (NAT64) need a dualstack GWLB; AWS still encapsulates their
  # packets in IPv4 GENEVE, so the gateways need no IPv6 for it.
  ip_address_type = local.nat64 ? "dualstack" : "ipv4"
  tags            = merge(var.tags, { Name = "natterjack-${var.cluster_name}" })

  lifecycle {
    # AWS: "The virtual private cloud (VPC) and subnets that you specify for
    # the load balancer must have associated IPv6 CIDR blocks." Said here,
    # at plan, rather than by a failed apply.
    precondition {
      condition     = !local.nat64 || alltrue([for s in data.aws_subnet.slot : try(s.ipv6_cidr_block, "") != ""])
      error_message = "nat64_route_table_ids in route_mode \"gatewayLoadBalancer\" needs a dualstack load balancer, so every slot subnet needs an IPv6 CIDR block."
    }
  }
}

resource "aws_lb_target_group" "gwlb" {
  count = local.gwlb ? 1 : 0

  name_prefix = "njgw-"
  vpc_id      = one(local.vpc_ids)
  # The only protocol and port a GWLB target group supports.
  protocol = "GENEVE"
  port     = 6081
  # Targets are addresses, not instances: each slot's secondary (target)
  # address, which can move between gateways.
  target_type = "ip"

  # 20 s. The controller deregisters a slot before a planned removal (drain,
  # slot move) and holds the removal at least this long, reading it back with
  # DescribeTargetGroupAttributes. In four measured runs a deregistered
  # target still got new flows for 14.6 to 18.6 s (test/gwlb-proto/
  # RESULTS.md, section 2), so 20 s is 1.4 s above the longest seen: a thin
  # margin from few samples, and the floor the design sets. Longer only
  # delays drains: with no_rebalance, existing flows keep their target
  # whatever this value.
  deregistration_delay = 20

  # Health checks come straight from the GWLB's addresses, not inside GENEVE.
  # The gateway answers only while its datapath self-test passes (200, or
  # 503 when it fails), so a healthy result means it forwards.
  health_check {
    enabled  = true
    protocol = "HTTP"
    # Must equal the pool's spec.gatewayLoadBalancer.healthCheckPort.
    port = tostring(var.health_check_port)
    path = "/healthz"
    # AWS's GWLB health check guide: "This value must be 200-399." The
    # gateway's 503 falls outside it.
    matcher = "200-399"
    # The fastest AWS allows: interval 5 s (range 5 to 300), unhealthy and
    # healthy after 2 results (range 2 to 10). With these settings, new flows
    # to a gateway that died silently kept failing for 18.6 and 22.0 s
    # (RESULTS.md, section 3); the controller moving the floating target
    # address recovered most of them 1 to 2 s after the move began
    # (section 5).
    interval            = 5
    unhealthy_threshold = 2
    healthy_threshold   = 2
    # The shortest AWS allows (range 2 to 120, at most the interval). The
    # gateway answers from memory; a slower answer means it is in trouble.
    timeout = 2
  }

  # Keep flows on their target when it fails or is deregistered (AWS's
  # default, set here so it cannot drift). Natterjack recovers a dead
  # gateway's flows by moving its target address to a live gateway; a
  # rebalance would instead rehash them onto gateways with other public
  # addresses and no NAT state for them. AWS requires both values to match.
  target_failover {
    on_deregistration = "no_rebalance"
    on_unhealthy      = "no_rebalance"
  }

  # Stickiness is left at AWS's default, 5-tuple (stickiness.enabled false):
  # each flow keeps one gateway, and a client's flows spread over all the
  # zone's gateways. 2- and 3-tuple would pin all of a client's flows to one.

  tags = merge(var.tags, { Name = "natterjack-${var.cluster_name}" })

  # A change that replaces the target group (protocol, port, target type)
  # creates the new one first, so the listener can move to it. Its ARN then
  # changes: update the pools' spec.gatewayLoadBalancer.targetGroupARN.
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "gwlb" {
  count = local.gwlb ? 1 : 0

  # A GWLB listener takes every packet on every port; AWS refuses a port or
  # protocol on it.
  load_balancer_arn = aws_lb.gwlb[0].arn
  tags              = var.tags

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gwlb[0].arn
  }
}

# The endpoint service that puts the GWLB behind endpoints.
resource "aws_vpc_endpoint_service" "gwlb" {
  count = local.gwlb ? 1 : 0

  gateway_load_balancer_arns = [aws_lb.gwlb[0].arn]
  # The module creates the only endpoints, in the same account, so nobody
  # needs to approve them by hand.
  acceptance_required = false
  # IPv6 clients (NAT64) reach the GWLB only through dualstack endpoints,
  # which need a service that supports IPv6.
  supported_ip_address_types = local.nat64 ? ["ipv4", "ipv6"] : ["ipv4"]
  tags                       = merge(var.tags, { Name = "natterjack-${var.cluster_name}" })
}

# Only this account may create endpoints to the service. AWS documents a new
# endpoint service as available to no consumer until principals are allowed,
# with no exception for its own account; the prototype allowed its account
# the same way.
resource "aws_vpc_endpoint_service_allowed_principal" "gwlb" {
  count = local.gwlb ? 1 : 0

  vpc_endpoint_service_id = aws_vpc_endpoint_service.gwlb[0].id
  principal_arn           = "arn:${data.aws_partition.gwlb[0].partition}:iam::${data.aws_caller_identity.gwlb[0].account_id}:root"
}

# One endpoint per zone. Routes target the endpoint of their own zone, so
# routed traffic stays in its zone (AWS recommends one per zone, and an
# endpoint lives in one subnet of one zone).
#
# It sits in the zone's slot subnet: a subnet in the zone that every route
# table can target, whose own route table sends 0.0.0.0/0 to the internet
# gateway and never back to the endpoint (slot subnets must route 0.0.0.0/0
# to an internet gateway). Packets leave the endpoint toward the GWLB, or
# toward the client by the VPC's local route, so they never loop. It is not a
# client subnet: AWS asks for the endpoint in a subnet apart from the
# traffic's sources.
resource "aws_vpc_endpoint" "gwlb" {
  for_each = local.gwlb ? var.slot_subnets : {}

  vpc_id            = one(local.vpc_ids)
  service_name      = aws_vpc_endpoint_service.gwlb[0].service_name
  vpc_endpoint_type = "GatewayLoadBalancer"
  subnet_ids        = [each.value]
  ip_address_type   = local.nat64 ? "dualstack" : "ipv4"
  tags              = merge(var.tags, { Name = "natterjack-${var.cluster_name}-${each.key}" })

  depends_on = [aws_vpc_endpoint_service_allowed_principal.gwlb]
}

# The slots accept GENEVE (UDP 6081) and the health check (TCP
# health_check_port) from the GWLB's subnets, which are the slot subnets,
# and from nowhere else. This is the second layer: the agent takes GENEVE
# only from the GWLB's own network interface addresses, which the controller
# lists from EC2, so no other host of these subnets can forge it. The GWLB's
# addresses are not known when this plans, hence the subnets here. Keyed by
# zone, so it plans before new subnets exist.
resource "aws_vpc_security_group_ingress_rule" "slot_geneve" {
  for_each = local.gwlb ? var.slot_subnets : {}

  security_group_id = aws_security_group.slot.id
  description       = "GENEVE from the Gateway Load Balancer in ${each.key}."
  ip_protocol       = "udp"
  from_port         = 6081
  to_port           = 6081
  cidr_ipv4         = data.aws_subnet.slot[each.key].cidr_block
  tags              = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "slot_health" {
  for_each = local.gwlb ? var.slot_subnets : {}

  security_group_id = aws_security_group.slot.id
  description       = "Health checks from the Gateway Load Balancer in ${each.key}."
  ip_protocol       = "tcp"
  from_port         = var.health_check_port
  to_port           = var.health_check_port
  cidr_ipv4         = data.aws_subnet.slot[each.key].cidr_block
  tags              = var.tags
}

# What the controller needs in this mode, and no more. It must stay byte for
# byte equal to the controller's own copy, internal/cloud/aws/policy_gwlb.json,
# and statement for statement to deploy/cloudformation/controller.yaml's:
# policy_test.go checks both.
resource "aws_iam_role_policy" "controller_gwlb" {
  count = local.gwlb ? 1 : 0

  name = "natterjack-controller-gwlb"
  role = aws_iam_role.controller.id
  policy = templatefile("${path.module}/controller-policy-gwlb.json.tftpl", {
    cluster_name     = var.cluster_name
    target_group_arn = aws_lb_target_group.gwlb[0].arn
  })
}
