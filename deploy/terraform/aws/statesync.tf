# --- State sync: a floating egress address per slot --------------------------
#
# With state_sync, each slot has an egress address: a secondary private IP
# its gateway translates flows to, carrying the slot's Elastic IP. When a
# gateway dies, the controller moves the address to a live slot of the zone
# (ec2:AssignPrivateIpAddresses) and associates the Elastic IP with it there
# (ec2:AssociateAddress), and that slot's gateway carries the flows on with
# their public address and port. The tags name each slot's own address and
# Elastic IP, so the controller knows them wherever they are.

locals {
  # Each slot's secondary addresses as AWS assigned them.
  slot_secondary_ips = {
    for k, eni in local.slot_enis : k => sort(setsubtract(eni.private_ips, [eni.private_ip]))
  }
}

# Each slot's own egress address: its only secondary address in Direct mode,
# the higher (as text) of its two with a load balancer, the lower being its
# target address (gwlb.tf). Read once and kept, as the target address is.
resource "terraform_data" "slot_egress_ip" {
  for_each = local.sync_slots

  input = try(local.slot_secondary_ips[each.key][local.gwlb ? 1 : 0], null)

  lifecycle {
    ignore_changes       = [input]
    replace_triggered_by = [terraform_data.slot_id[each.key]]

    postcondition {
      condition     = can(cidrhost("${self.output}/32", 0))
      error_message = "Slot ${each.key} has no secondary private address to use as its egress address: slots made before state_sync was on have none. Replace them, one zone at a time (state_sync_zones): terraform apply -replace='${local.gwlb ? "aws_network_interface.slot_gwlb" : "aws_network_interface.slot"}[\"${each.key}\"]'."
    }
  }
}

# The slot ENI's ID, so a replaced ENI reads its addresses again.
resource "terraform_data" "slot_id" {
  for_each = local.sync_slots
  input    = local.slot_enis[each.key].id
}

resource "aws_ec2_tag" "slot_egress_ip" {
  for_each = local.sync_slots

  resource_id = local.slot_enis[each.key].id
  key         = "natterjack.io/egress-ip"
  value       = terraform_data.slot_egress_ip[each.key].output
}

resource "aws_ec2_tag" "slot_egress_eip" {
  for_each = local.sync_slots

  resource_id = local.slot_enis[each.key].id
  key         = "natterjack.io/egress-eip"
  value       = local.slot_eips[each.key].allocation_id
}

# Adopted Elastic IPs (slot_eip_allocation_ids) get the cluster tag the
# controller's policy requires to associate them; the module's own have it.
resource "aws_ec2_tag" "adopted_eip_cluster" {
  for_each = var.state_sync ? var.slot_eip_allocation_ids : {}

  resource_id = each.value
  key         = "natterjack.io/cluster"
  value       = var.cluster_name
}

resource "aws_iam_role_policy" "controller_statesync" {
  count = var.state_sync ? 1 : 0

  name   = "natterjack-controller-statesync"
  role   = aws_iam_role.controller.id
  policy = templatefile("${path.module}/controller-policy-statesync.json.tftpl", { cluster_name = var.cluster_name })
}

# The agents' state sync, gateway to gateway over mutual TLS. The gateway
# nodes' groups reach each other on it (state_sync_security_group_ids);
# the slots' security group does not admit it. Any pod in one of those
# groups can reach it too: mutual TLS and the handshake limits protect it.
resource "aws_vpc_security_group_ingress_rule" "state_sync" {
  for_each = var.state_sync ? local.sync_security_group_pairs : {}

  security_group_id            = each.value.to
  referenced_security_group_id = each.value.from
  description                  = "Natterjack state sync between gateway nodes (mutual TLS)."
  ip_protocol                  = "tcp"
  from_port                    = var.state_sync_port
  to_port                      = var.state_sync_port
  tags                         = var.tags
}

# State sync slots' connections must not be tracked by EC2 while a gateway
# carries them. Security group connection tracking is per interface: a
# stand-in's interface never saw a taken-over TCP connection start, so a
# tracked one drops the server's replies (UDP survives: any outbound
# datagram starts tracking). A group that admits all traffic from
# everywhere, and lets it all out, makes EC2 track nothing on the interface
# ("Untracked connections" in the EC2 user guide).
#
# The module creates the group and attaches it to nothing. The controller
# finds it by its tags, adds it to a slot only while the slot's gateway
# holds the interface in its gateway namespace, whose input and forward
# chains drop everything that is not a reply to a flow the gateway let out,
# and takes it off before the slot leaves, or as soon as its node or agent
# stops reporting. Slot ENIs ignore changes to their security groups.
resource "aws_security_group" "slot_untracked" {
  count = length(local.sync_slots) > 0 ? 1 : 0

  name_prefix = "natterjack-${var.cluster_name}-untracked-"
  description = "Natterjack state sync slots, while their gateway holds them: all traffic, so EC2 tracks no connection and a stand-in carries a dead gateway TCP flows. The gateway namespace drops what is not a reply."
  vpc_id      = one(local.vpc_ids)
  tags        = merge(var.tags, { Name = "natterjack-${var.cluster_name}-untracked", "natterjack.io/cluster" = var.cluster_name, "natterjack.io/untracked" = "true" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "untracked_ipv4" {
  count = length(aws_security_group.slot_untracked)

  security_group_id = aws_security_group.slot_untracked[0].id
  description       = "All traffic, so connections are untracked; the gateway namespace filters."
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
  tags              = var.tags
}

resource "aws_vpc_security_group_egress_rule" "untracked_ipv4" {
  count = length(aws_security_group.slot_untracked)

  security_group_id = aws_security_group.slot_untracked[0].id
  description       = "All traffic, so connections are untracked."
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
  tags              = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "untracked_ipv6" {
  count = local.slot_ipv6 ? length(aws_security_group.slot_untracked) : 0

  security_group_id = aws_security_group.slot_untracked[0].id
  description       = "All traffic, so connections are untracked; the gateway namespace filters."
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
  tags              = var.tags
}

resource "aws_vpc_security_group_egress_rule" "untracked_ipv6" {
  count = local.slot_ipv6 ? length(aws_security_group.slot_untracked) : 0

  security_group_id = aws_security_group.slot_untracked[0].id
  description       = "All traffic, so connections are untracked."
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
  tags              = var.tags
}
