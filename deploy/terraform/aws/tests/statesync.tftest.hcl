# state_sync: each slot gets an egress address carrying its Elastic IP,
# which the controller associates and moves.

mock_provider "aws" {
  mock_data "aws_subnet" {
    defaults = {
      vpc_id            = "vpc-0000000000000000a"
      availability_zone = "us-east-1a"
      cidr_block        = "10.40.0.0/20"
    }
  }
  mock_data "aws_vpc" {
    defaults = { cidr_block = "10.40.0.0/16" }
  }
  mock_data "aws_eip" {
    defaults = { public_ip = "198.51.100.7" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  # Direct mode with state_sync: one secondary address, the egress address.
  mock_resource "aws_network_interface" {
    defaults = {
      private_ip  = "10.40.0.10"
      private_ips = ["10.40.0.10", "10.40.0.99"]
    }
  }
  mock_resource "aws_eip" {
    defaults = { id = "eipalloc-0000000000000000a", public_ip = "198.51.100.7" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/natterjack-test" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/gwy/njgw-1/0123456789abcdef" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/njgw-1/0123456789abcdef" }
  }
  mock_resource "aws_vpc_endpoint_service" {
    defaults = { service_name = "com.amazonaws.vpce.us-east-1.vpce-svc-0123456789abcdef0" }
  }
}

variables {
  cluster_name            = "prod-east"
  route_mode              = "direct"
  state_sync              = true
  node_security_group_ids = ["sg-0000000000000000a"]
  slot_subnets = {
    "us-east-1a" = "subnet-0000000000000000a"
  }
}

run "direct_slots_get_an_egress_address" {
  command = apply

  assert {
    condition     = alltrue([for k, e in aws_network_interface.slot : e.private_ips_count == 1])
    error_message = "With state_sync, each Direct slot asks for one secondary address."
  }

  assert {
    condition = alltrue([for k, t in aws_ec2_tag.slot_egress_ip : (
      t.resource_id == aws_network_interface.slot[k].id && t.key == "natterjack.io/egress-ip" && t.value == "10.40.0.99"
    )]) && length(aws_ec2_tag.slot_egress_ip) == 2
    error_message = "Each slot carries natterjack.io/egress-ip with its secondary address, not its primary."
  }

  assert {
    condition = alltrue([for k, t in aws_ec2_tag.slot_egress_eip : (
      t.resource_id == aws_network_interface.slot[k].id && t.key == "natterjack.io/egress-eip" && t.value == aws_eip.slot[k].id
    )]) && length(aws_ec2_tag.slot_egress_eip) == 2
    error_message = "Each slot carries natterjack.io/egress-eip with its own Elastic IP's allocation."
  }

  assert {
    condition     = length(aws_eip_association.slot) == 0
    error_message = "The controller associates the Elastic IPs; Terraform holds no association that would fight it."
  }

  assert {
    condition     = alltrue([for e in aws_eip.slot : e.tags["natterjack.io/cluster"] == "prod-east"])
    error_message = "The controller may associate only Elastic IPs tagged with its cluster."
  }

  assert {
    condition     = length(aws_iam_role_policy.controller_statesync) == 1 && strcontains(aws_iam_role_policy.controller_statesync[0].policy, "ec2:AssociateAddress")
    error_message = "The controller gets the state sync policy."
  }

  assert {
    condition = (length(aws_vpc_security_group_ingress_rule.state_sync) == 1
      && one(values(aws_vpc_security_group_ingress_rule.state_sync)).ip_protocol == "tcp"
    && one(values(aws_vpc_security_group_ingress_rule.state_sync)).from_port == 6087)
    error_message = "Nodes reach each other on TCP 6087 for state sync."
  }

  assert {
    condition     = output.egress_pool_route == "routeMode: Direct\nstateSync: Enabled\n" && output.slots["us-east-1a/0"].egress_ip == "10.40.0.99"
    error_message = "The outputs name the pool's stateSync and each slot's egress address."
  }
}

run "a_slot_without_an_egress_address_is_refused" {
  command   = apply
  state_key = "no-egress"

  override_resource {
    target = aws_network_interface.slot
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }

  expect_failures = [terraform_data.slot_egress_ip]
}

run "load_balancer_slots_have_a_target_and_an_egress_address" {
  command   = apply
  state_key = "gwlb"

  variables {
    route_mode = "gatewayLoadBalancer"
  }

  # Two secondary addresses: the lower as text is the target address, the
  # other the egress address.
  override_resource {
    target = aws_network_interface.slot_gwlb
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10", "10.40.0.99", "10.40.0.200"] }
  }

  assert {
    condition     = alltrue([for k, e in aws_network_interface.slot_gwlb : e.private_ips_count == 2])
    error_message = "With state_sync, a load balancer slot asks for two secondary addresses."
  }

  assert {
    condition     = alltrue([for k, t in aws_ec2_tag.slot_target_ip : t.value == "10.40.0.200"]) && alltrue([for k, t in aws_ec2_tag.slot_egress_ip : t.value == "10.40.0.99"])
    error_message = "The target and egress addresses are told apart, the same way every time."
  }

  assert {
    condition     = output.egress_pool_route == "routeMode: GatewayLoadBalancer\ngatewayLoadBalancer:\n  targetGroupARN: arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/njgw-1/0123456789abcdef\n  healthCheckPort: 6088\nstateSync: Enabled\n"
    error_message = "The pool spec output enables state sync."
  }
}

run "without_state_sync_nothing_floats" {
  command   = apply
  state_key = "off"

  variables {
    state_sync = false
  }

  assert {
    condition = (length(aws_ec2_tag.slot_egress_ip) == 0 && length(aws_iam_role_policy.controller_statesync) == 0
      && length(aws_vpc_security_group_ingress_rule.state_sync) == 0 && length(aws_eip_association.slot) == 2
      && alltrue([for e in aws_network_interface.slot : e.private_ips_count == 0])
    && alltrue([for e in aws_eip.slot : !contains(keys(e.tags), "natterjack.io/cluster")]))
    error_message = "Without state_sync the slots and Elastic IPs are as before: the Elastic IP associated by Terraform on the primary address, and no new tag."
  }
}

# Turning state_sync on for existing slots, one zone at a time: an empty
# state_sync_zones changes no slot, and a listed zone's slots get egress
# addresses while the others keep their Elastic IP on their primary
# address, held by Terraform, and need no egress address (slots made before
# state_sync have none: the plan does not refuse them).
run "one_zone_at_a_time" {
  command   = apply
  state_key = "zones"

  variables {
    slot_subnets = {
      "us-east-1a" = "subnet-0000000000000000a"
      "us-east-1b" = "subnet-0000000000000000b"
    }
    state_sync_zones = ["us-east-1a"]
  }

  override_resource {
    target = aws_network_interface.slot["us-east-1b/0"]
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }
  override_resource {
    target = aws_network_interface.slot["us-east-1b/1"]
    values = { private_ip = "10.40.0.11", private_ips = ["10.40.0.11"] }
  }
  override_data {
    target = data.aws_subnet.slot["us-east-1b"]
    values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-1b", cidr_block = "10.40.16.0/20" }
  }

  assert {
    condition     = toset(keys(aws_ec2_tag.slot_egress_ip)) == toset(["us-east-1a/0", "us-east-1a/1"]) && toset(keys(aws_eip_association.slot)) == toset(["us-east-1b/0", "us-east-1b/1"])
    error_message = "Only the listed zone's slots float their Elastic IP; the others keep Terraform's association on their primary address."
  }

  assert {
    condition     = aws_network_interface.slot["us-east-1a/0"].private_ips_count == 1 && aws_network_interface.slot["us-east-1b/0"].private_ips_count == 0
    error_message = "Only the listed zone's slots ask for an egress address."
  }

  assert {
    condition     = output.slots["us-east-1b/0"].egress_ip == null && output.slots["us-east-1a/0"].egress_ip == "10.40.0.99"
    error_message = "The outputs name egress addresses only where they exist."
  }

  assert {
    condition     = length(aws_iam_role_policy.controller_statesync) == 1 && length(aws_vpc_security_group_ingress_rule.state_sync) == 1
    error_message = "The controller's policy and the sync port are on from the first step."
  }
}

run "no_zone_yet_changes_no_slot" {
  command   = plan
  state_key = "zones-none"

  variables {
    state_sync_zones = []
  }

  override_resource {
    target = aws_network_interface.slot
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }

  assert {
    condition     = length(terraform_data.slot_egress_ip) == 0 && length(aws_eip_association.slot) == 2 && length(aws_iam_role_policy.controller_statesync) == 1
    error_message = "With no zone listed every slot is as before, and the controller already has its policy."
  }
}

run "zones_must_be_slot_zones" {
  command = plan

  variables {
    state_sync_zones = ["us-west-2a"]
  }

  expect_failures = [var.state_sync_zones]
}

# The sync port opens only between the gateway nodes' groups when they are
# named.
run "sync_port_between_gateway_groups_only" {
  command   = plan
  state_key = "sg"

  variables {
    node_security_group_ids       = ["sg-0000000000000000a", "sg-0000000000000000b"]
    state_sync_security_group_ids = ["sg-0000000000000000b"]
  }

  assert {
    condition = (length(aws_vpc_security_group_ingress_rule.state_sync) == 1
      && one(values(aws_vpc_security_group_ingress_rule.state_sync)).security_group_id == "sg-0000000000000000b"
    && one(values(aws_vpc_security_group_ingress_rule.state_sync)).referenced_security_group_id == "sg-0000000000000000b")
    error_message = "state_sync_port opens only between the gateway nodes' groups."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.tunnel) == 4
    error_message = "The tunnels still open between every node group."
  }
}

# State sync slots carry a group of the untracked shape (all traffic in
# and out), so EC2 tracks none of their connections and a stand-in's
# interface does not drop the replies of a TCP connection it takes over.
run "state_sync_slots_are_untracked" {
  command = plan

  assert {
    condition = (length(aws_security_group.slot_untracked) == 1
      && one(aws_vpc_security_group_ingress_rule.untracked_ipv4).ip_protocol == "-1"
      && one(aws_vpc_security_group_ingress_rule.untracked_ipv4).cidr_ipv4 == "0.0.0.0/0"
      && one(aws_vpc_security_group_egress_rule.untracked_ipv4).ip_protocol == "-1"
      && one(aws_vpc_security_group_egress_rule.untracked_ipv4).cidr_ipv4 == "0.0.0.0/0"
    && length(aws_vpc_security_group_ingress_rule.untracked_ipv6) == 0)
    error_message = "One untracked group: all protocols in from and out to 0.0.0.0/0, and no IPv6 rule on IPv4-only slots."
  }

  assert {
    condition     = alltrue([for e in aws_network_interface.slot : length(e.security_groups) == 2])
    error_message = "Each state sync slot carries the slot group and the untracked group."
  }
}

run "untracked_only_in_state_sync_zones" {
  command   = apply
  state_key = "untracked-zones"

  variables {
    slot_subnets = {
      "us-east-1a" = "subnet-0000000000000000a"
      "us-east-1b" = "subnet-0000000000000000b"
    }
    state_sync_zones = ["us-east-1a"]
  }

  override_resource {
    target = aws_network_interface.slot["us-east-1b/0"]
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }
  override_resource {
    target = aws_network_interface.slot["us-east-1b/1"]
    values = { private_ip = "10.40.0.11", private_ips = ["10.40.0.11"] }
  }
  override_data {
    target = data.aws_subnet.slot["us-east-1b"]
    values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-1b", cidr_block = "10.40.16.0/20" }
  }

  assert {
    condition = (length(aws_network_interface.slot["us-east-1a/0"].security_groups) == 2
    && length(aws_network_interface.slot["us-east-1b/0"].security_groups) == 1)
    error_message = "Only the listed zone's slots carry the untracked group."
  }
}

run "no_state_sync_no_untracked_group" {
  command   = plan
  state_key = "untracked-off"

  variables {
    state_sync = false
  }

  assert {
    condition = (length(aws_security_group.slot_untracked) == 0 && length(aws_vpc_security_group_ingress_rule.untracked_ipv4) == 0
    && alltrue([for e in aws_network_interface.slot : length(e.security_groups) == 1]))
    error_message = "Without state_sync no slot is untracked."
  }
}

run "no_zone_yet_no_untracked_group" {
  command   = plan
  state_key = "untracked-nozone"

  variables {
    state_sync_zones = []
  }

  override_resource {
    target = aws_network_interface.slot
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }

  assert {
    condition     = length(aws_security_group.slot_untracked) == 0 && alltrue([for e in aws_network_interface.slot : length(e.security_groups) == 1])
    error_message = "With no zone listed no slot is untracked."
  }
}
