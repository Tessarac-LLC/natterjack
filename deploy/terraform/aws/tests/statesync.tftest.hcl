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
