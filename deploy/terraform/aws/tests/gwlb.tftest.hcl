# route_mode "gatewayLoadBalancer" (opt-in; "direct" is the default). Two zones, so every
# per-zone resource is checked against the right zone.

mock_provider "aws" {
  mock_data "aws_subnet" {
    defaults = {
      vpc_id            = "vpc-0000000000000000a"
      availability_zone = "us-east-1a"
      cidr_block        = "10.40.0.0/20"
    }
  }
  mock_data "aws_vpc" {
    defaults = {
      cidr_block                   = "10.40.0.0/16"
      ipv6_cidr_block_associations = [{ ipv6_cidr_block = "2600:1f16:abc:de00::/56", state = "associated" }]
    }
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
  # AWS gives the ENI its primary address and, with private_ips_count 1, one
  # secondary: the slot's target address.
  mock_resource "aws_network_interface" {
    defaults = {
      private_ip     = "10.40.0.10"
      private_ips    = ["10.40.0.10", "10.40.0.200"]
      ipv6_addresses = ["2600:1f16:abc:de01::7"]
    }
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
  cluster_name = "prod-east"
  slot_subnets = {
    "us-east-1a" = "subnet-0000000000000000a"
    "us-east-1b" = "subnet-0000000000000000b"
  }
  route_mode = "gatewayLoadBalancer"
}

override_data {
  target = data.aws_subnet.slot["us-east-1b"]
  values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-1b", cidr_block = "10.40.16.0/20" }
}

run "gateway_load_balancer_mode_is_chosen" {
  command = plan

  assert {
    condition     = var.route_mode == "gatewayLoadBalancer" && output.route_mode == "GatewayLoadBalancer"
    error_message = "route_mode gatewayLoadBalancer builds a GatewayLoadBalancer pool."
  }

  assert {
    condition = (
      length(aws_lb.gwlb) == 1
      && aws_lb.gwlb[0].load_balancer_type == "gateway"
      && aws_lb.gwlb[0].enable_cross_zone_load_balancing == false
      && aws_lb.gwlb[0].ip_address_type == "ipv4"
      && aws_lb.gwlb[0].subnets == toset(["subnet-0000000000000000a", "subnet-0000000000000000b"])
    )
    error_message = "One gateway load balancer, in the slot subnets, cross-zone off, IPv4 without NAT64."
  }

  assert {
    condition = (
      length(aws_lb_target_group.gwlb) == 1
      && aws_lb_target_group.gwlb[0].protocol == "GENEVE"
      && aws_lb_target_group.gwlb[0].port == 6081
      && aws_lb_target_group.gwlb[0].target_type == "ip"
      && aws_lb_target_group.gwlb[0].vpc_id == "vpc-0000000000000000a"
      && aws_lb_target_group.gwlb[0].deregistration_delay == "20"
    )
    error_message = "A GENEVE 6081 target group of IP targets in the VPC, deregistration delay 20 s."
  }

  assert {
    condition = (
      aws_lb_target_group.gwlb[0].health_check[0].enabled == true
      && aws_lb_target_group.gwlb[0].health_check[0].protocol == "HTTP"
      && aws_lb_target_group.gwlb[0].health_check[0].port == "6088"
      && aws_lb_target_group.gwlb[0].health_check[0].path == "/healthz"
      && aws_lb_target_group.gwlb[0].health_check[0].matcher == "200-399"
      && aws_lb_target_group.gwlb[0].health_check[0].interval == 5
      && aws_lb_target_group.gwlb[0].health_check[0].timeout == 2
      && aws_lb_target_group.gwlb[0].health_check[0].healthy_threshold == 2
      && aws_lb_target_group.gwlb[0].health_check[0].unhealthy_threshold == 2
    )
    error_message = "The health check is HTTP /healthz on 6088, at AWS's fastest: every 5 s, 2 s timeout, 2 results either way."
  }

  assert {
    condition = (
      aws_lb_target_group.gwlb[0].target_failover[0].on_deregistration == "no_rebalance"
      && aws_lb_target_group.gwlb[0].target_failover[0].on_unhealthy == "no_rebalance"
    )
    error_message = "Flows stay on their target address; the controller moves the address instead."
  }

  assert {
    condition = (
      length(aws_lb_listener.gwlb) == 1
      && aws_lb_listener.gwlb[0].default_action[0].type == "forward"
      && aws_lb_listener.gwlb[0].port == null
    )
    error_message = "One listener on the load balancer forwards everything, with no port (AWS refuses one on a GWLB)."
  }

  assert {
    condition = (
      length(aws_vpc_endpoint_service.gwlb) == 1
      && aws_vpc_endpoint_service.gwlb[0].acceptance_required == false
      && aws_vpc_endpoint_service.gwlb[0].supported_ip_address_types == toset(["ipv4"])
      && aws_vpc_endpoint_service_allowed_principal.gwlb[0].principal_arn == "arn:aws:iam::111122223333:root"
    )
    error_message = "An endpoint service needing no acceptance, open to this account only."
  }

  assert {
    condition = (
      keys(aws_vpc_endpoint.gwlb) == ["us-east-1a", "us-east-1b"]
      && aws_vpc_endpoint.gwlb["us-east-1a"].subnet_ids == toset(["subnet-0000000000000000a"])
      && aws_vpc_endpoint.gwlb["us-east-1b"].subnet_ids == toset(["subnet-0000000000000000b"])
      && alltrue([for e in aws_vpc_endpoint.gwlb : e.vpc_endpoint_type == "GatewayLoadBalancer" && e.vpc_id == "vpc-0000000000000000a" && e.ip_address_type == "ipv4"])
    )
    error_message = "One Gateway Load Balancer endpoint per zone, in that zone's slot subnet."
  }

  assert {
    condition = (
      length(aws_network_interface.slot) == 0
      && length(aws_network_interface.slot_gwlb) == 4
      && alltrue([for e in aws_network_interface.slot_gwlb : (
        e.private_ips_count == 1
        && e.source_dest_check == false
        && e.tags["natterjack.io/egress"] == "true"
        && e.tags["natterjack.io/cluster"] == "prod-east"
        && e.tags["node.k8s.amazonaws.com/no_manage"] == "true"
      )])
    )
    error_message = "Every slot is a gatewayLoadBalancer ENI with one secondary address and the controller's tags."
  }
}

run "routes_target_the_zones_endpoint" {
  command = apply

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a", "us-east-1b" = "rtb-0000000000000000b" }
    nat64_route_table_ids     = { "us-east-1a" = "rtb-0000000000000000c", "us-east-1b" = "rtb-0000000000000000d" }
  }

  assert {
    condition = alltrue([for z in ["us-east-1a", "us-east-1b"] : (
      aws_route.bootstrap[z].destination_cidr_block == "0.0.0.0/0"
      && aws_route.bootstrap[z].vpc_endpoint_id == aws_vpc_endpoint.gwlb[z].id
      && !contains([for e in aws_network_interface.slot_gwlb : e.id], aws_route.bootstrap[z].network_interface_id)
      && aws_route.nat64[z].destination_ipv6_cidr_block == "64:ff9b::/96"
      && aws_route.nat64[z].vpc_endpoint_id == aws_vpc_endpoint.gwlb[z].id
      && !contains([for e in aws_network_interface.slot_gwlb : e.id], aws_route.nat64[z].network_interface_id)
      && terraform_data.first_slot[z].output == aws_vpc_endpoint.gwlb[z].id
    )])
    # network_interface_id is computed, so the mock fills it with a random
    # string; it must at least name no slot.
    error_message = "Each zone's 0.0.0.0/0 and NAT64 routes target that zone's endpoint, never a slot ENI."
  }

  assert {
    condition = (
      aws_lb_listener.gwlb[0].load_balancer_arn == aws_lb.gwlb[0].arn
      && aws_lb_listener.gwlb[0].default_action[0].target_group_arn == aws_lb_target_group.gwlb[0].arn
      && aws_vpc_endpoint_service.gwlb[0].gateway_load_balancer_arns == toset([aws_lb.gwlb[0].arn])
      && alltrue([for e in aws_vpc_endpoint.gwlb : e.service_name == aws_vpc_endpoint_service.gwlb[0].service_name])
      && aws_vpc_endpoint_service_allowed_principal.gwlb[0].vpc_endpoint_service_id == aws_vpc_endpoint_service.gwlb[0].id
    )
    error_message = "Endpoint to service to load balancer to listener to target group, wired in order."
  }

  assert {
    condition     = aws_vpc_endpoint.gwlb["us-east-1a"].id != aws_vpc_endpoint.gwlb["us-east-1b"].id
    error_message = "The mock gives each endpoint its own ID, so the check above is per zone."
  }

  assert {
    condition     = length(aws_ec2_tag.routes) == 0 && length(aws_ec2_tag.routes_nat64) == 0
    error_message = "No route table is tagged for the controller: endpoint routes never move."
  }

  assert {
    condition = (
      aws_lb.gwlb[0].ip_address_type == "dualstack"
      && aws_vpc_endpoint_service.gwlb[0].supported_ip_address_types == toset(["ipv4", "ipv6"])
      && alltrue([for e in aws_vpc_endpoint.gwlb : e.ip_address_type == "dualstack"])
      && output.nat64_prefix == "64:ff9b::/96"
    )
    error_message = "With NAT64 the load balancer, service and endpoints are dualstack."
  }

  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.slot_routed) == 0
      && length(aws_vpc_security_group_ingress_rule.slot_routed6) == 0
      && length(aws_vpc_security_group_egress_rule.slot_routed6) == 0
      && length(data.aws_vpc.slot) == 0
    )
    error_message = "Behind a load balancer the slots admit no routed client sources."
  }
}

run "slots_admit_only_the_load_balancers_subnets" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    bootstrap_source_cidrs    = ["10.40.0.0/16"]
  }

  assert {
    condition = (
      keys(aws_vpc_security_group_ingress_rule.slot_geneve) == ["us-east-1a", "us-east-1b"]
      && aws_vpc_security_group_ingress_rule.slot_geneve["us-east-1a"].cidr_ipv4 == "10.40.0.0/20"
      && aws_vpc_security_group_ingress_rule.slot_geneve["us-east-1b"].cidr_ipv4 == "10.40.16.0/20"
      && alltrue([for r in aws_vpc_security_group_ingress_rule.slot_geneve : r.ip_protocol == "udp" && r.from_port == 6081 && r.to_port == 6081 && r.cidr_ipv6 == null && r.referenced_security_group_id == null])
    )
    error_message = "GENEVE (UDP 6081) is admitted from each slot subnet, where the load balancer is, and nothing else."
  }

  assert {
    condition = (
      keys(aws_vpc_security_group_ingress_rule.slot_health) == ["us-east-1a", "us-east-1b"]
      && aws_vpc_security_group_ingress_rule.slot_health["us-east-1a"].cidr_ipv4 == "10.40.0.0/20"
      && aws_vpc_security_group_ingress_rule.slot_health["us-east-1b"].cidr_ipv4 == "10.40.16.0/20"
      && alltrue([for r in aws_vpc_security_group_ingress_rule.slot_health : r.ip_protocol == "tcp" && r.from_port == 6088 && r.to_port == 6088 && r.cidr_ipv6 == null])
    )
    error_message = "The health check (TCP 6088) is admitted from the load balancer's subnets only."
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.slot_routed) == 0
    error_message = "bootstrap_source_cidrs opens nothing in gatewayLoadBalancer mode."
  }

  assert {
    condition = alltrue([for r in concat(values(aws_vpc_security_group_ingress_rule.slot_geneve), values(aws_vpc_security_group_ingress_rule.slot_health)) : (
      r.security_group_id == aws_security_group.slot.id && r.cidr_ipv4 != "0.0.0.0/0"
    )])
    error_message = "Both rules are on the slot security group, and neither is open to the internet."
  }
}

run "controller_may_register_only_in_its_target_group" {
  command = apply

  assert {
    condition = (
      length(aws_iam_role_policy.controller_gwlb) == 1
      && aws_iam_role_policy.controller_gwlb[0].role == aws_iam_role.controller.id
      && aws_iam_role_policy.controller_gwlb[0].name == "natterjack-controller-gwlb"
    )
    error_message = "gatewayLoadBalancer mode adds its own policy to the controller role."
  }

  assert {
    condition = (
      jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[1].Sid == "RegisterOnlyInThisTargetGroup"
      && jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[1].Action == ["elasticloadbalancing:DeregisterTargets", "elasticloadbalancing:RegisterTargets"]
      && jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[1].Resource == "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/njgw-1/0123456789abcdef"
      && jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[1].Resource == aws_lb_target_group.gwlb[0].arn
    )
    error_message = "RegisterTargets and DeregisterTargets are allowed on this target group's ARN only."
  }

  assert {
    condition = (
      jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[2].Action == ["ec2:AssignPrivateIpAddresses"]
      && jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[2].Resource == "arn:*:ec2:*:*:network-interface/*"
      && jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[2].Condition.StringEquals == {
        "aws:ResourceTag/natterjack.io/egress"  = "true"
        "aws:ResourceTag/natterjack.io/cluster" = "prod-east"
      }
    )
    error_message = "Target addresses move only onto this cluster's slot ENIs, by the same tags as attach and detach."
  }

  assert {
    condition = (
      jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement[0].Resource == "*"
      && length(jsondecode(aws_iam_role_policy.controller_gwlb[0].policy).Statement) == 3
      && !strcontains(aws_iam_role_policy.controller_gwlb[0].policy, "UnassignPrivateIpAddresses")
      && !strcontains(aws_iam_role_policy.controller_gwlb[0].policy, "$${")
    )
    error_message = "Reads are on * (ELBv2 Describe actions take no resource), and nothing else is granted."
  }

  assert {
    condition     = strcontains(aws_iam_role_policy.controller.policy, "\"ec2:DescribeNetworkInterfaces\"") && strcontains(aws_iam_role_policy.controller.policy, "\"ec2:DescribeSubnets\"")
    error_message = "The base policy already reads the network interfaces and subnets the controller looks up."
  }

  assert {
    condition = (
      output.target_group_arn == aws_lb_target_group.gwlb[0].arn
      && output.egress_pool_route == "routeMode: GatewayLoadBalancer\ngatewayLoadBalancer:\n  targetGroupARN: arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/njgw-1/0123456789abcdef\n  healthCheckPort: 6088\n"
      && output.gateway_load_balancer_endpoint_ids == { for z, e in aws_vpc_endpoint.gwlb : z => e.id }
    )
    error_message = "The outputs give the pool its route settings."
  }
}

run "each_slot_is_tagged_with_its_own_target_address" {
  command = apply

  assert {
    condition = alltrue([for k, t in aws_ec2_tag.slot_target_ip : (
      t.resource_id == aws_network_interface.slot_gwlb[k].id
      && t.key == "natterjack.io/target-ip"
      && t.value == "10.40.0.200"
    )])
    error_message = "Each slot carries natterjack.io/target-ip with its secondary address, not its primary."
  }

  assert {
    condition     = length(aws_ec2_tag.slot_target_ip) == 4 && output.slots["us-east-1b/1"].target_ip == "10.40.0.200"
    error_message = "Every slot has a target address, and the slots output reports it."
  }
}

run "a_slot_without_a_secondary_address_is_refused" {
  command = apply

  # Its own state, so the broken slots stay out of the runs below. The ENIs
  # come back with no secondary address, as if AWS had ignored
  # private_ips_count.
  state_key = "no-secondary"

  override_resource {
    target = aws_network_interface.slot_gwlb
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10"] }
  }

  expect_failures = [terraform_data.slot_target_ip]
}

run "nat64_needs_ipv6_slot_subnets" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000c" }
  }

  override_data {
    target = data.aws_subnet.slot["us-east-1b"]
    values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-1b", cidr_block = "10.40.16.0/20", ipv6_cidr_block = "" }
  }

  expect_failures = [aws_lb.gwlb]
}

# Each slot's tag names its own address, not another slot's.
run "target_addresses_are_not_crossed_between_slots" {
  command   = apply
  state_key = "distinct-addresses"

  override_resource {
    target = aws_network_interface.slot_gwlb["us-east-1a/1"]
    values = { private_ip = "10.40.0.11", private_ips = ["10.40.0.11", "10.40.0.201"] }
  }

  override_resource {
    target = aws_network_interface.slot_gwlb["us-east-1b/0"]
    values = { private_ip = "10.40.16.10", private_ips = ["10.40.16.10", "10.40.16.200"] }
  }

  assert {
    condition = (
      aws_ec2_tag.slot_target_ip["us-east-1a/0"].value == "10.40.0.200"
      && aws_ec2_tag.slot_target_ip["us-east-1a/1"].value == "10.40.0.201"
      && aws_ec2_tag.slot_target_ip["us-east-1b/0"].value == "10.40.16.200"
      && aws_ec2_tag.slot_target_ip["us-east-1a/1"].resource_id == aws_network_interface.slot_gwlb["us-east-1a/1"].id
      && output.slots["us-east-1b/0"].target_ip == "10.40.16.200"
    )
    error_message = "Each slot is tagged with its own secondary address."
  }
}

run "health_check_port_is_settable" {
  command = apply

  variables {
    health_check_port = 9088
  }

  assert {
    condition = (
      aws_lb_target_group.gwlb[0].health_check[0].port == "9088"
      && alltrue([for r in aws_vpc_security_group_ingress_rule.slot_health : r.from_port == 9088 && r.to_port == 9088])
      && strcontains(output.egress_pool_route, "healthCheckPort: 9088")
    )
    error_message = "health_check_port moves the health check, its rule and the pool's port together."
  }
}

# A fresh install has no slots yet: nothing to warn about.
run "a_fresh_install_is_not_warned" {
  command = plan

  assert {
    condition     = length(data.aws_network_interfaces.existing_slots.ids) == 0
    error_message = "The mock lists no slots, as for a fresh install."
  }
}

# A Direct install (no target-ip tag on its slots) switched to the load
# balancer: its pools still say Direct, so the plan warns.
run "switching_a_direct_install_to_the_load_balancer_is_warned" {
  command = plan

  override_data {
    target = data.aws_network_interfaces.existing_slots
    values = { ids = ["eni-0000000000000000d", "eni-0000000000000000e"] }
  }
  override_data {
    target = data.aws_network_interfaces.existing_gwlb_slots
    values = { ids = [] }
  }

  expect_failures = [check.route_mode_matches_existing_slots]
}

# A load balancer slot is known as one from the moment its ENI exists: the
# route-mode tag comes with it, so an apply that stops before the target-ip
# tag leaves no Direct-looking slot behind for the next plan to warn about.
run "load_balancer_slots_are_marked_with_the_eni" {
  command = plan

  assert {
    condition = alltrue([
      for e in aws_network_interface.slot_gwlb : e.tags["natterjack.io/route-mode"] == "gatewayLoadBalancer"
    ])
    error_message = "Every load balancer slot ENI carries natterjack.io/route-mode from its creation."
  }

  assert {
    condition = anytrue([
      for f in data.aws_network_interfaces.existing_gwlb_slots.filter :
      f.name == "tag-key" && contains(f.values, "natterjack.io/route-mode") && contains(f.values, "natterjack.io/target-ip")
    ])
    error_message = "The check counts a slot with either tag as a load balancer slot."
  }
}

# A load balancer install whose slots all carry their target address is not
# warned.
run "a_load_balancer_install_is_not_warned" {
  command = plan

  override_data {
    target = data.aws_network_interfaces.existing_slots
    values = { ids = ["eni-0000000000000000d", "eni-0000000000000000e"] }
  }
  override_data {
    target = data.aws_network_interfaces.existing_gwlb_slots
    values = { ids = ["eni-0000000000000000e", "eni-0000000000000000d"] }
  }
}

run "bad_route_mode_is_refused" {
  command = plan

  variables {
    route_mode = "GatewayLoadBalancer"
  }

  expect_failures = [var.route_mode]
}

run "health_check_port_zero_is_refused" {
  command = plan

  variables {
    health_check_port = 0
  }

  expect_failures = [var.health_check_port]
}

run "health_check_port_above_65535_is_refused" {
  command = plan

  variables {
    health_check_port = 65536
  }

  expect_failures = [var.health_check_port]
}

run "fractional_health_check_port_is_refused" {
  command = plan

  variables {
    health_check_port = 6088.5
  }

  expect_failures = [var.health_check_port]
}

run "plans_with_subnets_created_in_the_same_apply" {
  command = plan

  module {
    source = "./tests/new-vpc"
  }

  variables {
    route_mode = "gatewayLoadBalancer"
  }

  assert {
    condition     = length(module.natterjack.slots) == 4 && module.natterjack.route_mode == "GatewayLoadBalancer"
    error_message = "Two zones with two slots each, in gatewayLoadBalancer mode."
  }
}

# Switching an install between modes: the state carries over between runs.
run "switch_to_direct" {
  command = apply

  variables {
    route_mode                = "direct"
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  assert {
    condition = (
      length(aws_network_interface.slot_gwlb) == 0 && length(aws_network_interface.slot) == 4
      && length(aws_lb.gwlb) == 0 && length(aws_vpc_endpoint.gwlb) == 0 && length(aws_iam_role_policy.controller_gwlb) == 0
      && aws_route.bootstrap["us-east-1a"].network_interface_id == aws_network_interface.slot["us-east-1a/0"].id
      && aws_route.bootstrap["us-east-1a"].vpc_endpoint_id == null
      && length(aws_ec2_tag.routes) == 1
      && alltrue([for k, a in aws_eip_association.slot : a.network_interface_id == aws_network_interface.slot[k].id])
    )
    error_message = "Switching to direct leaves no load balancer, and routes and Elastic IPs follow the new slot ENIs."
  }
}

run "switch_back_to_gateway_load_balancer" {
  command = apply

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  assert {
    condition = (
      length(aws_network_interface.slot) == 0 && length(aws_network_interface.slot_gwlb) == 4
      && aws_route.bootstrap["us-east-1a"].vpc_endpoint_id == aws_vpc_endpoint.gwlb["us-east-1a"].id
      && !contains([for e in aws_network_interface.slot_gwlb : e.id], aws_route.bootstrap["us-east-1a"].network_interface_id)
      && length(aws_ec2_tag.routes) == 0
      && alltrue([for k, a in aws_eip_association.slot : a.network_interface_id == aws_network_interface.slot_gwlb[k].id])
    )
    error_message = "Switching back moves the route to the endpoint and the Elastic IPs to the new slot ENIs."
  }
}
