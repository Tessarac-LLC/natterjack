mock_provider "aws" {
  mock_data "aws_subnet" {
    defaults = {
      vpc_id            = "vpc-0000000000000000a"
      availability_zone = "us-east-1a"
    }
  }
  mock_data "aws_vpc" {
    defaults = {
      cidr_block                   = "10.40.0.0/16"
      ipv6_cidr_block_associations = [{ ipv6_cidr_block = "2600:1f16:abc:de00::/56", state = "associated" }, { ipv6_cidr_block = "2600:1f16:abc:ff00::/56", state = "disassociated" }]
    }
  }
  mock_data "aws_eip" {
    defaults = { public_ip = "198.51.100.7" }
  }
  mock_resource "aws_network_interface" {
    defaults = { id = "eni-00000000000000000", ipv6_addresses = ["2600:1f16:abc:de01::7"] }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/natterjack-test" }
  }
}

# These runs cover route_mode "direct", the default, which leaves
# route_mode unset here. tests/gwlb.tftest.hcl covers "gatewayLoadBalancer".
variables {
  cluster_name = "prod-east"
  slot_subnets = { "us-east-1a" = "subnet-0000000000000000a" }
}

run "direct_is_the_default" {
  command = plan

  assert {
    condition     = var.route_mode == "direct" && output.route_mode == "Direct"
    error_message = "The default route mode is direct."
  }
}

# A load balancer install (v1.1.0 to v1.2.1 defaulted to it) that upgrades
# without setting route_mode becomes Direct while its pools still say
# GatewayLoadBalancer: the plan warns.
run "upgrading_a_load_balancer_install_by_default_is_warned" {
  command = plan

  override_data {
    target = data.aws_network_interfaces.existing_gwlb_slots
    values = { ids = ["eni-0000000000000000e"] }
  }

  expect_failures = [check.route_mode_matches_existing_slots]
}

run "a_direct_install_is_not_warned" {
  command = plan

  override_data {
    target = data.aws_network_interfaces.existing_slots
    values = { ids = ["eni-0000000000000000d"] }
  }
  override_data {
    target = data.aws_network_interfaces.existing_gwlb_slots
    values = { ids = [] }
  }
  # An installed module's slot group, and its slot carrying only it.
  override_resource {
    target          = aws_security_group.slot
    values          = { id = "sg-0000000000000000a" }
    override_during = plan
  }
  override_data {
    target = data.aws_network_interface.existing_slot
    values = { security_groups = ["sg-0000000000000000a"] }
  }
}

# A group added to a slot outside the module and the controller is warned
# of in every plan: Terraform no longer sets a slot's groups after making
# it.
run "a_slot_with_a_foreign_group_is_warned" {
  command = plan

  override_data {
    target = data.aws_network_interfaces.existing_slots
    values = { ids = ["eni-0000000000000000d"] }
  }
  override_data {
    target = data.aws_network_interfaces.existing_gwlb_slots
    values = { ids = [] }
  }
  override_resource {
    target          = aws_security_group.slot
    values          = { id = "sg-0000000000000000a" }
    override_during = plan
  }
  override_data {
    target = data.aws_network_interface.existing_slot
    values = { security_groups = ["sg-0000000000000000a", "sg-0000000000000ffff"] }
  }

  expect_failures = [check.slot_security_groups]
}

run "slots_pass_the_controllers_safety_checks" {
  command = plan

  assert {
    condition     = length(aws_network_interface.slot) == 2 && length(aws_eip.slot) == 2 && length(aws_eip_association.slot) == 2
    error_message = "Each subnet gets slots_per_subnet ENIs, each with its own Elastic IP."
  }

  assert {
    condition = alltrue([for e in aws_network_interface.slot : (
      e.source_dest_check == false
      && e.tags["natterjack.io/egress"] == "true"
      && e.tags["natterjack.io/cluster"] == "prod-east"
      && e.tags["node.k8s.amazonaws.com/no_manage"] == "true"
    )])
    error_message = "A slot needs source/destination check off and the egress, cluster and no_manage tags."
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.slot_ipv4.cidr_ipv4 == "0.0.0.0/0" && length(aws_vpc_security_group_ingress_rule.tunnel) == 0
    error_message = "The slot security group has egress only; no tunnel rule without a node security group."
  }
}

run "caller_tags_cannot_override_slot_tags" {
  command = plan

  variables {
    tags = {
      "natterjack.io/cluster"            = "someone-else"
      "node.k8s.amazonaws.com/no_manage" = "false"
      team                               = "platform"
    }
  }

  assert {
    condition = alltrue([for e in aws_network_interface.slot : (
      e.tags["natterjack.io/cluster"] == "prod-east"
      && e.tags["node.k8s.amazonaws.com/no_manage"] == "true"
      && e.tags["team"] == "platform"
    )])
    error_message = "Slot tags win over caller tags; other caller tags are kept."
  }
}

run "pod_identity_by_default" {
  command = plan

  assert {
    condition     = length(aws_eks_pod_identity_association.controller) == 1 && aws_eks_pod_identity_association.controller[0].service_account == "natterjack-controller" && aws_eks_pod_identity_association.controller[0].namespace == "natterjack"
    error_message = "The default identity is an EKS Pod Identity association for natterjack/natterjack-controller."
  }

  assert {
    condition     = jsondecode(aws_iam_role.controller.assume_role_policy).Statement[0].Principal.Service == "pods.eks.amazonaws.com"
    error_message = "Only the EKS Pod Identity service may assume the role."
  }

  assert {
    condition     = strcontains(aws_iam_role_policy.controller.policy, "\"aws:ResourceTag/natterjack.io/cluster\": \"prod-east\"") && !strcontains(aws_iam_role_policy.controller.policy, "$${cluster_name}")
    error_message = "The policy is scoped to this cluster's slots."
  }
}

run "irsa_trusts_only_the_controller_service_account" {
  command = plan

  variables {
    identity          = "irsa"
    oidc_provider_arn = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
    namespace         = "egress"
    service_account   = "nj-controller"
  }

  assert {
    condition     = length(aws_eks_pod_identity_association.controller) == 0
    error_message = "No Pod Identity association with IRSA."
  }

  assert {
    condition = (
      jsondecode(aws_iam_role.controller.assume_role_policy).Statement[0].Condition.StringEquals["oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:sub"] == "system:serviceaccount:egress:nj-controller"
      && jsondecode(aws_iam_role.controller.assume_role_policy).Statement[0].Condition.StringEquals["oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:aud"] == "sts.amazonaws.com"
    )
    error_message = "IRSA trust must be limited to the controller's ServiceAccount."
  }
}

run "irsa_without_provider_is_refused" {
  command = plan

  variables {
    identity = "irsa"
  }

  expect_failures = [aws_iam_role.controller]
}

run "bootstrap_route_and_tunnel_rule" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    node_security_group_ids   = ["sg-0000000000000000a"]
  }

  assert {
    condition     = aws_route.bootstrap["us-east-1a"].destination_cidr_block == "0.0.0.0/0" && aws_route.bootstrap["us-east-1a"].route_table_id == "rtb-0000000000000000a"
    error_message = "The bootstrap route sends the private route table's default route to the zone's first slot."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.tunnel["0/0"].ip_protocol == "udp" && aws_vpc_security_group_ingress_rule.tunnel["0/0"].from_port == 6081 && aws_vpc_security_group_ingress_rule.tunnel["0/0"].referenced_security_group_id == "sg-0000000000000000a"
    error_message = "The tunnel rule allows UDP 6081 between nodes only."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.wireguard["0/0"].ip_protocol == "udp" && aws_vpc_security_group_ingress_rule.wireguard["0/0"].from_port == 51871 && aws_vpc_security_group_ingress_rule.wireguard["0/0"].to_port == 51871 && aws_vpc_security_group_ingress_rule.wireguard["0/0"].referenced_security_group_id == "sg-0000000000000000a"
    error_message = "The WireGuard rule allows UDP 51871 between nodes only."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.next_tunnel["0/0"].ip_protocol == "udp" && aws_vpc_security_group_ingress_rule.next_tunnel["0/0"].from_port == 6181 && aws_vpc_security_group_ingress_rule.next_tunnel["0/0"].to_port == 6181 && aws_vpc_security_group_ingress_rule.next_tunnel["0/0"].referenced_security_group_id == "sg-0000000000000000a"
    error_message = "The next tunnel rule allows UDP 6181 between nodes only."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.next_wireguard["0/0"].ip_protocol == "udp" && aws_vpc_security_group_ingress_rule.next_wireguard["0/0"].from_port == 51881 && aws_vpc_security_group_ingress_rule.next_wireguard["0/0"].to_port == 51881 && aws_vpc_security_group_ingress_rule.next_wireguard["0/0"].referenced_security_group_id == "sg-0000000000000000a"
    error_message = "The next WireGuard rule allows UDP 51881 between nodes only."
  }
}

run "no_next_wireguard_rule_when_off" {
  command = plan

  variables {
    node_security_group_ids = ["sg-0000000000000000a"]
    next_wireguard_port     = 0
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.next_wireguard) == 0 && length(aws_vpc_security_group_ingress_rule.wireguard) == 1
    error_message = "next_wireguard_port 0 opens no second WireGuard port."
  }
}

run "no_next_tunnel_rule_when_off" {
  command = plan

  variables {
    node_security_group_ids = ["sg-0000000000000000a"]
    next_tunnel_port        = 0
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.next_tunnel) == 0 && length(aws_vpc_security_group_ingress_rule.tunnel) == 1
    error_message = "next_tunnel_port 0 opens no second tunnel port."
  }
}

run "route_tables_tagged_for_the_controller" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_route_table_ids     = { "us-east-1a" = "rtb-0000000000000000b" }
  }

  assert {
    condition = (
      length(aws_ec2_tag.routes) == 1 && length(aws_ec2_tag.routes_nat64) == 1
      && aws_ec2_tag.routes["us-east-1a"].resource_id == "rtb-0000000000000000a"
      && aws_ec2_tag.routes["us-east-1a"].key == "natterjack.io/routes"
      && aws_ec2_tag.routes["us-east-1a"].value == var.cluster_name
      && aws_ec2_tag.routes_nat64["us-east-1a"].resource_id == "rtb-0000000000000000b"
      && aws_ec2_tag.routes_nat64["us-east-1a"].key == "natterjack.io/routes-nat64"
    )
    error_message = "Each route table the module routes through a slot is tagged for the controller, under the route's own key, with the cluster's name."
  }

  assert {
    condition     = length(terraform_data.first_slot) == 1
    error_message = "A replaced first slot must recreate the zone's routes."
  }
}

run "route_tables_untagged_when_repointing_is_off" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    repoint_routes            = false
  }

  assert {
    condition     = length(aws_ec2_tag.routes) == 0 && length(aws_ec2_tag.routes_nat64) == 0
    error_message = "repoint_routes = false tags no route table."
  }
}

run "tunnel_rules_between_every_node_group" {
  command = plan

  variables {
    node_security_group_ids = ["sg-0000000000000000a", "sg-0000000000000000b"]
  }

  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.tunnel) == 4 && length(aws_vpc_security_group_ingress_rule.wireguard) == 4
      && length(aws_vpc_security_group_ingress_rule.next_tunnel) == 4
      && aws_vpc_security_group_ingress_rule.tunnel["0/1"].referenced_security_group_id == "sg-0000000000000000a"
      && aws_vpc_security_group_ingress_rule.tunnel["0/1"].security_group_id == "sg-0000000000000000b"
    )
    error_message = "Each node group accepts both tunnels from every node group, itself included."
  }
}

run "bad_inputs_are_refused" {
  command = plan

  variables {
    cluster_name     = "bad name"
    slots_per_subnet = 0
  }

  expect_failures = [var.cluster_name, var.slots_per_subnet]
}

run "ports_must_differ" {
  command = plan

  variables {
    tunnel_port    = 51871
    wireguard_port = 51871
  }

  expect_failures = [var.wireguard_port]
}

run "next_tunnel_port_must_differ" {
  command = plan

  variables {
    next_tunnel_port = 6081
  }

  expect_failures = [var.next_tunnel_port]
}

run "next_tunnel_port_must_differ_from_wireguard" {
  command = plan

  variables {
    next_tunnel_port = 51871
  }

  expect_failures = [var.next_tunnel_port]
}

run "both_next_ports_off" {
  command = plan

  variables {
    node_security_group_ids = ["sg-0000000000000000a"]
    next_tunnel_port        = 0
    next_wireguard_port     = 0
  }

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.next_tunnel) == 0 && length(aws_vpc_security_group_ingress_rule.next_wireguard) == 0
    error_message = "With both next ports 0, no next-port rule is opened."
  }
}

run "next_wireguard_port_must_differ_from_wireguard" {
  command = plan

  variables {
    next_wireguard_port = 51871
  }

  expect_failures = [var.next_wireguard_port]
}

run "next_wireguard_port_must_differ_from_next_tunnel" {
  command = plan

  variables {
    next_wireguard_port = 6181
  }

  expect_failures = [var.next_wireguard_port]
}

run "bootstrap_routes_only_for_slot_zones" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1b" = "rtb-0000000000000000b" }
  }

  expect_failures = [var.bootstrap_route_table_ids]
}

run "slot_subnet_keyed_by_another_zone_is_refused" {
  command = plan

  variables {
    slot_subnets = { "us-east-1b" = "subnet-0000000000000000a" }
  }

  expect_failures = [aws_network_interface.slot]
}

# Subnets, route tables and security groups created in the same apply have no
# IDs at plan time.
run "slots_take_no_inbound_traffic_without_bootstrap_routes" {
  command = plan

  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.slot_routed) == 0
    error_message = "Without bootstrap routes nothing may enter a slot."
  }
}

run "bootstrap_routes_admit_the_vpc_to_the_slots" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  # The VPC applies the slot's security group to traffic a route table sends
  # through it, as it does for any NAT instance.
  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.slot_routed) == 1 &&
      aws_vpc_security_group_ingress_rule.slot_routed[0].cidr_ipv4 == "10.40.0.0/16" &&
      aws_vpc_security_group_ingress_rule.slot_routed[0].ip_protocol == "-1"
    )
    error_message = "With bootstrap routes the slots admit the VPC's CIDR, every protocol."
  }
}

run "bootstrap_source_cidrs_replace_the_vpc_cidr" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    bootstrap_source_cidrs    = ["10.40.16.0/20", "100.64.0.0/16"]
  }

  assert {
    condition     = [for r in aws_vpc_security_group_ingress_rule.slot_routed : r.cidr_ipv4] == ["10.40.16.0/20", "100.64.0.0/16"]
    error_message = "bootstrap_source_cidrs are the only sources admitted."
  }
}

run "bad_bootstrap_source_cidrs_are_refused" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    bootstrap_source_cidrs    = ["0.0.0.0/0"]
  }

  expect_failures = [var.bootstrap_source_cidrs]
}

run "plans_with_subnets_created_in_the_same_apply" {
  command = plan

  module {
    source = "./tests/new-vpc"
  }

  assert {
    condition     = length(module.natterjack.slots) == 4 && module.natterjack.route_mode == "Direct"
    error_message = "Two zones with two slots each, in direct mode."
  }
}

run "permissions_boundary_on_the_controller_role" {
  command = plan

  variables {
    permissions_boundary = "arn:aws:iam::111122223333:policy/boundary"
  }

  assert {
    condition     = aws_iam_role.controller.permissions_boundary == "arn:aws:iam::111122223333:policy/boundary"
    error_message = "The controller role carries the given permissions boundary."
  }
}

run "existing_elastic_ips_are_adopted" {
  command = apply

  variables {
    slot_eip_allocation_ids = { "us-east-1a/0" = "eipalloc-0000000000000000a" }
  }

  assert {
    condition     = keys(aws_eip.slot) == ["us-east-1a/1"] && keys(data.aws_eip.adopted) == ["us-east-1a/0"]
    error_message = "A slot given an allocation uses it; only the others get a new Elastic IP."
  }

  assert {
    condition     = aws_eip_association.slot["us-east-1a/0"].allocation_id == "eipalloc-0000000000000000a"
    error_message = "The adopted allocation is associated with its slot."
  }

  assert {
    condition     = contains(output.public_ips, "198.51.100.7") && output.slots["us-east-1a/0"].public_ip == "198.51.100.7"
    error_message = "Adopted addresses are reported like created ones."
  }

  assert {
    condition     = output.slots["us-east-1a/0"].ipv6_address == null && output.nat64_prefix == null
    error_message = "Without slot_ipv6 no slot reports an IPv6 address, even if the ENI had one."
  }
}

run "elastic_ips_for_unknown_slots_are_refused" {
  command = plan

  variables {
    slot_eip_allocation_ids = { "us-east-1a/2" = "eipalloc-0000000000000000a" }
  }

  expect_failures = [var.slot_eip_allocation_ids]
}

# --- NAT64 -------------------------------------------------------------------

run "nat64_is_off_by_default" {
  command = plan

  assert {
    condition = (
      length(aws_route.nat64) == 0
      && length(aws_vpc_security_group_ingress_rule.slot_routed6) == 0
      && length(aws_vpc_security_group_egress_rule.slot_routed6) == 0
      && alltrue([for e in aws_network_interface.slot : e.ipv6_address_count == null || e.ipv6_address_count == 0])
      && output.nat64_prefix == null
    )
    error_message = "Without nat64_route_table_ids the module creates no NAT64 route or IPv6 rule and gives slots no IPv6 address."
  }
}

run "nat64_routes_the_prefix_to_the_zones_first_slot" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  assert {
    condition = (
      aws_route.nat64["us-east-1a"].destination_ipv6_cidr_block == "64:ff9b::/96"
      && aws_route.nat64["us-east-1a"].route_table_id == "rtb-0000000000000000a"
      && aws_route.nat64["us-east-1a"].destination_cidr_block == null
    )
    error_message = "The NAT64 route sends 64:ff9b::/96, and only that, from the route table to a slot."
  }

  assert {
    condition     = length(aws_route.bootstrap) == 0 && length(aws_vpc_security_group_ingress_rule.slot_routed) == 0
    error_message = "NAT64 alone adds no IPv4 bootstrap route and admits no IPv4 source."
  }

  # AWS filters traffic routed through an ENI by its security groups.
  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.slot_routed6) == 1
      && aws_vpc_security_group_ingress_rule.slot_routed6[0].cidr_ipv6 == "2600:1f16:abc:de00::/56"
      && aws_vpc_security_group_ingress_rule.slot_routed6[0].cidr_ipv4 == null
      && aws_vpc_security_group_ingress_rule.slot_routed6[0].ip_protocol == "-1"
      && aws_vpc_security_group_egress_rule.slot_routed6[0].cidr_ipv6 == "2600:1f16:abc:de00::/56"
    )
    error_message = "With NAT64 the slots admit the VPC's IPv6 block, and nothing else, every protocol."
  }

  assert {
    condition     = alltrue([for e in aws_network_interface.slot : e.ipv6_address_count == 1 && e.source_dest_check == false])
    error_message = "With NAT64 every slot gets one IPv6 address and keeps the source/destination check off."
  }

  assert {
    condition     = output.nat64_prefix == "64:ff9b::/96"
    error_message = "The prefix the pools must use is an output."
  }
}

run "nat64_with_the_bootstrap_route" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_route_table_ids     = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  assert {
    condition = (
      aws_route.bootstrap["us-east-1a"].destination_cidr_block == "0.0.0.0/0"
      && aws_route.nat64["us-east-1a"].destination_ipv6_cidr_block == "64:ff9b::/96"
      && aws_vpc_security_group_ingress_rule.slot_routed[0].cidr_ipv4 == "10.40.0.0/16"
      && aws_vpc_security_group_ingress_rule.slot_routed6[0].cidr_ipv6 == "2600:1f16:abc:de00::/56"
      && length(data.aws_vpc.slot) == 1
    )
    error_message = "One route table can send both 0.0.0.0/0 and the NAT64 prefix to the zone's first slot, each family admitting the VPC's block."
  }
}

run "nat64_prefix_and_sources_are_settable" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_prefix          = "2001:db8:64::/96"
    nat64_source_cidrs    = ["2600:1f16:abc:de00::/56", "2600:1f16:abc:df00::/56"]
  }

  assert {
    condition = (
      aws_route.nat64["us-east-1a"].destination_ipv6_cidr_block == "2001:db8:64::/96"
      && [for r in aws_vpc_security_group_ingress_rule.slot_routed6 : r.cidr_ipv6] == ["2600:1f16:abc:de00::/56", "2600:1f16:abc:df00::/56"]
      && length(data.aws_vpc.slot) == 0
      && output.nat64_prefix == "2001:db8:64::/96"
    )
    error_message = "A given prefix is routed, and the given sources are the only ones admitted."
  }
}

run "slot_ipv6_overrides_the_default" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    slot_ipv6             = false
  }

  assert {
    condition     = alltrue([for e in aws_network_interface.slot : e.ipv6_address_count == null || e.ipv6_address_count == 0])
    error_message = "slot_ipv6 = false keeps the slots IPv4-only even with NAT64."
  }
}

run "slot_ipv6_without_nat64" {
  command = plan

  variables {
    slot_ipv6 = true
  }

  assert {
    condition     = alltrue([for e in aws_network_interface.slot : e.ipv6_address_count == 1]) && length(aws_vpc_security_group_ingress_rule.slot_routed6) == 0
    error_message = "slot_ipv6 = true gives the slots an IPv6 address and admits nothing."
  }
}

run "nat64_routes_only_for_slot_zones" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1b" = "rtb-0000000000000000b" }
  }

  expect_failures = [var.nat64_route_table_ids]
}

run "a_nat64_prefix_other_than_a_96_is_refused" {
  command = plan

  variables {
    nat64_prefix = "64:ff9b::/64"
  }

  expect_failures = [var.nat64_prefix]
}

run "an_ipv4_nat64_prefix_is_refused" {
  command = plan

  variables {
    nat64_prefix = "10.0.0.0/8"
  }

  expect_failures = [var.nat64_prefix]
}

run "an_unaligned_nat64_prefix_is_refused" {
  command = plan

  variables {
    nat64_prefix = "64:ff9b::1/96"
  }

  expect_failures = [var.nat64_prefix]
}

run "wide_nat64_sources_are_refused" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_source_cidrs    = ["::/0"]
  }

  expect_failures = [var.nat64_source_cidrs]
}

run "ipv4_nat64_sources_are_refused" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_source_cidrs    = ["10.40.0.0/16"]
  }

  expect_failures = [var.nat64_source_cidrs]
}

run "nat64_needs_an_ipv6_vpc" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  override_data {
    target = data.aws_vpc.slot[0]
    values = { cidr_block = "10.40.0.0/16", ipv6_cidr_block_associations = [] }
  }

  expect_failures = [aws_vpc_security_group_ingress_rule.slot_routed6, aws_vpc_security_group_egress_rule.slot_routed6]
}

# Admitting one of several blocks would leave the others' pods without a way
# out; the caller lists them.
run "nat64_with_several_vpc_ipv6_blocks_needs_them_listed" {
  command = plan

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  override_data {
    target = data.aws_vpc.slot[0]
    values = {
      cidr_block = "10.40.0.0/16"
      ipv6_cidr_block_associations = [
        { ipv6_cidr_block = "2600:1f16:abc:de00::/56", state = "associated" },
        { ipv6_cidr_block = "2600:1f16:abc:df00::/56", state = "associated" },
      ]
    }
  }

  expect_failures = [aws_vpc_security_group_ingress_rule.slot_routed6, aws_vpc_security_group_egress_rule.slot_routed6]
}

run "nat64_slots_report_their_ipv6_address" {
  command = apply

  variables {
    nat64_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
  }

  # The mock ENI carries an IPv6 address.
  assert {
    condition     = output.slots["us-east-1a/0"].ipv6_address == "2600:1f16:abc:de01::7" && output.nat64_prefix == "64:ff9b::/96"
    error_message = "Each slot's IPv6 address is reported."
  }
}

run "one_elastic_ip_for_two_slots_is_refused" {
  command = plan

  variables {
    slot_eip_allocation_ids = {
      "us-east-1a/0" = "eipalloc-0000000000000000a"
      "us-east-1a/1" = "eipalloc-0000000000000000a"
    }
  }

  expect_failures = [var.slot_eip_allocation_ids]
}

# BYOIP: the slots' Elastic IPs come from the customer's own address pool.
run "elastic_ips_from_a_byoip_pool" {
  command = plan

  variables {
    eip_public_ipv4_pool = "ipv4pool-ec2-0123456789abcdef0"
  }

  assert {
    condition     = alltrue([for e in aws_eip.slot : e.public_ipv4_pool == "ipv4pool-ec2-0123456789abcdef0"])
    error_message = "Every new slot address is allocated from the BYOIP pool."
  }
}

run "elastic_ips_from_an_ipam_pool" {
  command = plan

  variables {
    eip_ipam_pool_id = "ipam-pool-0123456789abcdef0"
  }

  assert {
    condition     = alltrue([for e in aws_eip.slot : e.ipam_pool_id == "ipam-pool-0123456789abcdef0"])
    error_message = "Every new slot address is allocated from the IPAM pool."
  }
}

run "two_address_pools_are_refused" {
  command = plan

  variables {
    eip_public_ipv4_pool = "ipv4pool-ec2-0123456789abcdef0"
    eip_ipam_pool_id     = "ipam-pool-0123456789abcdef0"
  }

  expect_failures = [var.eip_ipam_pool_id]
}

run "malformed_pool_ids_are_refused" {
  command = plan

  variables {
    eip_public_ipv4_pool = "pool-0123"
  }

  expect_failures = [var.eip_public_ipv4_pool]
}

run "malformed_ipam_pool_ids_are_refused" {
  command = plan

  variables {
    eip_ipam_pool_id = "ipv4pool-ec2-0123456789abcdef0"
  }

  expect_failures = [var.eip_ipam_pool_id]
}

run "direct_mode_builds_no_load_balancer" {
  command = plan

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_route_table_ids     = { "us-east-1a" = "rtb-0000000000000000b" }
  }

  assert {
    condition = (
      length(aws_lb.gwlb) == 0 && length(aws_lb_target_group.gwlb) == 0 && length(aws_lb_listener.gwlb) == 0
      && length(aws_vpc_endpoint_service.gwlb) == 0 && length(aws_vpc_endpoint_service_allowed_principal.gwlb) == 0
      && length(aws_vpc_endpoint.gwlb) == 0 && length(aws_network_interface.slot_gwlb) == 0
      && length(terraform_data.slot_target_ip) == 0 && length(aws_ec2_tag.slot_target_ip) == 0
      && length(aws_vpc_security_group_ingress_rule.slot_geneve) == 0 && length(aws_vpc_security_group_ingress_rule.slot_health) == 0
      && length(aws_iam_role_policy.controller_gwlb) == 0
    )
    error_message = "Direct mode creates nothing of the Gateway Load Balancer mode."
  }

  assert {
    condition = (
      aws_route.bootstrap["us-east-1a"].vpc_endpoint_id == null && aws_route.nat64["us-east-1a"].vpc_endpoint_id == null
      && length(aws_network_interface.slot) == 2
    )
    error_message = "Direct routes target no endpoint, and the slots are Direct mode's ENIs."
  }

  assert {
    condition     = output.route_mode == "Direct" && output.target_group_arn == null && output.gateway_load_balancer_endpoint_ids == {} && output.egress_pool_route == "routeMode: Direct\n"
    error_message = "Direct mode reports no target group or endpoint, and a Direct pool."
  }
}

run "direct_routes_target_the_first_slot" {
  command = apply

  variables {
    bootstrap_route_table_ids = { "us-east-1a" = "rtb-0000000000000000a" }
    nat64_route_table_ids     = { "us-east-1a" = "rtb-0000000000000000b" }
  }

  assert {
    condition = (
      aws_route.bootstrap["us-east-1a"].network_interface_id == aws_network_interface.slot["us-east-1a/0"].id
      && aws_route.nat64["us-east-1a"].network_interface_id == aws_network_interface.slot["us-east-1a/0"].id
      && terraform_data.first_slot["us-east-1a"].output == aws_network_interface.slot["us-east-1a/0"].id
    )
    error_message = "In Direct mode the bootstrap and NAT64 routes target the zone's first slot ENI."
  }

  assert {
    condition     = output.slots["us-east-1a/0"].target_ip == null
    error_message = "Direct slots have no target address."
  }
}
