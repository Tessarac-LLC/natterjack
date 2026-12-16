# Plans both variants of the e2e environment against a mock AWS, so a change
# that would build the wrong cluster fails here and not 40 minutes into a
# paid run. Nothing reaches AWS.

mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-2a", "us-east-2b", "us-east-2c"] }
  }
  mock_data "aws_ec2_instance_type_offerings" {
    defaults = { locations = ["us-east-2a", "us-east-2b", "us-east-2c"] }
  }
  mock_data "aws_eks_cluster_versions" {
    defaults = { cluster_versions = [{ cluster_version = "1.34" }, { cluster_version = "1.35" }] }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  # Every interface endpoint service can be dual-stack.
  mock_data "aws_vpc_endpoint_service" {
    defaults = { supported_ip_address_types = ["ipv4", "ipv6"] }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-0000000000000000a" }
  }
  mock_data "aws_vpc" {
    defaults = {
      cidr_block                   = "10.40.0.0/16"
      ipv6_cidr_block_associations = [{ ipv6_cidr_block = "2600:1f16:abc:de00::/56", state = "associated" }]
    }
  }
  mock_resource "aws_vpc" {
    defaults = { id = "vpc-0000000000000000a" }
  }
  mock_resource "aws_vpc_ipv6_cidr_block_association" {
    defaults = { ipv6_cidr_block = "2600:1f16:abc:de00::/56" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/unit", name = "unit" }
  }
  mock_resource "aws_instance" {
    defaults = { public_ip = "198.51.100.9", private_ip = "10.40.0.9", ipv6_addresses = ["2600:1f16:abc:de00::9"] }
  }
  mock_resource "aws_launch_template" {
    defaults = { id = "lt-0000000000000000a", latest_version = 1 }
  }
  mock_resource "aws_eip" {
    defaults = { public_ip = "198.51.100.7" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-2:111122223333:log-group:/natterjack-e2e/unit/flows" }
  }
}

variables {
  run_id            = "unit"
  api_allowed_cidrs = ["198.51.100.1/32"]
}

# The slot subnets' zones, as AWS would report them.
override_data {
  target = module.natterjack.data.aws_subnet.slot["us-east-2a"]
  values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-2a" }
}

override_data {
  target = module.natterjack.data.aws_subnet.slot["us-east-2b"]
  values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-2b" }
}

run "ipv4_by_default" {
  command = apply

  assert {
    condition = (
      length(aws_vpc_ipv6_cidr_block_association.this) == 0 && length(aws_vpc_ipv6_cidr_block_association.outside) == 0
      && alltrue([for s in aws_subnet.private : s.enable_dns64 == false && s.assign_ipv6_address_on_creation == false])
      && length(aws_egress_only_internet_gateway.this) == 0
      && length(aws_route.private_internet6) == 0
      && length(aws_route.public_internet6) == 0
      && length(aws_route53_zone.e2e) == 0
      && length(aws_iam_role_policy.node_cni_ipv6) == 0
      && length(aws_vpc_security_group_ingress_rule.attacker_from_vpc) == 0 && length(aws_vpc_security_group_ingress_rule.attacker_ping6) == 0
      && length(data.aws_vpc_endpoint_service.interface) == 0
      && alltrue([for e in aws_vpc_endpoint.interface : e.ip_address_type != "dualstack" && length(e.dns_options) == 0])
    )
    error_message = "The IPv4 variant has no IPv6 anywhere."
  }

  assert {
    condition     = output.ip_family == "ipv4" && output.nat64_prefix == null && output.vpc_ipv6_cidr == null
    error_message = "The IPv4 variant reports no NAT64 prefix."
  }

  assert {
    condition     = output.state_sync == false && alltrue([for s in output.slots : s.egress_ip == null]) && !strcontains(output.egress_pool_route, "stateSync")
    error_message = "State sync is off unless asked for: no egress addresses, and the pool's route settings leave stateSync out."
  }

  assert {
    condition = (
      length([for r in aws_vpc_security_group_ingress_rule.outside : r if r.from_port == 7000 && r.to_port == 7000 && r.ip_protocol == "tcp"]) == length(output.slots)
      && length([for r in aws_vpc_security_group_ingress_rule.outside : r if r.from_port == 7000 && r.to_port == 7000 && r.ip_protocol == "udp"]) == length(output.slots)
    )
    error_message = "outside admits its stream port, TCP and UDP 7000, from every slot's Elastic IP."
  }
}

# hack/eks-statesync.sh's cluster, Direct mode: every slot has an egress
# address (its one secondary address), and the pool's route settings turn
# stateSync on.
run "state_sync_direct" {
  command = apply
  # A fresh state: the slots are created with their egress address.
  state_key = "state-sync-direct"

  variables {
    state_sync = true
  }

  override_resource {
    target = module.natterjack.aws_network_interface.slot
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10", "10.40.0.99"] }
  }

  assert {
    condition     = output.state_sync && length(output.slots) == 4 && alltrue([for s in output.slots : s.egress_ip == "10.40.0.99"])
    error_message = "With state_sync every slot reports its egress address."
  }

  assert {
    condition     = output.egress_pool_route == "routeMode: Direct\nstateSync: Enabled\n"
    error_message = "The pool's route settings turn stateSync on in Direct mode."
  }
}

# The same behind a Gateway Load Balancer: of a slot's two secondary
# addresses the lower is its target address and the higher its egress
# address.
run "state_sync_gateway_load_balancer" {
  command   = apply
  state_key = "state-sync-gwlb"

  variables {
    state_sync = true
    route_mode = "gatewayLoadBalancer"
  }

  # The load balancer admits GENEVE and health checks from the slot subnets.
  override_data {
    target = module.natterjack.data.aws_subnet.slot["us-east-2a"]
    values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-2a", cidr_block = "10.40.0.0/24" }
  }

  override_data {
    target = module.natterjack.data.aws_subnet.slot["us-east-2b"]
    values = { vpc_id = "vpc-0000000000000000a", availability_zone = "us-east-2b", cidr_block = "10.40.1.0/24" }
  }

  override_resource {
    target = module.natterjack.aws_lb.gwlb
    values = { arn = "arn:aws:elasticloadbalancing:us-east-2:111122223333:loadbalancer/gwy/unit/0123456789abcdef" }
  }

  override_resource {
    target = module.natterjack.aws_lb_target_group.gwlb
    values = { arn = "arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/unit/0123456789abcdef" }
  }

  override_resource {
    target = module.natterjack.aws_vpc_endpoint_service.gwlb
    values = { service_name = "com.amazonaws.vpce.us-east-2.vpce-svc-0123456789abcdef0" }
  }

  override_resource {
    target = module.natterjack.aws_network_interface.slot_gwlb
    values = { private_ip = "10.40.0.10", private_ips = ["10.40.0.10", "10.40.0.20", "10.40.0.99"] }
  }

  assert {
    condition     = alltrue([for s in output.slots : s.target_ip == "10.40.0.20" && s.egress_ip == "10.40.0.99"])
    error_message = "Behind the load balancer each slot reports its target address and, above it, its egress address."
  }

  assert {
    condition     = startswith(output.egress_pool_route, "routeMode: GatewayLoadBalancer\n") && strcontains(output.egress_pool_route, "stateSync: Enabled")
    error_message = "The pool's route settings turn stateSync on behind the load balancer."
  }
}

run "ipv6_variant" {
  command = apply

  variables {
    ip_family = "ipv6"
  }

  assert {
    condition     = aws_eks_cluster.this.kubernetes_network_config[0].ip_family == "ipv6"
    error_message = "The cluster is an EKS IPv6 cluster."
  }

  assert {
    condition = (
      length(aws_vpc_ipv6_cidr_block_association.this) == 1 && aws_vpc_ipv6_cidr_block_association.this[0].assign_generated_ipv6_cidr_block
      && alltrue([for s in aws_subnet.private : s.enable_dns64 == true && s.assign_ipv6_address_on_creation == true])
      && alltrue([for s in aws_subnet.public : s.enable_dns64 != true])
      && aws_subnet.public["us-east-2a"].ipv6_cidr_block == "2600:1f16:abc:de00::/64"
      && aws_subnet.private["us-east-2b"].ipv6_cidr_block == "2600:1f16:abc:de11::/64"
    )
    error_message = "Dual-stack subnets, DNS64 on the private ones, IPv6 addresses for every node interface."
  }

  assert {
    condition = (
      length(aws_egress_only_internet_gateway.this) == 1
      && alltrue([for r in aws_route.private_internet6 : r.destination_ipv6_cidr_block == "::/0"])
      && length(aws_route.private_internet6) == 2
      && aws_route.public_internet6[0].destination_ipv6_cidr_block == "::/0"
    )
    error_message = "Native IPv6 leaves the private subnets through the egress-only gateway; no NAT gateway."
  }

  assert {
    condition     = output.nat64_prefix == "64:ff9b::/96"
    error_message = "The module routes 64:ff9b::/96 to the slots."
  }

  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.interface : e.ip_address_type == "dualstack" && e.dns_options[0].dns_record_ip_type == "dualstack"])
    error_message = "Every endpoint that can be dual-stack is, so DNS64 never sends AWS API calls to the slots."
  }

  assert {
    condition = (
      length(aws_iam_role_policy.node_cni_ipv6) == 1
      && aws_route53_record.outside[0].type == "A"
      && length(aws_vpc_security_group_ingress_rule.attacker_from_vpc) == 1
      && aws_vpc_security_group_ingress_rule.attacker_from_vpc[0].cidr_ipv4 == "10.40.0.0/16"
      && length(aws_vpc_security_group_ingress_rule.endpoints6) == 1
      && aws_vpc_security_group_ingress_rule.attacker_ping6[0].ip_protocol == "icmpv6"
    )
    error_message = "The IPv6 variant has the CNI's IPv6 policy, an A-only name for outside, and the attacker listening on the VPC."
  }
}

run "ipv6_variant_keeps_ipv4_only_endpoints_ipv4" {
  command   = apply
  state_key = "ipv4-only-endpoint"

  variables {
    ip_family = "ipv6"
  }

  override_data {
    target = data.aws_vpc_endpoint_service.interface["eks-auth"]
    values = { supported_ip_address_types = ["ipv4"] }
  }

  assert {
    condition     = aws_vpc_endpoint.interface["eks-auth"].ip_address_type != "dualstack" && length(aws_vpc_endpoint.interface["eks-auth"].dns_options) == 0 && aws_vpc_endpoint.interface["ec2"].ip_address_type == "dualstack"
    error_message = "An endpoint service without IPv6 stays IPv4."
  }
}

run "unknown_ip_family_is_refused" {
  command = plan

  variables {
    ip_family = "dual"
  }

  expect_failures = [var.ip_family]
}

run "bottlerocket_nodes" {
  command = plan

  variables {
    node_os = "bottlerocket"
  }

  assert {
    condition     = aws_eks_node_group.this["amd64"].ami_type == "BOTTLEROCKET_x86_64" && aws_eks_node_group.this["arm64"].ami_type == "BOTTLEROCKET_ARM_64"
    error_message = "node_os bottlerocket builds Bottlerocket node groups for both architectures."
  }
}

run "bench" {
  command = plan

  variables {
    run_id            = "bench"
    api_allowed_cidrs = ["198.51.100.1/32"]
    bench             = true
  }

  assert {
    condition = (
      length(aws_eks_node_group.this) == 2
      && aws_eks_node_group.this["gateway"].scaling_config[0].desired_size == 2
      && aws_eks_node_group.this["gateway"].instance_types[0] == "c7gn.16xlarge"
      && aws_eks_node_group.this["gateway"].labels["natterjack-bench/role"] == "gateway"
      && aws_eks_node_group.this["source"].scaling_config[0].desired_size == 1
      && length(aws_eks_node_group.this["gateway"].subnet_ids) == 1
    )
    error_message = "The bench runs two Graviton gateway nodes and one source node, labelled, in the first zone."
  }

  assert {
    condition     = length(aws_instance.receiver) == 2 && aws_instance.receiver[0].instance_type == "c7gn.16xlarge"
    error_message = "The bench has two receivers outside the VPC."
  }
}

# Bench settings that would fail only after a paid apply are refused at plan.
run "bench_refuses_x86" {
  command = plan
  variables {
    run_id              = "bench"
    api_allowed_cidrs   = ["198.51.100.1/32"]
    bench               = true
    bench_instance_type = "c7i.16xlarge"
  }
  expect_failures = [var.bench_instance_type]
}

run "bench_refuses_32_vcpus_or_fewer" {
  command = plan
  variables {
    run_id              = "bench"
    api_allowed_cidrs   = ["198.51.100.1/32"]
    bench               = true
    bench_instance_type = "c7gn.8xlarge"
  }
  expect_failures = [var.bench_instance_type]
}

run "bench_refuses_ipv6" {
  command = plan
  variables {
    run_id            = "bench"
    api_allowed_cidrs = ["198.51.100.1/32"]
    bench             = true
    ip_family         = "ipv6"
  }
  expect_failures = [var.bench]
}

run "bench_refuses_no_receivers" {
  command = plan
  variables {
    run_id            = "bench"
    api_allowed_cidrs = ["198.51.100.1/32"]
    bench             = true
    bench_receivers   = 0
  }
  expect_failures = [var.bench_receivers]
}

run "bench_accepts_large_graviton_types" {
  command = plan
  variables {
    run_id              = "bench"
    api_allowed_cidrs   = ["198.51.100.1/32"]
    bench               = true
    bench_instance_type = "m8g.24xlarge"
  }
  assert {
    condition     = aws_eks_node_group.this["gateway"].instance_types[0] == "m8g.24xlarge"
    error_message = "A large Graviton type is accepted."
  }
}

run "receivers_are_not_checked_without_the_bench" {
  command = plan
  variables {
    run_id            = "suite"
    api_allowed_cidrs = ["198.51.100.1/32"]
    bench_receivers   = 0
  }
  assert {
    condition     = length(aws_instance.receiver) == 0
    error_message = "Without the bench, bench_receivers is ignored."
  }
}

run "bench_accepts_18xlarge" {
  command = plan
  variables {
    run_id              = "bench"
    api_allowed_cidrs   = ["198.51.100.1/32"]
    bench               = true
    bench_instance_type = "i8ge.18xlarge"
  }
  assert {
    condition     = aws_eks_node_group.this["gateway"].instance_types[0] == "i8ge.18xlarge"
    error_message = "A 72-vCPU Graviton type is accepted."
  }
}

# A zone that lacks one of the run's instance types is skipped: the run
# takes the first two zones, by name, that offer all of them.
run "zones_offer_every_instance_type" {
  command = plan

  override_data {
    target = data.aws_ec2_instance_type_offerings.this["m7g.large"]
    values = { locations = ["us-east-2b", "us-east-2c"] }
  }

  assert {
    condition     = tolist(output.zones) == tolist(["us-east-2b", "us-east-2c"])
    error_message = "The run's zones must offer every instance type it launches; us-east-2a lacks m7g.large here."
  }
}
