# An EKS cluster with no NAT gateway, where Natterjack is the only way out.
# Nodes join, pull images and reach AWS through VPC endpoints; everything
# else leaves through the slots once the agents run. Two more instances sit
# on the internet side: "outside" answers HTTP and iperf3 from the slots'
# public IPs only, and "attacker" probes the slots from the public subnet.
#
# With ip_family = "ipv6" the cluster is an EKS IPv6 cluster in dual-stack
# subnets: pods have only IPv6 addresses, DNS64 on the private subnets maps
# IPv4-only names into 64:ff9b::/96, and that prefix is routed to the slots
# (NAT64), next to the IPv4 bootstrap route. Native IPv6 leaves through an
# egress-only internet gateway. There is still no NAT gateway.

data "aws_availability_zones" "this" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }

  # Zones EKS refuses for a cluster's subnets (Amazon EKS user guide,
  # "View Amazon EKS networking requirements for VPC and subnets").
  exclude_zone_ids = ["use1-az3", "usw1-az2", "cac1-az3"]
}

# Where each instance type the run launches is offered: a zone without one
# would leave a node group or an instance unable to start.
data "aws_ec2_instance_type_offerings" "this" {
  for_each      = toset(local.instance_types)
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [each.key]
  }
}

data "aws_caller_identity" "this" {}
data "aws_partition" "this" {}

data "aws_eks_cluster_versions" "standard" {
  version_status = "STANDARD_SUPPORT"
}

locals {
  name = "natterjack-e2e-${var.run_id}"
  # The first two zones, by name, that offer every instance type the run
  # launches.
  instance_types = distinct(concat([var.amd64_instance_type], var.bench ? [var.bench_instance_type] : [var.arm64_instance_type]))
  zones = slice(sort([
    for z in data.aws_availability_zones.this.names : z
    if alltrue([for o in data.aws_ec2_instance_type_offerings.this : contains(o.locations, z)])
  ]), 0, 2)
  cidr = "10.40.0.0/16"

  # Versions are "1.N"; the newest is the largest N.
  minors             = [for v in data.aws_eks_cluster_versions.standard.cluster_versions : tonumber(split(".", v.cluster_version)[1])]
  kubernetes_version = coalesce(var.kubernetes_version, "1.${max(local.minors...)}")

  registry = "${data.aws_caller_identity.this.account_id}.dkr.ecr.${var.region}.amazonaws.com"

  ipv6 = var.ip_family == "ipv6"
  # The VPC's /56 in /64s: public subnets from 0, private from 16.
  ipv6_cidr = local.ipv6 ? aws_vpc_ipv6_cidr_block_association.this[0].ipv6_cidr_block : null
}

# --- Network -------------------------------------------------------------------

resource "aws_vpc" "this" {
  cidr_block           = local.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }

  # The association below owns the IPv6 block; the VPC reads it back, and
  # must not try to take it away.
  lifecycle {
    ignore_changes = [assign_generated_ipv6_cidr_block, ipv6_cidr_block]
  }
}

# The VPC's Amazon-provided IPv6 block, as a resource of its own: its
# creation waits until AWS reports the block associated, where the VPC's
# own attribute can read back empty right after the VPC is created.
resource "aws_vpc_ipv6_cidr_block_association" "this" {
  count = local.ipv6 ? 1 : 0

  vpc_id                           = aws_vpc.this.id
  assign_generated_ipv6_cidr_block = true
}

# Native IPv6 from the private subnets; nothing gets in through it.
resource "aws_egress_only_internet_gateway" "this" {
  count = local.ipv6 ? 1 : 0

  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_subnet" "public" {
  for_each = { for i, z in local.zones : z => i }

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = cidrsubnet(local.cidr, 8, each.value)
  # The slots' IPv6 addresses come from here.
  ipv6_cidr_block = local.ipv6 ? cidrsubnet(local.ipv6_cidr, 8, each.value) : null
  tags            = { Name = "${local.name}-public-${each.key}" }
}

resource "aws_subnet" "private" {
  for_each = { for i, z in local.zones : z => i }

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = cidrsubnet(local.cidr, 4, each.value + 1)
  # EKS IPv6 nodes need subnets that give every interface an IPv6 address;
  # DNS64 makes IPv4-only names resolve into 64:ff9b::/96.
  ipv6_cidr_block                 = local.ipv6 ? cidrsubnet(local.ipv6_cidr, 8, each.value + 16) : null
  assign_ipv6_address_on_creation = local.ipv6
  enable_dns64                    = local.ipv6
  tags                            = { Name = "${local.name}-private-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${local.name}-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

# The slots' IPv6 addresses are on the internet, as in any dual-stack public
# subnet: only their security group and the gateway keep anything out, and
# the attack steps check both.
resource "aws_route" "public_internet6" {
  count = local.ipv6 ? 1 : 0

  route_table_id              = aws_route_table.public.id
  destination_ipv6_cidr_block = "::/0"
  gateway_id                  = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# One per zone. Their default route is the module's bootstrap route to the
# zone's first slot; there is no NAT gateway.
resource "aws_route_table" "private" {
  for_each = aws_subnet.private

  vpc_id = aws_vpc.this.id
  tags   = { Name = "${local.name}-private-${each.key}" }
}

resource "aws_route_table_association" "private" {
  for_each = aws_subnet.private

  subnet_id      = each.value.id
  route_table_id = aws_route_table.private[each.key].id
}

# Native IPv6; 64:ff9b::/96 is the module's NAT64 route to the zone's first
# slot, more specific than this.
resource "aws_route" "private_internet6" {
  for_each = local.ipv6 ? aws_route_table.private : {}

  route_table_id              = each.value.id
  destination_ipv6_cidr_block = "::/0"
  egress_only_gateway_id      = aws_egress_only_internet_gateway.this[0].id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [for r in aws_route_table.private : r.id]
  tags              = { Name = "${local.name}-s3" }
}

resource "aws_security_group" "endpoints" {
  name_prefix = "${local.name}-endpoints-"
  description = "VPC interface endpoints: HTTPS from the VPC"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${local.name}-endpoints" }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  security_group_id = aws_security_group.endpoints.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = local.cidr
}

resource "aws_vpc_security_group_ingress_rule" "endpoints6" {
  count = local.ipv6 ? 1 : 0

  security_group_id = aws_security_group.endpoints.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv6         = local.ipv6_cidr
}

# What a node needs before any internet access: to join (eks, sts), pull
# images (ecr, s3), run the VPC CNI (ec2), get pod credentials (eks-auth) and
# be reached for debugging (ssm). Behind a Gateway Load Balancer the
# controller also reads the target group (elasticloadbalancing) before any
# gateway serves: through the load balancer's own route, that read would
# wait for a gateway that waits for it.
locals {
  endpoint_services = toset(concat(
    ["ec2", "ecr.api", "ecr.dkr", "sts", "eks", "eks-auth", "ssm", "ssmmessages", "ec2messages"],
    var.route_mode == "gatewayLoadBalancer" ? ["elasticloadbalancing"] : [],
  ))
}

# In the IPv6 variant an endpoint with only IPv4 addresses would have only A
# records, which DNS64 turns into 64:ff9b:: addresses that lead to the
# slots, so every endpoint that can be dual-stack is.
data "aws_vpc_endpoint_service" "interface" {
  for_each = local.ipv6 ? local.endpoint_services : toset([])

  service_name = "com.amazonaws.${var.region}.${each.key}"
  service_type = "Interface"
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.endpoint_services

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [for s in aws_subnet.private : s.id]
  security_group_ids  = [aws_security_group.endpoints.id]
  ip_address_type     = local.ipv6 && contains(try(data.aws_vpc_endpoint_service.interface[each.key].supported_ip_address_types, []), "ipv6") ? "dualstack" : null
  tags                = { Name = "${local.name}-${each.key}" }

  dynamic "dns_options" {
    for_each = local.ipv6 && contains(try(data.aws_vpc_endpoint_service.interface[each.key].supported_ip_address_types, []), "ipv6") ? [1] : []
    content {
      dns_record_ip_type = "dualstack"
    }
  }
}

# --- Cluster -------------------------------------------------------------------

data "aws_iam_policy_document" "cluster_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cluster" {
  name_prefix          = "nj-e2e-${var.run_id}-cluster-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.cluster_trust.json
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_eks_cluster" "this" {
  name     = local.name
  version  = local.kubernetes_version
  role_arn = aws_iam_role.cluster.arn

  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids              = [for s in aws_subnet.private : s.id]
    endpoint_private_access = true
    endpoint_public_access  = true
    public_access_cidrs     = var.api_allowed_cidrs
  }

  dynamic "kubernetes_network_config" {
    for_each = local.ipv6 ? [1] : []
    content {
      ip_family = "ipv6"
    }
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

data "aws_iam_policy_document" "node_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "node" {
  name_prefix          = "nj-e2e-${var.run_id}-node-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.node_trust.json
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset(["AmazonEKSWorkerNodePolicy", "AmazonEKS_CNI_Policy", "AmazonEC2ContainerRegistryReadOnly", "AmazonSSMManagedInstanceCore"])

  role       = aws_iam_role.node.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/${each.key}"
}

# The VPC CNI of an IPv6 cluster needs these instead of what
# AmazonEKS_CNI_Policy grants (the EKS user guide's IPv6 policy, verbatim).
data "aws_iam_policy_document" "cni_ipv6" {
  count = local.ipv6 ? 1 : 0

  statement {
    actions   = ["ec2:AssignIpv6Addresses", "ec2:DescribeInstances", "ec2:DescribeTags", "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstanceTypes", "ec2:DescribeSubnets"]
    resources = ["*"]
  }
  statement {
    actions   = ["ec2:CreateTags"]
    resources = ["arn:${data.aws_partition.this.partition}:ec2:*:*:network-interface/*"]
  }
}

resource "aws_iam_role_policy" "node_cni_ipv6" {
  count = local.ipv6 ? 1 : 0

  name   = "vpc-cni-ipv6"
  role   = aws_iam_role.node.id
  policy = data.aws_iam_policy_document.cni_ipv6[0].json
}

# IMDSv2 only, one hop: pods cannot borrow the node's role.
resource "aws_launch_template" "node" {
  name_prefix = "${local.name}-node-"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tag_specifications {
    resource_type = "instance"
    tags          = { Name = "${local.name}-node", "natterjack.io/e2e" = var.run_id }
  }
}

locals {
  # The suite's nodes, or the bench's: gateways and one source in the first
  # zone, labelled for hack/eks-bench.sh.
  arm64_ami     = var.node_os == "bottlerocket" ? "BOTTLEROCKET_ARM_64" : "AL2023_ARM_64_STANDARD"
  first_private = [aws_subnet.private[local.zones[0]].id]
  node_groups = var.bench ? {
    gateway = { ami_type = local.arm64_ami, instance_type = var.bench_instance_type, size = var.bench_gateways, subnets = local.first_private, labels = { "natterjack-bench/role" = "gateway" } }
    source  = { ami_type = local.arm64_ami, instance_type = var.bench_instance_type, size = 1, subnets = local.first_private, labels = { "natterjack-bench/role" = "source" } }
    } : {
    amd64 = { ami_type = var.node_os == "bottlerocket" ? "BOTTLEROCKET_x86_64" : "AL2023_x86_64_STANDARD", instance_type = var.amd64_instance_type, size = 6, subnets = [for s in aws_subnet.private : s.id], labels = {} }
    arm64 = { ami_type = local.arm64_ami, instance_type = var.arm64_instance_type, size = 2, subnets = [for s in aws_subnet.private : s.id], labels = {} }
  }
}

resource "aws_eks_node_group" "this" {
  for_each = local.node_groups

  cluster_name    = aws_eks_cluster.this.name
  node_group_name = each.key
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = each.value.subnets
  ami_type        = each.value.ami_type
  instance_types  = [each.value.instance_type]
  labels          = each.value.labels

  launch_template {
    id      = aws_launch_template.node.id
    version = aws_launch_template.node.latest_version
  }

  scaling_config {
    desired_size = each.value.size
    min_size     = each.value.size
    max_size     = each.value.size + 1
  }

  update_config {
    max_unavailable = 1
  }

  # Nodes join through the endpoints, before any slot has a gateway.
  depends_on = [
    aws_iam_role_policy_attachment.node,
    aws_iam_role_policy.node_cni_ipv6,
    aws_vpc_endpoint.interface,
    aws_vpc_endpoint.s3,
    aws_route_table_association.private,
  ]
}

resource "aws_eks_addon" "this" {
  for_each = toset(["vpc-cni", "kube-proxy", "coredns", "eks-pod-identity-agent"])

  cluster_name                = aws_eks_cluster.this.name
  addon_name                  = each.key
  resolve_conflicts_on_create = "OVERWRITE"
  resolve_conflicts_on_update = "OVERWRITE"

  # CoreDNS needs nodes to schedule on; the rest are DaemonSets.
  depends_on = [aws_eks_node_group.this]
}

# --- Natterjack ----------------------------------------------------------------

module "natterjack" {
  source = "../../deploy/terraform/aws"

  cluster_name = aws_eks_cluster.this.name
  slot_subnets = { for z, s in aws_subnet.public : z => s.id }
  # hack/eks-e2e.sh runs Direct mode; hack/eks-gwlb.sh the load balancer.
  route_mode                = var.route_mode
  bootstrap_route_table_ids = { for z, r in aws_route_table.private : z => r.id }
  # The IPv6 variant routes 64:ff9b::/96 to the same slot as 0.0.0.0/0.
  nat64_route_table_ids   = local.ipv6 ? { for z, r in aws_route_table.private : z => r.id } : {}
  node_security_group_ids = [aws_eks_cluster.this.vpc_config[0].cluster_security_group_id]
  permissions_boundary    = var.permissions_boundary
  # hack/eks-statesync.sh: egress addresses, the controller's moves and
  # associations, and the sync port between the nodes.
  state_sync = var.state_sync
}

resource "aws_ecr_repository" "this" {
  for_each = toset(["natterjack-controller", "natterjack-agent", "natterjack", "charts/natterjack", "netshoot"])

  name                 = "${local.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true
}

# --- Internet side -------------------------------------------------------------

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_iam_role" "instance" {
  name_prefix          = "nj-e2e-${var.run_id}-host-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.node_trust.json
}

resource "aws_iam_role_policy_attachment" "instance" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${data.aws_partition.this.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name_prefix = "nj-e2e-${var.run_id}-"
  role        = aws_iam_role.instance.name
}

# "outside" lives in its own VPC, as any server on the internet would.
resource "aws_vpc" "outside" {
  cidr_block = "10.50.0.0/24"
  tags       = { Name = "${local.name}-outside" }

  # As for aws_vpc.this: its association owns the IPv6 block.
  lifecycle {
    ignore_changes = [assign_generated_ipv6_cidr_block, ipv6_cidr_block]
  }
}

# In the IPv6 variant it can probe the slots' IPv6 addresses; it still
# serves over IPv4 only, an IPv4-only destination.
resource "aws_vpc_ipv6_cidr_block_association" "outside" {
  count = local.ipv6 ? 1 : 0

  vpc_id                           = aws_vpc.outside.id
  assign_generated_ipv6_cidr_block = true
}

resource "aws_internet_gateway" "outside" {
  vpc_id = aws_vpc.outside.id
  tags   = { Name = "${local.name}-outside" }
}

resource "aws_subnet" "outside" {
  vpc_id            = aws_vpc.outside.id
  availability_zone = local.zones[0]
  cidr_block        = aws_vpc.outside.cidr_block
  ipv6_cidr_block   = local.ipv6 ? cidrsubnet(aws_vpc_ipv6_cidr_block_association.outside[0].ipv6_cidr_block, 8, 0) : null
  tags              = { Name = "${local.name}-outside" }
}

resource "aws_route_table" "outside" {
  vpc_id = aws_vpc.outside.id
  tags   = { Name = "${local.name}-outside" }
}

resource "aws_route" "outside_internet" {
  route_table_id         = aws_route_table.outside.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.outside.id
}

resource "aws_route" "outside_internet6" {
  count = local.ipv6 ? 1 : 0

  route_table_id              = aws_route_table.outside.id
  destination_ipv6_cidr_block = "::/0"
  gateway_id                  = aws_internet_gateway.outside.id
}

resource "aws_route_table_association" "outside" {
  subnet_id      = aws_subnet.outside.id
  route_table_id = aws_route_table.outside.id
}

resource "aws_security_group" "outside" {
  name_prefix = "${local.name}-outside-"
  description = "HTTP and iperf3 from the slot public IPs only"
  vpc_id      = aws_vpc.outside.id
  tags        = { Name = "${local.name}-outside" }
}

resource "aws_vpc_security_group_ingress_rule" "outside" {
  # Keyed by slot: the addresses are unknown until the EIPs exist. 7000 is
  # the stream server hack/eks-statesync.sh holds connections open to.
  for_each = { for p in setproduct(keys(module.natterjack.slots), [["tcp", 80], ["tcp", 5201], ["udp", 5201], ["tcp", 7000], ["udp", 7000]]) : "${p[0]}/${p[1][0]}/${p[1][1]}" => p }

  security_group_id = aws_security_group.outside.id
  cidr_ipv4         = "${module.natterjack.slots[each.value[0]].public_ip}/32"
  ip_protocol       = each.value[1][0]
  from_port         = each.value[1][1]
  # The bench's receivers serve iperf3 on 5201 to 5232.
  to_port = var.bench && each.value[1][1] == 5201 ? 5232 : each.value[1][1]
}

resource "aws_vpc_security_group_egress_rule" "outside" {
  security_group_id = aws_security_group.outside.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "outside6" {
  count = local.ipv6 ? 1 : 0

  security_group_id = aws_security_group.outside.id
  cidr_ipv6         = "::/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "outside" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.amd64_instance_type
  subnet_id                   = aws_subnet.outside.id
  vpc_security_group_ids      = [aws_security_group.outside.id]
  associate_public_ip_address = true
  ipv6_address_count          = local.ipv6 ? 1 : null
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  user_data_replace_on_change = true
  user_data                   = file("${path.module}/outside.sh")

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-outside" }

  depends_on = [aws_route.outside_internet, aws_route.outside_internet6]

  # "Latest AL2023" moves when AWS publishes a new image, and a later apply
  # in the same run (the suite re-applies to recreate a deleted slot, and to
  # rebuild the slots for state sync) would replace the instance under the
  # suite. On release run 49616584297 new images landed at 19:05, 19:12 and
  # 19:34 UTC, mid-run, and the outside server was replaced. A run keeps the
  # image it started with.
  lifecycle {
    ignore_changes = [ami]
  }
}

# --- Flow logs -----------------------------------------------------------------

# VPC flow logs on every slot and on outside, a record a minute per flow and
# interface, so a request lost during a drain shows whether its packet left
# the slot's interface and reached outside's: they are recorded at the
# interface, past anything the instance can see. The suite reads them back
# for a failed drain (hack/eks-e2e.sh).
resource "aws_cloudwatch_log_group" "flows" {
  name              = "/natterjack-e2e/${var.run_id}/${var.ip_family}-${var.node_os}/flows"
  retention_in_days = 1
}

data "aws_iam_policy_document" "flow_logs_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name_prefix          = "nj-e2e-${var.run_id}-flows-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.flow_logs_trust.json
}

data "aws_iam_policy_document" "flow_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${aws_cloudwatch_log_group.flows.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow_logs" {
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs.json
}

locals {
  # Interface, direction, the packet's own addresses, ports, protocol,
  # packets, the OR of the TCP flags seen, the record's window, verdict.
  flow_log_format = "$${interface-id} $${flow-direction} $${pkt-srcaddr} $${srcport} $${pkt-dstaddr} $${dstport} $${protocol} $${packets} $${tcp-flags} $${start} $${end} $${action} $${log-status}"
  flow_log_enis = merge(
    { for k, s in module.natterjack.slots : "slot ${k}" => s.network_interface_id },
    { outside = aws_instance.outside.primary_network_interface_id },
  )
}

resource "aws_flow_log" "this" {
  for_each = local.flow_log_enis

  eni_id                   = each.value
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flows.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 60
  log_format               = local.flow_log_format

  depends_on = [aws_iam_role_policy.flow_logs]
}

# The bench's receivers: iperf3 servers outside the VPC, reached from the
# slots' Elastic IPs only, like "outside".
data "aws_ssm_parameter" "al2023_arm64" {
  count = var.bench ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_instance" "receiver" {
  count = var.bench ? var.bench_receivers : 0

  ami                         = data.aws_ssm_parameter.al2023_arm64[0].value
  instance_type               = var.bench_instance_type
  subnet_id                   = aws_subnet.outside.id
  vpc_security_group_ids      = [aws_security_group.outside.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  user_data_replace_on_change = true
  user_data                   = file("${path.module}/receiver.sh")

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-receiver-${count.index}" }

  depends_on = [aws_route.outside_internet]

  # "Latest AL2023" moves when AWS publishes a new image, and a later apply
  # in the same run (the suite re-applies to recreate a deleted slot, and to
  # rebuild the slots for state sync) would replace the instance under the
  # suite. On release run 49616584297 new images landed at 19:05, 19:12 and
  # 19:34 UTC, mid-run, and the outside server was replaced. A run keeps the
  # image it started with.
  lifecycle {
    ignore_changes = [ami]
  }
}

# A name with only an A record, for "outside": the IPv6 variant's pods reach
# it by the address DNS64 synthesizes for it. Private to the cluster's VPC,
# so the suite depends on no public DNS name of its own.
resource "aws_route53_zone" "e2e" {
  count = local.ipv6 ? 1 : 0

  name          = "${var.run_id}.natterjack-e2e.internal"
  force_destroy = true

  vpc {
    vpc_id = aws_vpc.this.id
  }
}

resource "aws_route53_record" "outside" {
  count = local.ipv6 ? 1 : 0

  zone_id = aws_route53_zone.e2e[0].zone_id
  name    = "outside.${aws_route53_zone.e2e[0].name}"
  type    = "A"
  ttl     = 60
  records = [aws_instance.outside.public_ip]
}

# "attacker" sits in a slot subnet with source/destination check off, so it
# can send packets with any source address.
resource "aws_security_group" "attacker" {
  name_prefix = "${local.name}-attacker-"
  description = "No inbound; anything outbound"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${local.name}-attacker" }
}

resource "aws_vpc_security_group_egress_rule" "attacker" {
  security_group_id = aws_security_group.attacker.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "attacker6" {
  count = local.ipv6 ? 1 : 0

  security_group_id = aws_security_group.attacker.id
  cidr_ipv6         = "::/0"
  ip_protocol       = "-1"
}

# The IPv6 variant checks that a gateway never translates NAT64 flows to
# private IPv4 addresses, with the attacker as the private address listening
# for them: it must admit what a translated flow from a slot would be.
resource "aws_vpc_security_group_ingress_rule" "attacker_from_vpc" {
  count = local.ipv6 ? 1 : 0

  security_group_id = aws_security_group.attacker.id
  cidr_ipv4         = local.cidr
  ip_protocol       = "-1"
}

# The control for the IPv6 scans of the slots: outside must be able to ping
# the attacker, next to the slots in the same subnet.
resource "aws_vpc_security_group_ingress_rule" "attacker_ping6" {
  count = local.ipv6 ? 1 : 0

  security_group_id = aws_security_group.attacker.id
  cidr_ipv6         = "::/0"
  ip_protocol       = "icmpv6"
  from_port         = -1
  to_port           = -1
}

resource "aws_instance" "attacker" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.amd64_instance_type
  subnet_id                   = aws_subnet.public[local.zones[0]].id
  vpc_security_group_ids      = [aws_security_group.attacker.id]
  associate_public_ip_address = true
  ipv6_address_count          = local.ipv6 ? 1 : null
  source_dest_check           = false
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  user_data_replace_on_change = true
  user_data                   = file("${path.module}/attacker.sh")

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-attacker" }

  depends_on = [aws_route.public_internet, aws_route.public_internet6]

  # "Latest AL2023" moves when AWS publishes a new image, and a later apply
  # in the same run (the suite re-applies to recreate a deleted slot, and to
  # rebuild the slots for state sync) would replace the instance under the
  # suite. On release run 49616584297 new images landed at 19:05, 19:12 and
  # 19:34 UTC, mid-run, and the outside server was replaced. A run keeps the
  # image it started with.
  lifecycle {
    ignore_changes = [ami]
  }
}
