# A throwaway stack that measures how an AWS Gateway Load Balancer (GWLB)
# behaves in front of NAT gateways, before Natterjack builds on it. See
# docs/design/2026-12-12-failover-gwlb-design.md, section 6.
#
# One zone. A client in a private subnet whose default route points at a GWLB
# endpoint; the GWLB spreads flows over gateways "a" and "b", which run AWS's
# gwlbtun and translate the source to their own public address (AWS's
# "two-arm" NAT). Gateway "c" is the warm standby. "outside", in its own VPC,
# echoes UDP and serves HTTP and iperf3. Gateways can call the few AWS APIs a
# failover needs, so each test's action and its effect are timed on clocks
# kept by the same Amazon Time Sync service.

data "aws_availability_zones" "this" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_caller_identity" "this" {}
data "aws_partition" "this" {}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

locals {
  name      = "nj-gwlb-${var.run_id}"
  zone      = sort(data.aws_availability_zones.this.names)[0]
  cidr      = "10.50.0.0/16"
  edge      = "10.50.0.0/24"
  lb        = "10.50.1.0/24"
  endpoint  = "10.50.2.0/24"
  client    = "10.50.3.0/24"
  partition = data.aws_partition.this.partition

  # Gateways' fixed primary addresses, and the floating target address that
  # moves between them.
  gateways = { a = "10.50.0.11", b = "10.50.0.12", c = "10.50.0.13" }
  floating = "10.50.0.101"
}

# --- Network -------------------------------------------------------------------

resource "aws_vpc" "this" {
  cidr_block           = local.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_subnet" "this" {
  for_each = { edge = local.edge, lb = local.lb, endpoint = local.endpoint, client = local.client }

  vpc_id            = aws_vpc.this.id
  availability_zone = local.zone
  cidr_block        = each.value
  tags              = { Name = "${local.name}-${each.key}" }
}

# The gateways' subnet leaves through the internet gateway.
resource "aws_route_table" "edge" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${local.name}-edge" }
}

resource "aws_route" "edge_internet" {
  route_table_id         = aws_route_table.edge.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "edge" {
  subnet_id      = aws_subnet.this["edge"].id
  route_table_id = aws_route_table.edge.id
}

# The load balancer's and the endpoint's subnets need only the local route.
resource "aws_route_table" "local" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${local.name}-local" }
}

resource "aws_route_table_association" "local" {
  for_each = toset(["lb", "endpoint"])

  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = aws_route_table.local.id
}

# The client's default route is the one a failover test repoints: at the
# GWLB endpoint here, at a gateway's interface in the direct-mode test.
resource "aws_route_table" "client" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${local.name}-client" }
}

resource "aws_route" "client_default" {
  route_table_id         = aws_route_table.client.id
  destination_cidr_block = "0.0.0.0/0"
  vpc_endpoint_id        = aws_vpc_endpoint.gwlb.id

  # measure.sh repoints it during the direct-mode test and puts it back.
  lifecycle {
    ignore_changes = [vpc_endpoint_id, network_interface_id]
  }
}

resource "aws_route_table_association" "client" {
  subnet_id      = aws_subnet.this["client"].id
  route_table_id = aws_route_table.client.id
}

# The client reaches Systems Manager and its package repositories without the
# gateways, so a test that breaks them can still be driven and read.
resource "aws_security_group" "endpoints" {
  name_prefix = "${local.name}-endpoints-"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  security_group_id = aws_security_group.endpoints.id
  cidr_ipv4         = local.cidr
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_endpoint" "interface" {
  for_each = toset(["ssm", "ssmmessages", "ec2messages"])

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.this["client"].id]
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.client.id]
}

# --- Gateway Load Balancer -----------------------------------------------------

resource "aws_lb" "this" {
  name               = local.name
  load_balancer_type = "gateway"
  subnets            = [aws_subnet.this["lb"].id]
}

# Targets are registered by measure.sh, since tests move them. The health
# check is the fastest AWS allows: every 5 s, unhealthy after 2 failures.
resource "aws_lb_target_group" "this" {
  name                 = local.name
  port                 = 6081
  protocol             = "GENEVE"
  target_type          = "ip"
  vpc_id               = aws_vpc.this.id
  deregistration_delay = 0

  health_check {
    protocol            = "HTTP"
    port                = "80"
    path                = "/"
    interval            = 5
    timeout             = 2
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }

  # measure.sh switches between no_rebalance and rebalance per test.
  lifecycle {
    ignore_changes = [target_failover, deregistration_delay]
  }
}

resource "aws_lb_listener" "this" {
  load_balancer_arn = aws_lb.this.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }
}

resource "aws_vpc_endpoint_service" "this" {
  acceptance_required        = false
  gateway_load_balancer_arns = [aws_lb.this.arn]
}

resource "aws_vpc_endpoint_service_allowed_principal" "this" {
  vpc_endpoint_service_id = aws_vpc_endpoint_service.this.id
  principal_arn           = "arn:${local.partition}:iam::${data.aws_caller_identity.this.account_id}:root"
}

resource "aws_vpc_endpoint" "gwlb" {
  vpc_id            = aws_vpc.this.id
  service_name      = aws_vpc_endpoint_service.this.service_name
  vpc_endpoint_type = "GatewayLoadBalancer"
  subnet_ids        = [aws_subnet.this["endpoint"].id]

  depends_on = [aws_vpc_endpoint_service_allowed_principal.this]
}

# --- Identity ------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "host" {
  name_prefix          = "${local.name}-host-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "host" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "host" {
  name_prefix = "${local.name}-host-"
  role        = aws_iam_role.host.name
}

# Gateways time a failover from the inside, so they may make its API calls:
# on this stack's own target group, interfaces, address and route table only.
resource "aws_iam_role" "gateway" {
  name_prefix          = "${local.name}-gw-"
  permissions_boundary = var.permissions_boundary
  assume_role_policy   = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "gateway" {
  role       = aws_iam_role.gateway.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "gateway" {
  statement {
    sid = "Targets"
    actions = [
      "elasticloadbalancing:RegisterTargets",
      "elasticloadbalancing:DeregisterTargets",
      "elasticloadbalancing:ModifyTargetGroupAttributes",
    ]
    resources = [aws_lb_target_group.this.arn]
  }

  statement {
    sid = "Moves"
    actions = [
      "ec2:AssignPrivateIpAddresses",
      "ec2:UnassignPrivateIpAddresses",
      "ec2:AssociateAddress",
      "ec2:DisassociateAddress",
      "ec2:ReplaceRoute",
    ]
    resources = [
      "arn:${local.partition}:ec2:${var.region}:${data.aws_caller_identity.this.account_id}:network-interface/*",
      "arn:${local.partition}:ec2:${var.region}:${data.aws_caller_identity.this.account_id}:elastic-ip/*",
      "arn:${local.partition}:ec2:${var.region}:${data.aws_caller_identity.this.account_id}:route-table/*",
    ]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/natterjack.io/gwlb-proto"
      values   = [var.run_id]
    }
  }

  statement {
    sid = "Read"
    actions = [
      "elasticloadbalancing:DescribeTargetHealth",
      "elasticloadbalancing:DescribeTargetGroupAttributes",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeAddresses",
      "ec2:DescribeRouteTables",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "gateway" {
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway.json
}

resource "aws_iam_instance_profile" "gateway" {
  name_prefix = "${local.name}-gw-"
  role        = aws_iam_role.gateway.name
}

# --- Gateways ------------------------------------------------------------------

resource "aws_security_group" "gateway" {
  name_prefix = "${local.name}-gw-"
  vpc_id      = aws_vpc.this.id
}

# GENEVE and the health check, from the load balancer's subnet only.
resource "aws_vpc_security_group_ingress_rule" "gateway_geneve" {
  security_group_id = aws_security_group.gateway.id
  cidr_ipv4         = local.lb
  ip_protocol       = "udp"
  from_port         = 6081
  to_port           = 6081
}

resource "aws_vpc_security_group_ingress_rule" "gateway_health" {
  security_group_id = aws_security_group.gateway.id
  cidr_ipv4         = local.lb
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

# The client's packets, when the direct-mode test routes them to a gateway.
resource "aws_vpc_security_group_ingress_rule" "gateway_client" {
  security_group_id = aws_security_group.gateway.id
  cidr_ipv4         = local.client
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "gateway" {
  security_group_id = aws_security_group.gateway.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# Each gateway's interface is its own resource, so it carries the stack's tag
# (the gateways' API permissions are scoped by it) and has source/destination
# checking off, as any NAT instance must.
resource "aws_network_interface" "gateway" {
  for_each = local.gateways

  subnet_id         = aws_subnet.this["edge"].id
  private_ips       = [each.value]
  security_groups   = [aws_security_group.gateway.id]
  source_dest_check = false
  tags              = { Name = "${local.name}-${each.key}" }

  # measure.sh moves the floating address between them.
  lifecycle {
    ignore_changes = [private_ips, private_ip_list, private_ips_count, private_ip_list_enabled]
  }
}

resource "aws_eip" "gateway" {
  for_each = local.gateways

  domain                    = "vpc"
  network_interface         = aws_network_interface.gateway[each.key].id
  associate_with_private_ip = each.value
  tags                      = { Name = "${local.name}-${each.key}" }

  depends_on = [aws_internet_gateway.this]
}

# The floating public address. measure.sh associates it with the floating
# private address on whichever gateway holds it.
resource "aws_eip" "floating" {
  domain = "vpc"
  tags   = { Name = "${local.name}-floating" }
}

resource "aws_instance" "gateway" {
  for_each = local.gateways

  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  iam_instance_profile        = aws_iam_instance_profile.gateway.name
  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/gateway.sh", {
    commit = var.gwlbtun_commit
    edge   = local.edge
  })

  primary_network_interface {
    network_interface_id = aws_network_interface.gateway[each.key].id
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-${each.key}" }

  depends_on = [aws_eip.gateway, aws_route.edge_internet]
}

# --- Client --------------------------------------------------------------------

resource "aws_security_group" "client" {
  name_prefix = "${local.name}-client-"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "client" {
  security_group_id = aws_security_group.client.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "client" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.this["client"].id
  private_ip                  = "10.50.3.10"
  vpc_security_group_ids      = [aws_security_group.client.id]
  iam_instance_profile        = aws_iam_instance_profile.host.name
  user_data_replace_on_change = true
  user_data                   = templatefile("${path.module}/client.sh", { probe = file("${path.module}/probe.py") })

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-client" }

  depends_on = [aws_vpc_endpoint.interface, aws_vpc_endpoint.s3]
}

# --- Internet side -------------------------------------------------------------

resource "aws_vpc" "outside" {
  cidr_block = "10.60.0.0/24"
  tags       = { Name = "${local.name}-outside" }
}

resource "aws_internet_gateway" "outside" {
  vpc_id = aws_vpc.outside.id
  tags   = { Name = "${local.name}-outside" }
}

resource "aws_subnet" "outside" {
  vpc_id            = aws_vpc.outside.id
  availability_zone = local.zone
  cidr_block        = aws_vpc.outside.cidr_block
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

resource "aws_route_table_association" "outside" {
  subnet_id      = aws_subnet.outside.id
  route_table_id = aws_route_table.outside.id
}

# Only the gateways' public addresses may reach it: it is no open reflector.
resource "aws_security_group" "outside" {
  name_prefix = "${local.name}-outside-"
  vpc_id      = aws_vpc.outside.id
}

resource "aws_vpc_security_group_ingress_rule" "outside" {
  for_each = merge(
    { for k, e in aws_eip.gateway : k => e.public_ip },
    { floating = aws_eip.floating.public_ip },
  )

  security_group_id = aws_security_group.outside.id
  cidr_ipv4         = "${each.value}/32"
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "outside" {
  security_group_id = aws_security_group.outside.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "outside" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.outside.id
  vpc_security_group_ids      = [aws_security_group.outside.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.host.name
  user_data_replace_on_change = true
  user_data                   = file("${path.module}/outside.sh")

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${local.name}-outside" }

  depends_on = [aws_route.outside_internet]
}
