# Test fixture: the module next to subnets and route tables that it is created
# with, whose IDs are unknown until apply. route_mode is passed through, so
# both modes plan against unknown subnet IDs.

variable "route_mode" {
  type    = string
  default = "direct"
}

resource "aws_vpc" "this" {
  cidr_block                       = "10.0.0.0/16"
  assign_generated_ipv6_cidr_block = true
}

resource "aws_subnet" "public" {
  for_each = { "us-east-1a" = "10.0.0.0/24", "us-east-1b" = "10.0.1.0/24" }

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = each.value
}

resource "aws_route_table" "private" {
  for_each = aws_subnet.public

  vpc_id = aws_vpc.this.id
}

resource "aws_security_group" "nodes" {
  vpc_id = aws_vpc.this.id
}

module "natterjack" {
  source = "../.."

  cluster_name              = "prod-east"
  slot_subnets              = { for z, s in aws_subnet.public : z => s.id }
  bootstrap_route_table_ids = { for z, r in aws_route_table.private : z => r.id }
  nat64_route_table_ids     = { for z, r in aws_route_table.private : z => r.id }
  node_security_group_ids   = [aws_security_group.nodes.id]
  route_mode                = var.route_mode
}
