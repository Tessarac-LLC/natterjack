terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  # The module tags the private route tables with aws_ec2_tag so the
  # controller may repoint their routes, while aws_route_table.private owns
  # their other tags: without this, every apply after the first strips the
  # module's tags and route failover stops. Real users manage their route
  # tables the same way; this is what the module's README tells them to do.
  ignore_tags {
    keys = ["natterjack.io/routes", "natterjack.io/routes-nat64"]
  }

  default_tags {
    tags = {
      "natterjack.io/e2e" = var.run_id
    }
  }
}
