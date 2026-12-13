# Natterjack on AWS

Creates everything Natterjack needs in an AWS account for one cluster:

- **Slots.** In each public subnet you give, `slots_per_subnet` ENIs, each
  with its own Elastic IP, source/destination check off, the
  `natterjack.io/egress`, `natterjack.io/cluster` and
  `node.k8s.amazonaws.com/no_manage` tags, and a security group that admits
  nothing from the internet. The controller attaches them to nodes; the
  module never does.
- **The controller's IAM role**, allowed to read EC2 networking and to attach
  or detach only this cluster's slots, and only on this cluster's instances.
  It is trusted by EKS Pod Identity (default) or, with `identity = "irsa"`,
  by the controller's ServiceAccount through the cluster's OIDC provider.
- **Optionally**, the agent tunnel rule between nodes
  (`node_security_group_ids`) and each zone's bootstrap route
  (`bootstrap_route_table_ids`), which sends a private subnet's default route
  to the zone's first slot so nodes reach the internet before their agent
  runs; and each zone's NAT64 route (`nat64_route_table_ids`), the same for
  IPv6 pods and nodes reaching IPv4-only destinations.

## Usage

```hcl
provider "aws" {
  # Required when Terraform also manages the route tables passed below, as
  # module.vpc does: see "Route tables Terraform already manages".
  ignore_tags {
    keys = ["natterjack.io/routes", "natterjack.io/routes-nat64"]
  }
}

module "natterjack" {
  source = "github.com/Tessarac-LLC/natterjack//deploy/terraform/aws?ref=v1.0.0"

  cluster_name            = "prod-east"
  slot_subnets            = zipmap(module.vpc.azs, module.vpc.public_subnets)
  node_security_group_ids = [module.eks.node_security_group_id]

  # Optional: replace the NAT gateway's default route in each zone.
  bootstrap_route_table_ids = zipmap(module.vpc.azs, module.vpc.private_route_table_ids)
}
```

Both maps are keyed by zone name. Terraform needs the keys when it plans, and
subnets created in the same apply have no ID until then.

Then install the chart with the same cluster name:

```sh
helm install natterjack oci://ghcr.io/tessarac-llc/charts/natterjack \
  --namespace natterjack --create-namespace \
  --set clusterName=prod-east --set controller.aws.region=us-east-1
```

With EKS Pod Identity, install the `eks-pod-identity-agent` add-on first. With
IRSA, also set
`controller.serviceAccount.annotations."eks\.amazonaws\.com/role-arn"` to the
`controller_role_arn` output.

`public_ips` lists the addresses selected traffic leaves from. To keep
addresses that destinations already allow-list, such as a NAT gateway's, pass
their allocation IDs in `slot_eip_allocation_ids`, keyed by slot as
`"us-east-1a/0"`; see [Moving off a NAT gateway](https://natterjack.io/docs/migrate/).

## Keeping Terraform and the controller apart

The controller moves slot ENIs between nodes. The module declares no
`attachment` and ignores the attribute, so `terraform plan` stays empty while
the controller works. Do not add an attachment for a slot ENI elsewhere.

The slot security group has no inbound rules unless
`bootstrap_route_table_ids` is set. A route that sends private subnets'
traffic through an ENI is filtered by that ENI's security groups, so the
module then admits the VPC's primary CIDR, or `bootstrap_source_cidrs`.
Adding an inbound rule from anywhere outside the VPC's own IPv4 and IPv6
blocks, turning the source/destination check back on, or removing a tag makes
the controller quarantine the slot and report why.

## Route tables Terraform already manages

**If an `aws_route_table` (yours, or one inside a module such as
`terraform-aws-modules/vpc`) manages the tables you pass in
`bootstrap_route_table_ids` or `nat64_route_table_ids`, add `ignore_tags`
for the two routes keys to the provider that manages those tables, as in the
usage example above.** Without it, route failover stops silently at your next
apply.

With `repoint_routes` (the default) the module tags each of those tables
`natterjack.io/routes=<cluster_name>` and, for NAT64,
`natterjack.io/routes-nat64=<cluster_name>`, with `aws_ec2_tag`. The
controller repoints only routes in tables carrying one of them, and its IAM
policy allows `ec2:ReplaceRoute` on no other table. The AWS provider manages
all of a resource's tags through its `tags` argument and its documentation
says `aws_ec2_tag` "should not be combined with the Terraform resource for
managing the parent resource": the route table's next apply removes the tag
`aws_ec2_tag` added, and the apply after that adds it back, for ever. Between
the two, a gateway that stops leaves its zone's private subnets without a way
out until its slot moves to another node, tens of seconds instead of about a
second.

The provider's `ignore_tags` hides the listed keys from every resource's tags
under that provider, so the route table no longer sees the module's tags to
remove them; `aws_ec2_tag` does not use `ignore_tags` and keeps managing
them. Then `terraform plan` stays empty. Add the block to every provider
configuration (aliases included) that manages those route tables, and do not
also list either key in a resource's `tags`: the provider then reports a
difference on every plan. This module sets neither key through a `tags`
argument.

The alternatives:

- Put both tags in your route table's own `tags`, with your cluster's name,
  and set `repoint_routes = false` so the module does not also manage them.
  The controller's policy allows repointing tagged tables whatever
  `repoint_routes` says; you then own the tags.
- `lifecycle { ignore_changes = [tags] }` on your `aws_route_table` also keeps
  the tags, but Terraform then ignores every later tag change on that table,
  and a module's route tables cannot be given one.

The controller reports the mistake if it happens: a pool's
`RouteTablesUntagged` condition turns true, with a Warning event of the same
reason, naming each route table that sends traffic to one of its slots
without either tag.

## NAT64 on IPv6 clusters

On an EKS cluster with `ip_family = "ipv6"` and DNS64 on its subnets, names
with only an IPv4 address resolve to addresses in `64:ff9b::/96`, and a route
for that prefix decides where IPv6 pods and nodes reach IPv4-only
destinations. `nat64_route_table_ids` points that route at the zone's first
slot instead of a NAT gateway:

```hcl
  nat64_route_table_ids = zipmap(module.vpc.azs, module.vpc.private_route_table_ids)
```

and every pool enables NAT64 with the same prefix (the `nat64_prefix`
output):

```yaml
spec:
  nat64: {enabled: true, prefix: "64:ff9b::/96"}
```

With it, the module also:

- admits the VPC's IPv6 block to the slots, inbound and back out
  (`nat64_source_cidrs` replaces it; list every block if the VPC has more than
  one), because AWS filters traffic routed through an ENI by its security
  groups;
- gives each slot an IPv6 address from its subnet (`slot_ipv6`), so the slot
  subnets need an IPv6 block. AWS asks that an appliance receiving routed
  IPv6 traffic support IPv6; the gateway does not use the address itself,
  and the slot's security group keeps the internet from reaching it.

A route table holds one route for a prefix: remove the NAT gateway's
`64:ff9b::/96` route first, as for `0.0.0.0/0`.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.10 |
| aws | >= 6.0 |

## Providers

| Name | Version |
| ---- | ------- |
| aws | >= 6.0 |
| terraform | n/a |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [aws_ec2_tag.routes](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.routes_nat64](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_eip.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eip) | resource |
| [aws_eip_association.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eip_association) | resource |
| [aws_eks_pod_identity_association.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eks_pod_identity_association) | resource |
| [aws_iam_role.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_network_interface.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_interface) | resource |
| [aws_route.bootstrap](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route) | resource |
| [aws_route.nat64](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route) | resource |
| [aws_security_group.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group) | resource |
| [aws_vpc_security_group_egress_rule.slot_ipv4](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_egress_rule.slot_routed6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.next_tunnel](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.next_wireguard](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_routed](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_routed6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.tunnel](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.wireguard](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [terraform_data.first_slot](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [aws_ec2_public_ipv4_pool.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/ec2_public_ipv4_pool) | data source |
| [aws_eip.adopted](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/eip) | data source |
| [aws_subnet.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/subnet) | data source |
| [aws_vpc.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/vpc) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| cluster\_name | Kubernetes cluster name. The same value as the chart's clusterName; slots are tagged with it and IAM is scoped to it. | `string` | n/a | yes |
| slot\_subnets | Public subnets to create slots in, keyed by zone name, at most one per zone. Each must route 0.0.0.0/0 to an internet gateway. Slot ENIs can only attach to nodes in the same zone. The keys must be known when Terraform plans, so use zone names rather than subnet IDs: subnets created in the same apply have no ID yet. | `map(string)` | n/a | yes |
| bootstrap\_route\_table\_ids | Private route tables, keyed by zone name as in slot\_subnets, whose 0.0.0.0/0 route should point at that zone's first slot. Nodes then reach the internet before their agent runs. Leave empty if the cluster keeps another default route. | `map(string)` | `{}` | no |
| bootstrap\_source\_cidrs | Sources the slots admit when bootstrap\_route\_table\_ids is set: the addresses of the nodes and pods behind those route tables. Null admits the VPC's primary CIDR; list a secondary CIDR here if nodes or pods use one. | `list(string)` | `null` | no |
| eip\_ipam\_pool\_id | An Amazon VPC IPAM pool with public IPv4 space (BYOIP or Amazon-provided) to allocate the slots' new Elastic IPs from, instead of eip\_public\_ipv4\_pool. Setting or changing it on an existing install replaces those Elastic IPs, as for eip\_public\_ipv4\_pool. Amazon-provided IPAM space is billed for every address from provisioning, at more than the usual public IPv4 rate; AWS's pricing page does not say how it bills a BYOIP address allocated through IPAM, so confirm with AWS. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address. | `string` | `null` | no |
| eip\_public\_ipv4\_pool | An EC2 public IPv4 pool of addresses you brought to AWS (BYOIP, ipv4pool-ec2-...) to allocate the slots' new Elastic IPs from. AWS does not charge its hourly public IPv4 fee for BYOIP addresses. Setting or changing it on an existing install replaces those Elastic IPs, so the slots' public addresses change: use slot\_eip\_allocation\_ids to keep addresses others allow-list. Terraform releases each current address before allocating its replacement, so first confirm the pool has a free address for every slot: if it runs out, slots are left with no address. A pool ID naming no pool in the region fails the plan. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address. | `string` | `null` | no |
| identity | How the controller gets AWS credentials: "pod-identity" (EKS Pod Identity; the eks-pod-identity-agent add-on must be installed) or "irsa" (IAM roles for service accounts). | `string` | `"pod-identity"` | no |
| namespace | Namespace the chart is installed in. | `string` | `"natterjack"` | no |
| nat64\_prefix | The NAT64 prefix nat64\_route\_table\_ids route to the slots: the /96 DNS64 synthesizes addresses in. The Route 53 Resolver uses the well-known prefix. | `string` | `"64:ff9b::/96"` | no |
| nat64\_route\_table\_ids | Route tables, keyed by zone name as in slot\_subnets, whose nat64\_prefix route should point at that zone's first slot, for IPv6 pods and nodes (an EKS cluster with ip\_family ipv6, DNS64 on its subnets) reaching IPv4-only destinations through Natterjack instead of a NAT gateway. Pools must enable NAT64 with the same prefix. Leave empty to keep another NAT64 route. | `map(string)` | `{}` | no |
| nat64\_source\_cidrs | IPv6 sources the slots admit when nat64\_route\_table\_ids is set: the addresses of the pods and nodes behind those route tables. Null admits the VPC's primary IPv6 CIDR; list the blocks yourself if the VPC has more than one. | `list(string)` | `null` | no |
| next\_tunnel\_port | Second UDP port of the agent tunnel, which every node also receives on during the staged move off 6081 (which the AWS Gateway Load Balancer and Cilium's GENEVE also use). Must match the chart's agent.nextTunnelPort; 0 opens no second port. | `number` | `6181` | no |
| next\_wireguard\_port | Second UDP port gateways of encrypted pools also take WireGuard on, during the staged move off 51871 (which Cilium's WireGuard also uses). Must match the chart's agent.nextWireguardPort; 0 opens no second port. | `number` | `51881` | no |
| node\_security\_group\_ids | Security groups of the cluster's nodes. The module allows the agent tunnels (UDP) from each of these groups to each. Empty to manage the rules yourself. | `list(string)` | `[]` | no |
| oidc\_provider\_arn | ARN of the cluster's IAM OIDC provider. Required when identity is "irsa". | `string` | `null` | no |
| permissions\_boundary | ARN of a permissions boundary for the controller's IAM role, for accounts that require one on every role. Null for none. | `string` | `null` | no |
| repoint\_routes | Let the controller repoint the bootstrap and NAT64 routes at another of the pool's slots, in about a second, when the gateway they target stops serving: the module tags those route tables natterjack.io/routes=<cluster\_name>, the only tables the controller's policy may change. False leaves each route on its slot, which then recovers only when the slot moves to another node (tens of seconds). If Terraform also manages those route tables, give their provider ignore\_tags for natterjack.io/routes and natterjack.io/routes-nat64, or its next apply removes the tags; see the README. | `bool` | `true` | no |
| service\_account | The controller's ServiceAccount name. The chart default is `<release>-controller`, so `natterjack-controller` for a release named natterjack. | `string` | `"natterjack-controller"` | no |
| slot\_eip\_allocation\_ids | Existing Elastic IP allocations to give slots instead of new ones, keyed by slot as zone/index ("us-east-1a/0" is the zone's first slot). Use it to keep addresses others allow-list, such as a NAT gateway's after deleting the gateway. Terraform never releases an adopted address. | `map(string)` | `{}` | no |
| slot\_ipv6 | Give every slot ENI an IPv6 address from its subnet, which must then have an IPv6 CIDR block. Null gives them one exactly when nat64\_route\_table\_ids is set: AWS asks that an appliance receiving routed IPv6 traffic support IPv6. | `bool` | `null` | no |
| slots\_per\_subnet | Slots (ENI with an Elastic IP) per subnet. Two give a zone a warm replacement: the controller fails over by moving an attached slot or using a spare. | `number` | `2` | no |
| tags | Tags added to every resource the module creates. Cannot override the natterjack.io and no\_manage tags. | `map(string)` | `{}` | no |
| tunnel\_port | UDP port of the agent tunnel. Must match the chart's agent.tunnelPort. | `number` | `6081` | no |
| wireguard\_port | UDP port of the agent WireGuard tunnel, used by pools with tunnel WireGuard. Must match the chart's agent.wireguardPort and differ from tunnel\_port. | `number` | `51871` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| controller\_role\_arn | IAM role for the controller. With identity "irsa", set it as the chart's controller.serviceAccount.annotations."eks.amazonaws.com/role-arn". |
| nat64\_prefix | The NAT64 prefix routed to the slots, for the pools' spec.nat64.prefix; null without nat64\_route\_table\_ids. |
| public\_ips | The addresses the cluster's selected traffic leaves from. Give these to anyone who allow-lists your egress. |
| slot\_security\_group\_id | Security group on every slot. It admits only the bootstrap and NAT64 sources, if any; a rule from outside the VPC makes the controller quarantine the slots. |
| slots | Every slot: ENI ID, zone, public IP, and IPv6 address (null unless slot\_ipv6). |
<!-- END_TF_DOCS -->
