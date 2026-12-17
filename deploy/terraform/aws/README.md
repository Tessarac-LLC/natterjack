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
- **In route mode `gatewayLoadBalancer` (opt-in)**, a Gateway Load
  Balancer in the slot subnets, its GENEVE target group and listener, an
  endpoint service, one endpoint per zone, a target address on every slot,
  the slot rules for GENEVE and the health check, and a second controller
  policy. See [Route modes](#route-modes).
- **Optionally**, the agent tunnel rule between nodes
  (`node_security_group_ids`) and each zone's bootstrap route
  (`bootstrap_route_table_ids`), which sends a private subnet's default route
  to the zone's first slot so nodes reach the internet before their agent
  runs; and each zone's NAT64 route (`nat64_route_table_ids`), the same for
  IPv6 pods and nodes reaching IPv4-only destinations. In
  `gatewayLoadBalancer` mode both routes point at the zone's endpoint
  instead.

## Usage

```hcl
provider "aws" {
  # Required in route_mode "direct" (the default) when Terraform also
  # manages the route tables passed below, as module.vpc does: see "Route
  # tables Terraform already manages". Harmless in "gatewayLoadBalancer"
  # mode, which tags no route table.
  ignore_tags {
    keys = ["natterjack.io/routes", "natterjack.io/routes-nat64"]
  }
}

module "natterjack" {
  source = "github.com/Tessarac-LLC/natterjack//deploy/terraform/aws?ref=v1.2.11"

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

## Route modes

`route_mode` decides where the bootstrap and NAT64 routes point. Policies
steer pods' traffic straight from a node to its gateway in either mode, over
every gateway of the zone; only traffic that follows the route tables (nodes
before their agent runs, EC2 instances, Lambda functions, NAT64 clients)
depends on the mode.

- **`direct`** (default): at the zone's first slot ENI, which the controller
  repoints at another slot when its gateway stops serving: new flows work
  about 3 s after the gateway stops at the default probe settings, about
  1 s after the route change. No load balancer, no endpoint charges. Routed traffic of a zone
  is carried by that one gateway, so it is bounded by that gateway's
  instance bandwidth. Pools keep `routeMode: Direct`, the API's default.
- **`gatewayLoadBalancer`**: at the zone's Gateway Load Balancer endpoint.
  The load balancer spreads routed flows over every serving gateway of the
  zone. Choose it when routed (non-pod) traffic needs more than one
  gateway's bandwidth. When a gateway stops, the controller moves its
  target address to a live gateway after the same detection; most new
  flows work 1 to 2 s after the move begins, and a few fail for up to about
  6 s after it, because AWS spreads a moved target address to its load
  balancer nodes unevenly (see
  [the measurements](../../../test/gwlb-proto/RESULTS.md)). The load
  balancer and its endpoints are billed per hour and per GB. The pools must
  say so:

  ```yaml
  spec:
    routeMode: GatewayLoadBalancer
    gatewayLoadBalancer:
      targetGroupARN: <target_group_arn output>
      healthCheckPort: 6088 # health_check_port
  ```

  The `egress_pool_route` output holds these lines.

Every load balancer setting is commented in [`gwlb.tf`](gwlb.tf) with what it
does and why it has its value.

Changing `route_mode` replaces every slot ENI, because a slot of
`gatewayLoadBalancer` mode carries a secondary address that AWS cannot add
to an existing ENI through Terraform, and recreates the bootstrap and NAT64
routes. The Elastic IPs stay.

> **Upgrading an install built with v1.1.0 to v1.2.1 stops its routed
> egress unless you act.** `route_mode` defaulted to `gatewayLoadBalancer`
> in those releases and defaults to `direct` from v1.2.2. An install that
> never set it has load balancer slots and pools that say
> `routeMode: GatewayLoadBalancer`. Upgrading the module without setting
> `route_mode` replaces those slots with Direct slots, removes the load
> balancer and points the bootstrap and NAT64 routes at the slots, while
> the pools still say GatewayLoadBalancer: everything that follows the
> route tables loses egress until every pool is changed. Before upgrading,
> either:
>
> - add `route_mode = "gatewayLoadBalancer"` to keep the install as it is; or
> - plan the switch: apply, then at once set every pool's spec from the
>   `egress_pool_route` output (`routeMode: Direct`).
>
> Every plan and apply warns, through the check
> `route_mode_matches_existing_slots`, when the cluster's slots are of the
> other mode than `route_mode`: Direct slots in `gatewayLoadBalancer` mode,
> or load balancer slots in `direct` mode. A load balancer slot is one with
> `natterjack.io/route-mode`, which the module sets when it creates the ENI,
> or `natterjack.io/target-ip`; a Direct slot has neither. It reads the cluster's slot ENIs by their tags; it cannot read the
> pools, so it says nothing about a pool you set by hand to the wrong mode.
> The `route_mode` output gives the value every pool's `spec.routeMode` must
> have.

## Keeping Terraform and the controller apart

The controller moves slot ENIs between nodes. The module declares no
`attachment` and ignores the attribute, so `terraform plan` stays empty while
the controller works. Do not add an attachment for a slot ENI elsewhere.

In `gatewayLoadBalancer` mode the controller also moves target addresses
between slots. The module ignores the slots' secondary addresses after
creating them, and records each slot's own address in its
`natterjack.io/target-ip` tag when it is created, so a plan stays empty while
another slot holds a dead gateway's address.

In `direct` mode the slot security group has no inbound rules unless
`bootstrap_route_table_ids` is set. A route that sends private subnets'
traffic through an ENI is filtered by that ENI's security groups, so the
module then admits the VPC's primary CIDR, or `bootstrap_source_cidrs`.
Adding an inbound rule from anywhere outside the VPC's own IPv4 and IPv6
blocks, turning the source/destination check back on, or removing a tag makes
the controller quarantine the slot and report why. In
`gatewayLoadBalancer` mode it admits UDP 6081 and TCP `health_check_port`
from the slot subnets, where the load balancer is, and nothing else.

## Route tables Terraform already manages

This applies to route_mode `"direct"` only. In `"gatewayLoadBalancer"` mode
the routes point at the zone's endpoint, which never moves, so the module
tags no route table and the controller repoints none; `ignore_tags` is then
unneeded, and harmless.

**In `direct` mode, if an `aws_route_table` (yours, or one inside a module such as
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
| [aws_ec2_tag.adopted_eip_cluster](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.routes](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.routes_nat64](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.slot_egress_eip](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.slot_egress_ip](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_ec2_tag.slot_target_ip](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_tag) | resource |
| [aws_eip.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eip) | resource |
| [aws_eip_association.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eip_association) | resource |
| [aws_eks_pod_identity_association.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eks_pod_identity_association) | resource |
| [aws_iam_role.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.controller](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.controller_gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.controller_statesync](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_lb.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb) | resource |
| [aws_lb_listener.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb_listener) | resource |
| [aws_lb_target_group.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb_target_group) | resource |
| [aws_network_interface.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_interface) | resource |
| [aws_network_interface.slot_gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_interface) | resource |
| [aws_route.bootstrap](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route) | resource |
| [aws_route.nat64](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route) | resource |
| [aws_security_group.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group) | resource |
| [aws_security_group.slot_untracked](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group) | resource |
| [aws_vpc_endpoint.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_endpoint) | resource |
| [aws_vpc_endpoint_service.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_endpoint_service) | resource |
| [aws_vpc_endpoint_service_allowed_principal.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_endpoint_service_allowed_principal) | resource |
| [aws_vpc_security_group_egress_rule.slot_ipv4](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_egress_rule.slot_routed6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_egress_rule.untracked_ipv4](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_egress_rule.untracked_ipv6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_egress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.next_tunnel](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.next_wireguard](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_geneve](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_health](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_routed](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.slot_routed6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.state_sync](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.tunnel](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.untracked_ipv4](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.untracked_ipv6](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [aws_vpc_security_group_ingress_rule.wireguard](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule) | resource |
| [terraform_data.first_slot](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [terraform_data.slot_egress_ip](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [terraform_data.slot_id](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [terraform_data.slot_target_ip](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [aws_caller_identity.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |
| [aws_ec2_public_ipv4_pool.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/ec2_public_ipv4_pool) | data source |
| [aws_eip.adopted](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/eip) | data source |
| [aws_network_interface.existing_slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/network_interface) | data source |
| [aws_network_interfaces.existing_gwlb_slots](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/network_interfaces) | data source |
| [aws_network_interfaces.existing_slots](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/network_interfaces) | data source |
| [aws_partition.gwlb](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/partition) | data source |
| [aws_subnet.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/subnet) | data source |
| [aws_vpc.slot](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/vpc) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| cluster\_name | Kubernetes cluster name. The same value as the chart's clusterName; slots are tagged with it and IAM is scoped to it. | `string` | n/a | yes |
| slot\_subnets | Public subnets to create slots in, keyed by zone name, at most one per zone. Each must route 0.0.0.0/0 to an internet gateway. Slot ENIs can only attach to nodes in the same zone. The keys must be known when Terraform plans, so use zone names rather than subnet IDs: subnets created in the same apply have no ID yet. | `map(string)` | n/a | yes |
| bootstrap\_route\_table\_ids | Private route tables, keyed by zone name as in slot\_subnets, whose 0.0.0.0/0 route should point at that zone's first slot (route\_mode "direct") or its Gateway Load Balancer endpoint (route\_mode "gatewayLoadBalancer"). Nodes then reach the internet before their agent runs. Leave empty if the cluster keeps another default route. | `map(string)` | `{}` | no |
| bootstrap\_source\_cidrs | Sources the slots admit when bootstrap\_route\_table\_ids is set, in route\_mode "direct" (behind a Gateway Load Balancer the slots admit only its subnets): the addresses of the nodes and pods behind those route tables. Null admits the VPC's primary CIDR; list a secondary CIDR here if nodes or pods use one. | `list(string)` | `null` | no |
| eip\_ipam\_pool\_id | An Amazon VPC IPAM pool with public IPv4 space (BYOIP or Amazon-provided) to allocate the slots' new Elastic IPs from, instead of eip\_public\_ipv4\_pool. Setting or changing it on an existing install replaces those Elastic IPs, as for eip\_public\_ipv4\_pool. Amazon-provided IPAM space is billed for every address from provisioning, at more than the usual public IPv4 rate; AWS's pricing page does not say how it bills a BYOIP address allocated through IPAM, so confirm with AWS. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address. | `string` | `null` | no |
| eip\_public\_ipv4\_pool | An EC2 public IPv4 pool of addresses you brought to AWS (BYOIP, ipv4pool-ec2-...) to allocate the slots' new Elastic IPs from. AWS does not charge its hourly public IPv4 fee for BYOIP addresses. Setting or changing it on an existing install replaces those Elastic IPs, so the slots' public addresses change: use slot\_eip\_allocation\_ids to keep addresses others allow-list. Terraform releases each current address before allocating its replacement, so first confirm the pool has a free address for every slot: if it runs out, slots are left with no address. A pool ID naming no pool in the region fails the plan. Null allocates Amazon's addresses for new slots; setting it back to null changes no existing address. | `string` | `null` | no |
| health\_check\_port | TCP port each gateway answers the Gateway Load Balancer's HTTP health check on, at its target address. Must match the pools' spec.gatewayLoadBalancer.healthCheckPort (default 6088). Used only when route\_mode is "gatewayLoadBalancer". | `number` | `6088` | no |
| identity | How the controller gets AWS credentials: "pod-identity" (EKS Pod Identity; the eks-pod-identity-agent add-on must be installed) or "irsa" (IAM roles for service accounts). | `string` | `"pod-identity"` | no |
| namespace | Namespace the chart is installed in. | `string` | `"natterjack"` | no |
| nat64\_prefix | The NAT64 prefix nat64\_route\_table\_ids route to the slots: the /96 DNS64 synthesizes addresses in. The Route 53 Resolver uses the well-known prefix. | `string` | `"64:ff9b::/96"` | no |
| nat64\_route\_table\_ids | Route tables, keyed by zone name as in slot\_subnets, whose nat64\_prefix route should point at that zone's first slot (or, in route\_mode "gatewayLoadBalancer", its endpoint), for IPv6 pods and nodes (an EKS cluster with ip\_family ipv6, DNS64 on its subnets) reaching IPv4-only destinations through Natterjack instead of a NAT gateway. Pools must enable NAT64 with the same prefix. Leave empty to keep another NAT64 route. | `map(string)` | `{}` | no |
| nat64\_source\_cidrs | IPv6 sources the slots admit when nat64\_route\_table\_ids is set, in route\_mode "direct": the addresses of the pods and nodes behind those route tables. Null admits the VPC's primary IPv6 CIDR; list the blocks yourself if the VPC has more than one. | `list(string)` | `null` | no |
| next\_tunnel\_port | Second UDP port of the agent tunnel, which every node also receives on during the staged move off 6081 (which the AWS Gateway Load Balancer and Cilium's GENEVE also use). Must match the chart's agent.nextTunnelPort; 0 opens no second port. | `number` | `6181` | no |
| next\_wireguard\_port | Second UDP port gateways of encrypted pools also take WireGuard on, during the staged move off 51871 (which Cilium's WireGuard also uses). Must match the chart's agent.nextWireguardPort; 0 opens no second port. | `number` | `51881` | no |
| node\_security\_group\_ids | Security groups of the cluster's nodes. The module allows the agent tunnels (UDP) from each of these groups to each. Empty to manage the rules yourself. | `list(string)` | `[]` | no |
| oidc\_provider\_arn | ARN of the cluster's IAM OIDC provider. Required when identity is "irsa". | `string` | `null` | no |
| permissions\_boundary | ARN of a permissions boundary for the controller's IAM role, for accounts that require one on every role. Null for none. | `string` | `null` | no |
| repoint\_routes | Let the controller repoint the bootstrap and NAT64 routes at another of the pool's slots, in about a second, when the gateway they target stops serving: the module tags those route tables natterjack.io/routes=<cluster\_name>, the only tables the controller's policy may change. Direct mode only: in gatewayLoadBalancer mode the routes target endpoints that never move. False leaves each route on its slot, which then recovers only when the slot moves to another node (tens of seconds). If Terraform also manages those route tables, give their provider ignore\_tags for natterjack.io/routes and natterjack.io/routes-nat64, or its next apply removes the tags; see the README. | `bool` | `true` | no |
| route\_mode | How the route tables reach the gateways. "direct" (the default) points each zone's routes at one slot ENI, which the controller repoints at another slot when its gateway stops: new flows work about 3 s after the gateway stops at the default probe settings (about 1 s after the route change), with no load balancer cost; routed traffic of a zone is carried by that one gateway. "gatewayLoadBalancer" points each zone's routes at a Gateway Load Balancer endpoint, which spreads routed flows over every serving gateway of the zone, for routed (non-pod) traffic that needs more than one gateway's bandwidth; when a gateway stops, its target address moves to a live gateway after the same detection, most new flows work 1 to 2 s after the move begins and a few fail for up to about 6 s after it while AWS spreads the move to the load balancer's nodes, and the load balancer is billed per hour and per GB. The module then creates the load balancer, its GENEVE target group, an endpoint per zone, and gives each slot a target address; set the pools' spec.routeMode to GatewayLoadBalancer and spec.gatewayLoadBalancer from the egress\_pool\_route output. Pods' steered traffic never uses these routes. Changing it on an existing install replaces every slot ENI (the Elastic IPs stay) and recreates the bootstrap and NAT64 routes. | `string` | `"direct"` | no |
| service\_account | The controller's ServiceAccount name. The chart default is `<release>-controller`, so `natterjack-controller` for a release named natterjack. | `string` | `"natterjack-controller"` | no |
| slot\_eip\_allocation\_ids | Existing Elastic IP allocations to give slots instead of new ones, keyed by slot as zone/index ("us-east-1a/0" is the zone's first slot). Use it to keep addresses others allow-list, such as a NAT gateway's after deleting the gateway. Terraform never releases an adopted address. | `map(string)` | `{}` | no |
| slot\_ipv6 | Give every slot ENI an IPv6 address from its subnet, which must then have an IPv6 CIDR block. Null gives them one exactly when nat64\_route\_table\_ids is set: AWS asks that an appliance receiving routed IPv6 traffic support IPv6. | `bool` | `null` | no |
| slots\_per\_subnet | Slots (ENI with an Elastic IP) per subnet. Two give a zone a warm replacement: the controller fails over by moving an attached slot or using a spare. | `number` | `2` | no |
| state\_sync | Give each slot an egress address: a second secondary private IP, carrying the slot's Elastic IP, that the controller moves with a dead gateway's flows to a live slot of the zone (EgressPool spec.stateSync Enabled). Also grants the controller the moves and Elastic IP associations, and opens state\_sync\_port between node\_security\_group\_ids. Turning it on or off on existing slots needs them replaced: the plan's check says how. | `bool` | `false` | no |
| state\_sync\_port | TCP port of the agents' state sync between gateway nodes, the chart's agent.stateSyncPort, opened between node\_security\_group\_ids when state\_sync is on. | `number` | `6087` | no |
| state\_sync\_security\_group\_ids | With state\_sync, the security groups of the nodes gateways run on (those matching the pool's gatewayNodeSelector); state\_sync\_port is opened only between them. Null opens it between all of node\_security\_group\_ids. Pods that share a gateway node's security group (the VPC CNI's default) can still reach the port: mutual TLS and the handshake limits are what protect it. | `list(string)` | `null` | no |
| state\_sync\_zones | With state\_sync, the zones (keys of slot\_subnets) whose slots get an egress address; null for every zone. Turning state\_sync on for existing slots replaces them: list one zone at a time (an empty list first turns on the controller's policy and the sync port and changes no slot), replace that zone's slots, then add the next. Turning it off goes the same way, removing a zone and replacing its slots. Slots of the other zones keep their Elastic IP on their primary address, held by Terraform, and their pool's EgressAddressMissing condition names them meanwhile. | `list(string)` | `null` | no |
| tags | Tags added to every resource the module creates. Cannot override the natterjack.io and no\_manage tags. | `map(string)` | `{}` | no |
| tunnel\_port | UDP port of the agent tunnel. Must match the chart's agent.tunnelPort. | `number` | `6081` | no |
| wireguard\_port | UDP port of the agent WireGuard tunnel, used by pools with tunnel WireGuard. Must match the chart's agent.wireguardPort and differ from tunnel\_port. | `number` | `51871` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| controller\_role\_arn | IAM role for the controller. With identity "irsa", set it as the chart's controller.serviceAccount.annotations."eks.amazonaws.com/role-arn". |
| egress\_pool\_route | The route settings of an EgressPool for this install, as YAML to merge into its spec. |
| gateway\_load\_balancer\_endpoint\_ids | The Gateway Load Balancer endpoint of each zone, keyed as slot\_subnets, for routes you add yourself; empty in Direct mode. |
| nat64\_prefix | The NAT64 prefix routed to the slots, for the pools' spec.nat64.prefix; null without nat64\_route\_table\_ids. |
| public\_ips | The addresses the cluster's selected traffic leaves from. Give these to anyone who allow-lists your egress. |
| route\_mode | The route mode the module built for: the pools' spec.routeMode is "GatewayLoadBalancer" or "Direct" to match. |
| slot\_security\_group\_id | Security group on every slot. In Direct mode it admits only the bootstrap and NAT64 sources, if any; in gatewayLoadBalancer mode, only GENEVE and the health check from the load balancer's subnets; a rule from outside the VPC makes the controller quarantine the slots. |
| slots | Every slot: ENI ID, zone, public IP, IPv6 address (null unless slot\_ipv6), Gateway Load Balancer target address (null in Direct mode), and egress address (null without state\_sync). |
| target\_group\_arn | The GENEVE target group the controller registers gateways in, for the pools' spec.gatewayLoadBalancer.targetGroupARN; null in Direct mode. |
<!-- END_TF_DOCS -->
