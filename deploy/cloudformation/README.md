# Natterjack on AWS with CloudFormation

Three templates create what the [Terraform module](../terraform/aws)
creates, for accounts that deploy with CloudFormation:

| Template | Stacks | Creates |
| --- | --- | --- |
| [`controller.yaml`](controller.yaml) | one per cluster | The controller's IAM role, which may attach and detach only this cluster's slots and only on this cluster's instances; its EKS Pod Identity association; optionally, the node rules for the agent tunnel (UDP 6081 and 6181) and WireGuard (UDP 51871). |
| [`gateway-load-balancer.yaml`](gateway-load-balancer.yaml) | one per cluster, in route mode `gatewayLoadBalancer` | The Gateway Load Balancer in the slot subnets (cross-zone off), its GENEVE target group (IP targets, HTTP health check on `/healthz`) and listener, and an endpoint service only this account may use. |
| [`slots.yaml`](slots.yaml) | one per zone | The zone's slots: ENIs with their own Elastic IPs, the source/destination check off, the tags the controller and the VPC CNI read, and a security group that admits nothing from the internet; in route mode `gatewayLoadBalancer`, the zone's endpoint, a target address on each slot, and the rules for GENEVE and the health check; optionally, the zone's bootstrap and NAT64 routes. |

The role's policies match the module's statement for statement. The
templates are linted in CI with `make cfn-check`.

## Route modes

`slots.yaml`'s `RouteMode` decides where the zone's bootstrap and NAT64
routes point. The default, `direct`, points them at slot 0, which the
controller repoints at another slot when its gateway stops serving (new
flows work about 3 s after the gateway stops at the default probe
settings, about 1 s after the route change), with no load balancer. `gatewayLoadBalancer` points them at the zone's Gateway
Load Balancer endpoint, which spreads routed flows over every serving
gateway of the zone, for routed (non-pod) traffic that needs more than one
gateway's bandwidth. When a gateway stops there, its target address
moves to a live gateway after the same detection: most new flows work 1 to
2 s after the move begins, a few up to about 6 s after it. The load
balancer is billed per hour and per GB. The Terraform module's README explains the
difference and [`gwlb.tf`](../terraform/aws/gwlb.tf) says why each load
balancer setting has its value; `gateway-load-balancer.yaml` uses the same
values.

> **Updating slots stacks created with v1.1.0 to v1.2.1 can stop their
> routed egress.** `RouteMode` defaulted to `gatewayLoadBalancer` in those
> releases and defaults to `direct` from v1.2.2. `aws cloudformation
> deploy` keeps an existing stack's value for a parameter it is not given,
> so it keeps such a stack's `gatewayLoadBalancer`. An update that sends
> this template's default instead does not: `update-stack` or
> `create-change-set` without the parameter (or without
> `UsePreviousValue=true` for it), or an infrastructure-as-code tool that
> passes only the parameters it sets. That update replaces the load balancer slots with
> Direct slots and points the zone's routes at slot 0, while the pools still
> say `routeMode: GatewayLoadBalancer`: everything that follows the route
> tables loses egress until every pool is changed to `routeMode: Direct`.
> Pass `RouteMode=gatewayLoadBalancer` explicitly to keep the stack as it
> is, or change the pools as soon as the slots stacks are updated. A change
> set lists the slot ENIs as replaced: check for that before executing it.

The load balancer is one per cluster and spans the zones, while slots
stacks are one per zone, so it has its own template. Each slots stack
creates its own zone's endpoint, so the zone's routes and the endpoint live
and go together.

A slot cannot name its own secondary addresses in its tags, so in
`gatewayLoadBalancer` mode, and with `StateSync` set to `"true"`,
`slots.yaml` adds the `natterjack.io/target-ip` tag (load balancer) and the
`natterjack.io/egress-ip` and `natterjack.io/egress-eip` tags (state sync)
with a small Lambda-backed custom resource. It tags each ENI once, when the
ENI is new, because the controller moves those addresses between slots
afterwards. Its role may only add those tags, and only to this cluster's
slots. A slots stack in either case then needs the `CAPABILITY_IAM`
capability too.

## Requirements

- An EKS cluster with the `eks-pod-identity-agent` add-on. For IAM roles for
  service accounts (IRSA), use the Terraform module, or give the role a web
  identity trust yourself.
- A public subnet in each zone that has nodes.
- `slots.yaml` uses the `AWS::LanguageExtensions` transform, so its stacks
  need the `CAPABILITY_AUTO_EXPAND` capability.

## Deploy

In route mode `direct` (the default), two templates:

```sh
aws cloudformation deploy --stack-name natterjack-prod-east-controller \
  --template-file controller.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides ClusterName=prod-east NodeSecurityGroupId=sg-0123456789abcdef0

for zone in a b c; do
  aws cloudformation deploy --stack-name "natterjack-prod-east-slots-$zone" \
    --template-file slots.yaml --capabilities CAPABILITY_AUTO_EXPAND \
    --parameter-overrides ClusterName=prod-east VpcId=vpc-0123456789abcdef0 \
      SubnetId="<public subnet in zone $zone>"
done
```

The pools keep `routeMode: Direct`, the API's default.

In route mode `gatewayLoadBalancer` (opt-in), deploy the load balancer first,
then give the controller its target group and the slots stacks its endpoint
service:

```sh
aws cloudformation deploy --stack-name natterjack-prod-east-gwlb \
  --template-file gateway-load-balancer.yaml \
  --parameter-overrides ClusterName=prod-east VpcId=vpc-0123456789abcdef0 \
    SubnetIds="<public subnet a>,<public subnet b>,<public subnet c>"

out() { aws cloudformation describe-stacks --stack-name natterjack-prod-east-gwlb \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }

aws cloudformation deploy --stack-name natterjack-prod-east-controller \
  --template-file controller.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides ClusterName=prod-east NodeSecurityGroupId=sg-0123456789abcdef0 \
    TargetGroupArn="$(out TargetGroupArn)"

for zone in a b c; do
  aws cloudformation deploy --stack-name "natterjack-prod-east-slots-$zone" \
    --template-file slots.yaml --capabilities CAPABILITY_AUTO_EXPAND CAPABILITY_IAM \
    --parameter-overrides ClusterName=prod-east VpcId=vpc-0123456789abcdef0 \
      SubnetId="<public subnet in zone $zone>" RouteMode=gatewayLoadBalancer \
      EndpointServiceName="$(out EndpointServiceName)" \
      GatewayLoadBalancerSubnetCidrs="<CIDR of subnet a>,<CIDR of subnet b>,<CIDR of subnet c>"
done
```

The pools then set `routeMode: GatewayLoadBalancer` and
`gatewayLoadBalancer.targetGroupARN` to the `TargetGroupArn` output (see
[Installing](https://natterjack.io/docs/install/#3-create-a-pool)).

Then install the chart with `clusterName=prod-east`, as in
[Installing](https://natterjack.io/docs/install/#2-install-the-chart). Each
slots stack's `PublicIp0`, `PublicIp1`, … outputs are the addresses selected
traffic leaves from.

### Parameters

`controller.yaml`:

| Parameter | Default | Description |
| --- | --- | --- |
| `ClusterName` | | The EKS cluster's name, as the chart's `clusterName`. |
| `Namespace` | `natterjack` | Namespace the chart is installed in. |
| `ServiceAccount` | `natterjack-controller` | The controller's ServiceAccount. |
| `NodeSecurityGroupId` | | Security group shared by the nodes. When set, nodes in it may reach each other on the tunnel and WireGuard ports. |
| `TunnelPort` | `6081` | The chart's `agent.tunnelPort`. |
| `NextTunnelPort` | `6181` | The chart's `agent.nextTunnelPort`: a second tunnel port every node also receives on, for the staged move off 6081. `0` opens none. |
| `WireGuardPort` | `51871` | The chart's `agent.wireguardPort`. |
| `NextWireGuardPort` | `51881` | The chart's `agent.nextWireguardPort`: a second port gateways of encrypted pools also take WireGuard on, for the staged move off 51871. `0` opens none. |
| `PermissionsBoundary` | | ARN of a permissions boundary for the role. |
| `TargetGroupArn` | | Route mode `gatewayLoadBalancer`: the load balancer stack's `TargetGroupArn`. Adds the second policy: ELBv2 `Describe*` reads, `RegisterTargets` and `DeregisterTargets` on that target group only, and `AssignPrivateIpAddresses` on this cluster's slots only. Empty for `direct`. |
| `StateSync` | `false` | `true` when the slots stacks have `StateSync=true`, for pools with `stateSync: Enabled`: adds the third policy (`DescribeAddresses`, and `AssignPrivateIpAddresses` and `AssociateAddress` on this cluster's slots and Elastic IPs only) and, with `NodeSecurityGroupId`, the state sync port between nodes. |
| `StateSyncPort` | `6087` | The chart's `agent.stateSyncPort`. |

`gateway-load-balancer.yaml`:

| Parameter | Default | Description |
| --- | --- | --- |
| `ClusterName` | | The EKS cluster's name. |
| `VpcId` | | The cluster's VPC. |
| `SubnetIds` | | The slot subnets, one per zone. |
| `HealthCheckPort` | `6088` | TCP port of the gateways' health check: the pools' `gatewayLoadBalancer.healthCheckPort`. |
| `Nat64` | `false` | `true` if any slots stack has a NAT64 route: the load balancer and its endpoints are then dualstack, so the subnets need IPv6 blocks. |

`slots.yaml`:

| Parameter | Default | Description |
| --- | --- | --- |
| `ClusterName` | | The EKS cluster's name. |
| `VpcId` | | The cluster's VPC. |
| `SubnetId` | | A public subnet in this zone. |
| `RouteMode` | `direct` | Where the routes point: slot 0 (`direct`), or the zone's Gateway Load Balancer endpoint (`gatewayLoadBalancer`). The pools' `routeMode` must match. |
| `EndpointServiceName` | | Route mode `gatewayLoadBalancer`: the load balancer stack's `EndpointServiceName`. |
| `GatewayLoadBalancerSubnetCidrs` | | Route mode `gatewayLoadBalancer`: the IPv4 CIDRs of the load balancer's subnets. The slots admit GENEVE (UDP 6081) and the health check from these only; the agent takes GENEVE only from the load balancer's own interface addresses in them, which the controller reads from EC2. |
| `HealthCheckPort` | `6088` | Route mode `gatewayLoadBalancer`: the load balancer stack's `HealthCheckPort`. |
| `SlotIndexes` | `0,1` | One entry per slot, from 0. Two slots give the zone a second gateway. |
| `BootstrapRouteTableId` | | A private route table in this zone whose `0.0.0.0/0` route should point at the zone's endpoint, or slot 0 in `direct` mode. |
| `BootstrapSourceCidr` | | Required with a route table in `direct` mode: the source the slots admit, the VPC's CIDR or the block behind that route table. |
| `Nat64RouteTableId` | | A route table in this zone whose `Nat64Prefix` route should point at the zone's endpoint (or slot 0), for IPv6 clusters. In `gatewayLoadBalancer` mode the endpoint is then dualstack, so the load balancer stack needs `Nat64=true`. |
| `Nat64Prefix` | `64:ff9b::/96` | The NAT64 prefix DNS64 synthesizes addresses in. |
| `Nat64SourceCidr` | | Required with a NAT64 route table in `direct` mode: the IPv6 source the slots admit, the VPC's IPv6 block. |
| `PublicIpv4Pool` | | An EC2 BYOIP pool (`ipv4pool-ec2-…`) to allocate the slots' Elastic IPs from. AWS does not charge its hourly public IPv4 fee for BYOIP addresses. It applies when the stack creates the addresses; changing it on an existing stack does not move them, so create a new slot stack instead. |
| `IpamPoolId` | | An Amazon VPC IPAM pool with public IPv4 space, instead of `PublicIpv4Pool`. Changing it replaces the Elastic IPs. |
| `StateSync` | `false` | `true` gives each slot an egress address carrying its Elastic IP, tagged `natterjack.io/egress-ip` and `natterjack.io/egress-eip`, and leaves the Elastic IP's association to the controller (see [State sync](https://natterjack.io/docs/state-sync/)). Changing it replaces the slots. |

## The bootstrap route

With `BootstrapRouteTableId`, the zone's private subnets reach the internet
through the zone's endpoint (or, in `direct` mode, slot 0) before their
nodes' agents run, in place of a NAT gateway. In `direct` mode AWS filters
traffic routed through an ENI by its security groups, so the slots then
admit `BootstrapSourceCidr`. Give a CIDR inside the VPC: the
controller quarantines a slot whose security group admits anything else.

A route table holds one `0.0.0.0/0` route. Remove the NAT gateway's route
first, then update the stack with the route table; see
[Moving off a NAT gateway](https://natterjack.io/docs/migrate/).

## The NAT64 route

On an EKS cluster with the IPv6 family and DNS64 on its subnets, IPv6 pods
and nodes reach IPv4-only destinations through the `64:ff9b::/96` route.
With `Nat64RouteTableId`, that route points at slot 0, the slots admit
`Nat64SourceCidr` (the VPC's IPv6 block; anything wider quarantines them),
and each slot gets an IPv6 address from `SubnetId`, which therefore needs an
IPv6 block. Every pool enables NAT64 with the same prefix
(`spec.nat64: {enabled: true}`). Remove the NAT gateway's `64:ff9b::/96`
route first.

## Changing the route mode

Changing `RouteMode` on a slots stack adds or drops the endpoint and moves
the routes. Moving to `gatewayLoadBalancer` gives each existing slot its
target address in place. Do it while every gateway serves, so no slot holds
another's address. Deploy the load balancer stack, and update the controller
stack with `TargetGroupArn`, first.

## Repointing routes on failover

The controller can move a bootstrap or NAT64 route to another slot in about a
second when the gateway it targets stops, instead of waiting tens of seconds
for the slot to move to another node. `controller.yaml` allows
`ec2:ReplaceRoute` only on route tables tagged
`natterjack.io/routes=<ClusterName>` (default route) or
`natterjack.io/routes-nat64=<ClusterName>` (NAT64 route), and the controller
moves no route in any other table. `slots.yaml` does not tag the route
tables: CloudFormation cannot tag a resource another stack or tool owns.

Add the tags where the route table is defined, in its `Tags`:

```yaml
  PrivateRouteTableA:
    Type: AWS::EC2::RouteTable
    Properties:
      VpcId: !Ref Vpc
      Tags:
        - Key: natterjack.io/routes
          Value: prod-east # ClusterName
        - Key: natterjack.io/routes-nat64 # only with a NAT64 route
          Value: prod-east
```

Prefer this to `aws ec2 create-tags`: the stack then owns the tag, and its
updates keep it. If Terraform owns the table, see the Terraform module's README
on `ignore_tags`. A pool whose slots receive routes from an untagged table
reports it in its `RouteTablesUntagged` condition.

## Removing

Delete the pools and wait until no slot is attached (see
[Uninstalling](https://natterjack.io/docs/install/#uninstalling)), then delete
the slots stacks, the load balancer stack, and the controller stack. Deleting a slots stack releases
its Elastic IPs.
