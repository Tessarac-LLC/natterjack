---
title: Installing on AWS
linkTitle: Install
weight: 15
description: Create slots with Terraform, install the chart, check it, and move traffic off a NAT gateway.
---

## Before you start

- An EKS cluster on Kubernetes 1.34 or later, with nodes on Linux 5.18 or
  later. Amazon Linux 2023 and Bottlerocket qualify; Amazon Linux 2 does not.
  See [Compatibility](../compatibility/).
- A public subnet in each zone that has nodes, routing `0.0.0.0/0` to an
  internet gateway.
- The `eks-pod-identity-agent` add-on, unless you use IAM roles for service
  accounts (IRSA).
- `net.ipv4.conf.all.rp_filter` set to 0 or 2 on every node. EKS AMIs already
  do; the agent refuses to steer on a node in strict mode and says so.

## 1. Create the slots and the controller's role

The Terraform module in
[`deploy/terraform/aws`](https://github.com/Tessarac-LLC/natterjack/tree/main/deploy/terraform/aws)
creates, for one cluster:

- `slots_per_subnet` slots (default 2) in each public subnet you give: an ENI
  with an Elastic IP, the source/destination check off, the Natterjack tags,
  and a security group that admits nothing from the internet (with
  `state_sync`, a second one that admits all traffic, attached to no slot:
  the controller adds it to a slot only while its gateway holds it; see
  [State sync](../state-sync/#untracked-security-group));
- the controller's IAM role, which may attach and detach only this cluster's
  slots, and only on this cluster's instances;
- in route mode `gatewayLoadBalancer` only, a Gateway Load Balancer and an
  endpoint in each zone (see [the route mode](#the-route-mode));
- optionally, the rules that let the agent tunnel (UDP 6081, and 6181 for
  its staged move off 6081) and WireGuard (UDP 51871, and 51881 for its
  staged move off 51871) pass between nodes,
  and each zone's bootstrap route (see
  [step 5](#5-move-traffic-off-the-nat-gateway)).

```hcl
module "natterjack" {
  source = "github.com/Tessarac-LLC/natterjack//deploy/terraform/aws?ref=v1.2.11"

  cluster_name            = "prod-east"
  slot_subnets            = zipmap(module.vpc.azs, module.vpc.public_subnets)
  node_security_group_ids = [module.eks.node_security_group_id]
}
```

Two slots in a zone give it a second gateway, so a failed gateway's traffic
stays in the zone. The `public_ips` output lists the addresses selected
traffic leaves from; give them to anyone who allow-lists you.

With IRSA, set `identity = "irsa"` and `oidc_provider_arn`. The module's
README lists every input.

### The route mode

Policies steer pods' traffic from a node straight to one of its zone's
gateways, each connection to one, so pods use every gateway of the zone in
either mode. Route tables are the other way in: the bootstrap and NAT64
routes, for nodes before their agent runs and for anything no policy
selects (EC2 instances, Lambda functions, other node groups). `route_mode`
decides where those routes point.

| | `direct` (default) | `gatewayLoadBalancer` |
| --- | --- | --- |
| A zone's routes point at | one slot's ENI | the zone's Gateway Load Balancer endpoint |
| Routed traffic is carried by | one gateway | every serving gateway in the zone |
| When that gateway dies | agents on other nodes call it down (at the default probe settings, about 2 s: a probe a second, two misses), then the controller repoints the route at another slot: about 3 s in all ([how](../concepts/)). In [measurements](https://github.com/Tessarac-LLC/natterjack/blob/main/test/gwlb-proto/RESULTS.md) every new flow worked about 1 s after the route change began | after the same detection, the controller moves its target address to a live gateway; in the same measurements most new flows worked 1 to 2 s after the move began, and a few failed for up to about 6 s after it while AWS spread the move to the load balancer's nodes |
| Extra AWS charges | none | the load balancer and its endpoints, per hour and per GB (see [Cost](../cost/#the-gateway-load-balancer)) |

Without [state sync](../state-sync/), connections that were open through the
dead gateway carried its public address and break, in either mode. With it,
they continue through the gateway that takes the address over.

### How much bandwidth

| Limit | What sets it |
| --- | --- |
| One connection | 5 Gbps. AWS limits a single flow of an instance outside one cluster placement group to 5 Gbps ([EC2 network bandwidth](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-network-bandwidth.html)). Through a NAT gateway this is an inference: AWS states the rule for instances, not for the NAT gateway, but the sending instance's flow is held to it whatever its next hop, so a connection from an instance through a NAT gateway is held to 5 Gbps as well. Measured through Natterjack: 4.93 Gbps. |
| One gateway | Its instance's bandwidth through the internet gateway: AWS allows instances with less than 32 vCPUs 5 Gbps at most, and instances with more than 32 vCPUs half the instance's bandwidth; it lists exceptions held to their baseline bandwidth instead, and states no rule for exactly 32 ([EC2 network bandwidth](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-network-bandwidth.html)). Below that cap, the instance's own bandwidth applies: sizes up to `4xlarge` reach their "up to" figure only in bursts of minutes on network credits, and otherwise hold their baseline, so a c7i.large sustains about 0.78 Gbps. One c7gn.16xlarge gateway measured 99.3 Gbps ([bench](https://github.com/Tessarac-LLC/natterjack/blob/main/test/eks/BENCH.md)). |
| One zone | The sum of its gateways for pods' traffic, in either mode (two c7gn.16xlarge gateways carried about 180 Gbps). For routed traffic, one gateway in `direct` mode, which also carries its share of pods' traffic (pods' connections are spread over all of the zone's gateways); the sum of the gateways behind the load balancer. |

A NAT gateway's "5 Gbps, scaling to 100 Gbps" is its total across
connections, with no instances to size. Natterjack's total is what the
gateway nodes you run can carry; the [calculator](../calculator/) sizes them
for a peak.

Choosing the route mode:

- **`direct`** for most installs: pods' traffic, whatever its total, plus
  routed traffic that one gateway can carry.
- **`gatewayLoadBalancer`** only when routed (non-pod) traffic needs more
  than one gateway's bandwidth, and that is worth its longer failover
  tail (a few new flows fail for up to about 6 s after the address move,
  against about 1 s after the route change in `direct` mode) and the load
  balancer's charges. A larger gateway instance is the other way
  to raise one gateway's share.
- **An AWS NAT gateway** when egress is small and you would rather run no
  gateway nodes.

In `gatewayLoadBalancer` mode the module also creates:

- one Gateway Load Balancer in the slot subnets, with cross-zone load
  balancing off, so each zone's traffic stays in its zone;
- a GENEVE target group of IP targets. Its HTTP health check asks each
  gateway for `/healthz` on `health_check_port` (default 6088) every 5
  seconds;
- an endpoint service, and one endpoint in each zone's slot subnet;
- a second private address on every slot, its target address, which the
  controller registers in the target group. The slot's
  `natterjack.io/target-ip` tag names it;
- rules that let the slots accept GENEVE (UDP 6081) and the health check
  only from the slot subnets, where the load balancer is. The agent goes
  further: it takes GENEVE only from the load balancer's own network
  interface addresses, which the controller reads from EC2 (see
  [Security](../security/));
- a second IAM policy for the controller (see
  [Cloud permissions](../security/#cloud-permissions)).

Changing `route_mode` on an existing install replaces every slot ENI and
recreates the routes. The Elastic IPs stay, but gateways stop while the
controller attaches the new slots.

> **Upgrading an install built with v1.1.0 to v1.2.1 stops its routed
> egress unless you act.** `route_mode` defaulted to `gatewayLoadBalancer`
> in those releases and defaults to `direct` from v1.2.2. An install that
> never set it has load balancer slots and pools that say
> `routeMode: GatewayLoadBalancer`. Upgrading the module as it is replaces
> the slots and points the bootstrap and NAT64 routes at the slots, while
> the pools still say GatewayLoadBalancer: everything that follows the route
> tables loses egress until every pool changes. Before you upgrade, add
> `route_mode = "gatewayLoadBalancer"` to keep the install as it is, or
> switch on purpose: apply, then set every pool's spec from the
> `egress_pool_route` output at once. Every plan warns (check
> `route_mode_matches_existing_slots`) when the cluster's slots are of the
> other mode. With CloudFormation, `aws cloudformation deploy` keeps an
> existing slots stack's `RouteMode`, but an update that sends the
> template's default (`update-stack` or a change set without the
> parameter, or a tool that passes only what it sets) switches it: pass
> `RouteMode=gatewayLoadBalancer` explicitly to keep those stacks.

**With CloudFormation**, deploy
[`deploy/cloudformation`](https://github.com/Tessarac-LLC/natterjack/tree/main/deploy/cloudformation)'s
`gateway-load-balancer.yaml` (in route mode `gatewayLoadBalancer` only) and
`controller.yaml` once for the cluster, and `slots.yaml` once per zone. They
create the same resources, with Pod Identity; their README lists the
parameters.

How many slots a zone needs, and on which instance types gateways carry how
much, is in [Sizing](../sizing/).

## 2. Install the chart

```sh
helm install natterjack oci://ghcr.io/tessarac-llc/charts/natterjack \
  --version 1.2.11 --namespace natterjack --create-namespace \
  --set clusterName=prod-east --set controller.aws.region=us-east-1
```

`clusterName` must match the module's `cluster_name`. With IRSA, also set
the role the module outputs:

```sh
--set-string 'controller.serviceAccount.annotations.eks\.amazonaws\.com/role-arn=<controller_role_arn>'
```

The agent is not privileged, but its pod uses host networking, holds
network capabilities and has a short-lived privileged init container (see
[the agent's privileges](../security/#the-agents-privileges)), so the
namespace must allow Pod Security's `privileged` level. If
your cluster enforces Pod Security on new namespaces, install with
`--set namespace.create=true` and without `--create-namespace`: the chart then
creates the namespace with the `privileged` label. The chart refuses to
install into a namespace that enforces a stricter level.

If Natterjack will be the cluster's only egress, install from your own copy
of the release instead: [Mirroring releases](../mirror/) sets up a job that
keeps one in ECR and shows the install command. Without it, a fix for a
broken egress has to come in through that egress. An IPv6 cluster can
install from Quay.io instead, as below.

### On an IPv6 cluster

`ghcr.io` has no IPv6 address, so an IPv6 cluster's nodes reach it over
IPv4 or through NAT64, and once the NAT gateways are gone Natterjack
carries both. From v1.2.12 on, every release is also on Quay.io, under the
same digests, and Quay.io has IPv6 addresses: install from there and the nodes pull Natterjack's images
through the egress-only internet gateway, not through Natterjack.

```sh
helm install natterjack oci://quay.io/tessarac/charts/natterjack \
  --version 1.2.12 --namespace natterjack --create-namespace \
  --set controller.image.repository=quay.io/tessarac/natterjack-controller \
  --set agent.image.repository=quay.io/tessarac/natterjack-agent \
  --set doctor.image.repository=quay.io/tessarac/natterjack \
  --set clusterName=prod-east --set controller.aws.region=us-east-1
```

The chart keeps its digests, so the nodes pull the same signed bytes as from
`ghcr.io`. Pass the same three repositories on every upgrade. Why this
removes the dependency on Natterjack, and what it still leaves to a mirror,
is in [Mirroring releases](../mirror/#who-needs-it).

Every value is described in the
[Helm values reference](https://github.com/Tessarac-LLC/natterjack/blob/main/charts/natterjack/README.md#values).
Before installing from a release, you can [verify](../security/verify/) the
chart and images.

## 3. Create a pool

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: default
spec: {}
```

With no settings, the pool claims every slot of the cluster that has no
`natterjack.io/pool` tag, and runs a gateway for each on any Linux node in
its zone. Its routes are `Direct`.

In route mode `gatewayLoadBalancer`, give the pool the target group too.
The module's `egress_pool_route` output holds these lines:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: default
spec:
  routeMode: GatewayLoadBalancer
  gatewayLoadBalancer:
    targetGroupARN: arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/njgw-.../...
    healthCheckPort: 6088
```

`targetGroupARN` is the module's `target_group_arn` output, and
`healthCheckPort` must equal its `health_check_port`. [Concepts](../concepts/#egresspool) describes every field. Within a
minute:

```sh
kubectl get egresspool default
```

shows `Ready` true and each slot `Active`.

## 4. Check the installation

```sh
helm test natterjack --namespace natterjack --logs
```

runs [`natterjack doctor`](../doctor/), which must report `GO`. It checks the
controller, every agent, the admission policies and the controller's cloud
access, and names anything to fix.

## 5. Move traffic off the NAT gateway

On a cluster that has NAT gateways in use, follow
[Moving off a NAT gateway](../migrate/), which also keeps their public
addresses if destinations allow-list them. In outline:

Nothing is steered until a policy selects it. Start with one namespace:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata:
  name: all
  namespace: shop
spec:
  poolName: default
  podSelector: {}
```

Check from a pod there that its public address is one of `public_ips`:

```sh
kubectl -n shop run ip --rm -it --restart=Never --image=curlimages/curl -- \
  curl -s https://checkip.amazonaws.com
```

Then select everything, including the nodes' own traffic:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: ClusterEgressPolicy
metadata:
  name: everything
spec:
  poolName: default
  namespaceSelector: {}
  nodeTraffic: true
```

Nodes still need a way out before their agent runs, to pull images and join
the cluster. The module's `bootstrap_route_table_ids` points each private
subnet's default route at its zone's endpoint (or, in `direct` mode, its
first slot), in place of the NAT gateway:

```hcl
  bootstrap_route_table_ids = zipmap(module.vpc.azs, module.vpc.private_route_table_ids)
```

In `direct` mode, AWS filters traffic routed through an ENI by the ENI's
security groups, so the module then lets the slots admit the VPC's primary
CIDR. If nodes or pods use a secondary CIDR, list every source in
`bootstrap_source_cidrs`. In `gatewayLoadBalancer` mode the slots receive
routed traffic inside GENEVE from the load balancer, so they admit only the
load balancer's subnets, and the agent only its addresses.

In `direct` mode the route names the ENI, so it stays valid when the
controller moves the slot to another node. While that slot has no gateway,
for instance during its repair after a node failure, nodes in the zone that
have no agent yet cannot reach the internet; running agents steer around it.
In `gatewayLoadBalancer` mode the route names the endpoint, which never
moves; the load balancer sends new flows to the zone's serving gateways.

**If Terraform also manages those route tables** (an `aws_route_table` of
your own, or `module.vpc`'s), add `ignore_tags` for the module's two routes
tags to the provider that manages them:

```hcl
provider "aws" {
  ignore_tags {
    keys = ["natterjack.io/routes", "natterjack.io/routes-nat64"]
  }
}
```

The module tags each table with `aws_ec2_tag` so the controller may repoint
its route to another slot in about a second when a gateway stops. Without
`ignore_tags`, the route table's next apply removes those tags, and failover
then waits for the slot itself to move, tens of seconds. The pool's
`RouteTablesUntagged` condition and `natterjack doctor` report it if it
happens; the module's README covers the alternatives. With CloudFormation,
whose `slots.yaml` does not tag route tables, put
`natterjack.io/routes=<clusterName>` (and
`natterjack.io/routes-nat64=<clusterName>` for NAT64) in the `Tags` of the
`AWS::EC2::RouteTable` in the stack that owns it.

Apply the routes, run `natterjack doctor` again, and delete the NAT gateways
once traffic has left through the slots for a while. [Cost](../cost/)
compares what that saves.

## A new cluster with no NAT gateway

On an existing cluster, install Natterjack before removing the NAT gateway,
as above: everything Natterjack needs comes through the NAT until its
gateways run.

A cluster created without a NAT gateway has a chicken-and-egg problem. Until
the controller runs, no slot is attached, so the bootstrap route leads
nowhere. The nodes must join, and pull Natterjack's images, without the
internet:

1. **VPC endpoints** in the private subnets: the S3 gateway endpoint, and
   interface endpoints for `ec2`, `ecr.api`, `ecr.dkr`, `sts`, `eks`, and
   `eks-auth` (Pod Identity). In `gatewayLoadBalancer` mode add
   `elasticloadbalancing` too: the controller reads the target group before
   any gateway serves, and through the load balancer's own route that read
   would wait for a gateway that is waiting for it. A pool with
   [state sync](../state-sync/) needs no more: its address moves and
   Elastic IP associations go through the `ec2` endpoint, and gateways
   sync over the nodes' private addresses. Add `ssm`, `ssmmessages` and
   `ec2messages` to reach nodes with Session Manager.
2. **Images in the VPC's reach.** Mirror the chart and images into ECR in
   the cluster's account and region, as [Mirroring releases](../mirror/)
   describes, and install from the mirror. Keep the mirror's sync job
   running afterwards: it is also how a fixed release reaches the cluster
   if Natterjack's egress ever fails.
3. **Then the order above**: the Terraform module (with
   `bootstrap_route_table_ids`), the chart, a pool, a `ClusterEgressPolicy`
   with `nodeTraffic: true`.

Once the first slot in a zone is attached, the bootstrap route works, and
nodes that start later reach the internet before their agent runs. Natterjack's
own end-to-end test builds a cluster this way:
[`test/eks`](https://github.com/Tessarac-LLC/natterjack/tree/main/test/eks).

## Uninstalling

Put a default route back on the private subnets first if you removed the NAT
gateway. Then delete the policies and pools. The controller detaches every
slot that no pool claims; wait until none is attached before uninstalling:

```sh
kubectl delete clusteregresspolicies --all
kubectl delete egresspolicies --all --all-namespaces
kubectl delete egresspools --all
aws ec2 describe-network-interfaces \
  --filters Name=tag:natterjack.io/cluster,Values=prod-east \
  --query 'NetworkInterfaces[].[NetworkInterfaceId,Status]' --output text
helm uninstall natterjack --namespace natterjack --wait --cascade foreground
```

Every slot shows `available` once detached. The agents remove every kernel
object they created as they stop; `--cascade foreground` makes the uninstall
wait for them, not just for the DaemonSet. The CRDs stay unless the release was installed with
`crds.keep=false`.
