---
title: Concepts
weight: 20
description: Pools, slots, gateways and policies, and how traffic finds its way out.
---

## Egress slots

An *egress slot* is a network interface your infrastructure-as-code created
for Natterjack. On AWS it is an ENI in a public subnet with its own Elastic
IP, the source/destination check turned off, and a security group that admits
nothing from outside the VPC. It carries three tags:

| Tag | Value |
| --- | --- |
| `natterjack.io/egress` | `true` |
| `natterjack.io/cluster` | the cluster name the controller is installed with |
| `natterjack.io/pool` | optional: a name that pools select with `discovery.extraTags` |

A pool claims every slot whose tags match its `discovery.extraTags`. A pool
that does not ask for `natterjack.io/pool` claims only slots without that
tag, so one untagged pool takes every slot in a cluster that has one pool.

Natterjack never creates, retags or deletes a slot. The controller only
attaches it to a node and detaches it again. The
[Terraform module](../install/) creates slots correctly.

## Gateways

A node holding a slot is a *gateway*. Its agent moves the slot's interface
into a separate network namespace, the *gateway namespace*, so the node's
own routing, firewall and CNI never see it. Traffic tunnelled to the
gateway is translated there to the slot's address and leaves through the
slot. Gateways are ordinary nodes: Natterjack adds no instances.

Before a gateway takes traffic, its agent sends a request through the slot
to a service that echoes the caller's public address
(`https://checkip.amazonaws.com` by default) and checks that the answer is
the slot's address. Once three tests in a row, a second apart, have passed,
it sets the `natterjack.io/gateway-ready` condition on its own pod: a freshly
attached interface can answer once while the cloud is still settling the
attachment. The self-test repeats every 30 seconds while the
gateway serves, and three failures in a row take the gateway out of
service.

## EgressPool

An `EgressPool` (cluster-scoped, short name `ep`) groups slots and says how
gateways run for them.

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: default
spec:
  gatewayNodeSelector:
    node.kubernetes.io/egress: "true"   # optional; empty means any Linux node
  maxGatewaysPerZone: 2                 # optional; unset uses every healthy slot
  tunnel: Geneve                        # or WireGuard
  probe:
    intervalMilliseconds: 100
    failureThreshold: 3
    flushAfterMilliseconds: 5000
  drainSeconds: 60
  safetyChecks: Enforce                 # or Warn, for break-glass use only
```

| Field | Default | Meaning |
| --- | --- | --- |
| `discovery.extraTags` | none | Tags, with values, a slot must also carry to be in this pool (at most 16). |
| `gatewayNodeSelector` | any Linux node | Nodes that may hold a slot. |
| `gatewayTolerations` | none | Lets gateways run on tainted nodes. Give the agent DaemonSet the same tolerations in the Helm values. |
| `maxGatewaysPerZone` | one per healthy slot | Caps gateways per zone. Healthy slots beyond the cap stay unattached as `Spare`. |
| `tunnel` | `Geneve` | Encapsulation from source nodes to gateways. `WireGuard` encrypts it. |
| `probe.intervalMilliseconds` | `100` | Time between probes from each node to each gateway in its own zone (20 to 10000). A gateway in another zone is probed at most once a second while the node's flows stay in its zone. |
| `probe.failureThreshold` | `3` | Missed probes before a gateway is treated as down (1 to 100); 2 at most for a gateway in another zone whose probes were slowed to once a second. |
| `probe.flushAfterMilliseconds` | `5000` | How much longer a down gateway must stay down before each node flushes the open flows it steered there (0 to 60000). New flows leave it at `failureThreshold` regardless. 0 flushes at the threshold. See [Failure and repair](#failure-and-repair). |
| `drainSeconds` | `60` | How long established flows keep a gateway that is being removed on purpose (0 to 3600). |
| `safetyChecks` | `Enforce` | `Enforce` quarantines a slot that fails a safety check. `Warn` uses it and reports the failure. A slot attached outside the cluster is never used. |
| `stateSync` | `Disabled` | `Enabled` keeps a dead gateway's established connections alive through another gateway of its zone, with the same public address and port. Needs slots with egress addresses: see [State sync](../state-sync/). |

A gateway that has not answered a node's probes once since that node began probing it (one coming up: its slot attaching, its data path not yet applied) is treated as down only after 60 seconds without an answer.

### Slot states

The pool's status lists every slot it found, with its zone, public address,
node and state. When a slot is not `Active`, its `reason` says why in plain
language.

| State | Meaning |
| --- | --- |
| `Pending` | Discovered and valid, not yet assigned to a node. |
| `Attaching` | Being attached; waiting for its gateway to report ready. |
| `Active` | Attached, and its gateway passed its self-test. |
| `Standby` | With `stateSync: Enabled`: attached with its gateway up, holding no egress address (its own stayed on the slot that took it over when its gateway died). Carries no traffic; takes over the next gateway of its subnet that dies. |
| `Draining` | Being moved off a node that is going away on purpose. |
| `Spare` | Healthy and held back by `maxGatewaysPerZone`. Replaces a failed slot first. |
| `Quarantined` | Failed a safety check; never used until fixed. |
| `Unschedulable` | No eligible node in its zone. |
| `Foreign` | Attached to an instance outside this cluster; never touched. |

### Pool conditions

| Condition | True when |
| --- | --- |
| `Ready` | At least one gateway serves the pool. |
| `Degraded` | A zone has no gateway, or no second gateway to fail over to. |
| `CrossZoneEgress` | Some zone's traffic leaves through another zone, which adds cross-zone transfer charges. |
| `SlotsQuarantined` | A slot failed a safety check. The message names it. |
| `SlotsUnschedulable` | A slot has no eligible node in its zone. |
| `ForeignSlots` | A slot is attached outside this cluster. |
| `CloudAccess` | The controller can read the cloud. When false, the message names the failing call and the identity the controller used. |
| `RouteTablesUntagged` | A route table sends traffic to one of the pool's slots without this cluster's routes tag, so that route never moves to another gateway. The message names each table, route and slot. |
| `UntargetedSlots` | Gateway Load Balancer pools only: slots that cannot take the load balancer's traffic, having no target address tag, or a target address on no slot of the pool. The message names them. |
| `TargetGroupShared` | Gateway Load Balancer pools only: an older pool names the same target group, so this one is refused and takes no load balancer traffic. |
| `TargetGroupMissing` | Gateway Load Balancer pools only: the target group does not exist, or does not have IP targets over GENEVE, so the pool takes no load balancer traffic. Left as it was while the group cannot be read. |
| `EgressAddressMissing` | Pools with `stateSync: Enabled` only: slots without a usable egress address (no `natterjack.io/egress-ip` and `natterjack.io/egress-eip` tags, or an address on no slot of the pool), whose connections end with their gateway. The message names them. |

```sh
kubectl get egresspools
kubectl get egresspool default -o yaml
```

## Policies

Pods are not steered until a policy selects them. Traffic that no policy
selects leaves the way it did before Natterjack, normally through the
subnet's default route.

An `EgressPolicy` (namespaced, short name `egp`) selects pods in its own
namespace:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPolicy
metadata:
  name: payments
  namespace: payments
spec:
  poolName: default
  podSelector:
    matchLabels:
      app: checkout
  serviceAccountNames: [checkout]  # optional; with podSelector, a pod must match both
  excludedCIDRs: [203.0.113.0/24]  # optional
```

A `ClusterEgressPolicy` (cluster-scoped, short name `cegp`) selects pods in
many namespaces and can also steer the nodes' own traffic: the kubelet,
image pulls and host-network pods.

```yaml
apiVersion: natterjack.io/v1alpha1
kind: ClusterEgressPolicy
metadata:
  name: everything
spec:
  poolName: default
  namespaceSelector: {}  # every namespace; leave it unset to select no pods
  nodeTraffic: true
```

When both kinds select a pod, its namespace's `EgressPolicy` wins. Cluster,
VPC and private address ranges are never steered, with or without
`excludedCIDRs`. A policy's `Accepted` condition is true once its pool exists
and the policy is in force.

A pool's public addresses are often allow-listed by partners, so a pool can
say which namespaces' `EgressPolicies` may use it. Unset, every namespace's
may; set, an `EgressPolicy` elsewhere is not accepted (`NamespaceNotAllowed`)
and its pods leave by the default route. Set it on every pool once you let
namespace owners create `EgressPolicies`, or any of them can leave from any
pool's addresses. `ClusterEgressPolicies` are not limited by it: only cluster
administrators create them. The namespace's labels are the boundary, so
whoever may label a namespace may let it use the pool; Kubernetes' built-in
`admin` and `edit` roles cannot change a namespace's labels.

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: payments
spec:
  allowedNamespaces:
    matchLabels:
      natterjack.io/pool-payments: "true"
```

## How a packet leaves

1. A selected pod opens a connection to an internet address.
2. The agent on the pod's node picks one of the live gateways in the pod's
   zone by a hash of the connection, and marks the flow. Every packet of the
   flow then goes to that gateway.
3. The packet is tunnelled to the gateway over GENEVE, or over WireGuard when
   the pool asks for it.
4. In the gateway namespace the packet is translated to the slot's address
   and leaves through the slot. Replies come back the same way.

All of this happens in the Linux kernel, with nftables rules and, under eBPF
data planes, small eBPF programs on the node's uplinks. No packet passes
through a user-space process.

## Failure and repair

Every agent probes every gateway it may use, every 100 ms by default, over
the same tunnel path traffic takes. After three missed probes (about 300 ms),
the agent removes the gateway from its hash: new flows go to another live
gateway in the zone, or to another zone when the zone has none left, and
new connections and retries succeed at once. The flows that were open
through the gateway keep their route to it for `probe.flushAfterMilliseconds`
more (5 seconds by default). If the gateway answers again within that time,
as one whose instance only stalled does, none of them is lost. If it does
not, the agent flushes them. A gateway whose pod is gone or replaced has its
flows flushed at once. The `natterjack.io/gateways-down` condition, which the
controller's route failover below acts on, does not wait for the flush.

A flushed TCP connection cannot go on, because its public source address
would change. The server answers its next packet with a reset, but on AWS
the new gateway's security group drops that reset: its interface never saw
the connection start. So the node resets these connections itself. It
records each TCP connection it flushes, and answers that connection's next
packet from the client with a TCP reset instead of steering it, so the
client fails at once and can reconnect instead of waiting for its own
timeout (about 15 minutes on Linux). Only connections the agent flushed are
reset, and never a new connection's first packet: a connection that reuses
an address and port after its SYN is answered, or one whose conntrack entry
was lost some other way, goes on. A record lasts 15 minutes, which covers
Linux's default retransmission window; a connection that sends nothing for
longer is not reset and times out as before. A node keeps at most 65,536
records at a time (some 3 MB of kernel memory); a flush beyond that is
counted in `natterjack_agent_flushed_connections_unrecorded_total`. UDP and
ICMP flows are not reset: their next packets go through a live gateway.

With [state sync](../state-sync/), open connections through a dead gateway
survive instead, steered, route-table
and load-balanced alike: another gateway of the zone takes over the dead
gateway's public address and its connections, and source nodes send the
dead gateway's steered connections after the address rather than flushing
them.

A gateway instance that is terminated can stop forwarding through its slot
well before it stops answering probes, which keep arriving over its primary
interface while the machine shuts down. The
kubelet's graceful node shutdown marks the node not ready, with the message
`node is shutting down`, as soon as the shutdown starts, and every agent
stops sending new flows to a gateway on such a node from then on. Its open
flows are left alone. Graceful node shutdown is on in the EKS Amazon Linux 2023 node images;
where it is off, such a gateway is noticed when its probes stop.

The slot itself is repaired in the background. When Kubernetes marks the
failed node not ready, the controller detaches the slot and attaches it to
another eligible node in the same zone. That is about 50 seconds with
Kubernetes' default node-monitor grace period. Traffic returns to the zone,
and to the same public address, as soon as the new gateway passes its
self-tests.

Route-table traffic (EC2 instances, Lambda functions, RDS and anything else
that follows the subnet's route table) has no agent to steer it. Its route
targets one slot, so it recovers by moving the route rather than by waiting
for the slot:

- **Agents report what their probes see.** Each agent publishes the
  gateways its probes see as down in its pod's
  `natterjack.io/gateways-down` condition.
- **The controller waits for agreement.** It acts once agents on at least two
  other nodes agree, from at least two zones when the cluster spans several.
  An agent that sees every gateway down is cut off itself, and does not
  count; nor does one whose container is not ready, whose report is from
  before it stopped.
- **The route moves, the slot does not.** The controller points the route at
  another serving slot of the same pool, in the route's zone when one serves
  there. That takes about three seconds at the default probe settings
  (agents in another zone probe the gateway once a second, and two misses
  call it down; then the report, the controller and the route change),
  well before Kubernetes marks the node not ready. The slot itself still waits for Kubernetes, so a wrong verdict
  moves traffic but never takes a working gateway's slot away.
- **The route comes home.** A route that crossed to another zone returns
  once a slot in its own zone serves again.
- **The controller's leader may die with the gateway.** Its standby replica
  takes over once the dead leader's lease expires: 6 seconds by default
  (`controller.leaderElection`). Natterjack keeps the two apart on its own:
  the controller puts a slot on a node with no controller replica whenever
  its zone has one, and controller pods prefer nodes with no gateway. When a
  replica still lands on a gateway node, as can happen while pods roll out,
  the leader evicts it once another replica is ready elsewhere; it is
  rescheduled off gateway nodes. A customer who wants a hard guarantee can
  run gateways on a dedicated, tainted node group (`gatewayNodeSelector` and
  `gatewayTolerations`), which the controller never tolerates.

Only routes in route tables tagged `natterjack.io/routes=<cluster>` or
`natterjack.io/routes-nat64=<cluster>` move (the Terraform module's
`repoint_routes`, on by default). A route to a slot in any other table stays
where it is, and the pool's `RouteTablesUntagged` condition names it. Agents publish a gateway as down at once,
and as recovered only after it has stayed up for 10 seconds, so a gateway
that flaps costs few API writes. Each move is an
event on the pool (`RouteMoved`) and counts in
`natterjack_route_moves_total`.

Behind a Gateway Load Balancer (`routeMode: GatewayLoadBalancer`), routes
point at the zone's endpoint and never move. The load balancer sends each
flow to a target address, a secondary private address on a slot, and keeps
sending it there. So the controller moves the address instead, on the same
agreement as above:

- **A dead gateway's target address moves to a live gateway** of the same
  pool in the same zone, the one holding fewest addresses. Its flows reach
  that gateway within a second or two; the ones open through the dead
  gateway still break, because they carried its public address. With no
  live gateway left in the zone, the address stays and is deregistered: the
  load balancer does not cross zones.
- **The address comes straight home.** As soon as the slot's own gateway
  serves again, its address moves back to it, and the flows the stand-in
  gateway carried for it since break the same way: they carry the
  stand-in's public address, which the returning gateway does not have.
  There is no hold-down before the return. A gateway that keeps failing and
  recovering breaks its flows each time; the agents' 10-second hold before
  they call a gateway recovered is the only damping.
- **A target the load balancer lists as draining is registered again** once
  its gateway serves, without waiting for the drain to end. An `unused`
  target (no listener yet, or a zone the load balancer left) counts as
  registered, and is deregistered like any other when its gateway goes.
- **One target group per pool.** When two pools name the same target group,
  the older keeps it and the other is refused (condition
  `TargetGroupShared`). Deleting a pool, or taking it out of the mode,
  deregisters only its own slots' targets.
- **A slot without a target address is named** in the pool's
  `UntargetedSlots` condition and a Warning event: its gateway may report
  serving, but the load balancer sends it nothing.

A planned disruption is gentler. When a gateway node is cordoned, or tainted
for removal by Karpenter, the cluster autoscaler, the AWS Node Termination
Handler or as out of service, the controller tells its agent to stop taking
new flows. Established flows keep the gateway for `drainSeconds`
before the slot moves.

For a while after a slot moves to another instance, AWS can lose the
packets of a few connections through it, each for up to half a minute,
while the connections around them get through: the EKS drain runs' VPC
flow logs show replies leaving the server and never reaching the slot. A
client retrying a connection keeps its ports and would meet the same loss.
So a gateway forgets the translation of a connection whose SYN has had no
answer for `agent.synRetryAfter` (800 ms): the client's retry, a second
later, leaves on a new port and connects. It does this once per connection.
`natterjack_agent_syn_retries_total{result="retried"}` counts these.

Restarting an agent, as every upgrade does, disrupts nothing. The gateway's
namespace, tunnels, address translation and open flows live in the kernel,
not in the agent, and so does the program that answers probes: it keeps
answering while the agent is gone, and only while the slot can still send
traffic out. The controller holds a restarting agent's slot for a minute,
the new agent picks up its saved assignment from `/run/natterjack`, and
other nodes keep sending flows to the gateway meanwhile. That includes a
node whose own agent restarts at the same time and so never saw the gateway
serve: it goes by the pool's status, where the slot stays active. Open connections
through it stay up. An agent that is down for more than a minute is treated
as failed, and its slot moves as above.
