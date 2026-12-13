---
title: Connection state sync
linkTitle: State sync
weight: 22
description: Keep a dead gateway's established connections alive, with the same public address and port, by syncing its connection state to the other gateways of its zone.
---

Without state sync, a gateway that dies takes its open connections with it.
New connections recover within seconds (a second or two after the probes
agree), but a connection that was open through the dead gateway is reset:
its packets now leave from another gateway's public address, which the
server does not know.

With `stateSync: Enabled`, each gateway streams the state of its
connections to the other gateways of its pool in its zone. When it dies,
one of them takes over its public address, writes its connections into its
own kernel, and carries them on. The server sees the same address and port;
the client sees a pause of a few seconds, then the connection continues. It
works for TCP, UDP and ICMP echo, over IPv4 and NAT64, in both route modes.

It is off by default in v1.2.0: an upgrade changes nothing until a pool
turns it on.

## Turn it on

State sync needs every slot to have an **egress address**: a second
secondary private address on the slot's interface, which carries the slot's
Elastic IP and which the controller can move to another slot of the subnet
without moving the slot itself. The Terraform module and the CloudFormation
templates create it:

```hcl
module "natterjack" {
  # ...
  state_sync = true
}
```

For CloudFormation, set `StateSync` to `"true"` on every slots stack and on
the controller stack. Then turn it on in the pool, as the module's
`egress_pool_route` output says:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: default
spec:
  stateSync: Enabled
```

> **Turning `state_sync` on or off replaces the slots.** AWS has no
> Terraform resource for a secondary address on its own, so a slot made
> without an egress address cannot be given one. Replace them one zone at
> a time, so a zone's traffic moves to another zone while its slots are
> replaced:
>
> 1. `state_sync = true` with `state_sync_zones = []`: the controller gets
>    its policy and the sync port opens; no slot changes.
> 2. Add one zone to `state_sync_zones` and apply with
>    `-replace=` for that zone's slots (the plan's check names them). Its
>    slots get egress addresses; the other zones' keep their Elastic IP on
>    their primary address, and `EgressAddressMissing` names them.
> 3. Repeat for each zone, then drop `state_sync_zones` (null: every zone).
>
> Turning it off goes the same way: remove one zone from
> `state_sync_zones` and replace that zone's slots in the same apply. The
> module removes a slot's egress tags before it associates the Elastic IP
> with the primary address, but without a replacement a controller pass
> that reads the slot in the second between can quarantine it for a pass
> (its Elastic IP is still on the egress address), which moves its
> gateway. With CloudFormation, each zone is its own slots stack: change
> one stack at a time.

What the module and templates do with `state_sync`:

| What | Why |
| --- | --- |
| One more secondary address per slot, tagged `natterjack.io/egress-ip` | The address the gateway translates flows to. Behind a Gateway Load Balancer, of a slot's two secondary addresses the lower is the target address and the higher the egress address. |
| The Elastic IP's allocation ID in `natterjack.io/egress-eip`, the Elastic IP tagged `natterjack.io/cluster` | The controller associates the Elastic IP with the egress address wherever it is, and its role may associate only this cluster's Elastic IPs. Terraform holds no association that would fight it. |
| `ec2:DescribeAddresses`, `ec2:AssignPrivateIpAddresses` and `ec2:AssociateAddress` for the controller | Only on ENIs tagged `natterjack.io/egress=true` and `natterjack.io/cluster=<cluster>`, and Elastic IPs tagged with the cluster. |
| A second security group on each state sync slot (`natterjack-<cluster>-untracked`), admitting all traffic from and to everywhere (`0.0.0.0/0`, and `::/0` with NAT64) | So that EC2 tracks none of the slot's connections: see [Untracked security group](#untracked-security-group). |
| TCP `state_sync_port` (6087) between the gateway nodes' security groups (`state_sync_security_group_ids`, by default every group in `node_security_group_ids`) | The gateways' sync connections. The slots' security group does not admit it: it listens on the node's own address. Pods that share a node security group (the VPC CNI's default) can reach it too; see Trust. |

The agent's port is the chart's `agent.stateSyncPort` (6087; 0 turns state
sync off on every node).

A pool with `stateSync: Enabled` whose slots have no egress address still
works, as before: its `EgressAddressMissing` condition names those slots,
and their connections end with their gateway.

## How it works

**The egress address.** A gateway translates new flows to its slot's
egress address (with the Elastic IP on it) rather than its primary address.
A gateway holds its own egress address, and any it has taken over from a
dead gateway, as addresses of its slot interface.

**Replication.** Each gateway reads its connection tracking events (new,
update, destroy; translated flows only) and sends them, batched every
100 ms, to every other gateway of its pool in its slot subnet: its possible
stand-ins.
Each gateway keeps its peers' connections in memory, by egress address, not
in its kernel. A full resync on every connection and every minute heals a
lost batch.

**Takeover.** When a gateway dies without warning (agents on two nodes
agree it is down, as for route failover, or its node is not ready), the
controller moves every
egress address it held to one live gateway of the same pool in the same
subnet, the one holding the fewest, and associates each Elastic IP with its
address there. Before the stand-in takes an address, it writes that
address's connections into its own connection tracking, with their
translations, so each connection's next packet finds its public address
and port; once it says it holds the address
(`natterjack.io/egress-held` on its agent's pod), the dead slot's routes
(`Direct`) or its target addresses (behind a Gateway Load Balancer) go to it
too, about a second later. The order is the one
measured on AWS: move the private address, take it on the stand-in, then
re-associate the Elastic IP (which does not follow its private address on
its own; about 2 seconds).

**Coming home.** When the dead gateway's slot serves again on another node,
its egress address comes home: its new gateway waits until the stand-in has
synced it every connection of that address (`StateSyncPending`), then
reports, with its data path up, that it waits for the address
(`EgressAway`); it commits those connections and takes the address, and
keeps it, with the routes or target address that came with it, while it
passes its self-tests. Its target address comes with it; in `Direct`
mode the routes the controller moved off the slot (remembered on the
pool, in `natterjack.io/moved-routes`) come home with it in the same pass.
Only the agent serving that slot speaks for it.
The wait is bounded: after `agent.stateSyncWait` (3 minutes; it cannot
be 0, so a gateway never waits for ever) without the stand-in's resync,
the gateway takes the address back anyway, and the connections the
stand-in carried for it end
(`natterjack_agent_statesync_waits_expired_total`).

**Bounded takeover.** A dead slot's routes or target address wait for the
stand-in to say it holds the address at most `controller.takeoverTimeout`
(30 seconds; it normally takes a few), and not at all once the stand-in
stops serving or fails its safety checks (an agent restarting within its
60-second grace is waited for): then they move as they would without
state sync, retried every pass until they have, and the dead gateway's
connections end (`natterjack_takeover_waits_expired_total`, a Warning
`RouteMoved` or `TargetMoved` event). A gateway coming home waits for the
resync of a stand-in whose node is not ready, or that agents see down, as
for any other (at most `agent.stateSyncWait`): it may still be up and
send it. A stand-in whose node is gone is no longer a peer, so there is
nothing to wait for.

**Addresses that cannot be placed.** An egress address that is on no slot
(the interface holding it was deleted) is assigned back to its own slot,
never taken from anything that uses it now; if AWS refuses, the slot's
gateway serves from its primary address with the Elastic IP there until
it can. An egress address or Elastic IP tagged on two slots is neither
moved nor associated; a slot whose address the other slot holds serves
from its primary address, with its own Elastic IP there unless the two
slots name the same one. A failed read of the Elastic IPs leaves them
where they are for that pass; one refused for lack of permission (the
controller's role is missing its state sync policy) also makes the
controller not ready, with the identity it uses, as a refused discovery
does: on any pool whose slots carry egress tags, with or without
`stateSync`. Failover goes on meanwhile; only the Elastic IPs' state is
unknown. `EgressAddressMissing` names each case.

## Untracked security group

A state sync slot must carry a security group that admits all traffic, of
every protocol, from everywhere, and lets it all out, and nothing else:
the module and the templates add one (`natterjack-<cluster>-untracked`).

**Why.** EC2's security groups track connections per network interface,
and let in a reply only to a connection that interface saw start. A
stand-in's interface never saw a taken-over TCP connection start, so with
a tracked group EC2 drops the server's replies before they reach the
stand-in, and the connection ends with its gateway, state sync or not (a
UDP flow survives: any datagram out starts tracking). A group that admits
all traffic in both directions makes EC2 not track the interface's
connections at all ([Untracked
connections](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#untracked-connections)),
and the replies reach the stand-in. A slot of a state sync pool without it
is named in `EgressAddressMissing`; the controller refuses it on a slot of
a pool without state sync (`Quarantined`), and refuses any other group
that admits traffic from outside the VPC, as before.

**Why it is safe.** The filtering moves from EC2 to the gateway, where it
always was: a slot's interface lives in the gateway namespace, which no
other process, host-network pod or kubelet can see or bind to. Its input
and forward chains drop everything that is not a reply to a flow the
gateway let out, and no destination translation is ever configured, so
nothing from the internet reaches a listener or a pod. Before its gateway
moves it there, a slot attached to a node sits in the node's own
namespace, where the agent drops everything addressed to any slot's MAC
(the `natterjack-slots` table), from before any slot is attached.

**A side benefit.** Untracked flows do not use the instance's connection
tracking allowance, which a busy gateway can exhaust
(`conntrack_allowance_exceeded` in the ENA driver's statistics).

**Do not** add any listener on a slot's interface, address or Elastic IP,
or a destination translation to one, or move a slot's interface out of
the gateway namespace: with the group untracked, nothing in EC2 stands in
front of it.

## Trust

A connection written into a gateway's connection tracking is an established
connection, which its forward chain lets through both ways. So a peer is
trusted only to say which connections exist on its own egress addresses:

- **Mutual TLS 1.3.** The controller keeps a small CA in a Secret
  (`<release>-statesync-ca`), creates it the first time a pool needs it, and
  rotates it 30 days before it expires: the new CA first goes into every
  gateway's bundle, and signs only 10 minutes after a pass has given that
  bundle to every gateway (a gateway whose certificate request is refused
  still counts: it got the bundle); the old one is trusted until it
  expires. If that never happens, the new CA signs anyway 7 days before
  the old one expires, once it has been in the bundles for 10 minutes,
  with a Warning (`StateSyncCAPromotedEarly`); if
  the signing CA becomes unusable while a new one is pending, the new
  one signs at once. It
  signs each gateway a 24-hour certificate for the key its agent publishes,
  naming the gateway's node and nothing else, whatever the request asks.
  The agent's key never leaves its memory. A gateway takes sync only from a
  certificate for a node that serves its pool, in its zone, and closes a
  connection whose certificate, or CA, expires while it is open.
- **Only its own addresses.** A peer's connections are kept only for the
  egress addresses the controller says it holds.
- **Only what the gateway would let out itself.** Every connection is
  checked against the gateway's own forward chain: from a cluster node, a
  routed source or the NAT64 translator, to a public destination outside
  the excluded ranges, translated to the egress address being taken over.
  Its timeout is bounded by the gateway's own.
- **Bounded.** Connections are bounded per egress address, never globally,
  so one peer cannot crowd another out; unauthenticated clients cannot hold
  more than a few handshakes, and none from a peer's own address.

The agents run in the host network, so a Kubernetes NetworkPolicy does not
apply to the sync port; the node security groups do, and they admit more
than the gateways: under the VPC CNI a pod shares its node's security
group, so any pod on a node in a group the port is open to can connect to
it. Limiting the port to the gateway nodes' groups
(`state_sync_security_group_ids`) narrows that to pods on gateway nodes.
What protects the port is the protocol: nothing is read before a mutual
TLS handshake with a certificate the controller signed for a node of the
pool, unauthenticated clients hold at most a few handshakes for 3 seconds
each, and the gateways' own addresses have handshake slots no one else can
take.

**What a compromised gateway can do.** A node whose key or agent an
attacker holds can, through its peers, plant only connections for its own
egress addresses that their forward chain would have let out anyway (from
a cluster node or routed source to a public destination outside the
excluded ranges, translated to that address), each for no longer than the
peer's own timeout: on a stand-in, such an entry lets that destination's
replies back to that source and port, as the dead gateway would have. It
cannot plant connections for another gateway's address, from outside the
cluster or to a private or excluded destination, crowd another gateway's
connections out of a peer's memory, or keep syncing once its certificate
expires or the controller stops granting it the address.

## Limits

- **Within a zone.** A private address cannot leave its subnet, and the
  load balancer does not cross zones: a zone's last gateway dying loses its
  connections. A route that fails over to another zone carries new
  connections only, as without state sync.
- **Steered traffic.** Traffic from pods and nodes that agents steer goes to whichever gateway the source node picks for each
  connection; when a gateway dies, its steered connections still end.
- **Connections opened on a stand-in.** In `Direct` mode, while a stand-in
  carries a dead slot's routes it translates new connections to its own
  address; when the routes go home with the slot's address, those
  connections end (the connections from before the failure go on).
- **When the sync cannot run** on a gateway (no certificate yet, its port
  taken: `natterjack_agent_statesync_running` is 0), it still takes over
  and comes home, so traffic keeps flowing; the flows it carries end, as
  without state sync.
- **A gateway drained on purpose** keeps its addresses for the drain window
  and moves with its slot, as before: its connections finish or end with
  the window.
- **Connections the stand-in already has.** A synced connection whose
  translation the stand-in's own connections already use is a conflict: it
  is not written, and it ends. Counted in
  `natterjack_agent_statesync_committed_flows_total{result="conflict"}`.
  One the stand-in has under the same client address and port but another
  translation, not yet answered, is replaced by the synced one (`replaced`):
  that is almost always the same connection's packet that reached the
  stand-in first, and the server knows only the synced translation. A new
  connection that reused the client's port within the old one's lifetime
  would end; telling the two apart would need kernel connection timestamps,
  which are off by default.

## Cost

- **Addresses.** The egress address is a private address: free. The Elastic
  IP is the one the slot always had.
- **Sync traffic.** About 34 bytes per IPv4 TCP connection per change, and
  every connection once a minute per peer: 100,000 connections cost each
  peer about 57 KB/s. It stays in the zone, over private addresses, which
  AWS does not charge for between instances in one Availability Zone.
- **API calls.** Two EC2 calls per moved address (the move and the
  association), on a failure only. In a cluster whose only egress is
  Natterjack they go through the `ec2` interface endpoint it already
  needs; a `gatewayLoadBalancer` pool also needs the
  `elasticloadbalancing` one, with or without state sync (see
  [Install](../install/)).
- **Memory and CPU.** Each gateway holds its peers' connections in memory:
  bounded to 65,536 per egress address.

## What to watch

| Signal | Meaning |
| --- | --- |
| Event `EgressMoved`, `ElasticIPAssociated` on the pool | A dead gateway's egress address and Elastic IP moved to a stand-in, or came home. |
| Event `StateSyncTakeover` on the stand-in's agent pod | How many connections it created, found already there, replaced, refused or lost to a conflict or failure. A warning when any conflicted or failed. |
| `natterjack_agent_statesync_running` | 1 while a gateway syncs. 0 otherwise: on a node that serves no slot, on a gateway whose pool does not sync, and on a gateway that should and cannot (its log says why: no certificate yet, the port taken). Alert on 0 only where a pool with `stateSync: Enabled` has a gateway. |
| `natterjack_agent_statesync_cached_flows` | Peers' connections held for a takeover. |
| `natterjack_agent_statesync_refused_connections_total` | Sync connections refused or closed, by reason (`handshake` for a certificate the gateway does not trust, `expired` for one that expired while connected). |
| `natterjack_egress_moves_total`, `natterjack_egress_associations_total` | The controller's moves and associations, by pool. |
| `natterjack_takeover_waits_expired_total` | A dead slot's routes or target address stopped waiting for its stand-in and moved without its connections. |
| `natterjack_agent_statesync_waits_expired_total` | A gateway coming home stopped waiting for its stand-in's resync; the stand-in's connections of the address ended. |
| Event `StateSyncCARotating`, `StateSyncCARotated` on the CA Secret | A new CA was made and goes to every gateway; ten minutes after every gateway has it, it signs. |
| `natterjack_statesync_ca_rotation_pending_seconds`, Warning `StateSyncCARotationStalled` | A new CA has waited an hour or more to sign: passes keep failing to give every gateway its bundle. 0 when none is pending, no pool syncs, or the CA could not be read that pass (the controller's log says why). |
| Condition `EgressAddressMissing` | Slots whose connections cannot survive their gateway's death, and why. |
