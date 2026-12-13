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
> without an egress address cannot be given one. The plan's check names the
> slots to replace (`terraform apply -replace=...`). Replace them one zone at
> a time: a zone's traffic moves to another zone while its slots are
> replaced.

What the module and templates do with `state_sync`:

| What | Why |
| --- | --- |
| One more secondary address per slot, tagged `natterjack.io/egress-ip` | The address the gateway translates flows to. Behind a Gateway Load Balancer, of a slot's two secondary addresses the lower is the target address and the higher the egress address. |
| The Elastic IP's allocation ID in `natterjack.io/egress-eip`, the Elastic IP tagged `natterjack.io/cluster` | The controller associates the Elastic IP with the egress address wherever it is, and its role may associate only this cluster's Elastic IPs. Terraform holds no association that would fight it. |
| `ec2:DescribeAddresses`, `ec2:AssignPrivateIpAddresses` and `ec2:AssociateAddress` for the controller | Only on ENIs tagged `natterjack.io/egress=true` and `natterjack.io/cluster=<cluster>`, and Elastic IPs tagged with the cluster. |
| TCP `state_sync_port` (6087) between the node security groups | The gateways' sync connections. The slots' security group does not admit it: it listens on the node's own address. |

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
passes its self-tests. Its target address comes with it; in `Direct` mode
the routes the controller moved off the slot (remembered on the pool, in
`natterjack.io/moved-routes`) come home with it in the same pass.

## Trust

A connection written into a gateway's connection tracking is an established
connection, which its forward chain lets through both ways. So a peer is
trusted only to say which connections exist on its own egress addresses:

- **Mutual TLS 1.3.** The controller keeps a small CA in a Secret
  (`<release>-statesync-ca`), creates it the first time a pool needs it, and
  rotates it 30 days before it expires, trusting the old one until then. It
  signs each gateway a 24-hour certificate for the key its agent publishes,
  naming the gateway's node and nothing else, whatever the request asks.
  The agent's key never leaves its memory. A gateway takes sync only from a
  certificate for a node that serves its pool, in its zone.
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
apply to the sync port; the node security groups do.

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

## Cost

- **Addresses.** The egress address is a private address: free. The Elastic
  IP is the one the slot always had.
- **Sync traffic.** About 34 bytes per IPv4 TCP connection per change, and
  every connection once a minute per peer: 100,000 connections cost each
  peer about 57 KB/s. It stays in the zone, over private addresses, which
  AWS does not charge for between instances in one Availability Zone.
- **API calls.** Two EC2 calls per moved address (the move and the
  association), on a failure only.
- **Memory and CPU.** Each gateway holds its peers' connections in memory:
  bounded to 65,536 per egress address.

## What to watch

| Signal | Meaning |
| --- | --- |
| Event `EgressMoved`, `ElasticIPAssociated` on the pool | A dead gateway's egress address and Elastic IP moved to a stand-in, or came home. |
| Event `StateSyncTakeover` on the stand-in's agent pod | How many connections it created, found already there, replaced, refused or lost to a conflict or failure. A warning when any conflicted or failed. |
| `natterjack_agent_statesync_running` | 1 while a gateway syncs. 0 on a gateway that should and cannot: its log says why (no certificate yet, the port taken). |
| `natterjack_agent_statesync_cached_flows` | Peers' connections held for a takeover. |
| `natterjack_agent_statesync_refused_connections_total` | Sync connections refused, by reason (`handshake` for a certificate the gateway does not trust). |
| `natterjack_egress_moves_total`, `natterjack_egress_associations_total` | The controller's moves and associations, by pool. |
| Condition `EgressAddressMissing` | Slots whose connections cannot survive their gateway's death, and why. |
