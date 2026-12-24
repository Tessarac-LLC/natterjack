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
works for TCP, UDP and ICMP echo, over IPv4 and NAT64, in both route modes,
for connections that route tables or a load balancer send to the gateway
and for those that agents steer there from pods and nodes.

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
| A security group, `natterjack-<cluster>-untracked`, admitting all traffic from and to everywhere (`0.0.0.0/0`, and `::/0` with NAT64), attached to no slot | The controller adds it to a slot while its gateway holds it, so that EC2 tracks none of its connections: see [Untracked security group](#untracked-security-group). |
| `ec2:ModifyNetworkInterfaceAttribute` for the controller | To add and remove that group: only on this cluster's egress ENIs, and only this cluster's security groups (the slot group is tagged `natterjack.io/cluster` with `state_sync`). |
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
egress address it held to one live or standing-by gateway of the same pool
in the same subnet, the one holding the fewest (a standby, which holds
none, first), and associates each Elastic IP with its address there. Before the stand-in takes an address, it writes that
address's connections into its own connection tracking, with their
translations, so each connection's next packet finds its public address
and port; once it says it holds the address
(`natterjack.io/egress-held` on its agent's pod), the dead slot's routes
(`Direct`) or its target addresses (behind a Gateway Load Balancer) go to it
too, about a second later. A stand-in takes the dead slot's target address
in its own data path as soon as it is the taker, before the address moves,
so it takes the load balancer's traffic the moment EC2 delivers it there.
Behind a Gateway Load Balancer the path is back later than in `Direct`
mode. How soon AWS's load balancer delivers to a target address that
moved to another interface is AWS's, and not documented; its target
failover (`no_rebalance`, the module's) keeps sending existing flows to a
target that failed its health checks, so they do not wait for it to be
healthy again. A TCP connection's longest gap can be longer than the
path's: it retransmits on an exponential backoff, so it resumes at its
next retransmission after the path is back. The order is the one measured
on AWS: move the private address, take it on the stand-in, then re-
associate the Elastic IP (which does not follow its private address on its
own; about 2 seconds).

Measured on EKS on 2026-12-14, with `stateSync: Enabled`: a pod that no
policy selects held one TCP connection and one UDP flow open for 600 s
through its zone's route, and the gateway they left through died, once
terminated (`aws ec2 terminate-instances`) and once force-stopped
(`aws ec2 stop-instances --force`). The longest gap between answers, for
each mode and case:

| Route mode, IP family | Case | TCP | UDP |
| --- | --- | --- | --- |
| `Direct`, IPv4 | terminate | 3.6 s | 1.7 s |
| `Direct`, IPv4 | stop | 1.8 s | 2.4 s |
| `Direct`, NAT64 | terminate | 2.6 s | 2.8 s |
| `Direct`, NAT64 | stop | 3.7 s | 3.2 s |
| `GatewayLoadBalancer`, IPv4 | terminate | 6.9 s | 5.7 s |
| `GatewayLoadBalancer`, IPv4 | stop | 4.2 s | 4.1 s |

Every gap began 3 to 7 s after the failure, at the takeover, but one: the
6.9 s TCP gap behind the load balancer began 37.6 s after the termination,
while the slot was coming home on its new node (the build measured moved
the address back; none does now, see Standing by); that connection's
longest gap at the takeover was 5.3 s. In every case every TCP message was answered
(5,999 of 5,999), the connection was never reset, and each flow kept one
public source address and port at the receiver from start to end; the
UDP flows had 5,893 to 5,971 of their 5,999 or 6,000 datagrams answered.
With `stateSync: Disabled` (the control), the same termination broke the TCP
connection and gave the UDP flow a new public source in every run.

**Standing by.** A taken-over address stays where it went. Moving it
again would cost its connections a second outage: after an address moves
to another interface, EC2 delivers its traffic to the old interface, or
to neither, for a while (measured on EKS: 2 to 5 seconds, once about 20).
When the dead gateway's slot serves again on another node, its new
gateway holds no egress address. It waits until the stand-in has synced
it every connection of its slot's address (`StateSyncPending`), then
connects through its slot to an address in the VPC
(`agent.selfTest.standbyAddress`, the Amazon DNS server at
`169.254.169.253:53` by default; it has no public address for the
self-test to see), and stands by: its slot shows as `Standby` in the
pool's status, its gateway is not ready and carries no traffic, and its
agent reports `Standby`. Only the agent serving that slot speaks for it.
A standby is the first taker of the next gateway of its subnet that dies:
it holds none of the addresses, and it has every peer's connections. It
takes over only once its slot carries its untracked security group (the
pass after its gateway holds it, about a second): on an interface EC2
still tracks, the replies of every TCP connection it takes over would be
dropped until that connection's next retransmission after the group came
on. It does not wait where the group cannot come (none in the VPC, a
group not tagged for the cluster on the slot, or an addition that
failed, which a Warning reports). A gateway that holds addresses other
than its own translates new connections to the lowest of them, and its
self-test expects that address's Elastic IP. A gateway that took
addresses over keeps them, with their routes or target addresses, while
it passes its self-tests (the first can fail while EC2 moves the
addresses). In `Direct` mode the pool remembers, in
`natterjack.io/moved-routes`, which slot each moved route belongs to, so
each goes on following that slot's address, and goes back to that slot
if it takes its address back over. A standby counts towards its zone's
redundancy (`standbyGateways` in the pool's zone status). The wait for
the resync is bounded: after `agent.stateSyncWait` (3 minutes; it cannot
be 0, so a gateway never waits for ever) the gateway stands by anyway
(`natterjack_agent_statesync_waits_expired_total`), without the
connections of the stand-in that did not resync.

**Steered connections.** A connection that an agent steers (from a pod
or node a policy selects) carries, in its node's connection tracking, the
mark of the gateway it was given, and every gateway of a state sync pool
translates new connections to its own egress address. So the source node
knows which address each of its steered connections left from. When its
probes lose a gateway that had state sync peers, its agent keeps that
gateway's connections where they are, rather than flushing them, and new
connections go to the other gateways at once. As soon as another gateway
holds the dead one's address (the controller moved it there and assigned
it, and its agent says it holds it, the connections committed), the source
node sends the dead gateway's connections there, over the same tunnel it
uses for that gateway's own; when that gateway dies too, they follow the
address to the next the same way. A gateway that holds addresses other
than its own is known by the lowest of them, which its new connections
leave from. The source node trusts only what the controller writes
(the pool and the address in each gateway's assignment) and each
gateway's word about its own data path, under that assignment. Until a
gateway holds the address, their packets are dropped (TCP sends them again; a host-network sender
gets an error), never sent out of the node's own routes, and the dead
gateway's mark takes no new connection. After `agent.steeredTakeoverWait`
(60 seconds; it cannot be 0) with no gateway holding the address, they
are flushed as without state sync, and end
(`natterjack_agent_steered_waits_expired_total`). A dead gateway whose
agent pod is gone keeps its packet mark on each source node until none of
its connections is left there, for at most `agent.steeredGhostMaxAge`
(24 hours), and for at most `agent.steeredGhostMax` (64) such gateways
per node; a live gateway that needs a mark always gets one first. A
connection let go early ends
(`natterjack_agent_steered_ghosts_evicted_total`).

**Bounded takeover.** A dead slot's routes or target address wait for the
stand-in to say it holds the address at most `controller.takeoverTimeout`
(30 seconds; it normally takes a few), and not at all once the stand-in's
node is gone, not ready or seen down, or the stand-in drains, fails its
safety checks or its agent is gone past its 60-second grace: then they
move as they would without state sync, retried every pass until they have, and the dead gateway's
connections end (`natterjack_takeover_waits_expired_total`, a Warning
`RouteMoved` or `TargetMoved` event). A stand-in testing its slot with the
addresses it took (a standby, whose first self-test can fail while EC2
moves them) is waited for within the same timeout. A gateway standing by waits for
the resync of a stand-in whose node is not ready, or that agents see down,
as for any other (at most `agent.stateSyncWait`): it may still be up and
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

While its gateway carries it, a state sync slot carries a security group
that admits all traffic, of every protocol, from everywhere, and lets it
all out, and nothing else. The module and the templates create it,
`natterjack-<cluster>-untracked`, tagged `natterjack.io/cluster` and
`natterjack.io/untracked=true`, and attach it to no slot: the controller
adds it to a slot only while the slot's gateway holds the interface in its
gateway namespace, and takes it off otherwise.

Every group of exactly that shape with both tags is the cluster's,
however many a VPC has. The Terraform module makes one per VPC; each
CloudFormation slots stack makes its own (so each zone's stack stands,
and is deleted, alone), tagged `natterjack.io/subnet` with its subnet.
The controller gives a slot the one tagged for its subnet, or else the
lowest ID, and takes every one of them off a slot that is not held. A
held slot carrying another (another zone's, after a slot moved, say) has
it swapped for its own in one change, so no stack's group stays on
another stack's slot. A slot carrying any of them is not quarantined for
it. Two slots stacks in one subnet each tag their group with it; their
slots are given the lower ID's, so delete the other stack first, or take
the slots of the one being deleted out of service before deleting it.

**Why.** EC2's security groups track connections per network interface,
and let in a reply only to a connection that interface saw start. A
stand-in's interface never saw a taken-over TCP connection start, so with
a tracked group EC2 drops the server's replies before they reach the
stand-in, and the connection ends with its gateway, state sync or not (a
UDP flow survives: any datagram out starts tracking). A group that admits
all traffic in both directions makes EC2 not track the interface's
connections at all ([Untracked
connections](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html#untracked-connections)),
and the replies reach the stand-in.

**When it is on.** Only while the slot is held: its node is ready, agents
on other nodes do not see its gateway down, its agent runs, and the agent
says its gateway namespace holds the slot's interface with its data path
applied (the `natterjack.io/slot-held` condition on its pod). An agent
withdraws that claim when it starts, before it applies anything, and the
controller does not believe a claim made before the agent's container
last started (a node that rebooted while the API server was out of its
reach). The controller takes the group off before it detaches a slot, and
as soon as any of those stops: a node that dies or reboots is seen down
by its peers' probes within about two seconds, and its agent's container
is not ready again until the agent runs, so the group is off long before a
rebooted host could configure the interface.

One slot keeps it a little longer: a slot leaving a node that is not ready
(or whose node is gone), once nothing of it is left for the internet to
reach. Its egress address moves to the stand-in in the same pass, and it
has no public address of its own (no Elastic IP on its primary address,
no IPv6 address). It keeps the group until EC2 has detached it, a detach
the controller forces, then loses it before it is attached anywhere.
Taking the group off while EC2 still had the dead slot attached stalled a
taken-over TCP connection on EKS for 26 to 28 seconds: its packets left
the stand-in and none reached the server until the detach finished. While
the group stays, the slot's private address admits, besides the VPC that
every slot admits, only what the VPC routes to it from elsewhere (a
peering, a VPN), for the seconds the forced detach takes. If its egress
address cannot be moved off, the group comes off in that same pass, as
for any slot. Taking it off is retried
if it fails (a Warning `UntrackedGroupFailed`, and a pass again within
10 seconds); a failure does not fail the pass, so every other timed step
(an agent's grace, a drain's deadline, a route waiting for its stand-in)
keeps its own timing. A dead node's
slot is still detached, as failover must not wait, but no slot carrying
the group is attached anywhere: it stays `Pending` ("waiting for its
untracked security group … to come off") and the next free slot of its
zone takes the node meanwhile. A slot stuck that way shows as that
status, the Warnings, and
`natterjack_untracked_group_changes_total{result="failed"}` rising, and
`natterjack_untracked_slots_unheld` above 0: the slots, by pool, that carry
the group while no gateway holds them, which a working controller brings
back to 0 within a pass. The chart ships no alerting rules, so alert on
these yourself, for example:

```yaml
- alert: NatterjackUntrackedSlotUnheld
  expr: max by (pool) (natterjack_untracked_slots_unheld) > 0
  for: 1m
  labels: {severity: critical}
  annotations:
    summary: "A state sync slot of pool {{ $labels.pool }} admits all traffic while no gateway holds it"
```

A stand-in
already carries it, as it is held; a slot back on a new node gets it once
its new gateway holds it, before it stands by and can take an address over.
`natterjack_untracked_group_changes_total` counts the changes.

**When the controller cannot take it off in time.** All of the above
needs a running controller with a leader. While there is none (its pods
down, or the API server out of reach), nothing takes the group off a slot
whose node reboots: if the host brings the interface up before the
gateway takes it, it holds an interface EC2 does not filter, until the
controller runs again. The same holds while the leader is on the node
that rebooted, until another replica takes the lease (the chart's
`leaseDuration`, 6 seconds, and the standby's next pass; the chart's
anti-affinity keeps replicas on different nodes only where it can). A node
whose peers cannot see it down (fewer than two other nodes reporting
probes, or a single zone) is taken off only when Kubernetes marks it not
ready, about 40 seconds. In each case the agent's host-namespace guard
(below) still drops traffic to the slot's MAC once the agent runs; before
it does, the host's own configuration decides. Only a controller that runs
again reports it: alert also on the controller being down (no leader, or
no replica ready), as `natterjack_untracked_slots_unheld` is the
controller's own gauge and stops while it does.

**Why it is safe.** While the group is on, the slot's interface lives in
the gateway namespace, which no other process, host-network pod or kubelet
can see or bind to. Its input and forward chains drop everything that is
not a reply to a flow the gateway let out, and no destination translation
is ever configured, so nothing from the internet reaches a listener or a
pod. While a slot sits in a node's own namespace (just attached, or after
a reboot, before its gateway takes it), the group is off, and EC2 admits
only replies, as for any slot. The agent also drops, in the node's own
namespace, everything addressed to any slot's MAC (the `natterjack-slots`
table, applied first on every pass, from every pool's slot list and the
node's own assignment); it matches unicast frames only, so a broadcast or
multicast frame on the slot's subnet still reaches the host, which in a
VPC only the subnet's own hosts can send. After a takeover, an off-path
host that guesses a connection's four addresses and ports can send
packets the stand-in's connection tracking accepts as that connection's:
at most disrupting it, as it could have with the gateway that died.

**Other refusals.** A state sync slot in a VPC without the group is named
in `EgressAddressMissing` (its TCP connections end with its gateway). A
slot of a pool without state sync never needs it: the controller takes it
off and names the slot in `EgressAddressMissing` until it is off, which is
also what happens to every slot when a pool turns `stateSync` off. A
security group that is not tagged `natterjack.io/cluster` for this
cluster, on a state sync slot or on any slot carrying the untracked
group, keeps the controller from writing the slot's groups at all (its
policy allows only the cluster's groups in the change): it tries no
change to that slot, which would fail every pass, and names the slot in
`EgressAddressMissing` until it is fixed; every plan of the module warns
of it too. A slot that still carries the untracked group that way is
attached nowhere. If it is the slot's own
group (a stack or module built without state sync leaves it untagged),
tag it `natterjack.io/cluster` with the cluster's name; any other, take
off the slot. Any other group admitting traffic from outside the VPC
quarantines the slot, as before.

**The controller's permission.** `ec2:ModifyNetworkInterfaceAttribute`,
on network interfaces tagged `natterjack.io/egress=true` and
`natterjack.io/cluster`, with security groups tagged
`natterjack.io/cluster`. The action can change other attributes of those
interfaces as well (its description, source/destination check, the
attachment's delete-on-termination); IAM's `ec2:Attribute` condition key
could limit it to the security groups, but AWS documents the key, not the
value EC2 sends for this action, and a wrong value would deny every
change, so the policy does not use it. Per AWS's Service Authorization
Reference the network interface is the action's only required resource;
the policy grants no instance or subnet. Whether EC2 also authorizes the
attached instance or the subnet for this change is not documented; the
EKS suite exercises it, asserting through EC2 that held slots carry the
group. The controller reads a
slot's groups and writes them whole, as EC2 has no call that adds or
removes one: a change someone else makes in between is undone. Only the
leader writes them.

**A side benefit.** Untracked flows do not use the instance's connection
tracking allowance, which a busy gateway can exhaust
(`conntrack_allowance_exceeded` in the ENA driver's statistics).

**Do not** add any listener on a slot's interface, address or Elastic IP,
or a destination translation to one, move a slot's interface out of the
gateway namespace, or attach the untracked group yourself: while it is
on, nothing in EC2 stands in front of the slot. Terraform leaves the
slots' security groups to the controller after creating them
(`ignore_changes`, which Terraform cannot make depend on `state_sync`,
so it holds for every install); a check in every plan and apply warns
when a slot carries a group the module did not give it. A CloudFormation
stack update leaves them as they are.

**Turning state sync off with Terraform.** Set the pools' `stateSync` to
`Disabled` first, and wait until no slot carries the group (the
`EgressAddressMissing` condition no longer names one): the controller
takes it off. Then apply `state_sync = false`, which deletes the group;
EC2 refuses to delete a group still on an interface. With CloudFormation,
the same, stack by stack.

**Upgrading from a build before the controller attached it.** Such a build
attached the group to every state sync slot itself, without the
`natterjack.io/untracked` tag. Apply the module (or update the stacks)
first: it tags the group in place, keeping its name and description, and
leaves the slots' groups to the controller. A controller that meets the
untagged group on a slot quarantines the slot, as for any group admitting
the internet; it does not take a group by its name, which anyone who can
create a group can choose.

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
- **Steered traffic a source node did not see served.** A source node
  follows only gateways its agent saw serve with state sync, and only once
  its own probes lose them: an agent that started after the gateway died
  (without its state from `/run/natterjack`), or a gateway taken away
  while this node still reaches it (its kubelet lost, say), ends those
  connections as without state sync. A gateway drained on purpose is not
  followed either.
- **Two takeovers at once.** A standby that takes over while EC2 is still
  moving the addresses (the first self-test fails) holds them through its
  self-tests; one whose path to the internet is broken keeps them, as any
  gateway keeps its own, until agents see it down or its node goes.
- **When the sync cannot run** on a gateway (no certificate yet, its port
  taken: `natterjack_agent_statesync_running` is 0), it still takes over
  and stands by, so traffic keeps flowing; the flows it carries end, as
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
| Event `EgressMoved`, `ElasticIPAssociated` on the pool | A dead gateway's egress address and Elastic IP moved to a stand-in. |
| Slot state `Standby`, `standbyGateways` in the zone status | A dead gateway's slot back on a node, holding no address, ready to take over. |
| Event `StateSyncTakeover` on the stand-in's agent pod | How many connections it created, found already there, replaced, refused or lost to a conflict or failure. A warning when any conflicted or failed. |
| `natterjack_agent_statesync_running` | 1 while a gateway syncs. 0 otherwise: on a node that serves no slot, on a gateway whose pool does not sync, and on a gateway that should and cannot (its log says why: no certificate yet, the port taken). Alert on 0 only where a pool with `stateSync: Enabled` has a gateway. |
| `natterjack_agent_statesync_cached_flows` | Peers' connections held for a takeover. |
| `natterjack_agent_statesync_refused_connections_total` | Sync connections refused or closed, by reason (`handshake` for a certificate the gateway does not trust, `expired` for one that expired while connected). |
| `natterjack_egress_moves_total`, `natterjack_egress_associations_total` | The controller's moves and associations, by pool. |
| `natterjack_takeover_waits_expired_total` | A dead slot's routes or target address stopped waiting for its stand-in and moved without its connections. |
| `natterjack_agent_steered_followed_gateways` | On a source node, dead gateways whose steered connections wait for their address (`state="waiting"`) or follow it (`state="following"`); `ghost="true"` for those whose agent pod is gone. |
| `natterjack_agent_steered_ghosts_evicted_total` | On a source node, dead gateways whose packet marks it let go while steered connections still carried them (`reason`: `mask-full`, `cap`, `age`); those connections ended. `mask-full` says to widen `agent.markMask`. |
| `natterjack_agent_steered_waits_expired_total` | On a source node, dead gateways whose steered connections stopped waiting for their address and ended. |
| `natterjack_agent_statesync_waits_expired_total` | A gateway standing by stopped waiting for its stand-in's resync; it stands by without the connections it did not get. |
| Event `StateSyncCARotating`, `StateSyncCARotated` on the CA Secret | A new CA was made and goes to every gateway; ten minutes after every gateway has it, it signs. |
| `natterjack_statesync_ca_rotation_pending_seconds`, Warning `StateSyncCARotationStalled` | A new CA has waited an hour or more to sign: passes keep failing to give every gateway its bundle. 0 when none is pending, no pool syncs, or the CA could not be read that pass (the controller's log says why). |
| Condition `EgressAddressMissing` | Slots whose connections cannot survive their gateway's death, and why. |
