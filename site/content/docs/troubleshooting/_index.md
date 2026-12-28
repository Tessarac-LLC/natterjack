---
title: Troubleshooting
weight: 35
description: What each condition, slot state and agent status means, and what to do about it.
---

Start with [`natterjack doctor`](../doctor/). It reads everything on this
page and names what to fix. Then look at the pool:

```sh
kubectl get egresspool default -o yaml      # conditions and the slot table
kubectl describe egresspool default         # recent events
```

Every slot that is not `Active` carries a `reason` in plain language. Most
problems are explained there. This page lists each condition and reason,
what causes it and what to do.

## Pool conditions

### Ready

| Status | Reason | Meaning |
| --- | --- | --- |
| True | `GatewaysReady` | At least one gateway serves its slot. |
| False | `NoReadyGateway` | No gateway serves. Selected traffic has no way out except the bootstrap route. |

When `Ready` is False, read each slot's `state` and `reason`
([below](#slot-states)). Usually every slot has the same cause: the
controller cannot read the cloud (see `CloudAccess`), no node is eligible,
or every slot failed its safety checks.

### Degraded

`True` with reason `ZoneRedundancy` means a zone has no ready gateway, or
only one. With one gateway, losing that node sends the zone's traffic to
other zones until its slot moves; with none, it already does. Give each zone
at least two slots (the Terraform module's `slots_per_subnet`, default 2)
and at least two eligible nodes. If a zone still has a single gateway, look
for `Unschedulable` or `Spare` slots there. Reason `Redundant` is the
healthy state.

### CrossZoneEgress

`True` with reason `ZoneWithoutGateway`: a zone with nodes has no ready
gateway, so its traffic leaves through other zones. It still works, but
inter-zone data transfer is charged per GB. Fix the zone's slots as for
`Degraded`. A zone with nodes and no slot at all needs a public subnet and a
slot there.

The condition reflects the gateways' own readiness. A node can also send a
zone's traffic elsewhere when its probes cannot reach that zone's gateways
through the tunnel; its agent then logs `gateway unreachable from this node`
and `no live gateway in this node's zone`, and logs again when that ends.
`natterjack_agent_gateways_down` counts the gateways a node sees as down.

### CloudAccess

`False` with reason `CloudCallFailed` means the controller cannot list slots
from the cloud. The message carries the failing call and the cloud's error,
for example:

```text
discover slots: describe network interfaces: operation error EC2: ...
AccessDenied ... (the controller authenticates as
system:serviceaccount:natterjack:natterjack-controller; the cloud role must
trust that subject and carry the Natterjack policy)
```

Gateways that are already running keep serving: the agents do not need
the cloud. But no slot is attached or moved until access returns, so a
failed node is not replaced. The controller's readiness check also fails,
so its pods show not ready.

Check, in order:

1. **The identity.** With EKS Pod Identity, an association must exist for
   the controller's namespace and ServiceAccount, and the
   `eks-pod-identity-agent` add-on must run. With IRSA, the ServiceAccount
   needs the `eks.amazonaws.com/role-arn` annotation, and the role's trust
   must name the cluster's OIDC provider and that exact subject. A changed
   namespace or release name changes the subject.
2. **The role's policy.** It must be the one the Terraform module creates,
   for this `cluster_name`. The chart's `clusterName` must match it.
3. **The region.** `controller.aws.region` must be the cluster's region.
4. **The network.** In a VPC without a NAT gateway, the controller reaches
   EC2 and STS through the bootstrap route or VPC endpoints.
5. **The pod's credentials.** EKS gives a pod its credentials when the pod
   is created. A controller pod created before its Pod Identity association
   or IRSA annotation has none, and restarting its container does not help.
   Its readiness check reports `no cloud credentials`, and the error ends
   with `this pod has no workload identity`. A new pod is not ready until
   it has found credentials, so a rollout of pods without them stalls and
   the running replicas keep working. Recreate the pods:

   ```sh
   kubectl -n natterjack rollout restart deploy/natterjack-controller
   ```

   A new association can take a few seconds to apply to new pods; if a pod
   still reports no workload identity, restart again.

Every controller replica checks its own credentials every 15 seconds, and a
replica without them is not ready. A leader that has had none for two
minutes gives up leadership, so a replica that has them takes over; the
leader's container restarts, which shows in its restart count.

The condition clears by itself once a call succeeds; restart the controller
to retry at once.

### SlotsQuarantined

`True` with reason `SafetyCheckFailed` lists slots that failed a safety
check. With `safetyChecks: Enforce`, the default, a quarantined slot is
detached and never used until it passes. Each slot's `reason` names every
failing check:

| Reason | Fix |
| --- | --- |
| `security group sg-… allows inbound traffic from outside the VPC; a slot's security groups may admit only the VPC's own IPv4 and IPv6 blocks, or, for a state sync slot, all traffic from everywhere and nothing else (untracked)` | Remove every inbound rule whose source is not an IPv4 CIDR inside one of the VPC's associated blocks: wider CIDRs, IPv6 ranges, prefix lists and security groups. A security group the controller cannot read counts as open. A state sync slot's untracked group must admit all protocols from `0.0.0.0/0` (and `::/0` or not), let all traffic out to `0.0.0.0/0`, and have no other rule. |
| `EgressAddressMissing`: `it carries the untracked security group …, which only a slot of a pool with stateSync Enabled may` | The controller is taking it off; it clears once off. If it stays, see the `UntrackedGroupFailed` event (the controller's role needs `ec2:ModifyNetworkInterfaceAttribute`). |
| `EgressAddressMissing`: `no untracked security group … exists in its VPC` | A state sync slot whose VPC has no group tagged `natterjack.io/cluster` and `natterjack.io/untracked=true` of the untracked shape: its TCP connections end with its gateway. Apply the module with `state_sync` (or the slots stack with `StateSync`), which creates it. |
| Event `UntrackedGroupFailed` | The controller could not add or remove a slot's untracked group; it retries every pass. Removal failing does not delay failover. |
| `the ENI has no security group` | Attach the module's empty security group. |
| `no Elastic IP is associated with the ENI` | Associate one. The module does this. |
| `source/destination check is enabled; it must be disabled for a gateway` | Disable it: a gateway forwards traffic that is not its own. |
| `tag node.k8s.amazonaws.com/no_manage=true is missing, so the VPC CNI could use the ENI for pods` | Add the tag. Without it the VPC CNI may assign pod addresses to the slot. |
| `interface type is "…"; only a plain ENI can be a slot` | Use a plain ENI, not an EFA or trunk interface. |
| `the ENI is managed by an AWS service` | Use an ENI you created. |
| `subnet subnet-… has no 0.0.0.0/0 route to an internet gateway` | Put the slot in a public subnet. |
| `subnet subnet-… has no IPv4 CIDR block` | Use a subnet with IPv4. |
| `claimed by more than one EgressPool (a, b); give it a natterjack.io/pool tag` | Tag the slot with the one pool that should own it. |

`safetyChecks: Warn` keeps failing slots in use and appends the failures to
their reason. Use it only to keep traffic flowing while you fix a check.

### SlotsUnschedulable

`True` with reason `NoEligibleNode` lists slots that have no node to run on in
their zone. The slot's reason gives the refusal for every node:

```text
no eligible node in zone us-east-1a (ip-10-0-1-5: already a gateway;
ip-10-0-1-9: no free network interface slot; ip-10-0-1-12: node
ip-10-0-1-12 does not match gatewayNodeSelector role=egress)
```

| Per-node reason | Meaning |
| --- | --- |
| `already a gateway` | A node serves one slot at a time. Add nodes or remove slots. |
| `not ready` | The node is not Ready. |
| `no agent` / `agent not ready` | The agent pod is missing or not ready on that node; see [the agent](#the-agent). |
| `no free network interface slot` | The instance is at its interface limit, so attaching was refused. The node is avoided for ten minutes, then tried again. Use a larger instance type or fewer interfaces per node. |
| `node … does not match gatewayNodeSelector k=v` | Label nodes to match, or widen the selector. |
| `node … has taint …, which gatewayTolerations do not tolerate` | Add a toleration to the pool. |
| `node … is not Linux` | Gateways run on Linux nodes only. |
| `node … is cordoned`, `… is being deleted`, `Karpenter is removing node …`, `the cluster autoscaler is removing node …`, `AWS Node Termination Handler is removing node …`, `node … is out of service` | The node is leaving; the slot goes elsewhere. |

`no nodes in zone …` means the zone has a slot but no node with an agent.

### ForeignSlots

`True` with reason `AttachedOutsideCluster`: a slot tagged for this cluster
is attached to an instance that is not one of its nodes. Natterjack never
detaches it, because it might be in use. Detach it yourself if that instance
should not have it; the controller then takes it over. A foreign slot's
address is left out of `status.publicIPs`.

### UntargetedSlots

Only on a `GatewayLoadBalancer` pool. `True` with reason `NoTargetAddress`
names slots that cannot take the load balancer's traffic: one with no
`natterjack.io/target-ip` tag, or one whose target address is on no slot of
the pool (removed from the ENI by hand, or moved to an ENI of another pool).
Such a slot's gateway may still report serving: it carries steered traffic,
but the load balancer sends it nothing. The Terraform module and
`slots.yaml` tag every slot they create; re-tag it with its secondary
private address, or put the address back with
`aws ec2 assign-private-ip-addresses --allow-reassignment`. A Warning event
with the same text is recorded when the list changes.

### TargetGroupMissing

Only on a `GatewayLoadBalancer` pool. `True` with reason `TargetGroupMissing`:
the pool's `targetGroupARN` names a target group that does not exist, or one
that cannot carry a pool because it does not have IP targets over GENEVE.
The message has the error. The pool's gateways take no load balancer traffic
and nothing is registered until the spec names a usable group (the Terraform
module's `target_group_arn` output). A Warning event is recorded when it
starts. A group that merely failed to read (throttling, a denied call) does
not set this: the gateways keep what they have, and a
`TargetGroupUnreadable` event names the error.

### TargetGroupShared

Only on a `GatewayLoadBalancer` pool. `True` with reason `TargetGroupShared`:
an older pool names the same `targetGroupARN`. A target group belongs to one
pool, because the load balancer would otherwise hand either pool's flows to
the other's gateways, with the other pool's public addresses. The older pool
keeps the group; this one is refused: nothing of it is registered and its
gateways take no load balancer traffic until its spec names a target group
of its own. A Warning event is recorded when it starts.

### RouteTablesUntagged

`True` with reason `MissingRoutesTag`: a route table sends traffic to one of
the pool's slots but carries neither `natterjack.io/routes=<clusterName>`
nor `natterjack.io/routes-nat64=<clusterName>`. The message lists each
table, route and slot, for example `rtb-0abc (0.0.0.0/0 to eni-0def)`. The
controller may not repoint those routes, so when that slot's gateway stops,
the traffic waits for the slot to move to another node (tens of seconds)
instead of moving to another gateway in about a second. A Warning event with
the same reason is recorded each time the list changes.

The usual cause is Terraform managing the route table and the Natterjack
module tagging it: the route table's next apply removes the tags. Add
`ignore_tags` for `natterjack.io/routes` and `natterjack.io/routes-nat64` to
the provider that manages the route table, then apply again; the module puts
the tags back, and the condition clears at the next reconcile. The
[module's README](https://github.com/Tessarac-LLC/natterjack/tree/main/deploy/terraform/aws#route-tables-terraform-already-manages)
explains why and lists the alternatives. With CloudFormation, add the tags to
the route table's `Tags` in the stack that owns it.

`True` is also what you see with `repoint_routes = false`, or a table you
route to a slot on purpose without letting the controller change it: the
condition then describes the setup you chose. Reason `None` is the state in
which every such route can fail over.

## Slot states

| State | Meaning | Usual reasons |
| --- | --- | --- |
| `Pending` | Valid, not yet on a node | `detaching from an instance whose node is gone`; `detaching from instance …` (the cloud has not finished a detach; reported as `DetachFailed` after 2 minutes); `moving off node …, which is not ready`, `…, which has no agent`, `…, which already serves slot …`; `moved off node …: <why>` |
| `Attaching` | Attached; the gateway has not yet passed its self-test | `waiting for the gateway to report ready`; `the agent on node … is restarting; the slot moves if it is not back in 45s` |
| `Active` | Serving | Empty; with `safetyChecks: Warn`, the checks it fails |
| `Standby` | Up, holding no egress address (state sync) | `its egress address … is on slot …, which took it over and carries its flows; this slot takes over the next gateway of its subnet that dies` |
| `Draining` | Leaving its node; established flows continue | `node … is cordoned; moving in 12s`, or any leaving reason above |
| `Spare` | Healthy, held back | `zone … already has maxGatewaysPerZone gateways` |
| `Quarantined` | Failed a safety check | See [SlotsQuarantined](#slotsquarantined) |
| `Unschedulable` | No eligible node | See [SlotsUnschedulable](#slotsunschedulable) |
| `Foreign` | Attached outside the cluster | See [ForeignSlots](#foreignslots) |

A slot stuck in `Attaching` waits for its gateway's self-test; read the
`natterjack.io/gateway-ready` condition of that node's agent pod. With
state sync, a gateway that holds no egress address reports
`StateSyncPending` until its peers have synced it their connections, then
`StandbyTestPending` or `StandbyTestFailed` until it reaches
`agent.selfTest.standbyAddress` through its slot, then `Standby`.

## Events

The controller records events on the pool:

| Reason | Type | When |
| --- | --- | --- |
| `SlotActive`, `SlotPending`, `SlotAttaching`, `SlotDraining`, `SlotSpare` | Normal | A slot changes state; the message carries its node and reason |
| `SlotQuarantined`, `SlotUnschedulable`, `SlotForeign` | Warning | As above |
| `SlotAttached`, `SlotDetached` | Normal | An attach or detach succeeded, with the reason for a detach |
| `AttachFailed`, `DetachFailed` | Warning | The cloud refused, or a detach has not finished after 2 minutes; the message has its error |
| `UnclaimedSlots` | Warning | Slots of this cluster that no pool claims, or slots tagged for another cluster |
| `RouteTablesUntagged` | Warning | A route table sends traffic to the pool's slots without this cluster's routes tag; the message names the tables (cut at 1 kB; the condition has the full list) |
| `RouteMoved` | Normal | A route-table entry moved off a slot whose gateway stopped serving, or back to its zone; the message names the table, the route, both slots and why |
| `RouteMoveFailed` | Warning | The cloud refused to repoint a route; the message has its error |
| `TargetMoved` | Normal | Behind a Gateway Load Balancer, a slot's target address moved off a slot whose gateway stopped serving, or back to its own slot; the message names the address, both slots and why |
| `TargetMoveFailed` | Warning | The cloud refused to move a target address; the message has its error |
| `TargetsRegistered`, `TargetsDeregistered` | Normal | Target addresses were registered in, or deregistered from, the pool's target group, with why; `TargetsDeregistered` also when the pool is deleted or leaves the mode or its target group |
| `RegisterTargetsFailed`, `DeregisterTargetsFailed` | Warning | The cloud refused a registration change; the message has its error |
| `TargetGroupUnreadable` | Warning | The pool's target group could not be read this pass (throttling, a denied call); its targets and the gateways' sources are left as they are |
| `TargetGroupMissing` | Warning | The pool's target group does not exist or cannot carry a pool; see [TargetGroupMissing](#targetgroupmissing). Once per change |
| `TargetGroupShared` | Warning | An older pool names the same target group; see [TargetGroupShared](#targetgroupshared). Once per change |
| `NoTargetAddress` | Warning | Slots that cannot take the load balancer's traffic; see [UntargetedSlots](#untargetedslots). Once per change |

And on its own pods, when one runs on a gateway node, where the node's death
would also make route-table failover wait for a new leader:

| Reason | Type | When |
| --- | --- | --- |
| `ControllerMoved` | Normal | A replica was evicted off a gateway node; another, ready on a node without a gateway, leads |
| `ControllerMoveRefused` | Warning | The eviction was refused, by the PodDisruptionBudget (expected while a replica is not ready) or by admission or RBAC (a fault); retried after a wait that doubles, up to 30 minutes |
| `ControllerOnGateway` | Warning | A replica on a gateway node is left there: no other replica is ready on a node without a gateway, or no node it can be scheduled on is free of gateways. Once per replica and reason |

`natterjack_controller_on_gateway` is 1 while a replica runs on a gateway
node, as the leader sees it (standbys report 0, so alert on the `max()`
across replicas), and `natterjack_controller_evictions_total` counts attempts by result:
`evicted`, `budget`, `denied` (alert on it) or `error`.

A replica is rescheduled with the chart's anti-affinity, which only prefers
nodes without a gateway. If its replacements keep landing on gateway nodes,
the leader keeps moving them, after waits that double to 30 minutes and then
every 30 minutes, and a new leader starts the waits over. To place the
controller firmly, run gateways on dedicated, tainted nodes
(`gatewayNodeSelector` and `gatewayTolerations`) or set a required
`controller.affinity`.

`UnclaimedSlots` usually means a slot has a `natterjack.io/pool` tag that names
no pool, or the pool requires a tag the slot lacks. Slots tagged for another
cluster are ignored; if they are meant for this one, fix their
`natterjack.io/cluster` tag to match `clusterName`.

`RouteMoveFailed` with `UnauthorizedOperation` means the route table lacks the
`natterjack.io/routes=<clusterName>` (default route) or
`natterjack.io/routes-nat64=<clusterName>` (NAT64 route) tag the controller's
policy requires: set `repoint_routes = true` in the Terraform module, or tag
the table yourself. A
route in an untagged table never moves; it waits for its slot to move, and
the pool says so in [RouteTablesUntagged](#routetablesuntagged).

## The agent

Each agent reports on its own pod. There are no node conditions.

```sh
kubectl -n natterjack get pods -l app.kubernetes.io/component=agent -o wide
kubectl -n natterjack get pod <agent> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

### natterjack.io/dataplane-ready

`True`, reason `Applied`: the node's routing, marks and tunnels are in place.
`False`, reason `ApplyFailed`: the message is the error. The agent pod stays
not ready until the first apply succeeds, and the node's traffic is not
steered.

| Message | Fix |
| --- | --- |
| `net.ipv4.conf.all.rp_filter is 1 (strict); set it to 0 or 2, as EKS AMIs do` | Set it to 0 or 2 on the node, for example in the launch template's user data. Strict mode drops steered replies. |
| `net.ipv4.ip_forward must be 1 on a Kubernetes node` | Enable forwarding. |
| `… this kernel's GENEVE devices cannot carry IP packets; the agent needs Linux 5.18 or later` | Use a newer AMI (Amazon Linux 2023, Bottlerocket). See [Compatibility](../compatibility/). |
| `… the kernel has no WireGuard (Linux 5.6 or later, module wireguard)` | Load the module or use `tunnel: Geneve`. |
| `… the kernel has no tcx (Linux 6.6 or later)` | Only the eBPF fast path needs tcx. Set `agent.steering=nftables`, or use a newer kernel. |
| `other rules on the node use the agent's mark bits 0x…, so steering would fail: …; set agent.markMask to bits none of them use` | Another component uses the same packet-mark bits; the message names the rule. Pick free bits for `agent.markMask` (with Calico, `"0x00003f00"`). |
| `policy routing rules sort ahead of the agent's (priority …) and can route steered traffic past its gateways: …; set agent.rulePriority below …` | A rule that picks a route by source, by incoming interface, or by a mark restored from the connection mark on every packet comes before the agent's, so steered pod traffic would follow it, usually the node's default route, instead of the agent's choice of gateway. The AWS VPC CNI's rules are at 1024 and 1536, after the default of 1000. Set `agent.rulePriority` below the rule the message names. |
| `node has no IPv4 address`, `no interface has the node address …` | The node needs an IPv4 InternalIP on an interface. |
| `pin gateway namespace at … (is the state directory a shared host mount?)` | The chart mounts the state directory from the host. Restore its default if it was changed. |

Each apply updates the agent's nftables tables in place, so that no packet
meets them half replaced. Should the kernel refuse that, the agent logs
`the kernel refused to update the agent's tables in place; replacing them
whole`, replaces the tables whole, and counts it in
`natterjack_agent_nftables_refresh_fallbacks_total`. The data path still
works, but each such apply may drop a new connection. A count above 0 is
worth a report, with the node's kernel version and that log line.

When it flushes the flows of a gateway that failed, or that is gone or
replaced, the agent records the TCP connections among them so that the
node resets each at its next packet (see
[Failure and repair](../concepts/#failure-and-repair)). It logs `recorded
flushed TCP connections to reset at their next packet` with the count, and
counts them in `natterjack_agent_flushed_connections_recorded_total`. A
node keeps at most 65,536 records, each for 15 minutes. Connections beyond
that, or any the kernel refused, are logged as `could not record flushed
TCP connections to reset` and counted in
`natterjack_agent_flushed_connections_unrecorded_total`: their clients wait
for their own timeout. The records are the `flushed` set of the agent's
`ip natterjack` table, and of its `ip6 natterjack` table for NAT64 (`nft
list set ip natterjack flushed`).

### natterjack.io/tunnel-ports

`True`, reason `Published`: the message lists the tunnel ports the node
receives on now, for example `6081,6181`, and on a gateway of an encrypted
pool its WireGuard ports too, `6081,6181,51871,51881`. The tunnel is moving
off UDP 6081, and WireGuard off UDP 51871 (which Cilium's WireGuard also
uses), in stages. In this release nodes only receive on the next ports: they
send to them only with `agent.sendNextTunnelPort` on, and then only to a peer
that lists them. Allow UDP `agent.nextTunnelPort` and
`agent.nextWireguardPort` between nodes (the Terraform module and
CloudFormation stacks do, from this release) before turning it on; a node
whose network still blocks them would lose its tunnel. A later release turns
it on by default. A gateway takes WireGuard on its next port through a
redirect to its one WireGuard device, so a node's session is the same on
either port.

With Cilium's WireGuard on, which takes UDP 51871 on every node, set
`agent.wireguardPort` to a free port (and the matching Terraform
`wireguard_port` or CloudFormation `WireGuardPort`) until a later release
moves WireGuard off 51871 for good.
If a node lists only `6081` while `agent.nextTunnelPort` is set, the agent
could not open that port (another process on the node may hold it): the
agent's log says why, and the node keeps working on 6081.

**Rolling back** with `agent.sendNextTunnelPort` off is safe for traffic:
nothing is sent to the next port. With it on, turn it off first and let that
rollout finish, then roll back. Otherwise, while a node's agent is replaced
by an older one, its peers keep sending to it on the next port until the
older agent is ready, and a release from before the next port does not route
what arrives there. Once the older agent is ready, its peers send to it on
6081, which every release receives on. A release from before the next
tunnel port leaves the device, `nj1`, on every node, and its agent neither
firewalls nor removes it. Remove it on each node after the rollback
(`ip link del nj1`, or reboot the node), or uninstalling first and then
installing the older release removes it.

### natterjack.io/gateways-down

`True`, reason `Probing<N>`: the agent probes N gateways, and the message
lists the node addresses of those it sees as down (empty when none). The
controller moves route-table traffic off a gateway once agents on two or more
other nodes, in two zones when the cluster has several, list it. An agent
listing every gateway is cut off itself; check its node's network. The list of
an agent whose container is not ready, such as one restarting, does not count:
it is what the agent saw before it stopped.

### natterjack.io/gateway-ready

Present only on nodes that serve or served a slot.

| Status and reason | Meaning |
| --- | --- |
| True `Serving` | `serving slot <id>` |
| False `SelfTestPending` | Waiting for three self-tests in a row through the slot, a second apart. |
| False `SelfTestFailed` | Three self-tests in a row failed; the gateway is out of service. See below. |
| False `NotServing` | The slot interface has not arrived (`slot interface … is not attached to this node yet`) or is not the expected one. |
| False `Draining` | Established flows continue; new flows go to other gateways. |
| False `ApplyFailed` | As for `dataplane-ready`. |
| False `NotAssigned` | The node serves no slot now. |

The self-test fetches `agent.selfTest.url` (default
`https://checkip.amazonaws.com`) through the slot every 30 seconds, and
checks that the answer is the slot's own public IP. Failures:

| Message | Fix |
| --- | --- |
| `traffic leaves from X, not the slot's public IP Y` | Something else routes the gateway's traffic: check the slot subnet's route table and that the Elastic IP is still associated with the slot. |
| `self-test through the slot: … timeout` | The slot subnet has no route to an internet gateway, a network ACL drops the traffic, or the security group has no outbound rule. |
| `resolve self-test host: …` | The node cannot resolve DNS. |
| `self-test service answered …` | The self-test service returned an error or something other than an address; point `agent.selfTest.url` at a service that returns the caller's address. |

## Policies

`EgressPolicy` and `ClusterEgressPolicy` carry one condition, `Accepted`:

- `True`, `PoolFound`: selected traffic leaves through the pool.
- `False`, `PoolNotFound`: `EgressPool … does not exist; selected traffic
  uses the cluster's default route`. Fix `poolName`, or create the pool.
- `False`, `NamespaceNotAllowed`: `EgressPool … does not allow EgressPolicies
  from namespace …`. The pool's `allowedNamespaces` does not select the
  policy's namespace: label the namespace to match, if it may use the pool,
  or name another pool. Selected traffic uses the cluster's default route
  meanwhile.

A policy that is accepted but does not seem to apply usually selects nothing:
check `podSelector`, `serviceAccountNames` and `namespaceSelector` against the
pods' labels, and that the destination is not in `excludedCIDRs`. Traffic to
the cluster, the VPC and the pod ranges is never steered.

## Install and admission errors

| Error | Fix |
| --- | --- |
| `clusterName is required: …` | Set `clusterName` to the module's `cluster_name`. |
| `controller.aws.region is required` | Set the region. |
| `namespace … enforces Pod Security "…"; the agent needs "privileged". …` | Label the namespace, or install with `namespace.create=true` into a new one. |
| `agent.wireguardPort must differ from agent.tunnelPort` | Choose different ports. |
| `an agent may only change its own pod's status` | Something used an agent's token to touch another pod. This is the admission policy working; find out what used the token. |
| `the controller never creates or deletes pods`, `the controller may only change agent pods`, `… natterjack.io/ labels and annotations`, `… may not change a pod's spec` | As above, for the controller's token. |
| `set podSelector or serviceAccountNames; …` | An `EgressPolicy` must select something. Use `podSelector: {}` for every pod. |
| `set namespaceSelector, nodeTraffic, or both` | A `ClusterEgressPolicy` must select something. |
| `every entry must be an IPv4 CIDR` | Fix `excludedCIDRs`. |

## Collecting diagnostics

```sh
natterjack doctor -o json > doctor.json
kubectl get egresspools,egresspolicies,clusteregresspolicies -A -o yaml > natterjack.yaml
kubectl -n natterjack logs deploy/natterjack-controller --since=1h > controller.log
kubectl -n natterjack logs -l app.kubernetes.io/component=agent --prefix --since=1h > agents.log
```

None of these contain secrets. Attach them to an
[issue](https://github.com/Tessarac-LLC/natterjack/issues).
