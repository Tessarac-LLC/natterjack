# Release plan: v1.1.0 now, connection-state sync in v1.2.0

Status: plan, 2026-12-12. The owner decided on 2026-12-12 that connection-state
sync ships in the release after v1.1.0, and that both releases are built,
validated and cut in this push. Validation is CI, the kind data path suites,
the privileged tests, and the EKS suite: no release is cut before it passes
on EKS. Amends the failover design
([2026-12-12](2026-12-12-failover-gwlb-design.md)), whose goal 3 it delivers.

## 1. v1.1.0: what ships, and the steps to ship it

v1.1.0 is everything merged since v1.0.2 plus the Gateway Load Balancer route
mode:

| Area | Change |
| --- | --- |
| IPv6 clusters | NAT64 (#51) |
| Security | The agent runs unprivileged; images scanned for vulnerabilities and malware (#52) |
| Failover | Route-table traffic moves off a dead gateway in seconds (#56); only ready agents' reports count (#66); the agents' reports clear when a gateway recovers (#65) |
| Spreading | New flows dealt evenly over a zone's gateways (#61) |
| Placement | The controller leader stays off gateway nodes, and evicts itself off them safely (#58, #62) |
| Ports | The tunnel and WireGuard take their next ports (6181, 51881), first and second stage, sending there off by default (#55, #60, #67) |
| Addresses | Slot Elastic IPs from a BYOIP or IPAM pool (#64) |
| Route modes | `GatewayLoadBalancer`, the Terraform module's default: the zone's routed flows spread over every gateway; a dead gateway's target address floats to a live one |
| Site | Redesign; the sizing and compliance calculator (#49, #54) |

Steps, each finished before the next:

1. **Gateway Load Balancer mode merged.** The agent's eBPF termination, the
   controller, the fake load balancer and the kind e2e, and the Terraform
   and CloudFormation, in one PR: CI green, a fresh adversarial review clean.
2. **Validated on EKS.** The EKS suite (`hack/eks-e2e.sh`) in both route
   modes, IPv4 and NAT64, with a gateway killed without warning (new flows:
   time to recover, and the tail), and the 100 Gbps bench again. Torn down
   and verified empty through the AWS API after each sitting.
3. **Docs overhaul.** Install, concepts, failover, cost and sizing describe
   both route modes, with the numbers from step 2; the release notes list
   what an existing install changes (none for the chart's defaults; the
   Terraform module now builds a load balancer).
4. **Release.** Tag `v1.1.0` on main: the release workflow verifies, then
   publishes signed images and the chart to GHCR and the GitHub release.
   Verify the images' signatures and SBOMs, pull and install the chart from
   GHCR on kind, and check natterjack.io shows v1.1.0. Point the install
   docs' `?ref=` at the tag.

## 2. v1.2.0: connection-state sync

### Goal

A gateway that dies without warning costs its **established** flows a pause
of seconds, not a reset, in both route modes (failover design, goal 3). New
flows already recover in about a second (direct) or two (load balancer).

### Why flows die today

A flow through a gateway leaves with the gateway's public address and a
source port its NAT chose, and the gateway's conntrack holds the mapping.
When the gateway dies:

- the flow's next packets reach another gateway (the route or the target
  address moved), which translates them to **its own** public address;
- the server sees a different address, and resets or drops the flow.

### What the prototype already showed

With a floating private address carrying the public IP, moved to the
standby and the public IP re-associated, established flows resumed through
the standby **with the same public address and port, without state sync**,
because the standby's NAT kept the client's source port (RESULTS.md §5, 6).
That works only while the source port is free on the standby: a flow the
dead gateway had remapped (two clients, one source port, one destination)
comes back on the wrong port and dies. State sync closes that gap and makes
every other detail exact (UDP and ICMP, timeouts, TCP window tracking).

### Design

1. **A floating egress address per slot.** Each slot gets a second
   secondary private IP, its egress address, with the slot's Elastic IP
   associated to it, created by Terraform and CloudFormation like the
   target address and named in a tag. The gateway translates to the egress
   address, not the slot's primary address. The controller moves it with
   the target address (load balancer) or with the route (direct), and
   re-associates the Elastic IP (`AssociateAddress` with reassociation),
   since it does not follow the private address (measured: about 2.2 s).
   The standby then holds two egress addresses, its own and the dead slot's.
2. **Replication.** Each gateway streams its gateway namespace's conntrack
   events (new, update, destroy; NATed flows only) to every other gateway of
   its pool and zone, its possible standbys. Each receiver keeps them in a
   cache in the agent, not in the kernel, keyed by the sender's egress
   address. Batched every 100 ms; a full resync on connect and every
   minute, so a lost batch heals. Every resync dumps conntrack afresh: the
   sender drops the batches queued before a resync, so the resync must name
   every flow they named, which only a dump begun after the drop does (a
   dump shared between resyncs for a second lost the flows made in between).
3. **Takeover.** When the controller gives a gateway a dead slot's egress
   (and target) address, the gateway commits that slot's cached entries to
   its kernel conntrack (netlink create, with their NAT bindings) before it
   takes the address on its interface, so the first packet of each flow
   finds its mapping. Entries it cannot commit are counted, not fatal. A
   create the kernel refuses as existing is looked up: the same binding
   counts as existing; another binding that is not assured (a packet of the
   flow translated before the takeover, which leaves the flow dead) is
   deleted and replaced with the synced one; an assured one (a flow carried
   both ways here) is left alone and counted as a conflict, as is a flow
   whose translated tuple another entry holds. ICMP and ICMPv6 flows are
   synced only for the query types conntrack tracks (echo, timestamp,
   information, address mask; ICMPv6 echo and node information), each
   committed with its reply type.
4. **Transport and trust.** Gateway to gateway over TCP with mutual TLS 1.3.
   The controller runs a small CA in a Kubernetes Secret and signs each
   agent a short-lived certificate for its node (one DNS name and nothing
   else), renewed before expiry; a gateway accepts sync only from a
   certificate for a node that currently serves a slot of its pool. Nothing
   listens on a port the internet or the VPC's clients can reach: the
   slots' security groups do not admit it. See "Trust and limits" below for
   what a peer is trusted with.
5. **Off until asked.** `EgressPool.spec.stateSync: Enabled | Disabled`,
   default Disabled in v1.2.0, so an upgrade changes nothing until a pool
   opts in; the default flips once EKS numbers support it.

### Trust and limits

A synced entry committed to conntrack is an established flow, which the
gateway's forward chain accepts in both directions; so a peer able to put
any record in a taker's cache could open an inbound path through it. A
peer is therefore trusted only to say which flows exist on its own egress
address, never to open any other path:

- **Ownership.** The receiver's `Allow(node)` returns the egress addresses
  a node may sync for: those of the slots it serves. A record for any other
  address is dropped and counted (`cache_rejected_total{reason="not-owned"}`).
  Only the owner updates, destroys or sweeps an address's flows. A peer
  granted an address another peer still holds flows for (a slot moving
  between two peers, whose grants the receiver learns of in either order)
  has its flows for it kept aside, and they become the address's flows when
  the old owner loses it. A gateway that gains an address also resyncs every
  peer at once and again two seconds later, so a peer that learned of the
  grant late gets the flows it dropped. When a node loses
  an address, or its place in the pool, its flows for it are dropped within
  a second (the receiver re-asks `Allow` for every node it holds flows of,
  connected or not). So a takeover still finds them, the caller's `Allow`
  must keep returning a dead node's address until this gateway's `Commit` of
  it has returned, or until another node serves the slot.
- **Policy.** Every record is checked on receipt and again at commit against
  what the gateway's own forward chain would have let out
  (`gatewayRuleset`): its source a cluster node, a routed source, or the
  NAT64 translator's `Xlat4`; its destination unicast, outside the excluded
  ranges and not the gateway's own; its translation the egress address
  being taken over. Its mark is masked with the policy's mark mask, which
  must keep routedMark (0x1) or taken-over routed flows lose their way back
  out of the slot; its timeout is bounded by the gateway's own conntrack
  timeouts (by default the kernel's: TCP established 5 days, other TCP
  states their defaults, UDP stream 120 s, ICMP 30 s, read from Linux 7.0).
- **Bounds.** Flows are bounded per egress address, and NAT64 legs per peer
  per address it serves, never globally, so no peer crowds another out; a
  flow is kept no longer than its bounded timeout plus a grace. A sweep (a
  resync's end) looks at the sending peer's flows only, and a connection
  sweeps at most once a second: a sooner resync end's sweep waits for the
  second to pass, it is not skipped. Handshakes have a 3-second deadline;
  the peers' own addresses (`PeerAddr`) have slots of their own, 4 each,
  and every other client shares a budget of 16, 4 per address or IPv6 /64,
  so unauthenticated clients cannot lock the peers out. After the handshake
  each node gets two connections, its newest closing its oldest. An accept error such as
  running out of file descriptors is retried with a backoff.

What remains trusted: the owner of an egress address can make a taker
commit a flow from a real cluster source to any public destination on that
address. That is a flow the owner could have made through itself, and the
taker only carries it on.

### NAT64 flows

A NAT64 flow is two conntrack entries on its gateway: the NAT66 leg (client
to the NAT64 prefix, translated to `Xlat6` and a random port) and the NAT44
leg (`Xlat4` and that port, translated to the egress address). The stateless
translator maps one to the other port for port. Both are synced: the NAT66
legs (translated to `Xlat6`, the same on every gateway) are held per peer,
and a takeover pairs each NAT44 leg of the egress address with its owner's
NAT66 leg of the same port, protocol and embedded destination, and commits
the NAT66 legs first. The client's next packet then gets its old `Xlat6`
port, so the translated packet finds the committed NAT44 leg. A NAT44 leg
is created only if its NAT66 leg was created, already there with the same
binding, or replaced: a NAT66 leg whose port the taker's own NAT64 flows
already use is a conflict, and its NAT44 leg, whose original tuple would
then be the taker's own flow's, is not touched and is counted as a conflict
too; that flow does not survive. A NAT44 leg with no NAT66 leg is refused. The privileged suite proves the NAT66 half through real
NAT (the translator is not in that lab); the whole path through the
translator is for the kind and EKS suites (see Delivery).

### As built (2026-12-13)

Decisions the wiring made where the plan above left a choice, and what
they rest on:

- **Which address is the egress address.** Each slot names it in
  `natterjack.io/egress-ip`, and its Elastic IP's allocation in
  `natterjack.io/egress-eip`; the controller reads the Elastic IP with
  `DescribeAddresses` (by `allocation-id` filter, so one that is gone is
  left out rather than failing every slot's read). Terraform and
  CloudFormation hold no association: the controller associates the
  Elastic IP with the address wherever it is, so a later `terraform apply`
  never moves it back mid-takeover. Behind a load balancer, of a slot's two
  secondary addresses the lower (as text) is the target and the higher the
  egress address, in both tools.
- **A gateway translates to its slot's egress address whenever the slot
  has one**, with or without `stateSync`: a slot whose Elastic IP is on
  its egress address has no public address on its primary, so translating
  to the primary would leave it without internet. `stateSync` decides only
  whether addresses move and flows are synced.
- **Only a gateway that died gives its addresses up**: its slot attached to
  an instance with no node, to a node that is not ready, or to one agents
  agree is down. A gateway still coming up (attaching, self-testing, its
  agent restarting) keeps its own address, or it could never pass its
  self-test; a slot on no node keeps its own and gives up only addresses
  it took over.
- **One taker per dead holder.** Every address on a dead gateway's slot
  goes to one live slot of the same subnet (a private address cannot leave
  it), the one holding the fewest. In Direct mode the dead slot's routes
  homed in its zone go to that slot too, not to the least-loaded one, so a
  route table's flows meet their cache; the controller remembers them on
  the pool (`natterjack.io/moved-routes`) and moves them home with the
  address. Behind a load balancer, a slot's target address goes wherever
  its egress address goes.
- **Coming home without a deadlock.** A slot re-attached to a new node has
  no public address of its own while its egress address is on the
  stand-in, so its gateway cannot pass a self-test. Its agent reports
  `StateSyncPending` until the stand-in has resynced to it (so its cache
  holds the stand-in's flows of the address; a peer's resync end is
  recorded by the receiver, `Server.LastResync`), then `EgressAway`, and
  the controller brings the address home on that, not on the gateway
  serving; the new gateway commits the stand-in's flows of it, then
  serves. While it self-tests it keeps the routes and target address that
  came home with the address ("settling"): moving them off a gateway that
  only waits for its self-tests would strand the flows it just took. The
  kind run found both: without the wait the address came home to an empty
  cache, and without settling the routes left the next pass. A move that fails leaves the address, and its Elastic IP,
  with its holder.
- **Order.** The egress address moves first, and its Elastic IP is
  associated once the taker's assignment names it: the prototype's order
  (RESULTS.md sections 5 and 6), with the agent's commit-then-take between
  the two. The routes (Direct) and the target address (load balancer)
  follow only once the taker's agent publishes that its data path holds
  the address (`natterjack.io/egress-held`), a pass later: a packet of a
  synced flow that reached the taker before its commit would be translated
  anew, from the taker's own address, and a TCP server would reset it (the
  kind run showed one such UDP packet). The condition names the assignment
  it was said of (a hash of it), so what an agent said under an older one
  never counts. The target address stays registered meanwhile; coming home
  works the same way. Availability comes first: a gateway whose sync cannot
  run (no certificate yet, its port taken) still takes the address and says
  it holds it, and one coming home with no sync running does not wait for
  a resync; their flows end, as without state sync, and
  `natterjack_agent_statesync_running` says so.
- **A taker** is a live slot of the subnet that passes its safety checks
  (as a route target must) and whose agent runs: one restarting could not
  say it holds the address, and the routes would wait on it.
- **Peers are a pool's gateways in one slot subnet**, not one zone: only
  they can take each other's addresses, and an agent refuses a peer address
  outside its subnet. A gateway whose agent restarts stays a peer, holding
  its addresses, so its peers keep its flows.
- **The caller contract for `Allow`.** The agent commits a taken-over
  address between computing its data path and applying it, and updates
  its peers' grants only after applying: the dead peer's grant, which the
  same assignment removes, still holds while its flows are committed.
- **Certificates.** The agent publishes a request for its in-memory key in
  its pod's `natterjack.io/statesync-csr` condition (only the agent on a
  node can write its pod's status, as for its WireGuard key); the
  controller signs a 24-hour certificate naming the pod's node, from
  `spec.nodeName`, whatever the request names, and writes it and the CA
  bundle as pod annotations. The CA is a P-256 key in a Secret, rotated 30
  days before its year ends.

Known gaps:

- An instance terminated so fast that EC2 detaches its slot before the
  agents' probes or Kubernetes call its node down leaves the slot on no
  node with its own address: no takeover, and its flows end, as without
  state sync.

Assumptions only AWS can settle, for the EKS suite (`hack/eks-statesync.sh`,
against `test/eks` applied with `state_sync = true`):

1. `ec2:AssociateAddress` is authorized against the Elastic IP's tags
   (`aws:ResourceTag/natterjack.io/cluster` on `elastic-ip/*`) as well as
   the ENI's; the policy grants both.
2. After `AssignPrivateIpAddresses` moves an egress address, the Elastic IP
   stays associated with the old interface (as the prototype measured) and
   `DescribeAddresses` reports that; the controller re-associates whenever
   the reported association differs from where the address is, whatever it
   reports.
3. A Gateway Load Balancer flow whose target address moved, arriving at the
   taker with a committed conntrack entry, is re-encapsulated back to the
   load balancer like any other (the kind suite's fake load balancer shows
   it; AWS's has not been tried).

### Open questions, answered by tests before the build depends on them

| # | Question | How |
| --- | --- | --- |
| 1 | Does conntrack accept entries created over netlink with a source NAT binding, and do they translate the next packets like the original's? | **Answered, yes** (2026-12-12, Linux 7.0, conntrack-tools 1.4.8, a client, gateway and server namespace): an entry created with the *untranslated* reply tuple and the NAT result (`--src-nat 192.0.2.1:41234`) translated the client's next packet to 192.0.2.1:41234, a remapped port, and the server's reply to that port reached the client. Created with the already-translated reply tuple, the entry translated nothing: the kernel saw no translation left to do. So a sync record carries the original tuple and the NAT result, and the receiver rebuilds the reply side. |
| 2 | What does replication cost per flow in CPU and bytes, and how many flows a second can one gateway sync? | A benchmark in the privileged suite |
| 3 | How long from a gateway's death until its flows resume, end to end, in each mode? | The kind data path suite, then EKS: a long TCP transfer and a UDP stream through a gateway stopped without warning |
| 4 | In what order must the private address move and the Elastic IP re-association happen? | The prototype's measurements (RESULTS.md §5, 6); the fake cloud models both calls |

### Delivery

Each its own PR, in order: the egress address (agent, controller,
Terraform, CloudFormation); the cache and replication with mTLS; takeover;
the kind e2e (a long TCP transfer and a UDP stream survive a gateway's
death, in both modes); the EKS suite with the same checks, in both modes;
docs; release v1.2.0.

### Not in scope

- Moving flows between zones. The load balancer and the routes keep each
  zone's flows in the zone; a zone's last gateway dying loses its flows.
- Steered traffic's established flows. They already go to whichever
  gateway the source picks per flow; making them survive needs the same
  cache on the source side and comes after.
