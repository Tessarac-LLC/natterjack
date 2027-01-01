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
| Route modes | `GatewayLoadBalancer`, the Terraform module's default in v1.1.0 to v1.2.1 (`direct` from v1.2.2): the zone's routed flows spread over every gateway; a dead gateway's target address floats to a live one |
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
   certificate for a node that currently serves a slot of its pool. The
   port listens on the node's own address, which the slots' security groups
   never see, so the internet and the VPC's clients behind the slots cannot
   reach it; but the node security groups that admit it between gateway
   nodes also admit every pod sharing them (under the VPC CNI, every pod on
   those nodes without security groups for pods). Mutual TLS, the
   handshake limits and the per-node connection bound are what protect it,
   not the network. See "Trust and limits" below for what a peer is
   trusted with.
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

What a compromised peer (its node's key and certificate, or its agent) can
plant, and what it cannot:

- **Can**: conntrack entries on a taker, for its own egress addresses only,
  each one a flow the taker's forward chain would have let out (a cluster
  node, routed source or the NAT64 translator, to a public destination
  outside the excluded ranges, translated to that address), with a timeout
  no longer than the taker's own. Such an entry admits the named public
  destination's replies to that source and port, through the taker, until
  it times out: a pinhole for traffic the peer could have opened itself as
  that address's gateway. It can also fill its own addresses' share of the
  cache (65,536 per address) and so make its own flows fail to survive, and
  hold two connections and its share of handshakes.
- **Cannot**: plant flows for another gateway's address, for a source
  outside the cluster, to a private or excluded destination, or with a
  mark outside the mask; crowd another peer's addresses out of the cache;
  keep a connection once its certificate or the CA expires (the receiver
  closes it within a second), or keep flows cached for an address after
  the controller stops granting it the address (dropped within a second).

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
- **Coming home without a deadlock** (replaced 2026-12-17: the address
  stays and the slot stands by, section 4). A slot re-attached to a new node has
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
  days before its year ends, in two steps (see "Second review" below).

Second review (2026-12-13), and what changed:

- **An egress address on no slot** (its stand-in's interface deleted, the
  address released) is assigned back to its own slot, with or without
  `stateSync`, by `AssignPrivateIpAddresses` without reassignment: never
  taken from whatever uses it now. If AWS refuses (the address is in use),
  the slot's gateway serves from its primary address with the Elastic IP
  associated there, and `EgressAddressMissing` says so, rather than wait
  for the address for ever; the assignment is retried each pass. The
  condition is set on any pool with such a slot, not only with
  `stateSync`.
- **Moved routes are crash-safe.** The routes about to move with a dead
  slot's address are written to `natterjack.io/moved-routes` before
  `ReplaceRoute`, and a route going home is forgotten only after its
  `ReplaceRoute` succeeded. A failed write does not hold the moves up: a
  route left on a dead gateway is an outage, one not brought home later
  only a detour.
- **Bounded waits.** A dead slot's routes and target address wait for the
  taker to hold its address at most `--takeover-timeout` (chart
  `controller.takeoverTimeout`, 30 s; a taker commits from memory in
  seconds), and not at all once the taker stops being one (not live, not
  usable, its agent not ready); then they move as without state sync,
  counted in `natterjack_takeover_waits_expired_total` with a Warning
  event. A gateway coming home waits for the stand-in's resync at most
  `--state-sync-wait` (chart `agent.stateSyncWait`, 3 minutes: three
  resync intervals), then reports `EgressAway` anyway, logged and counted
  in `natterjack_agent_statesync_waits_expired_total`; the stand-in's flows
  of the address end.
- **The controller trusts its own recent moves.** For a minute after it
  moves an egress address it believes the move over an EC2 read that
  still shows the address where it was (EC2 reads are eventually
  consistent): such a read right after an address came home would hand it
  straight back. The memory is the leader's; a new leader starts without
  it.
- **`EgressAway` counts only from the agent of the node the slot is
  attached to, assigned that slot.**
- **A failed `DescribeAddresses`** no longer fails discovery: slots with
  egress tags are marked unknown (`cloud.Slot.EgressUnknown`), keep the
  public address their pool last reported, are not quarantined and are not
  re-associated unless their address moves; others are untouched.
- **CA rotation in two steps.** A new CA is first shipped in every
  gateway's bundle beside the signing one (Secret keys `next.crt`,
  `next.key`, `next.promote-after`), and signs only 10 minutes later, when
  every agent has applied the bundle (agents apply it on the watch event
  its write causes, in seconds; the margin covers restarts and failed
  passes; the old CA stays good for 30 days). A CA that is unusable or
  already expired is replaced at once: there is nothing trusted to keep.
- **An egress address or Elastic IP tagged on more than one slot** is
  refused: neither slot's address is moved or associated, the condition
  names them, and a slot not holding the address serves from its primary.
- **A dead holder stays a peer** while it holds addresses after the pass
  (its node not ready, so no assignment, and the move of its address
  failed or found no taker): before, its peers dropped its flows within a
  second and a later takeover found none.
- **Readiness counts only a resync evaluated against current grants.** The
  receiver re-reads `Allow` at every resync's start and dates the resync
  by that read (`Server.LastResync`); the agent dates a grant after it is
  in place. A resync that began before a grant, whose records for the new
  address were dropped as not owned, no longer makes `ReadyFor` true.
- **Handshake budget**: a handshake is counted under the key decided at its
  start, so a peer list that changes meanwhile cannot leak or overdraw it.
- **Expired certificates** end open connections, checked every
  `AllowRecheck` (1 s) against the earliest expiry of the verified chain.
- **The sync port** can be limited to the gateway nodes' security groups
  (Terraform `state_sync_security_group_ids`); see "Transport and trust"
  for what still reaches it.
- **Turning `state_sync` on one zone at a time.** Terraform
  `state_sync_zones` lists the zones whose slots get egress addresses
  (null: all). Before, turning `state_sync` on removed every slot's
  Elastic IP association in one apply, and the plan refused every slot
  not replaced in that apply, so the documented zone-by-zone replacement
  could not be done; a `terraform test` against the old module confirmed
  the first. CloudFormation was already per zone (one slots stack each).
- Accepted by design: when a taker commits a synced flow and its own
  conntrack already holds an unassured entry with the same original tuple
  but another binding (`commit_linux.go`, `resolve`), the synced flow
  replaces it. That entry is almost always the same connection's packet
  that reached the taker before the commit and was translated anew; the
  server knows only the synced binding, so keeping the new one would end
  the connection. A genuinely new connection reusing the tuple within the
  synced flow's lifetime is the rare case it costs, and telling them apart
  would need conntrack timestamps (`nf_conntrack_timestamp`, off by
  default).
- The `natterjack_agent_statesync_running` gauge drops to 0 when a gateway
  stops syncing because its pool turned state sync off or it stopped
  serving (it stayed 1).

Third review (2026-12-13), and what changed:

- **Turning a zone off.** `aws_eip_association.slot` depends on the egress
  tags, so a zone leaving `state_sync_zones` loses its tags before
  Terraform associates the Elastic IP with the primary address (measured:
  without the dependency Terraform ran the two in parallel). A controller
  pass in the moment between can still read the slot with no tags and its
  Elastic IP on the egress address, and quarantine it for a pass: the docs
  say to replace the zone's slots when turning it off, as when turning it
  on.
- **A dead holder is listed down**: reverted in the fourth review (see
  below).
- **Giving up is kept**: a dead slot whose routes or target address gave
  up waiting keeps its clock until they have moved, so a failed move is
  retried every pass, not after another timeout.
- **A taker's agent restarting within the restart grace**, or its
  container not ready for a moment, is still a taker; the takeover timeout
  bounds the wait.
- **A refused Elastic IP read** (`UnauthorizedOperation`, `AccessDenied`)
  makes the controller not ready, with its identity, while the slots
  degrade as for any failed read.
- **A slot refused for shared tags** whose address another slot holds gets
  its own Elastic IP on its primary address, unless that Elastic IP is the
  shared one.
- **CA promotion** counts from the first pass that gave every gateway the
  bundle with the next CA (`next.shipped-at`), not from when the next CA
  was made; a signing CA that becomes unusable gives way to a pending next
  one, which gateways may already trust, rather than to a fresh one.
- **`AssignEgressIP`** treats any error as a refusal. Measured on AWS
  (us-east-1): an address another interface holds is refused with
  `InvalidParameterValue`, "[ip] assigned, but move is not allowed.", and
  stays where it is.

Fourth review (2026-12-13), and what changed:

- **A dead holder is waited for again.** `StateSyncPeer.Down` is gone. A
  holder whose node is not ready, or that agents see down, may still be
  up and resync, so a gateway coming home waits for it, at most
  `stateSyncWait`: a few minutes' delay coming home, against taking an
  address back from a stand-in whose flows are not cached yet. A holder
  whose node is gone is no peer at all, so there is no one to wait for.
- **CA rotation cannot stall into expiry.** A `next.shipped-at` that is
  not a time is written again, with a Warning. A refused certificate
  request does not count against shipping: the bundle was written to that
  pod first. A next CA never recorded as shipped signs anyway 7 days
  before the signing CA expires (Warning `StateSyncCAPromotedEarly`), and
  one waiting an hour or more is warned about and measured
  (`natterjack_statesync_ca_rotation_pending_seconds`). A certificate as
  long-lived as its CA allows is not signed again near the CA's end, which
  re-signed every gateway every pass for the CA's last 8 hours.
- **An agent cannot write its pod's labels or annotations.** The API
  server takes them from a `pods/status` update too, and they carry the
  agent's assignment and certificate. The `<release>-agent-own-pod`
  admission policy, which already kept an agent to its own pod (checked
  on an API server with the rendered policy), now also refuses any change
  to them; the agent writes only conditions.
- **A refused Elastic IP read** makes the leader not ready on any pool
  whose slots carry egress tags, with or without `stateSync`; failover is
  unaffected.

Fifth review (2026-12-13), and what changed:

- **`next.shipped-at` in the future** (more than 5 minutes of clock skew
  ahead) is not believed: it is recorded again, with a Warning. The forced
  promotion in the signing CA's last week no longer depends on it at all.
- **The forced promotion waits for the bundle**: a next CA signs in the
  last week only once it is 10 minutes old, as in the usual path, unless
  the signing CA is unusable or expired.
- **The agent admission policy** also keeps a pod's finalizers and owner
  references as they were. Kubernetes 1.37 takes finalizers from a
  `pods/status` update (an agent could have kept its pod from being
  deleted) and drops owner references; both are checked.
- **`stateSyncWait` cannot be 0**: the chart's schema refuses it, and the
  agent takes 0 as the 3-minute default. Waiting for ever on a stand-in
  that stopped resyncing while it stayed attached would have kept the slot
  from coming home for good.
- **`natterjack_statesync_ca_rotation_pending_seconds`** is 0 on any pass
  that does not read the CA, as its help says.

Untracked state sync slots (2026-12-13), found on EKS: TCP flows did not
survive a takeover while UDP did, in both route modes, though the
stand-in's conntrack entry was right (established, assured, the right
translation). EC2's security group connection tracking is per interface,
and the slot's group admits nothing from the internet, so a reply comes in
only for a connection its interface saw start: never, for a taken-over TCP
connection (UDP starts tracking on any datagram out). What changed:

- **An untracked group for state sync slots.** Terraform and
  CloudFormation create a group admitting all traffic from and to
  `0.0.0.0/0` (and `::/0` with NAT64) and nothing else, the shape EC2
  does not track ("Untracked connections" in the EC2 user guide); the
  controller adds it to a slot only while its gateway holds it (see the
  security review below). Installs without state sync are unchanged.
- **The safety check accepts exactly that shape, only with stateSync.**
  The provider reports a group of exactly that shape (`cloud.Slot.Untracked`)
  instead of the "inbound from outside the VPC" problem; the controller
  quarantines such a slot when a pool without stateSync claims it, and
  names a state sync slot without one in `EgressAddressMissing` (its TCP
  connections end with its gateway).
- **Security.** Section 7.1 of the main design already rests on it: the
  slot lives in the gateway namespace, whose input and forward chains drop
  what is not a reply, with no destination translation, so EC2's filter
  was never what kept the internet out. The window it did cover is closed
  too: a slot attached to a node sits in the node's own namespace until its
  gateway moves it, and a host tool may bring it up with its addresses; the
  agent now drops in the host namespace everything addressed to any slot's
  MAC (`SlotStatus.MAC`, every slot of every pool, so the guard is there
  before any slot is attached), in an inet table of its own,
  `natterjack-slots`, at raw priority.
- **A side benefit**: untracked flows do not use the instance's
  connection tracking allowance.
- **The kind suite models it.** The fake VPC now translates an egress
  address and its Elastic IP one to one without state, as an internet
  gateway does, tracks connections per slot (TCP from its SYN only, UDP
  from any datagram out), forgets what was tracked for an address when it
  moves, and admits everything to an untracked slot. With `SLOT_SG=tracked`
  the state sync run fails on its TCP flow, as on EKS; with the untracked
  group (the default) it passes. It also counts, in every gateway
  namespace, the taken-over flows' packets conntrack finds invalid, and
  requires none.

Security review of the untracked group (2026-12-13), and what changed:

- **The group is on a slot only while its gateway holds it.** After a
  reboot or stop and start, a slot stays attached, the agent's nftables
  guard is gone with the kernel's state, and an attached untracked group
  would have let the internet reach whatever the host configured on the
  interface until the agent ran. So the deployment creates the group
  (tagged `natterjack.io/cluster`, `natterjack.io/untracked=true`) and
  attaches it nowhere, and the controller adds it to a state sync slot
  only while the slot's agent reports `natterjack.io/slot-held` for it,
  with its node ready, not seen down, and its agent running; it takes it
  off before detaching the slot and as soon as any of that stops. A
  reboot is seen by the peers' probes within about two seconds (two
  nodes, as for route failover), and the agent's container is not ready
  until it runs again, so the group is off before a host can boot; on a
  cluster too small for two reporting nodes, the node's NotReady (about 40
  seconds) is what removes it. A failed removal is retried every pass and
  never delays failover; it runs after the route and address moves of the
  pass and before its detaches. The controller's role gets
  `ec2:ModifyNetworkInterfaceAttribute`, on this cluster's egress ENIs and
  this cluster's security groups only (the slot group is tagged with the
  cluster when `state_sync` is on); Terraform ignores changes to the slot
  ENIs' security groups after creation.
- **Pools without state sync**: the group is taken off and the slot
  named in `EgressAddressMissing`, not quarantined, so turning stateSync
  off does not take a pool's slots out of service.
- **The MAC guard stays, as defence in depth**, applied first in each
  pass in its own nftables transaction, and covering the node's own
  assigned slot as well as every pool's. It matches unicast frames only;
  broadcast and multicast frames on the slot subnet come only from the
  subnet's hosts.
- **Off-path injection after a takeover**: a host that guesses a
  connection's four-tuple can reach the stand-in's connection tracking
  entry, as it could the dead gateway's: disruption at most.
- **Verified in tests**: unsolicited TCP (22, 10250, 6087, 6088, 7000),
  UDP, ICMP echo and fragmented ICMP to every held slot's Elastic IP from
  the internet, and to its private, egress and target addresses from the
  VPC, all go unanswered (kind; not from an IPv6-only instance in the
  NAT64 run); the fake records any attach or detach of a slot carrying the
  group, and the runs require none. The EKS reboot step (`hack/eks-e2e.sh`)
  checks through EC2 that the VPC CNI added no secondary address to a slot
  across a reboot; it does not look at the interface inside the host, so
  what amazon-ec2-net-utils does with an attached slot on AL2023 is not
  measured there.

Seventh review (2026-12-13), and what changed:

- **Several untracked groups in a VPC.** Each CloudFormation slots stack
  makes its own group, so one VPC can have several; only the lowest ID
  counted as the cluster's, and a slot carrying another was quarantined
  as admitting the internet, and never had it taken off. Now every group
  of the exact shape tagged for the cluster is the cluster's: a slot
  carrying any is not quarantined for it, "off" takes every one off, and
  "on" adds one only when the slot carries none. The groups stay one per
  zone stack (each zone's stack stands and is deleted alone; the
  controller stack has no VPC), tagged `natterjack.io/subnet`, and a slot
  is given its own subnet's, so deleting one zone's stack never finds its
  group on another zone's slot (`TestSeveralUntrackedGroups`).
- **No slot is attached carrying the group.** Removal runs before the
  pass's detaches; a dead node's slot is still detached when the removal
  fails (failover first), but the planner leaves a free slot that carries
  it `Pending` and gives the node to the next free slot of its zone, so a
  slot whose group cannot come off never starves a clean one (eighth
  review; `TestReconcilerAttachesNoSlotCarryingTheUntrackedGroup`). A
  held slot carrying another zone's group has it swapped for its own in
  one change.
- **A failing change does not fail the pass** (ninth review). An error
  returned from a pass puts it on controller-runtime's backoff, which
  replaced the plan's own requeues (an agent's grace, a drain's deadline,
  a route waiting for its stand-in), so every timed failover ran late
  while one slot's group was stuck. The failure is a Warning, the metric
  and a log line, and the pass comes back within the plan's requeue or 10
  seconds (`TestStuckUntrackedGroupKeepsThePlansRequeue`). A slot with a
  group the policy does not allow gets no change tried at all, which
  would fail every pass, and is named; so is a slot of a pool without
  state sync that carries the untracked group with one.
- **A claim from before a reboot.** The agent withdraws
  `natterjack.io/slot-held` when it starts, before it applies anything
  (`TestStartWithdrawsTheSlotHeldClaim`), and the controller ignores a
  claim whose transition is older than the agent container's start, both
  on the node's clock. The windows left, with no controller leader, with
  the leader on the rebooting node, or with too few probe reporters, are
  on the state sync page.
- **IAM.** `ec2:Attribute` would limit the permission to the security
  groups, but its value for `ModifyNetworkInterfaceAttribute` is not
  documented (the Service Authorization Reference lists the key; the EC2
  guide shows it only for `ModifyImageAttribute`'s `Attribute` parameter),
  and a wrong value denies every change: left out until a denied dry run,
  decoded with `sts decode-authorization-message`, shows the value EC2
  sends. The network interface is the action's only required resource;
  whether an attached instance or the subnet are authorized too is left to
  the EKS runs. A slot group not tagged for the cluster makes the change
  fail the policy: named in `EgressAddressMissing`, and warned of by the
  module's `slot_security_groups` check.
- **Terraform's `ignore_changes`** cannot depend on `state_sync`; gating
  it would split the slot resources in two, and the move between them
  would replace slots (with their Elastic IP associations) whenever a
  zone joins `state_sync_zones`. It stays for every install, and a check
  warns in every plan of any group on a slot the module did not give it.
- **Upgrades** from the build that attached the group itself: the module
  keeps the group's description (no replacement) and tags it in place;
  the controller does not accept an untagged group by name.

The NAT64 EKS run (2026-12-13, 21aa943): TCP survived, but its longest
gap was 14.3 s against UDP's 3.3 s, and not at the takeover. Both flows
stalled at the same moment, 39 s after the failure, when the egress
address came home; UDP was back in 3.3 s, TCP 14.3 s later. The
controller moved the address home in the pass that also gave the home
slot its untracked group, and address moves come first in a pass, the
group last: for a few seconds the address was on an interface EC2 still
tracked, which dropped the replies of the TCP connection it never saw
start, and TCP's next retransmission after the group came on was 10 s
later. (The group had also come off the home slot for 11 s just before,
as the agents' probes saw the new gateway down while its data path came
up; it went back on as they saw it up.) The address then came home only
once the slot carried the group, the pass after. Since 2027-01-01 a
taker held without the group gets it first, in the same pass as the
move, standing by or serving: waiting a pass could strand the addresses
on a dead slot detached meanwhile (see "The standby is the first taker"
below, and `TestStandbyTakesOverOnlyUntracked`).
The fake cloud records every address moved to a slot that does not
carry the group while the cluster has one, and the kind suite fails on
any (`trackedArrivals`). The EKS suite now reports when each flow's
longest gap began.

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
   load balancer like any other: the kind suite's fake load balancer shows
   it, and on EKS (b03ca3b, the terminate case) a TCP flow of 5999 messages
   was answered to the end from one source with no reset. Its path was back
   later than in `Direct` mode: UDP's longest gap 13.9 s (`Direct`: 1.1 to
   1.3 s), TCP's 27.7 s, its retransmission backoff after the path came
   back. The target address was on the stand-in after 4 s (the timeline)
   to 8 s (the case's own poll), so 6 to 10 s of the gap came after it.
   Two parts of that are known. Ours: the taker's assignment named the
   target address only in the pass that moved it, after the move, so GENEVE
   for it reached a data path without the address until the agent applied
   that assignment (about a second in kind). The taker now holds it in its
   assignment from the pass that makes it the taker
   (`TestTargetFollowsEgress`). AWS's: the module's target failover is
   `no_rebalance`, under which, per AWS, the load balancer "continues to
   send existing flows to failed or drained targets", so health checks do
   not gate the flow; how long the load balancer takes to deliver to an
   address that moved between interfaces is not documented. The EKS
   timeline now samples the target's health (describe-target-health) next
   to where the address is, to tell the two apart in the next run.

### Takeover order: commit before move, tried and dropped (2026-12-14)

We tried moving the egress address and the route or target address in one
pass, only after the taker had committed the dead gateway's flows, to take
one AWS call off the critical path. On EKS (us-east-2, us-west-2, us-west-1,
14 December 2026) it made the longest pause longer in most cases, and one
NAT64 case failed the 5 s UDP bound:

| Mode, case | This order (UDP / TCP) | Commit before move (UDP / TCP) |
| --- | --- | --- |
| Direct, terminate | 1.7 / 3.6 s | 4.8 / 7.1 s |
| Direct, stop | 2.4 / 1.8 s | 4.7 / 3.6 s |
| NAT64, terminate | 2.8 / 2.6 s | 4.3 / 7.0 s |
| NAT64, stop | 3.2 / 3.7 s | 5.1 s UDP, failed |
| Load balancer, terminate | 5.7 / 6.9 s (the TCP pause at coming home) | 5.1 / 3.6 s |
| Load balancer, stop | 4.1 / 4.2 s | 3.8 / 7.0 s |

Replies come back only once the egress address is on the taker's interface
and its Elastic IP is associated there, two AWS calls of a second or two
each. In this order they start as soon as the gateway is declared dead and
overlap the taker's commit; waiting for the commit first adds them to the
pause. Moving the route sooner does not help a flow whose replies cannot
return. This order stays.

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
- Steered traffic's established flows: delivered since, in section 3.

## 3. Steered connections follow their egress address (2026-12-14)

### Goal of section 3

With `stateSync: Enabled`, a connection a source node steers (a pod or the
node selected by a policy) keeps its public address and port when its
gateway dies without warning, and again when the dead slot's address comes
home, as a routed connection does. New connections keep the usual re-deal.
Without `stateSync`, nothing changes.

### Why they end today

A source node picks a gateway per new flow from its ring and writes that
gateway's mark into the flow's conntrack entry (`pick_*`); every later
packet restores the mark (`set_*`), and the mark's routing table tunnels it
to that gateway's node. When the node's probes lose the gateway, its mark
joins `Desired.Failed`, the dataplane deletes every conntrack entry with
the mark (`flushStale`), and each flow's next packet is dealt afresh from
the ring of live gateways. The gateway that gets it is any of the zone's,
not the taker, and translates it from its own address: the server resets
it. The taker already has the flow committed: a steered flow reaches its
gateway from the source node's address, so the gateway's conntrack entry
(source a cluster node, translated to the egress address) is synced and
committed at takeover like a routed one (`Policy.admit` takes node sources
and, for NAT64, the nodes' `NodeAddr6`). Only the source side is missing.

### The source node: a mark stands for an egress address

On a state sync pool every flow a gateway translates for steering leaves
from one address, the slot's own egress address (`SNATTo`): a gateway
whose own address is away serves no new flows. So the source node already
names each steered flow's public address, by the mark it chose: the mark
of gateway `g` means "the egress address `g` served when the flow began".
The design keeps that meaning when `g` dies, and changes only where the
mark's table sends packets:

- **Remember.** While `g` serves a pool with `stateSync` (ready, not seen
  down, its assignment naming its own `EgressIP` among its `EgressIPs`),
  the agent remembers, by `g`'s node address: the pool, the slot, that
  egress address, and whether the assignment named any state sync peer
  (without one no gateway can take the address over).
- **Arm.** When `g` is remembered with peers and this node's probes call
  it down, or another gateway of its pool that this node has a tunnel to
  holds its address (assigned it, and saying so under that assignment;
  the controller moves the address only off a gateway that died) while
  `g`'s own word no longer stands for it (its pod gone or unassigned, or
  stood for by a hold's copy, whose claim is stripped), its mark is
  armed: it is not added to `Failed`, so its flows are
  not flushed, and it is left out of the ring, so new flows go elsewhere
  at once; an armed mark never carries a new flow. A gateway lost without warning is the only case:
  one drained, unassigned or deleted while serving is not armed, and its
  flows go as before. Armed, the mark stays armed until its address is
  back on `g` (below) or the wait ends.
- **Follow.** An armed mark's packets go to the address's *holder*: the
  gateway pod of the same pool, not seen down by this node, whose
  controller-written assignment lists the address in `EgressIPs` and whose
  agent publishes it held (`natterjack.io/egress-held`, reason naming the
  hash of that same assignment). The mark's table is built as the
  holder's mark's table is (`Desired.Redirects`: mark to mark): GENEVE to
  the holder's node, or the holder's WireGuard device, or the veth into
  this node's own gateway namespace when this node holds it. The packet's
  mark, the flow's conntrack entry and the source node's own translation
  are untouched: the flow reaches the holder exactly as it reached `g`.
  When `g` itself holds the address again (the same node back, its
  stand-in's flows committed), the mark is disarmed and routes to `g`.
- **Wait.** An armed mark with no holder (before the controller moves the
  address; between a stand-in letting it go and its home gateway holding
  it) is a blackhole. Not `g`'s own tunnel: `g` may be up again (the same
  node back) without the flows committed, and a ghost's tunnel, perhaps
  WireGuard, is no longer known. It never falls through to the node's own
  routes, which would send the packet out untranslated and have the
  server reset it. TCP retransmits; UDP loses what it sends meanwhile; a
  host-network sender (a policy's `nodeTraffic`) gets an error from the
  blackhole for each send in the window. A holder this node has no mark
  for (the mask is full) is no holder: the wait goes on and ends. The wait is bounded by `--steered-takeover-wait`
  (chart `agent.steeredTakeoverWait`, 60 s: the controller moves the
  address after the agents agree, about 3 s, or once the node is not
  ready, about 40 s), counted from when the mark lost its holder. When it
  ends, the mark joins `Failed` and is flushed, as without state sync, and
  `natterjack_agent_steered_waits_expired_total` counts it.
- **Probes stay home.** A probe carries its gateway's mark and is routed
  by the mark's table, so a redirected table would send the lost
  gateway's probes to the holder, which answers them: the first kind run
  saw exactly that, the lost gateway called up again every ten seconds,
  and the controller moving its address back to the dead slot and away
  again until Kubernetes marked the node not ready. An armed mark's table
  keeps a route for the gateway address (the probes' destination) to its
  own gateway, over its own tunnel, or a blackhole when there is none; a
  steered flow never has that destination (link-local is never steered).
- **Ghosts.** `g`'s pod leaves the gateways when the controller unassigns
  its dead node (after the agent hold), and then `Marks.Assign` would free
  its mark, `flushStale` would flush its flows and a new gateway could get
  the mark. An armed gateway with no pod stays in the mark allocation as a
  *ghost*: never in a ring, not probed, its mark routed as above. A ghost
  goes when the node holds no conntrack entry with its mark: the agent
  asks the kernel every 30 s while it has ghosts, by a conntrack dump
  filtered in the kernel on the mark (`CTA_MARK`, `CTA_MARK_MASK`), IPv4
  and IPv6; nothing new can take a ghost's mark, so once none is left none
  comes back. An error or an interrupted dump keeps the ghost. A kernel that does
  not filter dumps by mark (none supported) returns every entry and keeps
  every ghost; 5.8 kernels without the stable fix 6c0d95d1 skip masked
  entries and could free a ghost early, which flushes its flows as without
  state sync. `natterjack_agent_steered_followed_gateways{ghost="true"}`
  counts ghosts.
- **Another gateway at the address.** A pod at a remembered node address
  that serves another slot, pool or egress address (the address reused for
  a new node) is another gateway: an armed entry for it ends at once, its
  flows flushed (`Expired` and `Failed` in the same pass), before its mark
  carries the new gateway's flows. The dead slot itself back on a new
  node at the same address is the same gateway: it takes no new flow until
  it holds its address with its stand-in's flows committed.

Why not the alternatives:

- *Rewrite the flows' marks to the holder's* (conntrack update on the
  source node): no ghost marks, but the flows then share the holder's mark
  with its own flows, and when the address goes home only some of them may
  follow it. The source node cannot tell them apart: only the gateway
  knows a flow's translation.
- *Key every mark by egress address instead of node*: the same routing,
  but a gateway's mark would change when `stateSync` is turned on or an
  agent is upgraded, and `flushStale` would end every steered connection
  in the cluster on that upgrade; the WireGuard devices, one per mark with
  one peer, would need re-keying by node. The ghost keeps today's marks.
- *The controller publishes who holds each address for source nodes* (on
  the pool's status): it already does, per gateway, in the assignments,
  and the held condition is the only signal that the taker committed;
  another field would duplicate both and widen the merge with the
  controller's takeover ordering.

### What a source node trusts

Only what the controller asserts, and a gateway's word about itself:

- The remembered egress address comes from `g`'s own assignment
  (`AnnotationGateway`), and the holder must be named by its assignment:
  both are written by the controller alone (the agent admission policy
  refuses an agent any change to its pod's labels or annotations).
- The pool comes from the controller's `natterjack.io/pool` label; a holder
  must be in the pool `g` was in, so no node can draw another pool's flows,
  and egress addresses are not shared between pools.
- `natterjack.io/egress-held` is the holder agent's claim about its own data
  path, counted only for an address its assignment already names and only
  under that assignment's hash. A compromised holder can claim early and
  lose the flows of an address it was given anyway; it cannot draw flows
  of any address the controller did not give it. Nothing on the tunnel
  changes: the holder sees a steered flow from a cluster node, as from any
  source node.

### Races and timing

- **Before the commit.** A holder says it holds an address only after its
  takeover tried to commit the dead gateway's flows of it, and the source
  node follows only then: no packet of a synced flow reaches the taker
  before its entry, the guarantee routed flows have (c0070f4).
- **A claim never outlives the address.** The controller moves an address
  before it names it in the taker's assignment, and a move that fails is
  taken back out of the assignment in the same pass (`keepUnmoved`): an
  assignment names only an address the taker's slot has. The controller
  moves it away again only by writing another assignment, and a held
  claim counts only under the hash of the assignment it was made of, so a
  claim the holder's agent has not caught up on stops counting the moment
  the address leaves (`TestFollowStaleClaimIsNotFollowed`); the mark then
  waits, and the wait ends. A holder that dies is seen down by this
  node's probes and stops counting the same way. (A branch that had the
  taker commit before the address moved was dropped; under it the
  assignment would have named the address first, and the redirect would
  have needed the address's real place from the controller.)
- **Probes first, or the taker first.** When `g`'s instance dies at once
  (power lost), the source node's probes call it down in about 0.3 s
  (in-zone defaults), and the takeover takes the controller's agreement
  (agents in two zones), the taker's commit and its held condition: a few
  seconds. The armed mark waits through it, which is the pause the
  connection sees. When the instance shuts down (terminated), the EKS
  runs showed the other order: `g`'s kubelet said "node is shutting down"
  at once and the controller took over on it, while `g` stopped
  forwarding and still answered probes, for 15 s; source nodes that
  waited for their probes stalled the flows 10 to 13 s more than the
  routed ones. The taker holding the address arms the mark too, so the
  flows follow it as soon as it holds it. The controller clears `g`'s
  pod in the pass that tells the taker, before the taker can commit and
  claim, so `g` stands only as a hold's copy by then. A gateway that
  holds its address, or that the controller still names with a claim of
  its own, is never armed by another's claim: coming home, the previous
  holder's claim still matches its own assignment until its agent sees
  that rewritten, and arming on it would send a live gateway's flows to
  a gateway that no longer has the address. Nor is a mark armed towards
  a holder this node has no tunnel to, or without peers to take it.
- **Through the holder's rewrites.** In one takeover the controller
  rewrites the taker's assignment several times (its peers, its target
  addresses, its certificate bundle), and each rewrite changes the hash
  its claim must carry until its agent applies it and says so again, a
  second later. The holder of the last pass keeps its place meanwhile,
  while its assignment still names the address (or, held while its agent
  restarts, names no address at all): only its word lags, its flows
  committed. Before this, each rewrite made the mark a blackhole for that
  second, and TCP's backoff stretched each into more.
- **The controller tells the taker before it detaches.** The pass that
  takes over a gateway whose node is not ready also detaches its slot,
  and a detach waits until the cloud lets the interface go: about 20 s
  for a terminating instance on EKS. The agents were told their
  assignments after the detaches, so the taker committed, said it held
  the address and drew the routes 20 s late (the Direct run: routed and
  steered TCP both stalled 28 s). Every agent a pass's detaches and
  attaches do not touch is now told before them; the rest after, as before. The kind suite's fake
  cloud now takes as long to detach, and its state sync runs end a
  gateway as EKS terminates one (`DEATH=eks`, `die_like_eks`): the node
  goes not ready at once, its gateway stops forwarding and goes on
  answering probes for 15 s; or kill it outright (`DEATH=kill`), its
  node left ready until Kubernetes notices, so the probes and the
  agents' votes alone see it go. The kind runs cover both.
- **A probe blip.** `g` seen down for a moment and then up holding its
  address: the mark is disarmed with nothing moved, where today its flows
  are flushed and reset. Its packets in the blip are blackholed.
- **Coming home.** The controller brings the address home only once the
  home gateway has its stand-in's flows (`StateSyncPending`, then
  `EgressAway`) and its slot carries the untracked group; the stand-in
  then drops the address, the home gateway commits and says it holds it.
  Between the two the mark has no holder and waits; then it follows the
  address home. The home gateway is often a new node, whose own new flows
  get a mark of their own; old flows keep `g`'s.
- **A holder's agent restarting.** Its pod is held (`Hold`): by a stand-in
  built from the pool's status, which names no egress address, or by the
  copy of the pod taken while it served. A holder kept from the last pass
  whose current pod names no egress addresses at all stays the holder
  while it is not seen down. A copy keeps its assignment but not its
  `egress-held` claim, which is from before the pod went and can no
  longer be taken back: so a holder held by a copy is not one, and the
  mark waits (bounded) until the new agent says it holds the address
  again, a few seconds. The kind runs showed why: a lost gateway's node
  that came back (kind restarts a killed node once) was held by such a
  copy, still claiming the address that had moved on, under the very
  assignment it was copied with; its flows were sent back to it, and a
  UDP flow left once from the node's own address. One whose assignment
  no longer names the address is not a holder either.
- **This node's agent restarting.** The remembered gateways, armed or not,
  are saved in the state directory (`steered.json`) on every change and
  read at start before the first apply, with the marks (`marks.json`): a
  restart during a takeover keeps the ghosts and their routes. They are
  kept and saved only once a pass's apply succeeded, since an expiry's
  flush runs late in the apply: from the memory before, a failed or
  interrupted pass is decided again. A record without a slot (none is
  written by this design's first build) is not taken for another gateway.
- **Double failure.** A holder that dies hands every address it holds to
  one taker; each armed mark finds the new holder of its own address.

### Tunnels, families and marks

- **GENEVE and WireGuard.** The redirected table is the holder mark's
  table: the same device and encapsulation, the same next-port choice by
  the holder's published ports, and its throw route for the holder's
  address. An encrypted holder without a key yet is not a holder.
- **NAT64 and IPv6.** A steered NAT64 flow carries the same mark in the
  source node's IPv6 conntrack; `applyRoutes6` follows the same redirects.
  The taker commits the flow's NAT66 leg before its NAT44 leg (section 2),
  so the redirected packet finds both.
- **Mark bits.** None new: redirects and ghosts use marks the agent
  already allocates within `--mark-mask` (default 0x00ff0000, 255 marks).
- **A full mask never turns steering off for ghosts.** A live gateway
  with no mark joins no ring, and a pool whose live gateways all lack one
  has no ring: its traffic would leave unsteered, from the node's own
  address. So live gateways, holders among them, always win: while one
  has no mark and ghosts hold marks, the oldest ghost (by when it was
  lost) is let go, its flows flushed and its mark freed, until every live
  gateway has one; a ghost that lost its mark goes too. The freed mark may
  go to a new gateway in the same apply; the ghost's flows are flushed in
  that apply (the mark's gateway changed), and a new connection that the
  new gateway took in the moment between is flushed with them and steered
  again. Ghosts are also bounded on their own: at most
  `--steered-ghost-max` (chart `agent.steeredGhostMax`, 64, a quarter of
  the default mask) and for at most `--steered-ghost-max-age`
  (`agent.steeredGhostMaxAge`, 24 h) after they were lost, however long
  their flows live (an established TCP entry lives 5 days, an active one
  for ever), the oldest going first. Each eviction is counted in
  `natterjack_agent_steered_ghosts_evicted_total{reason="mask-full"|"cap"|"age"}`.
  Only live gateways themselves can still exhaust the mask; that is
  reported as before (the agent's problem "has no free packet mark; widen
  --mark-mask", `natterjack_agent_problems`), never caused by ghosts.
- **A failed flush is retried.** A conntrack flush that fails fails the
  apply, and nothing is recorded as flushed: the next apply flushes the
  same marks, and since what a source node decided of lost gateways is
  kept only once an apply succeeds, an expiry is decided again until its
  flush has run.
- **eBPF steering** diverts packets into nftables, which chooses the mark,
  so it needs nothing.

### Scope and changes

Agent only: `agent.Compute` (with the remembered gateways in the snapshot
and out of `Desired`), the dataplane's routes and a conntrack existence
check, the daemon's state file, three flags, three metrics. No API, CRD or
controller change.
In-zone like the rest of state sync: the address moves within its subnet;
a source node in another zone, whose ring crossed zones, follows it the
same way.

### Tests

- Unit (`internal/agent`): remember, arm, follow, wait and expiry, ghost
  and its end, coming home, the same node back, a probe blip, a holder
  restarting, double failure, wrong pool, a claim without the assignment
  and an assignment without the claim, an old assignment's claim, a pool
  without state sync or a gateway without peers (unchanged), WireGuard
  without a key, the node address reused by another pool's gateway or by
  the slot itself, and the state file round trip.
- Privileged (`hack/test-privileged.sh`): a redirected mark's tables
  (GENEVE, WireGuard, this node's own namespace, IPv6), a waiting mark
  never falling through, no flush of an armed mark, and the kernel's
  mark-filtered dump.
- Kind (`hack/datapath-e2e.sh`, `STATE_SYNC=true`, Direct, Gateway Load
  Balancer and NAT64): a steered pod's TCP connection and UDP flow through
  the gateway that dies keep one public address and port, and are answered
  to their end, through the takeover and the slot coming home on another
  node.
- EKS (`hack/eks-statesync.sh`): the same steered flows beside the routed
  ones.

## 4. A taken-over address stays; the dead gateway's slot stands by (2026-12-17)

### Why

Until now, once a dead gateway's slot served again on another node, the
controller moved its egress address back to it (section 2, "Coming home
without a deadlock"). That move is a second outage for every connection
the stand-in carried, and the v1.2.10 release run measured how long one
can be: a steered UDP flow lost 18.4 s, 36 s after the failure, behind a
Gateway Load Balancer. Over 87 earlier EKS jobs the move home put steered
UDP over 5 s in 5 of 28 terminate cases (Gateway Load Balancer 3 of 12,
NAT64 2 of 9, Bottlerocket 0 of 7), every one 36 to 50 s after the
failure, never at the takeover.

The time is EC2's. Captured on both gateways on a dev EKS cluster (5 of 5
runs): after the address moved, the home gateway's self-test SYNs left its
slot and went unanswered for 2.8 to 5.1 s, while EC2 went on delivering the
address's replies to the stand-in's interface for 2.0 to 3.8 s, some of
the home gateway's SYN-ACKs among them. In the 18.4 s run the home failed
nine self-tests in a row and the load balancer marked its target
`unhealthy/Target.Timeout` while its agent answered the health check; the
agent's handover wait (20 s, now removed) then sent the steered flows to
it unready. No order of moves avoids it: an address is on one interface at
a time, and moving it costs its connections that time.

### Design

- **The address stays.** The controller moves an address only off a
  gateway that died (or with its interface, drained). A dead gateway's slot
  back on a node stands by: its gateway holds no address, waits for the
  resync of its own address's holder (`StateSyncPending`, bounded by
  `stateSyncWait`), connects through its slot to an address in the VPC
  (`--standby-test-addr`, the Amazon DNS server by default: it has no
  public address for the self-test), and reports `Standby` (not ready). The
  controller shows the slot as `Standby` and counts it in the zone's
  `standbyGateways`, which make the zone redundant.
- **The standby is the first taker.** A taker is a live or standing-by
  slot of the subnet, the one holding the fewest addresses; a standby
  holds none. It must carry its untracked group where it can (the reason
  the move home waited for it applies to any taker), and keep it that
  pass: a live slot is held to this as a standby is, since serving does
  not mean carrying the group (it goes on last in a pass, and comes off a
  gateway whose agent restarted until it says it holds the slot again).
  A taker held without its group, when no slot of the subnet carries it,
  gets it before the addresses move to it (`Plan.UntrackedFirst`), in the
  same pass; a failed addition, or one still unanswered after 2 s, is
  reported and the move goes on. It is not
  made to wait a pass for the group (as the move home once did): waiting,
  the addresses sit on the dead slot, which the same pass may detach, and
  a slot on no node keeps its own address there, its flows lost; and a
  dead holder whose Node is gone is no sync peer, so its peers drop its
  flows within a second. One that cannot get the group (a group on the slot
  the controller may not touch) is taken only when no slot is untracked or
  can be made so; a serving slot its gateway does not hold yet (its agent
  restarted) is the last resort, taken tracked with no group added until
  it is held, as having no taker would lose every flow
  (`TestLiveTakerTakesOverOnlyUntracked`,
  `TestReconcilerAddsTheTakersGroupBeforeTheMove`). Whether EC2 stops
  tracking an interface's connections as soon as `ModifyNetworkInterfaceAttribute`
  returns is for the EKS suite to settle; the kind suite's fake EC2 checks
  that every address moved lands on a slot carrying the group.
  A drained slot leaves its node with its addresses and without its group;
  on no node, the addresses it took over go on to a taker under the same
  rule, and its own comes back with it. No other gateway holds that
  address, so no peer streams its flows to the new gateway, whose sync run
  starts with an empty cache: it commits nothing of it, and EC2 sees every
  connection that uses it there start (`TestDrainedSlotTakesNoFlowsTracked`).
  While it tests its
  slot with the addresses it took (the first self-test can fail while EC2
  moves them), it is not a taker that stopped serving: it keeps them and
  their routes and target addresses (settling, now any slot holding
  addresses whose gateway on a live node is not ready and is settling or
  says it holds them), bounded by the takeover timeout until it says it
  holds them.
- **Translation.** A gateway whose own address is elsewhere translates new
  connections to the lowest address it holds (`v1.SNATAddress`), and the
  controller writes that address's Elastic IP into its assignment for its
  self-test. Source nodes know such a gateway by that address for its
  steered connections, and tell it apart from another at its node address
  by its own (`Follow.Own`).
- **Routes.** In `Direct` mode a dead slot's routes each follow the
  address of the slot they belong to (`natterjack.io/moved-routes`), not
  the dead slot's own address: a standby that took addresses over holds
  others' routes, and its own address is elsewhere. A route goes back to
  its slot when that slot takes its own address back over.
- **No handover wait.** Source nodes follow an address to the gateway that
  holds it at once, ready or not: the controller no longer moves an
  address off a live gateway, so there is no previous holder still
  carrying the flows.

- **Replies through the tunnel.** A node holding a slot sent every packet
  out of the tunnel into its gateway namespace (an `ip rule` by incoming
  device), the replies to its own pods' steered flows that another gateway
  carries included. Before, that lasted only while a slot came home; a
  standby's node steers its pods to other gateways for good, and the kind
  run lost a steered flow's replies from the moment its node took the slot
  (5.3 s and 8.9 s, ended only by its own takeover). Each such reply now
  takes its flow's gateway mark from its connection's mark in the host's
  prerouting hook, and a rule per mark, ahead of the namespace's, sends it
  by the main table to its pod. New flows from other nodes carry no mark.
  (A lookup of the main table without its default route was tried first
  and dropped: kind's nodes, like any with a VPN or peering route, route
  some internet destinations specifically, and steered flows to them
  skipped the namespace and were dropped.)
- **Gateways coming up.** Agents called a gateway down after their
  threshold of unanswered probes even before it had ever answered (its
  slot still attaching), and the controller took its address the moment it
  served: the kind run's first gateway stood by from install. A gateway
  that never answered a node is now down only after 60 s without an
  answer.

### Cost

A standby carries nothing, so a zone's load sits on fewer gateways after a
failure until the next one. Spreading it back is an outage per address
moved; the controller does not do it.

### Tests

- Unit: the controller places nothing back on a standby, picks it first,
  waits for its untracked group, keeps the routes and targets of a
  settling standby, writes the Elastic IP of the address it translates
  to, and moves each route after its owner's address; a standby counts as
  redundancy; the agent stands by on its standby test, then self-tests
  the address it took; source nodes follow a standby holder by its
  lowest address, through its death and its return at the same node
  address.
- Kind (`STATE_SYNC=true`, Direct and Gateway Load Balancer): the dead
  slot stands by, the stand-in dies too, the standby takes both slots'
  addresses, Elastic IPs and route or target addresses, with its first
  self-test failing on purpose, and the flows, routed and steered, keep
  one public address and port through both failures.
- EKS (`hack/eks-statesync.sh`): each case's slot stands by; the next
  case's stand-in is that standby.
