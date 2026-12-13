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
   minute, so a lost batch heals.
3. **Takeover.** When the controller gives a gateway a dead slot's egress
   (and target) address, the gateway commits that slot's cached entries to
   its kernel conntrack (netlink create, with their NAT bindings) before it
   takes the address on its interface, so the first packet of each flow
   finds its mapping. Entries it cannot commit are counted, not fatal.
4. **Transport and trust.** Gateway to gateway over TCP with mutual TLS 1.3.
   The controller runs a small CA in a Kubernetes Secret and signs each
   agent a short-lived certificate for its node, renewed before expiry; a
   gateway accepts sync only from a certificate for a node that currently
   serves a slot of its pool. Nothing listens on a port the internet or the
   VPC's clients can reach: the slots' security groups do not admit it.
5. **Off until asked.** `EgressPool.spec.stateSync: Enabled | Disabled`,
   default Disabled in v1.2.0, so an upgrade changes nothing until a pool
   opts in; the default flips once EKS numbers support it.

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
