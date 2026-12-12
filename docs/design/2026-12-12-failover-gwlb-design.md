# Failover and the Gateway Load Balancer mode

Status: draft for review, 2026-12-12. Amends the main design
([2026-11-14](2026-11-14-natterjack-design.md)) and NAT64
([2026-12-10](2026-12-10-nat64-design.md)).

## Terms

- **Gateway node:** a Kubernetes node whose Natterjack agent pod holds a
  slot (the gateway network namespace and its public IP). The agent is a
  DaemonSet, one pod per node, so a gateway is a node and its bandwidth is
  the node's instance bandwidth.
- **Agent pod:** programs the kernel. The kernel forwards, so a pod restart
  is not a gateway failure.
- **GWLB:** the AWS Gateway Load Balancer, one per deployment, with one
  **endpoint** per zone that route tables point at.
- **Steered traffic** comes from pods on nodes running the agent. **Routed
  traffic** is anything that follows the subnet's route table.

## 1. Problem

Natterjack has two kinds of traffic, and today they fail over very
differently.

**Steered traffic** comes from nodes that run the agent. The agent picks a
gateway per flow at the source and probes every gateway about once a second.
Measured on EKS: a gateway's drain, termination, reboot and agent restart
each caused 0 failed new connections. Established connections through a
gateway that dies are lost, because no other gateway has their NAT state.

**Routed traffic** is everything else in the subnet: EC2 without the agent,
VPC Lambda, RDS, anything that follows the route table. Today the route
`0.0.0.0/0` (and `64:ff9b::/96`) points at one gateway's slot interface per
zone. That gateway carries all of the zone's routed traffic, and when it dies
the controller moves the interface to another node. Measured routed gaps:
7.4 s on a drain, 24.3 s on termination and 14.7 s on a reboot (run 1218).
Moving an interface takes 30 to 40 s.

The owner's bar: a NAT gateway replacement for everything in the subnet,
with failover nobody notices, and capacity that grows with the number of
gateways. Routed traffic meets neither the capacity bar nor the failover bar.

## 2. Goals

1. **Routed traffic spreads across every gateway in the zone**, not one.
2. **New flows never fail** when a gateway dies, steered or routed.
3. **Established flows survive** a gateway's death. They may pause for
   seconds, but they don't reset.
4. **Two route modes, one configuration.** `gatewayLoadBalancer` is the
   default, for production. `direct` (today's design) is for labs and proofs
   of concept. The mode is the only setting that differs.
5. **Terraform in the repo** for the AWS side of each mode, least
   privilege, every setting documented. The customer applies it; we never do.
6. **No surprise on upgrade.** The internal tunnel port moves off 6081 in a
   staged, backward-compatible rollout.

Non-goal: reactive autoscaling for spikes. Size for peak plus headroom (the
sizing calculator belongs to the docs overhaul).

## 3. What AWS documents, checked against the source

Each quote below was read from the AWS page on 2026-12-12.

| Topic | What the page says |
| --- | --- |
| Deregistration, [target groups](https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/target-groups.html) | "The Gateway Load Balancer stops routing traffic to a target as soon as it is deregistered." |
| Deregistration, [register targets](https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/target-group-register-targets.html) | "It can take a few minutes for the deregistration process to complete and for the Gateway Load Balancer to stop routing requests to the target." |
| Rebalance, [target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/edit-target-group-attributes.html) | Existing flows move "after the deregistration delay timeout", and then GWLB "can take several minutes due to additional propagation time and TCP retransmission backoff before it reroutes new flows to healthy targets." |
| Health checks | Interval 5 to 300 s, unhealthy threshold 2 to 10. The fastest detection is about 10 s. |
| Stickiness | Flows stick to a target by 5-tuple. Idle timeout: 350 s for TCP, 120 s for UDP. |
| Encapsulation | GENEVE on UDP 6081, with AWS option TLVs (endpoint ID, attachment ID, flow cookie) that must come back intact. MTU 8500. No fragmentation. |
| Price, us-east-1 | GWLB $0.0125 per AZ-hour plus $0.004 per GLCU; endpoint $0.01 per AZ-hour plus $0.0035/GB. NAT gateway: $0.045 per hour plus $0.045/GB. |

The two deregistration pages contradict each other. If "a few minutes" is
the truth, then GWLB on its own cannot meet goals 2 and 3 for a gateway that
dies without warning. The prototype measures it (section 6).

Two more findings shape the build:

- **The Linux kernel can't terminate GWLB's GENEVE.** GWLB carries a bare
  IP packet inside GENEVE, and the kernel's GENEVE device expects Ethernet.
  AWS's own sample (gwlbtun) does it in user space. Natterjack will do it in
  eBPF (section 5.2).
- **The return path is ambiguous.** NAT behind GWLB is AWS's "two-arm"
  mode: the gateway translates the source and sends the packet out its own
  public interface. One AWS blog says replies go straight back to the
  client, bypassing GWLB. AWS's gwlbtun scripts and a re:Post article send
  replies back through GWLB. The prototype settles which one AWS accepts.

## 4. Failure regimes

Planned and unplanned failures have different answers.

**Planned** (drain, AMI rotation, spot interruption notice, scale-down). The
controller deregisters the gateway first. The gateway keeps serving its
existing flows until they end or the deregistration delay passes, and only
then does the node go. Nothing fails, however slow GWLB's propagation is, as
long as the node waits. This adds the deregistration, and a hold on the
node's drain until the delay has passed.

**Unplanned** (instance dies, kernel panic, AZ trouble). Nothing gets a
warning. The product ships exactly **one** cutover mechanism, chosen by the
prototype (owner, 2026-12-12): fast deregistration if GWLB really stops
routing "as soon as" a target is deregistered, the floating target address
only if it doesn't. Either way, flows that were open through the dead gateway
carry its public address and NAT state, so they survive only with state sync
and the address moving to whichever gateway takes them over. The candidates:

1. **Floating target address (to prototype).** Register each gateway in
   the target group by a secondary private IP, not by its node's IP. When a
   gateway dies, the controller moves that secondary IP to a warm standby
   gateway (`AssignPrivateIpAddresses` with reassignment allowed). GWLB keeps
   sending the same flows to the same target address, which is now on a live
   node. GWLB never sees a failure, so its deregistration and rebalance
   timings stop mattering. The NAT state has to be there already (mechanism
   3), and the public address has to follow (EIP reassociation, measured
   separately). Unproven: how long the VPC takes to deliver to the new
   interface.
2. **Fast deregistration.** The agents already probe every gateway once a
   second. The leader-elected controller collects those reports and calls
   `DeregisterTargets` once agents in more than one zone agree, or EC2 or
   Kubernetes confirms the node is gone. The quorum stops one partitioned
   agent from evicting healthy gateways. Re-registration happens when the
   gateway passes its self-test again. This beats GWLB's own health check
   (10 s at best) only if deregistration really is "as soon as".
3. **Connection-state sync.** Each gateway streams its conntrack entries
   to its zone's standby, so whichever gateway receives a flow next can
   translate it with the same public address and port. Without it, goal 3 is
   unreachable in either mode.

In `direct` mode, mechanism 1 becomes `ReplaceRoute` to a warm standby's
interface, measured alongside.

**Decided by measurement (section 6, [results](../../test/gwlb-proto/RESULTS.md)):**

- **Fast deregistration is out.** `DeregisterTargets` took effect 14.6 to
  18.6 s later, no better than the health check. The controller still
  deregisters, but only for planned events, and then waits at least 20 s
  before the node goes.
- **`gatewayLoadBalancer` mode ships the floating target address.** Most of a
  dead node's flows recovered 1.1 to 2 s after the move started; the last
  failures were at 5.8 to 6.2 s.
- **`direct` mode ships `ReplaceRoute`.** Every flow moved at 0.8 to 1.0 s.

Connection-state sync applies to both modes.

Not the AWS Load Balancer Controller: it deregisters on pod readiness, and
Kubernetes marks a dead node NotReady after about 40 s.

## 5. Design

### 5.1 One configuration, two route modes

`routeMode: gatewayLoadBalancer | direct`, on the pool. Everything else is
shared: the pool, the slots and their public addresses (Elastic IPs or a
BYOIP pool), the agent, steering and NAT64.

| | `gatewayLoadBalancer` (default) | `direct` |
| --- | --- | --- |
| Routed traffic goes to | the zone's GWLB endpoint | one gateway's slot interface |
| Routed capacity | every gateway in the zone | one gateway |
| Controller also | registers and deregisters targets | replaces routes |
| Extra AWS cost | GWLB + endpoints, $0.0035/GB | none |

Steered traffic never touches GWLB in either mode. It goes node to gateway
directly and pays nothing per GB.

### 5.2 Terminating GWLB traffic in eBPF

A TC program on the gateway's interface takes GENEVE on 6081 from the GWLB.
It records the AWS options per flow, strips the encapsulation, and hands the
inner packet to the gateway namespace, where the existing NAT runs. If the
prototype shows replies must return through GWLB, the same program
re-encapsulates them with the recorded options and the outer addresses
swapped. The existing eBPF fast path and NAT64 translator already live
here, so this adds no new component.

The GWLB's health check must prove forwarding, not a listening port. In the
prototype, gwlbtun's health port answered `healthy` on a host that forwarded
nothing (section 6). So the gateway answers the GWLB's check only while its
datapath self-test passes, the same test that gates its slot today.

### 5.3 The internal tunnel port

GWLB always sends to 6081, and Cilium's GENEVE uses 6081 too. Natterjack's
node-to-gateway tunnel moves to a new port in three releases:

1. Gateways listen on both ports; sources still send to 6081.
2. Sources send to the new port once every gateway reports listening on it.
3. Gateways stop listening on 6081 for the internal tunnel.

### 5.4 Terraform

`deploy/terraform/aws` gains `route_mode`, which defaults to
`gatewayLoadBalancer`. That mode adds:

- the GWLB;
- a GENEVE target group with IP targets;
- an endpoint per zone;
- the route-table entries;
- a security group allowing 6081 from the GWLB only;
- an IAM policy limited to `RegisterTargets` and `DeregisterTargets` on that
  one target group, plus the IP reassignment, scoped by tag.

Every setting gets a comment saying what it does and why it has that value
(cross-zone off, deregistration delay, health check interval, failover
behaviour).

## 6. Prototype: what to measure before building

A throwaway stack in us-east-2, in its own VPC, under the e2e account's
existing permissions boundary. As run, it had:

- one zone;
- one GWLB with one endpoint;
- three EC2 instances (not Natterjack) running AWS's gwlbtun with kernel
  NAT, which separates AWS's behaviour from our implementation;
- a client instance in a private subnet whose route table points at the
  endpoint;
- an outside host to receive the traffic.

| # | Measure | How | Decides |
| --- | --- | --- | --- |
| 1 | Return path | Two-arm NAT, replies direct vs through GWLB; capture on both sides | Whether 5.2 re-encapsulates |
| 2 | Deregistration cutover | Constant new-flow load; `DeregisterTargets`; time until no new flow reaches the target. 10 repeats | Whether fast deregistration is useful |
| 3 | Health-check failover | Kill a gateway at 5 s × 2; time until new flows succeed | The fallback when the controller is down |
| 4 | Rebalance | Long flows on a killed target, with `rebalance` on; time until they move | Whether existing flows can move at all |
| 5 | Floating target IP | Move the target's secondary IP to a standby; time until flows arrive there. 10 repeats | Whether mechanism 1 works |
| 6 | EIP reassociation | Move the public address to the standby; time until replies arrive | The public side of mechanism 1 |
| 7 | `ReplaceRoute` cutover | Direct mode, route to a standby interface; time until flows arrive | Failover in direct mode |
| 8 | Throughput and added latency | iperf3 and ping through GWLB vs direct | The cost of the default mode |

The probes send a timestamped packet every 10 ms, so a gap reads to about
10 ms. Every number is reported with its repeat count, minimum, median and
maximum.

**Cost.** About $0.60 an hour (four c7i.large, GWLB, two endpoints, four
public IPv4 addresses, plus small data charges). Expect 6 to 10 hours across
sittings, about $10 in all, $25 at most. Teardown is verified against the
AWS API after every sitting.

**Pass bar for the default mode.** After a gateway dies without warning, new
flows recover within 2 s and established flows within 5 s. If GWLB can't
meet that by any mechanism, the default goes back to the owner with the
numbers before anything is built.

**Outcome.** All eight were measured; see
[RESULTS.md](../../test/gwlb-proto/RESULTS.md). The default mode misses the
2 s bar for new flows: the floating address leaves a tail to about 6 s. It
went back to the owner with the numbers on 2026-12-12. Both modes get built;
the default is one setting.

## 7. Comparison with the AWS NAT gateway

Sources:

- **AWS docs:** fetched 2026-12-12.
- **AWS price list:** us-east-1, 2026-12-12.
- **EKS:** measured Natterjack runs.
- **Prototype:** section 6. EC2 instances, not Natterjack.

**Price per zone per month** (730 h; instances, public IPv4 and internet
egress at $0.09/GB excluded):

| | Fixed | Per GB processed | 10 TB/month |
| --- | --- | --- | --- |
| NAT gateway | $32.85 | $0.045 | $493.65 |
| Natterjack, `direct` | $0 | $0 | $0 |
| Natterjack, `gatewayLoadBalancer` | $16.43 | $0.0075 (bytes-dominated GLCU) | $93.23 |

Steered traffic costs $0 per GB in both modes. Natterjack's own cost is its
gateway nodes: headroom on existing nodes, or dedicated nodes (c7i.4xlarge,
$521.22 a month).

**Bandwidth:**

- **NAT gateway** (AWS docs): "5 Gbps … automatically scales up to 100 Gbps",
  "one million packets per second … up to 10 million", and 55,000
  connections per destination per IP, up to 8 IPs.
- **Natterjack:** the sum of its gateway nodes, fixed, sized for peak. Each
  node is capped by EC2's internet limit (AWS docs): 5 Gbps under 32 vCPUs,
  50% of instance bandwidth above.
- **Sustained, not burst** (EC2 API baselines): c7i.large 0.781 Gbps,
  c7i.4xlarge 5 Gbps to the internet, c7i.16xlarge 12.5 Gbps.
- **Routed traffic, `gatewayLoadBalancer`:** up to 300 targets per zone, and
  the endpoint allows up to 100 Gbps per zone (AWS docs).
- **Routed traffic, `direct`:** one gateway node per route table.

**Failover by failure type:**

| Failure | NAT gateway | Steered (both modes) | Routed, `direct` | Routed, `gatewayLoadBalancer` |
| --- | --- | --- | --- | --- |
| Gateway node dies | AWS-managed; no published time | EKS: 0 failed new connections | Today, EKS: 24.3 s (terminate). Prototype: `ReplaceRoute` 0.8–1.0 s + detection. All routed flows affected | Prototype: 1.1–2 s, tail to 6.2 s, + detection. Only that node's share affected |
| Agent pod restarts | n/a | EKS: 0 failed new connections | Kernel keeps forwarding (design) | Same, with eBPF termination (design) |
| Zone down | That zone loses internet (AWS docs) | Other zones' gateways take over (not measured) | Zone's routed traffic lost | Same |
| GWLB fails | n/a | Unaffected | n/a | Not tested |

**Owner requirements, 2026-12-12:**

- **Reach the NAT gateway's 100 Gbps.** `gatewayLoadBalancer` mode with
  enough gateway nodes; to be benchmarked.
- **A sizing and compliance calculator on the website.** It recommends a
  setup, or recommends against using Natterjack:
  - by compliance framework, environment, zones and NAT gateways;
  - with optional NAT gateway traffic data for exact savings;
  - with the risk factors up front, and a statement that customers validate
    it with their security, compliance and legal teams.

## 8. Delivery

Each step is its own PR, in this order:

1. The prototype stack and its measurements, under `test/gwlb-proto`
   (deleted once the numbers are in the docs).
2. The sizing and compliance calculator, with the comparison above.
3. The tunnel port move, stage 1.
4. Both route modes, in one PR:
   - eBPF GWLB termination;
   - the floating target address and target registration;
   - `ReplaceRoute` failover for `direct`;
   - Terraform.
5. Connection-state sync.
6. Measured failover on kind and EKS for both modes, IPv4 and NAT64, and
   the 100 Gbps benchmark.
