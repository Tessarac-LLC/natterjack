# Changelog

Every published release of Natterjack, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). A release is
published only after its full suite passes on EKS; a version that was tagged
but not published is listed under the release that shipped its changes.

The release workflow publishes a version only if this file has an entry for
it, and puts that entry at the top of the GitHub release notes.

## [1.2.15] - 2026-12-31

Each image carries a `latest` tag for the newest stable release.

### Added

- The controller, agent and CLI images, on `ghcr.io/tessarac-llc` and
  `quay.io/tessarac`, carry a `latest` tag naming the newest stable
  release, never a pre-release. The release workflow moves it once the
  release's images are copied, signed and attested in both registries. A
  backport leaves it where it is, and it never moves back to an older
  release: if the release it names stops checking out, a backport or
  pre-release fails and leaves it alone until a newer release moves it on.
  The chart still pins every image by digest.

## [1.2.14] - 2026-12-28

A gateway node's own pods keep their flows through other gateways.

### Fixed

- A node that starts serving a slot no longer drops its own pods' flows
  that another gateway carries over GENEVE, on CNIs whose pod links have
  no host address (Calico). The kernel checks the source of each such
  packet with a lookup as if it came out of the tunnel, and the gateway's
  rule that takes tunnel traffic into its namespace caught that lookup;
  the loose reverse path filter then dropped the packet, TCP and UDP
  alike. The gateway's table now hands the node's steered pod addresses
  back to the main table, so the check finds each pod's own link. A
  packet out of the tunnel to one of those pods is still dropped.
  WireGuard pools were not affected.

## [1.2.13] - 2026-12-28

Open connections survive a short gateway pause, and clients of connections
through a lost gateway reconnect at once.

### Added

- `EgressPool` `spec.probe.flushAfterMilliseconds` (default 5000, 0 to
  60000). New flows still leave a gateway after `failureThreshold` missed
  probes, but the open flows a node steered there are flushed only once the
  gateway has stayed down this much longer. Until then they keep their
  route to it, so a pause shorter than this (a stalled instance, a lost
  burst of probes) ends none of them. 0 flushes them at the threshold, as
  before. A gateway whose pod is gone or replaced is still flushed at once,
  state sync gateways that a peer can take over still wait for their egress
  address, and the `natterjack.io/gateways-down` condition, and so the
  controller's route failover, keeps its timing.
- Metrics `natterjack_agent_flushed_connections_recorded_total` and
  `natterjack_agent_flushed_connections_unrecorded_total`: TCP connections
  a node flushed and recorded for a reset, and those it could not record
  (their clients time out as before).

### Changed

- On upgrade, every pool takes the 5 second default: a gateway that is
  really dead has its open flows moved 5 seconds later than before. Set
  `flushAfterMilliseconds: 0` for the old behaviour.

### Fixed

- When an agent flushes the flows of a gateway that failed, or is gone or
  replaced, the TCP connections among them no longer hang until the
  client's own timeout (about 15 minutes on Linux). Their next packets
  went out through another gateway, from another public address, and the
  server's reset was dropped by that gateway's security group. The
  node now answers each such connection's next packet with a TCP reset
  itself, so the client fails at once and can reconnect. This covers
  IPv4 and NAT64, pods and the node itself, and `nftables` and `ebpf`
  steering. Only connections the agent flushed are reset, never a new
  connection's first packet, and never a connection that reuses the
  address and port once its SYN is answered. UDP and ICMP flows go on
  through the new gateway, as before. The record of a connection lasts 15
  minutes, and a node keeps at most 65,536 (some 3 MB of kernel memory).
  An agent restart resets none of the connections open through a live
  gateway; it records only those of a gateway that went away while the
  agent was down. With state sync, the connections whose
  wait for their egress address expires are reset the same way.

## [1.2.12] - 2026-12-24

Fixes from a security assessment of v1.2.11.

### Added

- `EgressPool` `spec.allowedNamespaces`, a namespace label selector: only
  `EgressPolicies` in the namespaces it selects may send through the pool,
  and so leave from its public addresses. Unset, every namespace's may, as
  before. A policy elsewhere is not accepted (reason
  `NamespaceNotAllowed`) and its pods leave by the default route.
  `ClusterEgressPolicies` are not limited. The controller now reads
  namespaces.
- Every release is also published on Quay.io (`quay.io/tessarac`), under
  the same digests, signed and attested there too. Quay.io has IPv6
  addresses, so an IPv6 cluster that installs from it pulls Natterjack's
  images through its egress-only internet gateway, not through Natterjack.
- Metric `natterjack_untracked_slots_unheld`: state sync slots, by pool,
  that carry the untracked security group while no gateway holds them, so
  an alert can fire while the controller cannot take it off. The state
  sync page gives an example alert.

### Fixed

- A pod could pass its own packets off as its node's on a CNI that gives
  pod traffic to other nodes the node's address (kindnet, Calico's
  `natOutgoing`): it could build its own GENEVE tunnel to a gateway and
  leave from any pool's address, or open a gateway's state sync port and
  hold its node's handshake slots. Every node now drops forwarded flows to
  a node address on the tunnel, WireGuard and state sync ports. A CNI that
  skips netfilter for pod traffic skips this too; use `tunnel: WireGuard`
  there.
- The chart's admission policies: the controller may no longer change an
  agent pod's finalizers or owner references, and an agent may change only
  its own pod's `natterjack.io/` conditions, not its addresses, phase or
  other status.
- The release builds its images on a base pinned by digest in
  `.ko.yaml`, whose signature it checks first, and its image scan builds on
  the same base, instead of resolving `:latest` when it publishes.
- The verification commands (`gh attestation verify`) pin the release
  workflow and tag, and the security page states what each IAM grant and
  the CA Secret reach.

## [1.2.11] - 2026-12-17

v1.2.10 was tagged but not published: its release EKS run lost one flow for
18.4 s when a dead gateway's egress address moved back to its slot, the
second outage the change below removes.

### Changed

- With `stateSync: Enabled`, a dead gateway's egress address now stays on
  the gateway that took it over, and the dead gateway's slot, back on
  another node, stands by instead of taking its address back. Each move of
  an address to another interface costs its connections an outage while
  EC2 delivers the address's traffic to the old interface, or to neither:
  2 to 5 s on EKS, once about 20 s. Moving the address back cost every
  failure a second such outage, after the first; a failure now costs one.
  A standby slot holds no address, carries no traffic, and shows as the
  new slot state `Standby` (and in the zone status's new
  `standbyGateways`, which counts towards the zone's redundancy). Its
  gateway stands by once it has its peers' connections and reaches the
  VPC through its slot (new chart value `agent.selfTest.standbyAddress`,
  the Amazon DNS server `169.254.169.253:53` by default), and it is the
  first to take over the next gateway of its subnet that dies. A gateway
  holding other slots' addresses but not its own translates new
  connections to the lowest of them. The agent's `EgressAway` readiness
  reason is replaced by `Standby`.

### Fixed

- On a node that holds a slot, the replies to its own pods' steered
  connections that another gateway carries now reach the pods. Every
  packet out of the tunnel went into the node's gateway namespace, these
  replies included: a pod on a standby's node, or on a gateway's node whose
  connection another gateway took, lost its connection's replies.
- A gateway coming up is no longer seen down by the agents' probes, which
  it does not answer yet: they call a gateway that never answered them
  down only after 60 seconds without an answer (one that answered, at its
  threshold as before). The controller took the egress address of a
  gateway that agents still listed down the moment it began to serve.
- A new connection through a slot that just moved to another node no longer
  times out (the known issue in 1.2.9). The EKS drain runs' VPC flow logs
  showed the cause outside Natterjack: the gateway sent the connection's SYN
  and the server answered, but AWS lost every packet of that one connection,
  for 7 s in one region and 32 s in another, while connections opened around it
  through the same slot got through. A client's retry keeps its connection's
  ports, so it met the same loss. A gateway now forgets the translation of a
  connection whose SYN has had no answer for 800 ms: the client's retry, a
  second later, leaves on a new port and connects. It does this once per
  connection, so a server slower than 800 ms to answer still connects on a
  later retry. New chart value `agent.synRetryAfter` (`0s` turns it off) and
  metrics `natterjack_agent_syn_retries_total` and
  `natterjack_agent_syn_retry_missed_total`.
  ([#105](https://github.com/Tessarac-LLC/natterjack/pull/105))

## [1.2.9] - 2026-12-16

v1.2.7 and v1.2.8 were tagged but not published: their release EKS runs
showed the pause fixed below.

### Added

- `controller.fullNodeBackoff` sets how long the controller waits before
  retrying a node that has no room for another interface (default 10m).
  ([#92](https://github.com/Tessarac-LLC/natterjack/pull/92))
- A changelog: this file, on the site, and leading each release's notes.
  ([#98](https://github.com/Tessarac-LLC/natterjack/pull/98))

### Fixed

- With state sync on, pods' connections no longer pause for seconds when a
  slot comes back to its home gateway after a gateway died (the known issue in
  1.2.6, up to 7 s for TCP). A pod's flows stay on the stand-in gateway until
  the home gateway is serving, for at most 20 s, instead of moving as soon as
  the home claims the address.
  ([#97](https://github.com/Tessarac-LLC/natterjack/pull/97))
- A home that already holds its flows serves after one self-test, retried
  every 200 ms, instead of three a second apart; for those seconds nothing
  answered for its address. A freshly attached slot still needs three.
  ([#99](https://github.com/Tessarac-LLC/natterjack/pull/99))

### Known issue

- During a drain, a new connection can occasionally time out through the
  gateway that took over the drained slot, in the seconds after it starts
  serving: one request at a time, in a few of the EKS drain runs. The cause is
  under investigation.

## [1.2.6] - 2026-12-15

v1.2.4 and v1.2.5 were tagged but not published: their release EKS runs
failed, on the controller defect fixed below and on test timing.

### Added

- With `stateSync: Enabled`, pods' (steered) connections that were open
  through a gateway now survive its death, as routed connections already did.
  The source node keeps the dead gateway's connections and sends them to the
  gateway that took over its egress address, once the controller has assigned
  it the address and it claims it. New chart values:
  `agent.steeredTakeoverWait`, `agent.steeredGhostMax`,
  `agent.steeredGhostMaxAge`.
  ([#86](https://github.com/Tessarac-LLC/natterjack/pull/86))

### Fixed

- A drained or moved slot re-attaches up to about 4 s sooner: the controller
  comes back within 1 s, not 5 s, when a detach finishes.
  ([#89](https://github.com/Tessarac-LLC/natterjack/pull/89))
- The untracked security group is no longer taken off a gateway that is still
  coming up. Removing it delayed the egress address coming home by about 10 s.
  ([#90](https://github.com/Tessarac-LLC/natterjack/pull/90))

### Known issue

- With state sync on, a pod's TCP connection can pause for up to about 7 s
  when a slot comes back to a replacement node after its gateway died. Fixed
  in 1.2.9.

## [1.2.3] - 2026-12-15

### Changed

- The agent requests 25m CPU and 96Mi memory (was 10m and 64Mi), from
  measured use on EKS. The sizing page documents the kernel forwarding CPU on
  gateway nodes, which no pod request reserves.
  ([#82](https://github.com/Tessarac-LLC/natterjack/pull/82))

### Fixed

- State sync bounds each peer connection's send buffer to 64 KiB, so a healthy
  peer that is only slower than the flows is no longer disconnected and given
  a full resync under sustained load.
  ([#83](https://github.com/Tessarac-LLC/natterjack/pull/83))

## [1.2.2] - 2026-12-14

### Changed

- `route_mode` (Terraform) and `RouteMode` (CloudFormation) default to
  `direct`. The Gateway Load Balancer is now an opt-in for routed traffic that
  needs more than one gateway's bandwidth: with state sync, direct mode's
  longest failover pause measured 1.7–3.7 s against 4.1–6.9 s behind the load
  balancer. The install guide covers the bandwidth limits of each mode.
  ([#81](https://github.com/Tessarac-LLC/natterjack/pull/81))

### Upgrading

- 1.1.0 to 1.2.1 defaulted `route_mode` to `gatewayLoadBalancer`. An install
  built with one of those releases that never set it has Gateway Load Balancer
  slots. Upgrading without setting it replaces them with Direct slots while its
  EgressPools still say `routeMode: GatewayLoadBalancer`, and routed egress
  stops until every pool is changed. To keep the load balancer, set
  `route_mode = "gatewayLoadBalancer"` (Terraform) or pass
  `RouteMode=gatewayLoadBalancer` (CloudFormation). Every Terraform plan warns
  through the check `route_mode_matches_existing_slots`. See the
  [install guide](https://natterjack.io/docs/install/#the-route-mode).

### Known issue

- State sync keeps routed connections alive through a gateway's death, but
  pods' steered connections that were open through it still end; their new
  connections fail over at once. Fixed in 1.2.6.

## [1.2.1] - 2026-12-14

### Fixed

- The agent replaces its nftables rules in place instead of deleting and
  re-adding its tables, so an apply (for example during a rolling agent
  restart) no longer drops the first packet of a new flow. A kernel that
  refuses the in-place update falls back to whole-table replacement, counted
  in `natterjack_agent_nftables_refresh_fallbacks_total`.
  ([#79](https://github.com/Tessarac-LLC/natterjack/pull/79))

## [1.2.0] - 2026-12-14

### Added

- Connection-state sync (`stateSync: Enabled` on an EgressPool): established
  TCP and UDP flows of routed traffic survive the death of the gateway
  carrying them, with the same public address and port. Gateways replicate
  their connection state to each other over mutual TLS (port 6087), and a
  stand-in takes over the dead gateway's egress address.
  ([#78](https://github.com/Tessarac-LLC/natterjack/pull/78))

### Known issues

- A new connection during an agent update: the agent replaced its nftables
  tables whole on every update, so a new connection whose first packet was in
  flight at that moment could be dropped or leave unsteered. Fixed in 1.2.1.
- State sync in Gateway Load Balancer mode: a TCP flow paused for up to 6.9 s
  when the dead gateway's slot came home, against 2.6–3.7 s in Direct mode.
  Every segment was answered and the flow kept its source address.

## [1.1.0] - 2026-12-13

### Added

- NAT64 for IPv6 clusters.
  ([#51](https://github.com/Tessarac-LLC/natterjack/pull/51))
- AWS Gateway Load Balancer route mode: route tables point at load balancer
  endpoints, which spread flows over every serving gateway of the zone.
  ([#74](https://github.com/Tessarac-LLC/natterjack/pull/74))
- Route-table traffic (EC2, Lambda, RDS and anything else that follows a
  subnet's route table) moves off a dead gateway in seconds, once agents on
  two other nodes agree it is down, instead of waiting for the slot to move.
  ([#56](https://github.com/Tessarac-LLC/natterjack/pull/56))
- The Terraform module can allocate the slots' Elastic IPs from a BYOIP pool
  (`eip_public_ipv4_pool`) or an Amazon VPC IPAM pool (`eip_ipam_pool_id`).
  ([#64](https://github.com/Tessarac-LLC/natterjack/pull/64))
- First stages of moving the tunnel ports off those Cilium also uses: nodes
  receive GENEVE on UDP 6181 as well as 6081, gateways take WireGuard on 51881
  as well as 51871, and `agent.sendNextTunnelPort` (off by default) sends to
  the new ports once your security groups allow them.
  ([#55](https://github.com/Tessarac-LLC/natterjack/pull/55),
  [#60](https://github.com/Tessarac-LLC/natterjack/pull/60),
  [#67](https://github.com/Tessarac-LLC/natterjack/pull/67))
- A sizing and compliance calculator on the site.
  ([#54](https://github.com/Tessarac-LLC/natterjack/pull/54))

### Changed

- The agent runs unprivileged, with four Linux capabilities instead of a
  privileged container. Release images are scanned for vulnerabilities,
  secrets and malware.
  ([#52](https://github.com/Tessarac-LLC/natterjack/pull/52))
- A node probes gateways in other zones once a second instead of ten times,
  which cuts inter-zone data charges; Service traffic stays in its zone.
  ([#70](https://github.com/Tessarac-LLC/natterjack/pull/70))
- New flows are dealt evenly across a zone's gateways. Uneven shares had let
  the busiest gateway cap the pool's throughput.
  ([#61](https://github.com/Tessarac-LLC/natterjack/pull/61))
- The controller keeps itself off gateway nodes, moving its own replica when
  one lands there. ([#58](https://github.com/Tessarac-LLC/natterjack/pull/58),
  [#62](https://github.com/Tessarac-LLC/natterjack/pull/62))
- Go 1.27.5 and every dependency at its latest release.
  ([#50](https://github.com/Tessarac-LLC/natterjack/pull/50))

### Fixed

- Only ready agents' reports of a gateway down count toward moving a route.
  ([#66](https://github.com/Tessarac-LLC/natterjack/pull/66))
- A route table whose `natterjack.io/routes` tag is stripped by another
  Terraform apply now raises `RouteTablesUntagged` and a Warning event, and
  the docs give the `ignore_tags` remedy.
  ([#72](https://github.com/Tessarac-LLC/natterjack/pull/72))
- Target group ARNs whose ID is not exactly 16 hex digits are accepted.
  ([#76](https://github.com/Tessarac-LLC/natterjack/pull/76))
- A condition's message is cleared when it empties.
  ([#65](https://github.com/Tessarac-LLC/natterjack/pull/65))

### Known issues

- Gateway Load Balancer mode, right after install: in one EKS validation run,
  routed flows took about 46 s to start working, because the controller moved
  two target addresses while the slots were coming up. Once the pool settled,
  routed flows worked normally.
- NAT64, agent restarts: in one EKS validation run, one new connection from a
  steered NAT64 workload timed out while the agent on that workload's node
  restarted. A rerun of the same commit passed. Existing connections are not
  affected.

## [1.0.2] - 2026-11-18

### Fixed

- The release pipeline passes the Artifact Hub key to the workflow that lists
  the chart. ([#39](https://github.com/Tessarac-LLC/natterjack/pull/39))

## [1.0.1] - 2026-11-18

### Added

- Every release file has a keyless Sigstore bundle, plus `SHA256SUMS` and the
  CLI's provenance; the release notes show how to verify each. Go fuzz targets
  run in CI. ([#38](https://github.com/Tessarac-LLC/natterjack/pull/38))
- The chart is listed on Artifact Hub from the release pipeline.
  ([#35](https://github.com/Tessarac-LLC/natterjack/pull/35),
  [#36](https://github.com/Tessarac-LLC/natterjack/pull/36))

## [1.0.0] - 2026-11-18

The first stable release, with the same code as 1.0.0-rc.1.

### Changed

- The docs state that a release tag is not itself signed; its artifacts are.
  ([#34](https://github.com/Tessarac-LLC/natterjack/pull/34))

## [1.0.0-rc.1] - 2026-11-17

The first release.

### Added

- The `EgressPool`, `EgressPolicy` and `ClusterEgressPolicy` v1alpha1 APIs.
- A controller that places egress slots (an AWS interface and its Elastic IP)
  on gateway nodes, with a least-privilege IAM policy.
- A node agent and kernel data path that steer pods' traffic to their zone's
  gateways, with an eBPF fast path for CNIs that bypass netfilter and a
  WireGuard tunnel for encrypted pools.
- A Helm chart with a values schema and admission policies, a Terraform module
  for the slots and the controller's role, and CloudFormation templates.
- `natterjack doctor`, run by `helm test`, which says go or no-go.
- Signed, attested multi-arch releases.
- End-to-end suites on kind (kindnet, Cilium, Calico, Istio, Linkerd) and on
  EKS with no NAT gateway.

[1.2.15]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.14...v1.2.15
[1.2.14]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.13...v1.2.14
[1.2.13]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.12...v1.2.13
[1.2.12]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.11...v1.2.12
[1.2.11]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.9...v1.2.11
[1.2.9]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.6...v1.2.9
[1.2.6]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.3...v1.2.6
[1.2.3]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/Tessarac-LLC/natterjack/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/Tessarac-LLC/natterjack/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Tessarac-LLC/natterjack/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/Tessarac-LLC/natterjack/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Tessarac-LLC/natterjack/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Tessarac-LLC/natterjack/compare/v1.0.0-rc.1...v1.0.0
[1.0.0-rc.1]: https://github.com/Tessarac-LLC/natterjack/releases/tag/v1.0.0-rc.1
