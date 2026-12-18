---
title: Security model
linkTitle: Security
weight: 50
description: What each part of Natterjack can do, what it cannot, and what an attacker gains by taking one over.
---

Natterjack sits in the path of a cluster's internet traffic and moves network
interfaces between machines, so it is built to need as little as possible.
Each claim below names where it is enforced.

## Who holds what

| Part | Runs as | Cloud access | Kubernetes access |
| --- | --- | --- | --- |
| Controller | Non-root (UID 65532), every capability dropped, read-only root filesystem, `RuntimeDefault` seccomp | Its own IAM role, through EKS Pod Identity or IRSA | Reads nodes, namespaces, pools, policies and the pods in its namespace; writes pool and policy status; updates only Natterjack labels and annotations on agent pods; evicts only its own replicas; creates Secrets in its namespace, and reads and updates one, the state sync CA |
| Agent, one per node | Root with host networking, **not privileged**: four capabilities (below), every other one dropped, `RuntimeDefault` seccomp, no privilege escalation, read-only root filesystem | None | Reads nodes, pods, namespaces, pools and policies; patches only its own pod's status |
| Agent's init container, `prepare` | Privileged, for the moment it runs at pod start: it makes the two host mounts below and exits. Read-only root filesystem | None | None |
| `natterjack doctor` | Non-root, during `helm test` only | None | Lists what it checks, through a Role that exists only for the test |

No part reads ConfigMaps, and only the controller touches a Secret: the
state sync CA, which it creates in its own namespace the first time a pool
turns state sync on (RBAC cannot narrow `create` to one name, so it may
create any Secret there) and then reads and rotates by name. The CA signs
only the agents' state sync certificates. No part holds a credential
another part could use.

## The agent's privileges

The agent programs its own node's network, so it cannot run as an ordinary
pod. It holds exactly what that takes, and is not privileged:

| Capability | What it is for |
| --- | --- |
| `NET_ADMIN` | nftables, routes, policy rules, GENEVE and WireGuard links, conntrack, the node's network settings |
| `SYS_ADMIN` | Entering the gateway's network namespace to configure it (`setns`); the kernel offers nothing narrower |
| `BPF`, `PERFMON` | Loading the eBPF fast path, the probe responder and the NAT64 translator |

A privileged container also gets every other capability, every host device,
a writable `/proc` and `/sys`, and no seccomp or AppArmor confinement. The
agent has none of these. It writes network settings through the host's
`/proc/sys/net`, mounted into the container, because the container's own
`/proc/sys` is read-only; the kernel requires `NET_ADMIN` for those writes
either way, so the mount grants nothing new.

Two things need a privileged container and nothing less, because they mount
on the host: pinning the gateway's network namespace, so it outlives agent
restarts, and mounting the BPF filesystem where a node has none. The
`prepare` init container does both, then exits before the agent starts. It
runs the agent's own signed binary (`natterjack-agent --prepare`), takes no
input but the chart's flags, opens no network connection, and changes
nothing already in place.

On nodes that enforce SELinux (Bottlerocket, RHEL), the agent runs with the
`spc_t` label (`agent.seLinuxOptions`): an unprivileged container's
`container_t` may not change the host's network settings.

Uninstalling removes everything the agent made except the gateway
namespace's pin: an empty network namespace, with no interfaces, rules or
tables, which an unprivileged agent cannot unmount. It lives on the node's
`/run` tmpfs until the node reboots, and a reinstall reuses it.

### Gateways on dedicated nodes

The agent runs on every node, because every node's egress is steered. Which
nodes may serve as gateways is up to you: by default any, so gateways use
nodes you already run. To keep gateways on a node group of their own, label
and taint those nodes, set the pool's `spec.gatewayNodeSelector` to the
label, and give the agent a matching toleration (`agent.tolerations`).

## Cloud permissions

The [Terraform module](../install/) gives the controller one IAM policy:

- `Describe*` calls for instances, network interfaces, route tables, security
  groups and subnets;
- `AttachNetworkInterface` and `DetachNetworkInterface` only on network
  interfaces tagged `natterjack.io/egress=true` and
  `natterjack.io/cluster=<this cluster>`, and only on instances tagged as
  members of this cluster (`aws:eks:cluster-name`, or
  `kubernetes.io/cluster/<name>` set to `owned` or `shared`);
- `ReplaceRoute` only in route tables tagged `natterjack.io/routes=<this
  cluster>` or `natterjack.io/routes-nat64=<this cluster>`, which the
  Terraform module tags when `repoint_routes` is on.
  The controller uses it to point a table's default route (or its NAT64
  route) that targets one of its slots at another of the pool's slots, when
  the first one's gateway stops serving. IAM offers no condition on a
  route's destination or target, so the grant itself covers every route in
  a tagged table, to any target: keep the tag on tables whose routes the
  controller may own.

In route mode `gatewayLoadBalancer` (the default is `direct`), the role gets a
second policy:

- `DescribeLoadBalancers`, `DescribeTargetGroups`, `DescribeTargetHealth` and
  `DescribeTargetGroupAttributes`, on every resource, because AWS lets none of
  them be limited to one;
- `RegisterTargets` and `DeregisterTargets` only on the module's target
  group;
- `AssignPrivateIpAddresses` only on network interfaces tagged
  `natterjack.io/egress=true` and `natterjack.io/cluster=<this cluster>`. The
  controller uses it to move a dead gateway's target address to a live
  gateway's slot.

IAM checks only the interface an address moves to, not the one it leaves.
So the role could pull any address already assigned in a slot subnet onto
a slot, or give a slot new addresses there. Keep other workloads out of the
slot subnets. In this mode the module tags no route table, so the
`ReplaceRoute` statements above match nothing.

With [state sync](../state-sync/) on (`state_sync`), the role gets a third
policy:

- `DescribeAddresses` on every resource;
- `AssignPrivateIpAddresses` and `AssociateAddress` only on network
  interfaces tagged `natterjack.io/egress=true` and
  `natterjack.io/cluster=<this cluster>`, and `AssociateAddress` only with
  Elastic IPs tagged `natterjack.io/cluster=<this cluster>`. The controller
  uses them to move a dead gateway's egress address, and its Elastic IP, to
  the gateway that takes its flows over;
- `ModifyNetworkInterfaceAttribute` only on those network interfaces, and
  only with security groups tagged `natterjack.io/cluster=<this cluster>`.
  The controller uses it to put a slot's untracked security group on and
  off. IAM ties the action to the interface, not to the attribute changed,
  so the grant also covers a slot's other attributes, such as its
  source/destination check (which the controller quarantines a slot for)
  and its description.

Apart from that, it cannot create, delete or retag anything, cannot create or
delete routes, and touches Elastic IPs and security groups only as above,
with state sync on. Its role trusts only the controller's
ServiceAccount, through Pod Identity or through the cluster's OIDC provider
with `sub` and `aud` conditions, with sessions of at most an hour.

## Kubernetes guard rails

Two `ValidatingAdmissionPolicies` ship with the chart, both with
`failurePolicy: Fail`:

- **An agent may change only its own pod's status, and only its
  `natterjack.io/` conditions.** The policy compares the pod named in the
  request with the `authentication.kubernetes.io/pod-name` claim of the
  agent's bound ServiceAccount token. A taken-over agent cannot mark another
  node's gateway ready, or publish an IPv4 address for another node on an
  IPv6 cluster; nor change its own pod's labels, annotations, finalizers,
  addresses, phase or other conditions, which are the controller's and the
  kubelet's.
- **The controller may only update agent pods**, may change only
  `natterjack.io/` labels and annotations on them, and may never change a
  pod's spec, finalizers or owner references, create a pod or delete one.
- **The controller may evict only its own replicas,** in its own namespace.
  It moves a replica off a gateway node, so that one node's death cannot take
  both a gateway and the controller leader that would repoint its routes. The
  eviction goes through the Eviction API, so the controller's
  PodDisruptionBudget applies. Kubernetes runs no pod-deletion policy for an
  eviction, so this policy is the only limit on it. An eviction names a pod
  but not its labels, so the policy checks the name the controller's
  Deployment gives its pods; `make chart-lint` tests it on an API server for
  short release names and for long ones, whose pod names Kubernetes cuts.
  Anyone allowed to create pods in Natterjack's namespace could name a pod to
  match, or label one as a controller or agent pod; keep that right to
  cluster administrators, as for any controller's namespace.

All three rely on Kubernetes 1.34, where these policies and the pod-name claim are
generally available. `natterjack doctor` fails when any of them is missing
or not enforced.

The metrics endpoints of the controller and agents serve TLS and require a
token allowed to read them, checked with `TokenReview` and
`SubjectAccessReview`.

## The data path

- **Slots take no connections from the internet.** A slot's security group
  admits at most the VPC's own IPv4 and IPv6 blocks, which a bootstrap route
  (and, for NAT64, a `64:ff9b::/96` route) needs; the controller quarantines
  a slot whose group admits any other source (another CIDR, a prefix list or
  a security group), or whose source/destination check is turned back on.
  The one exception is a pool with [state sync](../state-sync/#untracked-security-group):
  while its gateway holds a slot in its gateway namespace, the controller
  adds a group that admits all traffic, so EC2 does not track the slot's
  connections, and it takes it off before the slot leaves and as soon as
  its node or agent stops reporting. The gateway namespace's default-drop
  chains are what keep the internet out while it is on; and the agent
  drops everything addressed to a slot's MAC in the node's own namespace.
- **Behind a Gateway Load Balancer, slots take only the load balancer.** In
  `gatewayLoadBalancer` mode a slot's security group admits GENEVE (UDP 6081)
  and the health check (TCP 6088 by default) from the slot subnets, where the
  load balancer is, and nothing else. That rule is the second layer: the
  agent takes GENEVE only from the load balancer's own network interfaces,
  one address per zone, which the controller lists from EC2 (interface type
  `gateway_load_balancer` in the load balancer's subnets) and pins as /32s.
  Another host in those subnets cannot forge the load balancer's GENEVE to
  take over someone else's flow. Until the controller has found the
  interface in a zone, that zone's gateways take GENEVE from nobody. EC2
  documents no field that ties such an interface to one load balancer, so
  every Gateway Load Balancer in the slot subnets counts: keep other Gateway
  Load Balancers, like other workloads, out of them.
  Only this account may create endpoints to the
  load balancer: anyone in it who can create a VPC endpoint can route
  traffic through the gateways, as anyone who can edit a route table can in
  `direct` mode.
- **The slot lives in its own network namespace.** The node's processes, CNI
  and firewall never see it. In that namespace, nftables drops everything
  except replies to flows that left, Natterjack's own probes from cluster
  nodes, and new flows that came from a cluster node over the tunnel or,
  over the VPC route table, from one of the VPC's own IPv4 blocks. A packet
  arriving on the slot from any other source, private or not, can only be
  forged, and is dropped before translation.
- **Tunnel packets come only from cluster nodes.** Each node drops GENEVE and
  WireGuard packets from any other address, and forwards a tunnel's new flows
  only into its own gateway namespace. A pod cannot pass its own packets off
  as its node's: every node drops what it forwards (its pods' traffic) to a
  node address on the tunnel ports and the state sync port, before a CNI
  that gives pod traffic its node's address (kindnet, Calico's
  `natOutgoing`) can. A CNI that skips netfilter for pod traffic (Cilium
  with eBPF host routing) skips that drop too; on such a cluster, give
  pools `tunnel: WireGuard`, whose gateways take only their peers' keys.
- **Cluster, VPC and private ranges are never steered**, whatever a policy
  says, so a policy cannot send internal traffic to the internet. The same
  holds through NAT64: a NAT64 address that embeds one of those IPv4 ranges
  (such as `64:ff9b::a00:1`, which embeds `10.0.0.1`) is never steered and,
  should it reach a gateway, never translated (RFC 6052 section 3.1).
- **NAT64 adds no way in.** A pool without NAT64 leaves IPv6 off in its
  gateway namespace. With it, the namespace's IPv6 firewall drops everything
  but replies, neighbour discovery on its own links, and new flows to the
  NAT64 prefix from cluster nodes over the tunnel or from the VPC's IPv6
  blocks over the route table. It accepts no router advertisements,
  autoconfiguration or redirects, and the translator drops any packet that
  is not a translated flow.
- **A node's IPv4 address on an IPv6 cluster comes from the node.** Where
  a node's InternalIP is IPv6, its agent publishes the node's IPv4 address
  in its own pod's status, which only that agent can write: the same trust
  as an InternalIP, which only the node's kubelet can write.
- **Encryption between nodes is a choice.** GENEVE runs unencrypted inside
  the VPC. A pool with `tunnel: WireGuard` encrypts the hop from each node to
  its gateway. Each agent makes its own key, keeps the private half in
  `agent.stateDir` on the node (a reboot makes a new one), and
  publishes only the public half on its pod.
- **A gateway proves itself before it serves.** It sends a request out
  through its slot and checks the answer names the slot's public address
  before taking traffic.

## If an attacker takes over

| They hold | They can | They cannot |
| --- | --- | --- |
| A pod selected by a policy | Send traffic from the pool's public addresses, as the policy allows | Choose another gateway, public address or pool for its flows |
| A pod not selected | Nothing more than before Natterjack (with GENEVE pools on a CNI that skips netfilter, see the tunnel above) | Have its traffic steered |
| The right to create `EgressPolicies` in a namespace | Send that namespace's pods through any pool whose `allowedNamespaces` selects it (every pool that leaves it unset) | Use a pool whose `allowedNamespaces` does not select the namespace |
| An agent | Rewrite its node's network and disturb flows through that node's gateway; read pod and node objects. `SYS_ADMIN` is broad: treat a taken-over agent as close to root on its node | Load kernel modules, use host devices, escape seccomp, move a slot, change another node's status, or read cloud credentials |
| Root on a node | Everything root on that node can, the agent's powers included | Move a slot, change another node's status, or read cloud credentials |
| The controller | Detach and attach this cluster's slots between this cluster's nodes, which can disrupt egress; repoint any route in the route tables tagged for it; with state sync, move this cluster's Elastic IPs between its slots and change its slots' security groups and attributes | Attach, detach or modify any other ENI or instance, create anything in the cloud, or change pod specs |

## Supply chain

Every change to `main` needs a reviewed pull request with all checks passing.
Release tags can be made only by maintainers and never moved. Images are built
with `ko` on a base pinned by digest in the repository (Chainguard's
`static`), so a new base is reviewed like any change and the images a pull
request scans are built on the base the release publishes. Every build
checks the base's signature against Chainguard's release workflow first.
Images are signed with Sigstore, and
published with an SPDX SBOM and SLSA build provenance; the chart is signed and
pins every image by digest. [Verify a release](verify/) before installing it.

Every pull request, every change to `main` and every release is checked by:

- **Trivy** on the images the release publishes, both architectures: a fixed
  HIGH or CRITICAL vulnerability, or a secret in an image, fails it;
- **ClamAV** over every file of every image, for malware signatures it
  updates when it runs: a scan that cannot update them fails;
- **govulncheck** for known vulnerabilities in code the binaries reach;
- **CodeQL** static analysis of the Go code;
- **TruffleHog** for secrets in the repository's history;
- **dependency review**, which fails on any known-vulnerable or
  copyleft-licensed new dependency.

`make image-scan` runs the image scans locally, exactly as CI does.

Report a vulnerability privately through
[GitHub](https://github.com/Tessarac-LLC/natterjack/security/advisories/new).
