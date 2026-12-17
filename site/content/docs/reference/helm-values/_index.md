---
title: Helm values
weight: 10
description: Every value the Natterjack chart takes, with annotated examples for common installations.
# Lets the site's stylesheet fit the wide values table (assets/scss/_styles_project.scss).
body_class: nj-helm-values
---

<!-- Generated from charts/natterjack/values.yaml by 'make chart-docs'. Edit
site/helm-values.md.gotmpl or the comments in values.yaml, not this file. -->

The chart validates every value against its schema, so a misspelled key or a
value of the wrong type fails `helm install` rather than being ignored.

## Examples

### EKS with Pod Identity

The smallest installation. The controller's role comes from the Terraform
module or the CloudFormation templates, bound to its ServiceAccount by an EKS
Pod Identity association, so the ServiceAccount needs no annotation.

```yaml
# The name the slots are tagged with: natterjack.io/cluster=prod-east.
clusterName: prod-east
namespace:
  # Create the namespace with the Pod Security "privileged" label the agent
  # needs. Do not also pass Helm's --create-namespace.
  create: true
controller:
  aws:
    region: us-east-1
```

### IAM roles for service accounts

```yaml
clusterName: prod-east
controller:
  aws:
    region: us-east-1
  serviceAccount:
    annotations:
      # The module's controller_role_arn output.
      eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/natterjack-prod-east
```

### Calico

Calico keeps its packet marks in `0xffff0000`, which overlaps the agent's
default. Give the agent bits Calico does not use. With Calico's eBPF data
plane, `steering: auto` already picks `ebpf`.

```yaml
agent:
  markMask: "0x00003f00"
```

### Public ranges inside the VPC

Private, shared, link-local and reserved ranges are never steered. A VPC that
uses public addresses internally lists them, so traffic to them stays on the
VPC's own routes.

```yaml
agent:
  excludedCIDRs:
    - 100.20.0.0/16
```

### Pinned images from a mirror

Pin every image by digest, as printed by the release notes and checked by
[Verifying a release](../../security/verify/). A digest takes precedence over
a tag.

```yaml
images:
  pullSecrets: [registry-mirror]
controller:
  image:
    repository: registry.example.com/natterjack/natterjack-controller
    digest: sha256:<controller digest>
agent:
  image:
    repository: registry.example.com/natterjack/natterjack-agent
    digest: sha256:<agent digest>
doctor:
  image:
    repository: registry.example.com/natterjack/natterjack
    digest: sha256:<natterjack digest>
```

### Faster upgrades on large clusters

An agent restart leaves the node's slot, its traffic and the probe responder
in the kernel, so restarting several agents at once interrupts nothing that
finishes within a minute.

```yaml
agent:
  updateStrategy:
    maxUnavailable: 10%
```

## All values

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `agent.affinity` | object | `{}` | Affinity for agent pods. |
| `agent.conntrack.icmpTimeout` | string | `"0s"` | How long a gateway keeps an ICMP echo's translation. 0s uses the kernel's default. |
| `agent.conntrack.tcpEstablishedTimeout` | string | `"0s"` | How long a gateway keeps an idle established TCP flow's translation. 0s uses the kernel's default (five days), whatever the node's own setting. |
| `agent.conntrack.udpStreamTimeout` | string | `"0s"` | How long a gateway keeps an idle two-way UDP flow's translation. 0s uses the kernel's default. |
| `agent.conntrack.udpTimeout` | string | `"0s"` | How long a gateway keeps a UDP flow's translation after a packet that was not answered. 0s uses the kernel's default. |
| `agent.enabled` | bool | `true` | Install the agent DaemonSet. |
| `agent.excludedCIDRs` | list | `[]` | Destinations never steered, in addition to private, shared, link-local and reserved ranges. Add any public ranges your VPC uses. IPv6 entries exclude NAT64 destinations (an IPv4 range is excluded in every NAT64 prefix as well). |
| `agent.gatewayLink` | string | `"169.254.73.0/30"` | Link-local /30 between the host and gateway namespaces. |
| `agent.image.digest` | string | `""` | Pin by digest; takes precedence over the tag. |
| `agent.image.repository` | string | `"ghcr.io/tessarac-llc/natterjack-agent"` | Agent image repository. |
| `agent.image.tag` | string | `""` | Defaults to the chart's appVersion. |
| `agent.logLevel` | string | `"info"` | Log level: debug, info or error. |
| `agent.markMask` | string | `"0x00ff0000"` | Packet mark bits the agent owns: one contiguous run of at least four bits that no other component on the node uses. The default suits the AWS VPC CNI (0x80), kube-proxy (0x4000, 0x8000), kindnet, Cilium and Istio. Calico keeps its marks in 0xffff0000: use "0x00003f00" with it. An agent that finds another component's nftables or policy routing rules using its bits reports its node's data path not ready and names the rule. |
| `agent.mss` | int | `1460` | TCP MSS ceiling for flows leaving a slot. NAT64 flows get 20 less, for the larger IPv6 header on their side of the translator. |
| `agent.nat64.nodePrefix` | string | `"fd6e:6a36:3400:1::/96"` | IPv6 /96 each node's NAT64 flows are translated into before the tunnel, the node's IPv4 address in the last 32 bits. It must not overlap any network the cluster uses. |
| `agent.nat64.translatorIPv4` | string | `"192.0.0.2"` | IPv4 form of translatorIPv6, translated to the slot's address on the way out. RFC 7335 reserves 192.0.0.0/29 for this use. |
| `agent.nat64.translatorIPv6` | string | `"fd6e:6a36:3400::2"` | Address NAT64 flows are translated to inside a gateway namespace, before they become IPv4. It is never seen outside the namespace, but must not be a destination anyone uses. |
| `agent.nextTunnelPort` | int | `6181` | Second GENEVE UDP port every node also receives on, for the staged move of the tunnel off 6081 (which the AWS Gateway Load Balancer and Cilium's GENEVE also use). Node security groups must allow it between nodes. 0 turns it off. |
| `agent.nextWireguardPort` | int | `51881` | Second UDP port gateways of encrypted pools also take WireGuard on, for the staged move off 51871 (which Cilium's WireGuard also uses). Node security groups must allow it between nodes. 0 turns it off. |
| `agent.nodeSelector` | object | `{"kubernetes.io/os":"linux"}` | The agent runs on every Linux node. Narrow this only if some nodes never send traffic through Natterjack and never serve as gateways. |
| `agent.podAnnotations` | object | `{}` | Extra annotations on agent pods. |
| `agent.podLabels` | object | `{}` | Extra labels on agent pods. |
| `agent.ports.health` | int | `9752` | Host port for the agent's liveness and readiness probes. |
| `agent.ports.metrics` | int | `9751` | Host port for the agent's metrics, which require an authorized Kubernetes identity. |
| `agent.priorityClassName` | string | `"system-node-critical"` | A node without its agent sends no traffic through Natterjack, so the agent is scheduled ahead of ordinary workloads. |
| `agent.probePort` | int | `6086` | UDP port gateways answer probes on, inside their namespace. |
| `agent.resources` | object | `{"limits":{"memory":"256Mi"},"requests":{"cpu":"25m","memory":"96Mi"}}` | Agent container resources. Measured on EKS (m7i.large and m7i.xlarge, 14 December 2026): 3-6m CPU idle, up to 35m sustained on a gateway at 5 Gbps, one-second bursts to about 230m under connection churn or a takeover; 20-25 MiB of memory, plus about 0.55 KiB per connection a gateway caches for its peers with state sync (58 MiB measured at 54k flows). No CPU limit, so a takeover is never throttled. With state sync, add about 40Mi to the limit for each gateway per zone beyond five. A gateway node's forwarding happens in the kernel and is not counted here (see the sizing docs). |
| `agent.resync` | string | `"30s"` | How often the data path is re-applied when nothing changes. |
| `agent.routeTableBase` | int | `7700` | First policy routing table the agent owns. |
| `agent.rulePriority` | int | `1000` | Priority of the agent's policy routing rules; they use this and the next two. They must sort ahead of any rule that routes pod traffic by its source or by a mark carried on every packet of a connection, such as the AWS VPC CNI's (1024 and 1536). An agent that finds such a rule ahead of its own reports its node's data path not ready and names the rule. |
| `agent.seLinuxOptions` | object | `{"level":"s0","type":"spc_t"}` | SELinux label of the agent container, which is not privileged. On nodes that enforce SELinux (Bottlerocket, RHEL) an unprivileged container gets container_t, which may not change the host's network settings; spc_t (on Bottlerocket an alias of control_t, a privileged container's label) may. Nodes without SELinux ignore it. Set {} to use the runtime's default label. |
| `agent.selfTest.interval` | string | `"30s"` | How often a gateway tests its slot. |
| `agent.selfTest.standbyAddress` | string | `"169.254.169.253:53"` | TCP address in the VPC that a gateway holding no egress address (a standby, with state sync) connects to through its slot before it stands by: it has no public address for the URL to see. The Amazon DNS server by default. |
| `agent.selfTest.url` | string | `"https://checkip.amazonaws.com"` | URL that answers with the caller's public IPv4 address. |
| `agent.sendNextTunnelPort` | bool | `false` | Send the tunnel to a peer on `nextTunnelPort`, and WireGuard to a gateway on `nextWireguardPort`, once the peer publishes that it receives there (on `tunnelPort` and `wireguardPort` otherwise): the second stage of the moves off 6081 and 51871. Off in this release, so an upgrade never sends to a port node security groups may still block. Open both next ports between nodes before turning it on; a later release turns it on by default. |
| `agent.serviceAccount.name` | string | `""` | ServiceAccount name. Defaults to `<release>-agent`. |
| `agent.stateDir` | string | `"/run/natterjack"` | Host directory for the gateway namespace mount and the mark table. It must be on a filesystem a reboot empties (a tmpfs under /run). |
| `agent.stateSyncPort` | int | `6087` | TCP port gateways of pools with `stateSync: Enabled` exchange their connection state on, gateway to gateway, over mutual TLS with certificates the controller signs. Node security groups must allow it between nodes; the slots' security groups must not (they never see it: it listens on the node's own address). 0 turns state sync off on every node. |
| `agent.stateSyncWait` | string | `"3m"` | How long a gateway whose egress address is on a stand-in waits for the stand-in to sync it its connections before it stands by anyway (without them, so it cannot carry them on if the stand-in dies). Peers resync every minute. It cannot be 0: a gateway never waits for ever. |
| `agent.steeredGhostMax` | int | `64` | How many lost gateways each node keeps a packet mark for while steered connections still carry it, once the gateway's pod is gone. Beyond it, the oldest are let go and their connections end. Live gateways always take a mark first: with the mark mask full, the oldest are let go whatever this says. |
| `agent.steeredGhostMaxAge` | string | `"24h"` | How long each node keeps a lost gateway's packet mark for steered connections that still carry it, once the gateway's pod is gone; then they end. |
| `agent.steeredTakeoverWait` | string | `"60s"` | How long the steered connections of a gateway of a pool with `stateSync: Enabled`, lost without warning, wait for another gateway to take over its egress address before they are flushed (and end, as without state sync). The controller moves the address within seconds once agents agree the gateway is down, or about 40 seconds after its node stops reporting. It cannot be 0. |
| `agent.steering` | string | `"auto"` | How pod traffic is steered. `nftables` steers in the host's netfilter hooks. `ebpf` also puts tcx programs first on the node's uplinks, for CNIs that move pod traffic past netfilter (Cilium with eBPF host routing, Calico's eBPF data plane); it needs Linux 6.6 or later. `auto` picks `ebpf` on nodes running such a CNI. |
| `agent.synRetryAfter` | string | `"800ms"` | How long a gateway waits for the answer to a connection's SYN before it forgets the connection's translation, so the client's retry leaves on a new port. After a slot moves, the VPC can lose one connection's packets for half a minute while others pass; the retry on a new port gets through. Once per connection. 0s turns it off. |
| `agent.tolerations` | list | `[{"operator":"Exists"}]` | The agent tolerates every taint by default so it runs on every node. |
| `agent.tunnelMTU` | int | `0` | MTU of the tunnel devices between nodes and gateways. 0 derives it from the node interface's MTU minus the tunnel's overhead (36 bytes for GENEVE, 60 for WireGuard); set it only when the path between nodes is narrower than their interfaces. At least 1280, and it must fit the interface less that overhead: an agent refuses a value that does not, for WireGuard as well when a pool is encrypted. |
| `agent.tunnelPort` | int | `6081` | GENEVE UDP port between nodes. Node security groups must allow it between nodes. |
| `agent.updateStrategy.maxUnavailable` | int | `1` | Agents restarted at once during an upgrade. A restart does not move the node's gateway role: the slot, its traffic and the probe responder stay in the kernel while the new agent starts. A restart that takes longer than a minute does move it. |
| `agent.wireguardPort` | int | `51871` | WireGuard UDP port between nodes, for pools with `tunnel: WireGuard`. Must differ from tunnelPort. Node security groups must allow it between nodes. |
| `clusterName` | string | `""` | Name of this cluster. The controller only uses egress slots tagged `natterjack.io/cluster=<clusterName>`. Required. |
| `controller.affinity` | object | `{}` | Affinity for controller pods. Empty keeps the default: prefer nodes that serve no gateway, so one node's death does not take a gateway and the controller leader that would repoint its routes. |
| `controller.aws.region` | string | `""` | AWS region of the cluster's VPC. Required when the controller is enabled. |
| `controller.enabled` | bool | `true` | Install the controller. Only one controller runs per cluster. |
| `controller.fullNodeBackoff` | string | `"10m"` | How long a node that refused a slot's attach for want of a free network interface slot is skipped before the controller tries it again. |
| `controller.image.digest` | string | `""` | Pin by digest; takes precedence over the tag. |
| `controller.image.repository` | string | `"ghcr.io/tessarac-llc/natterjack-controller"` | Controller image repository. |
| `controller.image.tag` | string | `""` | Defaults to the chart's appVersion. |
| `controller.leaderElection.leaseDuration` | string | `"6s"` | How long a dead leader's lease keeps the standby replica waiting. Route-table traffic waits for it when the leader's node dies with a gateway on it, so it is short. |
| `controller.leaderElection.renewDeadline` | string | `"4s"` | How long the leader keeps trying to renew before giving the lease up. Less than leaseDuration. |
| `controller.leaderElection.retryPeriod` | string | `"1s"` | How often replicas try to take or renew the lease. Less than renewDeadline. |
| `controller.logLevel` | string | `"info"` | Log level: debug, info or error. |
| `controller.nodeSelector` | object | `{"kubernetes.io/os":"linux"}` | Controller pods run on Linux nodes. Add your own constraints here. |
| `controller.podAnnotations` | object | `{}` | Extra annotations on controller pods. |
| `controller.podDisruptionBudget.enabled` | bool | `true` | Limit voluntary disruptions when more than one replica runs. |
| `controller.podDisruptionBudget.maxUnavailable` | int | `1` | Controller pods a voluntary disruption may take down at once. |
| `controller.podLabels` | object | `{}` | Extra labels on controller pods. |
| `controller.ports.health` | int | `8081` | Port for the controller's liveness and readiness probes. |
| `controller.ports.metrics` | int | `8443` | Port for the controller's metrics, which require an authorized Kubernetes identity. |
| `controller.priorityClassName` | string | `"system-cluster-critical"` | The controller keeps egress working, so it is scheduled ahead of ordinary workloads. |
| `controller.replicas` | int | `2` | Two replicas with leader election keep a controller ready to act when one is evicted. |
| `controller.resources` | object | `{"limits":{"memory":"256Mi"},"requests":{"cpu":"10m","memory":"64Mi"}}` | Controller container resources. Memory grows with the number of nodes and pods the controller watches. |
| `controller.resync` | string | `"30s"` | How often the controller re-reads the cloud when nothing changes. |
| `controller.serviceAccount.annotations` | object | `{}` | Annotations, for example eks.amazonaws.com/role-arn for IRSA. EKS Pod Identity needs none. |
| `controller.serviceAccount.name` | string | `""` | ServiceAccount name. Defaults to `<release>-controller`. |
| `controller.takeoverTimeout` | string | `"30s"` | With `stateSync: Enabled`, how long a dead slot's routes and target address wait for the gateway that took its egress address to say it holds it, with the flows committed, before they move to another serving slot without those flows. It normally takes seconds. |
| `controller.tolerations` | list | `[]` | Tolerations for controller pods. |
| `controller.topologySpreadConstraints` | list | `[]` | Defaults spread replicas over zones and nodes. |
| `crds.install` | bool | `true` | Install and upgrade the CustomResourceDefinitions with the chart. |
| `crds.keep` | bool | `true` | Keep the CRDs, and every pool and policy, when the release is uninstalled. |
| `doctor.enabled` | bool | `true` | Install the `helm test` that runs `natterjack doctor` in the cluster and fails unless the installation is ready to carry traffic. The test adds read-only RBAC only while it runs. |
| `doctor.image.digest` | string | `""` | Pin by digest; takes precedence over the tag. |
| `doctor.image.repository` | string | `"ghcr.io/tessarac-llc/natterjack"` | Image of the `natterjack` command-line tool. |
| `doctor.image.tag` | string | `""` | Defaults to the chart's appVersion. |
| `doctor.resources` | object | `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}` | Doctor container resources. |
| `doctor.timeout` | string | `"60s"` | Time the checks may take. |
| `images.pullPolicy` | string | `"IfNotPresent"` | Pull policy for every image. |
| `images.pullSecrets` | list | `[]` | Image pull secrets, by name, for every component. |
| `namespace.create` | bool | `false` | Create the release namespace with the Pod Security "privileged" label the agent needs. When false, the chart checks that the existing namespace carries the label and fails with a clear message if it does not. |
