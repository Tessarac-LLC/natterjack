---
title: IPv6 and NAT64
weight: 25
description: Let IPv6-only pods reach IPv4-only services through Natterjack's gateways instead of a managed NAT gateway.
---

On an IPv6 cluster (EKS with `ipFamily: ipv6`) pods have only IPv6
addresses. They reach IPv6 destinations directly, through an egress-only
internet gateway, at no charge. Many services still have only IPv4 addresses
(`ghcr.io`, `github.com`, a partner's API). For those, DNS64 answers with a
synthesized IPv6 address in the NAT64 prefix `64:ff9b::/96`: `140.82.112.33`
becomes `64:ff9b::8c52:7021`. Something has to translate that traffic to
IPv4. On AWS that is usually a managed NAT gateway, at $0.045 per GB.

With NAT64 turned on for a pool, Natterjack's gateways do the translation.
They use the same slots, Elastic IPs, zones, failover and policies as IPv4
egress, and add no per-GB charge.

## Turn it on

```yaml
apiVersion: natterjack.io/v1alpha1
kind: EgressPool
metadata:
  name: default
spec:
  nat64:
    enabled: true
    prefix: 64:ff9b::/96   # the default; any IPv6 /96 your DNS64 uses
```

Then select the pods, or the nodes, whose IPv4-only traffic should leave
through the pool, exactly as for IPv4:

```yaml
apiVersion: natterjack.io/v1alpha1
kind: ClusterEgressPolicy
metadata:
  name: everything
spec:
  poolName: default
  namespaceSelector: {}
  nodeTraffic: true
```

A policy steers a pod's IPv6 traffic only when its destination is in the
pool's NAT64 prefix. Everything else a pod sends over IPv6 is untouched.

## What the cluster needs

- **Dual-stack nodes.** Natterjack's tunnel between nodes runs over IPv4.
  EKS puts IPv6 cluster nodes in dual-stack subnets, so every node has an
  IPv4 address, even though it reports only its IPv6 address as its
  `InternalIP`. Each agent finds its node's IPv4 address on the node and
  publishes it in its pod's `natterjack.io/node-ipv4` condition.
- **DNS64** on the subnets the pods run in (`enable_dns64` on the subnet), so
  that names with only an IPv4 address resolve into the NAT64 prefix.
- **IPv6 forwarding** on the nodes (`net.ipv6.conf.all.forwarding=1`). IPv6
  clusters set it: without it, IPv6 pods could not reach anything off their
  node. An agent that would steer or translate NAT64 on a node without it
  names the setting in its `natterjack.io/dataplane-ready` condition and
  changes nothing on the node until it is set.
- Optionally, a **route for `64:ff9b::/96` to a slot** in the route tables of
  the pods' subnets, with the slot's security group admitting the VPC's IPv6
  block. This is the NAT64 counterpart of the IPv4 bootstrap route: it
  carries NAT64 traffic from nodes and pods no agent steers yet. Without it,
  only steered traffic is translated.

## How a NAT64 flow leaves

1. The source node picks a gateway for the flow by the same hash as for
   IPv4, and translates its source to the node's own NAT64 address: its
   IPv4 address inside `fd6e:6a36:3400:1::/96`. The flow enters the GENEVE
   or WireGuard tunnel to the gateway.
2. In the gateway's namespace, the flow's source is translated to one
   address, `fd6e:6a36:3400::2`. Conntrack picks the port and keeps the
   state.
3. An eBPF program on the translator device `nj64` rewrites the packet as
   IPv4 (RFC 7915): from `192.0.0.2`, to the IPv4 address in the
   destination.
4. The existing IPv4 rule translates `192.0.0.2` to the slot's address, and
   the packet leaves through the slot from its Elastic IP.

Replies go back through the same steps. All state is kernel conntrack, and
no packet passes through user space. On a CNI that bypasses netfilter
(Cilium, Calico eBPF) the agent's eBPF fast path diverts IPv6 pod traffic to
the NAT64 prefix into the same steps.

The translator handles TCP and UDP (fragments included), ping, and the ICMP
errors that path MTU discovery and traceroute rely on (destination
unreachable, packet too big, time exceeded). It drops IPv6 extension headers
other than fragments, IPv4 options, fragmented ICMP, and UDP without a
checksum, which IPv6 does not allow.

## Readiness and monitoring

A gateway of a pool with NAT64 serves only when both self-tests pass: the
IPv4 one, and the same request made over IPv6 through its own translator.
A failure shows in the gateway's `natterjack.io/gateway-ready` condition,
starting `NAT64:`.

| Metric | Meaning |
| --- | --- |
| `natterjack_agent_nat64_packets_total{direction="ipv6_to_ipv4"}` | Packets translated toward the internet |
| `natterjack_agent_nat64_packets_total{direction="ipv4_to_ipv6"}` | Replies translated back |
| `natterjack_agent_nat64_dropped_packets_total{reason}` | Packets the translator refused: `not_translated` (nothing but translated flows belongs on its device), `unsupported`, `malformed`, `failed` |

The counters count from when the translator was loaded, so they start again
from 0 when it is reloaded (an agent restart or a new prefix); `rate()` and
`increase()` handle that as a counter reset.

## Settings

| Setting | Default | What it is for |
| --- | --- | --- |
| `spec.nat64.prefix` on the pool | `64:ff9b::/96` | The prefix your DNS64 synthesizes addresses in |
| `agent.nat64.translatorIPv6`, `translatorIPv4` | `fd6e:6a36:3400::2`, `192.0.0.2` | The gateway namespace's own translation addresses; move them if your network uses them |
| `agent.nat64.nodePrefix` | `fd6e:6a36:3400:1::/96` | The prefix nodes' NAT64 flows use in the tunnel |
| `agent.mss` | `1460` | TCP MSS ceiling out of the slot; NAT64 flows get 20 less |
| `agent.tunnelMTU` | `0` (derived) | Tunnel MTU, when the path between nodes is narrower than their interfaces |
| `agent.conntrack.*` | the kernel's | How long a gateway keeps idle translations |
| `excludedCIDRs` on policies and `agent.excludedCIDRs` | none | IPv6 entries exclude NAT64 destinations; an IPv4 entry excludes its NAT64 addresses too |

The [Helm values reference](../reference/helm-values/) documents every agent
setting.

## Limits

- NAT64 prefixes must be a /96, the length every cloud DNS64 resolver uses.
- Nodes need an IPv4 address. Clusters whose nodes have none (IPv6-only
  subnets) are not supported.
- Natterjack does not translate the other way (IPv4 clients to IPv6
  servers), and does not translate IPv6 to IPv6.
- A translated IPv4 fragment is 28 bytes larger than it was. On AWS, whose
  VPCs carry 9001-byte frames, it always fits. On a network with 1500-byte
  frames between nodes, a full-size fragment from the internet does not fit
  the tunnel, as with IPv4 egress.
