// SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
// Copyright 2026 Tessarac, LLC.

// Gateway Load Balancer termination, on the slot interface in the gateway
// namespace.
//
// An AWS Gateway Load Balancer sends a VPC's routed traffic to its targets
// in GENEVE on UDP 6081, over IPv4, with its own options (class 0x0108): the
// endpoint the flow came through (type 1), an attachment (type 2, optional)
// and a flow cookie (type 3). It forwards a reply only if it comes back
// encapsulated, from the address it sent to, to its own address, from the
// source port it used, with the options it sent, the cookie unchanged, and
// the inner 5-tuple the reverse of the flow's.
//
// nj_gwlb_in, on ingress, takes GENEVE to a target address from a load
// balancer subnet, records how the flow came (outer addresses, source port,
// the whole GENEVE header) under the 5-tuple its replies will carry, and
// strips the outer headers. The inner packet then meets the gateway
// namespace as a routed flow from the VPC: its rules, NAT and the NAT64
// translator. Anything else on UDP 6081 to a target is dropped.
//
// nj_gwlb_out, on egress, wraps a reply whose 5-tuple was recorded back in
// what was recorded and hands it to the kernel's neighbour lookup, like a
// socket sending to the load balancer would. Other packets pass: steered
// traffic, and replies the load balancer never saw.
//
// Both keep working while the agent restarts: the next agent reuses the
// flow map and swaps in its programs.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define L3 ETH_HLEN
#define IP4_LEN 20
#define IP6_LEN 40
#define UDP_LEN 8
#define GENEVE_PORT 6081
#define GENEVE_LEN 8
// The most option bytes a flow keeps: twice the 32 the load balancer sends
// today, room for two more options. A packet with more is dropped rather
// than answered with options cut short.
#define OPT_MAX 64
#define HDR_MAX (GENEVE_LEN + OPT_MAX)
#define AWS_CLASS 0x0108
#define OPT_CRITICAL 0x80
#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFSET 0x1fff
#define IPPROTO_FRAG6 44
// The kernel's default TTL, as a socket's reply to the load balancer would
// carry.
#define OUTER_TTL 64

// A flow's 5-tuple as its replies carry it. IPv4 addresses take the first
// word. Ports are kept for TCP and UDP only: the load balancer tracks other
// protocols by addresses and protocol.
struct flow_key {
	__u32 src[4];
	__u32 dst[4];
	__u16 sport;
	__u16 dport;
	__u8 proto;
	__u8 family;
	__u16 pad;
};

// How a flow came from the load balancer.
struct flow {
	__u32 gwlb;   // the load balancer's address: the reply's destination
	__u32 target; // the address it sent to: the reply's source
	__u16 sport;  // its source port: the reply's source port too
	__u16 len;    // bytes of hdr in use: the GENEVE header and its options
	__u8 hdr[HDR_MAX];
};

struct lpm4 {
	__u32 prefixlen;
	__u32 addr;
};

// Flows, by the 5-tuple of their replies. The oldest idle ones make room
// for new ones.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct flow_key);
	__type(value, struct flow);
} nj_gwlb_flows SEC(".maps");

// The target addresses on the slot interface.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} nj_gwlb_targets SEC(".maps");

// The load balancer's subnets: the only outer sources taken.
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct lpm4);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} nj_gwlb_sources SEC(".maps");

// Counters for the agent's metrics: packets decapsulated and encapsulated,
// recorded flows whose target moved away (their replies pass as they are),
// and drops by reason: a source outside the load balancer's subnets, a
// malformed packet, missing or unknown critical options, a kernel helper
// that failed.
enum {
	STAT_DECAP,
	STAT_ENCAP,
	STAT_STALE,
	DROP_SOURCE,
	DROP_MALFORMED,
	DROP_OPTIONS,
	DROP_FAILED,
	STAT_MAX
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} nj_gwlb_stats SEC(".maps");

static __always_inline void count(__u32 what)
{
	__u64 *n = bpf_map_lookup_elem(&nj_gwlb_stats, &what);

	if (n)
		*n += 1;
}

static __always_inline int drop(__u32 reason)
{
	count(reason);
	return TC_ACT_SHOT;
}

struct ports {
	__be16 src;
	__be16 dst;
};

static __always_inline int has_ports(__u8 proto)
{
	return proto == IPPROTO_TCP || proto == IPPROTO_UDP;
}

static __always_inline int same_flow(const struct flow *a, const struct flow *b)
{
	const __u32 *x = (const void *)a, *y = (const void *)b;

#pragma unroll
	for (int i = 0; i < sizeof(struct flow) / 4; i++)
		if (x[i] != y[i])
			return 0;
	return 1;
}

// check_options walks the options and reports whether the load balancer's
// endpoint (type 1) and flow cookie (type 3) are there. The lengths must add
// up to the header's, and an unknown critical option is refused (RFC 8926
// section 3.5).
static __always_inline int check_options(struct __sk_buff *skb, __u32 at, __u32 optlen, __u32 *reason)
{
	__u32 off = 0;
	int endpoint = 0, cookie = 0;

	for (int i = 0; i < OPT_MAX / 4; i++) {
		if (off >= optlen)
			break;
		__u8 oh[4];

		if (off + 4 > optlen || bpf_skb_load_bytes(skb, at + off, oh, sizeof(oh))) {
			*reason = DROP_MALFORMED;
			return 0;
		}
		__u16 class = (__u16)oh[0] << 8 | oh[1];
		__u8 type = oh[2];
		__u32 dlen = (oh[3] & 0x1f) * 4;

		if (off + 4 + dlen > optlen) {
			*reason = DROP_MALFORMED;
			return 0;
		}
		if (class == AWS_CLASS && type == 1 && dlen == 8)
			endpoint = 1;
		else if (class == AWS_CLASS && type == 3 && dlen == 4)
			cookie = 1;
		else if (class == AWS_CLASS && type == 2 && dlen == 8)
			; // the attachment: copied back like the rest
		else if (type & OPT_CRITICAL) {
			*reason = DROP_OPTIONS;
			return 0;
		}
		off += 4 + dlen;
	}
	if (off != optlen) {
		*reason = DROP_MALFORMED;
		return 0;
	}
	if (!endpoint || !cookie) {
		*reason = DROP_OPTIONS;
		return 0;
	}
	return 1;
}

SEC("tc")
int nj_gwlb_in(struct __sk_buff *skb)
{
	struct iphdr ip;
	struct udphdr udp;

	if (skb->protocol != bpf_htons(ETH_P_IP) || bpf_skb_load_bytes(skb, L3, &ip, sizeof(ip)) ||
	    ip.protocol != IPPROTO_UDP || !bpf_map_lookup_elem(&nj_gwlb_targets, &ip.daddr))
		return TC_ACT_OK;
	// UDP to a target. Nothing but GENEVE belongs there, and the load
	// balancer neither sends IP options nor fragments.
	if (ip.version != 4 || ip.ihl != 5 || (ip.frag_off & bpf_htons(IP_MF | IP_OFFSET)))
		return drop(DROP_MALFORMED);
	if (bpf_skb_load_bytes(skb, L3 + IP4_LEN, &udp, sizeof(udp)))
		return drop(DROP_MALFORMED);
	if (udp.dest != bpf_htons(GENEVE_PORT))
		return TC_ACT_OK; // the stack's rules refuse it
	struct lpm4 src = {.prefixlen = 32, .addr = ip.saddr};
	if (!bpf_map_lookup_elem(&nj_gwlb_sources, &src))
		return drop(DROP_SOURCE);

	__u32 total = bpf_ntohs(ip.tot_len);
	if (total < IP4_LEN + UDP_LEN + GENEVE_LEN || L3 + total > skb->len || bpf_ntohs(udp.len) != total - IP4_LEN)
		return drop(DROP_MALFORMED);
	__u8 gh[GENEVE_LEN];
	if (bpf_skb_load_bytes(skb, L3 + IP4_LEN + UDP_LEN, gh, sizeof(gh)))
		return drop(DROP_MALFORMED);
	// Version 0 only, and never a control packet, whose payload must not be
	// forwarded.
	if ((gh[0] >> 6) != 0 || (gh[1] & 0x80))
		return drop(DROP_MALFORMED);
	__u32 optlen = (gh[0] & 0x3f) * 4;
	if (optlen > OPT_MAX)
		return drop(DROP_OPTIONS);
	__u16 proto = (__u16)gh[2] << 8 | gh[3];
	if (proto != ETH_P_IP && proto != ETH_P_IPV6)
		return drop(DROP_MALFORMED);
	__u32 reason = 0;
	if (!check_options(skb, L3 + IP4_LEN + UDP_LEN + GENEVE_LEN, optlen, &reason))
		return drop(reason);

	if (total < IP4_LEN + UDP_LEN + GENEVE_LEN + optlen)
		return drop(DROP_MALFORMED);
	__u32 inner = L3 + IP4_LEN + UDP_LEN + GENEVE_LEN + optlen;
	__u32 inner_len = total - IP4_LEN - UDP_LEN - GENEVE_LEN - optlen;

	// The 5-tuple the replies carry: the inner one reversed.
	struct flow_key key = {};
	struct ports pt = {};
	int record = 1;
	if (proto == ETH_P_IP) {
		struct iphdr in;

		if (inner_len < IP4_LEN || bpf_skb_load_bytes(skb, inner, &in, sizeof(in)) || in.version != 4 || in.ihl < 5)
			return drop(DROP_MALFORMED);
		// The load balancer carries a VPC's flows to the internet, never
		// to the gateway itself: none reaches its health check this way,
		// round the rules that limit who may.
		if (bpf_map_lookup_elem(&nj_gwlb_targets, &in.daddr))
			return drop(DROP_MALFORMED);
		key.family = 4;
		key.src[0] = in.daddr;
		key.dst[0] = in.saddr;
		key.proto = in.protocol;
		// A later fragment carries no ports: it is forwarded, not
		// recorded.
		if (in.frag_off & bpf_htons(IP_OFFSET))
			record = 0;
		else if (has_ports(in.protocol) && bpf_skb_load_bytes(skb, inner + in.ihl * 4, &pt, sizeof(pt)))
			return drop(DROP_MALFORMED);
	} else {
		struct ipv6hdr in;

		if (inner_len < IP6_LEN || bpf_skb_load_bytes(skb, inner, &in, sizeof(in)) || in.version != 6)
			return drop(DROP_MALFORMED);
		key.family = 6;
		__builtin_memcpy(key.src, in.daddr.in6_u.u6_addr32, 16);
		__builtin_memcpy(key.dst, in.saddr.in6_u.u6_addr32, 16);
		key.proto = in.nexthdr;
		// Fragments are not recorded, as for IPv4: their replies go
		// straight to the client. Only a Fragment header right after the
		// IPv6 header is seen; the kernel's own fragments are built so.
		if (in.nexthdr == IPPROTO_FRAG6)
			record = 0;
		else if (has_ports(in.nexthdr) && bpf_skb_load_bytes(skb, inner + IP6_LEN, &pt, sizeof(pt)))
			return drop(DROP_MALFORMED);
	}
	if (has_ports(key.proto)) {
		key.sport = pt.dst;
		key.dport = pt.src;
	}

	if (record) {
		struct flow f = {};
		__u32 hlen = GENEVE_LEN + optlen;

		f.gwlb = ip.saddr;
		f.target = ip.daddr;
		f.sport = udp.source;
		f.len = hlen;
		if (hlen > HDR_MAX || bpf_skb_load_bytes(skb, L3 + IP4_LEN + UDP_LEN, f.hdr, hlen))
			return drop(DROP_MALFORMED);
		// Every packet carries the flow's current header: the cookie
		// changes when the load balancer makes the flow anew. Written only
		// when it changed; the lookup alone keeps the entry fresh.
		struct flow *old = bpf_map_lookup_elem(&nj_gwlb_flows, &key);
		if (!old || !same_flow(old, &f))
			bpf_map_update_elem(&nj_gwlb_flows, &key, &f, BPF_ANY);
	}

	if (bpf_skb_adjust_room(skb, -(__s32)(inner - L3), BPF_ADJ_ROOM_MAC, 0))
		return drop(DROP_FAILED);
	count(STAT_DECAP);
	if (proto == ETH_P_IP)
		return TC_ACT_OK;
	// The kernel still takes the packet for IPv4. Coming in again through
	// the device's ingress makes it read the frame's type afresh; the
	// decapsulation flag that would say so (Linux 6.6) is not everywhere.
	__be16 eth6 = bpf_htons(ETH_P_IPV6);
	if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth6, sizeof(eth6), 0))
		return drop(DROP_FAILED);
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

static __always_inline __u16 ip4_checksum(const struct iphdr *ip)
{
	const __u16 *w = (const void *)ip;
	__u32 sum = 0;

#pragma unroll
	for (int i = 0; i < IP4_LEN / 2; i++)
		sum += w[i];
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

struct outer {
	struct iphdr ip;
	struct udphdr udp;
};
_Static_assert(sizeof(struct outer) == IP4_LEN + UDP_LEN, "outer headers have no padding");

SEC("tc")
int nj_gwlb_out(struct __sk_buff *skb)
{
	struct flow_key key = {};
	struct ports pt = {};
	__u16 proto;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, L3, &ip, sizeof(ip)) || ip.ihl < 5)
			return TC_ACT_OK;
		// Fragments go as they are, straight to the client: the load
		// balancer drops fragments an appliance made.
		if (ip.frag_off & bpf_htons(IP_MF | IP_OFFSET))
			return TC_ACT_OK;
		key.family = 4;
		key.src[0] = ip.saddr;
		key.dst[0] = ip.daddr;
		key.proto = ip.protocol;
		if (has_ports(ip.protocol) && bpf_skb_load_bytes(skb, L3 + ip.ihl * 4, &pt, sizeof(pt)))
			return TC_ACT_OK;
		// Our own encapsulated replies come this way again after the
		// neighbour lookup.
		if (ip.protocol == IPPROTO_UDP && pt.dst == bpf_htons(GENEVE_PORT) &&
		    bpf_map_lookup_elem(&nj_gwlb_targets, &ip.saddr))
			return TC_ACT_OK;
		proto = ETH_P_IP;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip;

		if (bpf_skb_load_bytes(skb, L3, &ip, sizeof(ip)) || ip.nexthdr == IPPROTO_FRAG6)
			return TC_ACT_OK;
		key.family = 6;
		__builtin_memcpy(key.src, ip.saddr.in6_u.u6_addr32, 16);
		__builtin_memcpy(key.dst, ip.daddr.in6_u.u6_addr32, 16);
		key.proto = ip.nexthdr;
		if (has_ports(ip.nexthdr) && bpf_skb_load_bytes(skb, L3 + IP6_LEN, &pt, sizeof(pt)))
			return TC_ACT_OK;
		proto = ETH_P_IPV6;
	} else {
		return TC_ACT_OK;
	}
	if (has_ports(key.proto)) {
		key.sport = pt.src;
		key.dport = pt.dst;
	}

	struct flow *fp = bpf_map_lookup_elem(&nj_gwlb_flows, &key);
	if (!fp)
		return TC_ACT_OK; // not a load balancer flow
	struct flow f;
	__builtin_memcpy(&f, fp, sizeof(f));
	// The target moved to another gateway: this one may no longer send
	// from it.
	if (!bpf_map_lookup_elem(&nj_gwlb_targets, &f.target)) {
		bpf_map_delete_elem(&nj_gwlb_flows, &key);
		count(STAT_STALE);
		return TC_ACT_OK;
	}
	__u32 hlen = f.len;
	if (hlen < GENEVE_LEN || hlen > HDR_MAX)
		return drop(DROP_FAILED);
	__u32 inner_len = skb->len - L3;
	__u32 total = IP4_LEN + UDP_LEN + hlen + inner_len;
	// A large TCP or UDP reply the kernel will cut up can be longer, with
	// the outer headers, than an IP length says: each piece gets its own
	// lengths and checksum then. That needs the kernel, not the slot's
	// device, to cut it: a device without UDP tunnel segmentation offload,
	// as the tests set the slot up. Anything else that long cannot go.
	int gso = skb->gso_size != 0;
	if (total > 0xffff && !gso)
		return drop(DROP_FAILED);
	__u16 ip_len = total > 0xffff ? 0xffff : total;

	// Outer IPv4, UDP and GENEVE go in front of the inner packet. The
	// GENEVE header counts as the inner packet's link header, so the
	// kernel segments a large TCP reply into packets that each carry it.
	__u64 flags = BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP | BPF_F_ADJ_ROOM_FIXED_GSO |
		      BPF_F_ADJ_ROOM_ENCAP_L2(hlen);
	if (bpf_skb_adjust_room(skb, IP4_LEN + UDP_LEN + hlen, BPF_ADJ_ROOM_MAC, flags))
		return drop(DROP_FAILED);

	// From the address the load balancer sent to, to the address it sent
	// from, keeping its source port and the well-known destination port;
	// no UDP checksum (valid over IPv4) and Don't Fragment, as the load
	// balancer neither fragments nor reassembles. The ID of an atomic
	// datagram means nothing (RFC 6864).
	struct outer o = {};
	o.ip.version = 4;
	o.ip.ihl = 5;
	o.ip.tot_len = bpf_htons(ip_len);
	o.ip.frag_off = bpf_htons(IP_DF);
	o.ip.ttl = OUTER_TTL;
	o.ip.protocol = IPPROTO_UDP;
	o.ip.saddr = f.target;
	o.ip.daddr = f.gwlb;
	o.ip.check = ip4_checksum(&o.ip);
	o.udp.source = f.sport;
	o.udp.dest = bpf_htons(GENEVE_PORT);
	o.udp.len = bpf_htons(ip_len - IP4_LEN);
	// The header as it came, options and cookie included; only the
	// protocol is the reply's own.
	f.hdr[2] = proto >> 8;
	f.hdr[3] = proto & 0xff;
	__be16 eth4 = bpf_htons(ETH_P_IP);
	if (bpf_skb_store_bytes(skb, L3, &o, sizeof(o), 0) ||
	    bpf_skb_store_bytes(skb, L3 + sizeof(o), f.hdr, hlen, 0) ||
	    bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth4, sizeof(eth4), 0))
		return drop(DROP_FAILED);
	count(STAT_ENCAP);
	// The route to the load balancer and its neighbour come from the main
	// table, as for a socket sending to it: on-link in the slot's subnet,
	// else through the subnet's router. The routed flows' mark would pick
	// the router for every address.
	skb->mark = 0;
	return bpf_redirect_neigh(skb->ifindex, 0, 0, 0);
}

char LICENSE[] SEC("license") = "GPL";
