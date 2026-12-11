// SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
// Copyright 2026 Tessarac, LLC.

// The NAT64 translator (RFC 7915, stateless). Stateful NAT64 (RFC 6146) is
// built from three steps in the gateway namespace, so every piece of state
// is kernel conntrack:
//
//   1. nftables translates the source of each IPv6 flow bound for the NAT64
//      prefix to one address, xlat6 (NAT66), choosing the source port;
//   2. this program, on the egress of the translator device, rewrites the
//      packet as IPv4 from xlat4 to the address embedded in the destination
//      and hands it back to the device's ingress;
//   3. nftables translates xlat4 to the slot's address (NAT44), as it does
//      for every IPv4 flow, and the packet leaves through the slot.
//
// Replies retrace the steps: NAT44 restores xlat4, whose route is the
// translator device, this program rewrites the packet as IPv6 from the
// prefix to xlat6, and NAT66 restores the original source.
//
// ICMP echo is translated, and so are the ICMP errors that carry an inner
// packet (unreachable, packet too big, time exceeded, parameter problem), so
// path MTU discovery and traceroute work. Anything else is dropped: the
// device carries nothing but translated flows.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/icmpv6.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// ICMPv4, from linux/icmp.h, which pulls in libc headers a BPF target lacks.
struct icmphdr {
	__u8 type;
	__u8 code;
	__sum16 checksum;
	union {
		__be32 gateway;
		struct {
			__be16 __unused;
			__be16 mtu;
		} frag;
	} un;
};

#define ICMP_ECHOREPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_ECHO 8
#define ICMP_TIME_EXCEEDED 11
#define ICMP_NET_UNREACH 0
#define ICMP_HOST_UNREACH 1
#define ICMP_PROT_UNREACH 2
#define ICMP_PORT_UNREACH 3
#define ICMP_FRAG_NEEDED 4
#define ICMP_SR_FAILED 5
#define ICMP_NET_UNKNOWN 6
#define ICMP_HOST_UNKNOWN 7
#define ICMP_HOST_ISOLATED 8
#define ICMP_NET_ANO 9
#define ICMP_HOST_ANO 10
#define ICMP_NET_UNR_TOS 11
#define ICMP_HOST_UNR_TOS 12
#define ICMP_PKT_FILTERED 13
#define ICMP_PREC_CUTOFF 15

#define NJ_TCX_PASS 0
#define NJ_TCX_DROP 2

#define L3 ETH_HLEN
#define IP4_LEN 20
#define IP6_LEN 40
#define ICMP_HDR 8
// Bytes of an ICMP error's inner L4 header that matter: ports, or the ICMP
// type, code, checksum and echo identifier.
#define INNER_L4 8
#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFSET 0x1fff
#define FRAG_HDR 8
#define IPPROTO_FRAG6 44

// The IPv6 Fragment header (RFC 8200 section 4.5).
struct frag6 {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off; // offset in 8-byte units << 3, then the M flag
	__be32 identification;
};
#define MIN_IPV6_MTU 1280
#define MIN_IPV4_MTU 68

// Set by the agent at load time, in network byte order.
volatile const __u32 xlat_ifindex = 0;
volatile const __u8 xlat_mac[ETH_ALEN] = {};
// The NAT64 prefix: the first 96 bits of the destination of every flow.
volatile const __u32 prefix6[3] = {};
// The single address NAT66 gives every flow, and the address it becomes.
volatile const __u32 xlat6[4] = {};
volatile const __u32 xlat4 = 0;

// Packets translated each way, and dropped by reason, for the agent's
// metrics: not a translated flow (nothing else belongs on the device), a
// protocol or option the translator does not translate, a malformed packet,
// and a kernel helper that failed.
enum {
	STAT_6TO4,
	STAT_4TO6,
	DROP_NOT_TRANSLATED,
	DROP_UNSUPPORTED,
	DROP_MALFORMED,
	DROP_FAILED,
	STAT_MAX
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} nj_xlat_stats SEC(".maps");

static __always_inline void count(__u32 what)
{
	__u64 *n = bpf_map_lookup_elem(&nj_xlat_stats, &what);

	if (n)
		*n += 1;
}

static __always_inline int drop(__u32 reason)
{
	count(reason);
	return NJ_TCX_DROP;
}

// --- address mapping ---------------------------------------------------

static __always_inline int is_xlat6(const __u32 a[4])
{
	return a[0] == xlat6[0] && a[1] == xlat6[1] && a[2] == xlat6[2] && a[3] == xlat6[3];
}

static __always_inline int in_prefix(const __u32 a[4])
{
	return a[0] == prefix6[0] && a[1] == prefix6[1] && a[2] == prefix6[2];
}

// to4 maps an IPv6 address to IPv4: xlat6 is xlat4, an address in the prefix
// is the IPv4 address it embeds. Anything else has no IPv4 form.
static __always_inline int to4(const __u32 a[4], __u32 *out)
{
	if (is_xlat6(a)) {
		*out = xlat4;
		return 1;
	}
	if (in_prefix(a)) {
		*out = a[3];
		return 1;
	}
	return 0;
}

static __always_inline void to6(__u32 a, __u32 out[4])
{
	if (a == xlat4) {
		out[0] = xlat6[0];
		out[1] = xlat6[1];
		out[2] = xlat6[2];
		out[3] = xlat6[3];
		return;
	}
	out[0] = prefix6[0];
	out[1] = prefix6[1];
	out[2] = prefix6[2];
	out[3] = a;
}

// --- checksums ---------------------------------------------------------

static __always_inline __u16 fold(__s64 sum)
{
	__u64 s = (__u64)sum;

	s = (s & 0xffffffff) + (s >> 32);
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (__u16)s;
}

static __always_inline void ip4_checksum(struct iphdr *ip)
{
	ip->check = 0;
	ip->check = ~fold(bpf_csum_diff(0, 0, (__be32 *)ip, IP4_LEN, 0));
}

// The IPv6 pseudo-header of an ICMPv6 message, which ICMPv4 does not have.
struct pseudo6 {
	__u32 saddr[4];
	__u32 daddr[4];
	__u32 len;
	__u32 nexthdr;
};

// --- header translation --------------------------------------------------

// hdr6to4 builds the IPv4 header of an IPv6 one. len is the IPv4 total
// length. fh is the packet's Fragment header, or NULL for a whole packet.
static __always_inline int hdr6to4(const struct ipv6hdr *h6, struct iphdr *h4, __u16 len, __u8 proto, const struct frag6 *fh)
{
	__u32 s, d;

	if (!to4(h6->saddr.in6_u.u6_addr32, &s) || !to4(h6->daddr.in6_u.u6_addr32, &d))
		return 0;
	__builtin_memset(h4, 0, sizeof(*h4));
	h4->version = 4;
	h4->ihl = 5;
	h4->tos = (h6->priority << 4) | (h6->flow_lbl[0] >> 4);
	h4->tot_len = bpf_htons(len);
	if (fh) {
		// RFC 7915 section 5.1.1: a fragment keeps its place and the low
		// 16 bits of its identification, and may be fragmented again.
		__u16 off = bpf_ntohs(fh->frag_off);

		h4->id = bpf_htons((__u16)bpf_ntohl(fh->identification));
		h4->frag_off = bpf_htons(((off >> 3) & IP_OFFSET) | ((off & 1) ? IP_MF : 0));
	} else {
		// RFC 7915 section 5.1: an identification from a random
		// generator, and DF only on packets over 1260 bytes, so that
		// small ones can still be fragmented on an IPv4 path with a low
		// MTU.
		h4->id = (__u16)bpf_get_prandom_u32();
		if (len > 1260)
			h4->frag_off = bpf_htons(IP_DF);
	}
	h4->ttl = h6->hop_limit;
	h4->protocol = proto;
	h4->saddr = s;
	h4->daddr = d;
	ip4_checksum(h4);
	return 1;
}

static __always_inline void hdr4to6(const struct iphdr *h4, struct ipv6hdr *h6, __u16 payload, __u8 nexthdr)
{
	__builtin_memset(h6, 0, sizeof(*h6));
	h6->version = 6;
	h6->priority = h4->tos >> 4;
	h6->flow_lbl[0] = (h4->tos & 0xf) << 4;
	h6->payload_len = bpf_htons(payload);
	h6->nexthdr = nexthdr;
	h6->hop_limit = h4->ttl;
	to6(h4->saddr, h6->saddr.in6_u.u6_addr32);
	to6(h4->daddr, h6->daddr.in6_u.u6_addr32);
}

// --- ICMP translation ----------------------------------------------------

// icmp6to4 maps an ICMPv6 header to ICMPv4 in place (RFC 7915 section 5.2).
// It returns 0 for a message to drop, 1 for echo, 2 for an error that
// carries an inner packet.
static __always_inline int icmp6to4(struct icmp6hdr *in, struct icmphdr *out)
{
	__u32 rest = in->icmp6_dataun.un_data32[0];
	__u8 type = in->icmp6_type, code = in->icmp6_code;

	__builtin_memset(out, 0, sizeof(*out));
	out->checksum = in->icmp6_cksum;
	out->un.gateway = rest;
	switch (type) {
	case ICMPV6_ECHO_REQUEST:
		out->type = ICMP_ECHO;
		return 1;
	case ICMPV6_ECHO_REPLY:
		out->type = ICMP_ECHOREPLY;
		return 1;
	case ICMPV6_DEST_UNREACH:
		out->type = ICMP_DEST_UNREACH;
		out->un.gateway = 0;
		switch (code) {
		case ICMPV6_NOROUTE:
		case ICMPV6_NOT_NEIGHBOUR:
		case ICMPV6_ADDR_UNREACH:
			out->code = ICMP_HOST_UNREACH;
			return 2;
		case ICMPV6_ADM_PROHIBITED:
			out->code = ICMP_HOST_ANO;
			return 2;
		case ICMPV6_PORT_UNREACH:
			out->code = ICMP_PORT_UNREACH;
			return 2;
		}
		return 0;
	case ICMPV6_PKT_TOOBIG: {
		__u32 mtu = bpf_ntohl(rest);

		out->type = ICMP_DEST_UNREACH;
		out->code = ICMP_FRAG_NEEDED;
		// Less 20 for the smaller header, within IPv4's limits: an MTU too
		// small to subtract from gets IPv4's minimum.
		if (mtu < MIN_IPV4_MTU + 20)
			mtu = MIN_IPV4_MTU;
		else if (mtu > 0xffff + 20)
			mtu = 0xffff;
		else
			mtu -= 20;
		out->un.frag.__unused = 0;
		out->un.frag.mtu = bpf_htons(mtu);
		return 2;
	}
	case ICMPV6_TIME_EXCEED:
		out->type = ICMP_TIME_EXCEEDED;
		out->code = code;
		out->un.gateway = 0;
		return 2;
	case ICMPV6_PARAMPROB:
		// An unrecognised next header is an unreachable protocol. A pointer
		// into a header that no longer exists has no IPv4 form: drop.
		if (code != ICMPV6_UNK_NEXTHDR)
			return 0;
		out->type = ICMP_DEST_UNREACH;
		out->code = ICMP_PROT_UNREACH;
		out->un.gateway = 0;
		return 2;
	}
	return 0;
}

static __always_inline int icmp4to6(struct icmphdr *in, struct icmp6hdr *out)
{
	__u32 rest = in->un.gateway;
	__u8 type = in->type, code = in->code;

	__builtin_memset(out, 0, sizeof(*out));
	out->icmp6_cksum = in->checksum;
	out->icmp6_dataun.un_data32[0] = rest;
	switch (type) {
	case ICMP_ECHO:
		out->icmp6_type = ICMPV6_ECHO_REQUEST;
		return 1;
	case ICMP_ECHOREPLY:
		out->icmp6_type = ICMPV6_ECHO_REPLY;
		return 1;
	case ICMP_DEST_UNREACH:
		out->icmp6_type = ICMPV6_DEST_UNREACH;
		out->icmp6_dataun.un_data32[0] = 0;
		switch (code) {
		case ICMP_NET_UNREACH:
		case ICMP_HOST_UNREACH:
		case ICMP_SR_FAILED:
		case ICMP_NET_UNKNOWN:
		case ICMP_HOST_UNKNOWN:
		case ICMP_HOST_ISOLATED:
		case ICMP_NET_UNR_TOS:
		case ICMP_HOST_UNR_TOS:
			out->icmp6_code = ICMPV6_NOROUTE;
			return 2;
		case ICMP_NET_ANO:
		case ICMP_HOST_ANO:
		case ICMP_PKT_FILTERED:
		case ICMP_PREC_CUTOFF:
			out->icmp6_code = ICMPV6_ADM_PROHIBITED;
			return 2;
		case ICMP_PORT_UNREACH:
			out->icmp6_code = ICMPV6_PORT_UNREACH;
			return 2;
		case ICMP_PROT_UNREACH:
			// RFC 7915 section 4.2: a parameter problem pointing at the
			// next header field.
			out->icmp6_type = ICMPV6_PARAMPROB;
			out->icmp6_code = ICMPV6_UNK_NEXTHDR;
			out->icmp6_dataun.un_data32[0] = bpf_htonl(6);
			return 2;
		case ICMP_FRAG_NEEDED: {
			__u32 mtu = bpf_ntohs(in->un.frag.mtu);

			// RFC 7915 section 4.2. A router that reports no MTU is
			// answered from the RFC 1191 plateaus once the inner packet
			// is known (xlat4to6); the IPv6 minimum until then.
			mtu = mtu ? mtu + 20 : MIN_IPV6_MTU;
			if (mtu < MIN_IPV6_MTU)
				mtu = MIN_IPV6_MTU;
			out->icmp6_type = ICMPV6_PKT_TOOBIG;
			out->icmp6_dataun.un_data32[0] = bpf_htonl(mtu);
			return 2;
		}
		}
		return 0;
	case ICMP_TIME_EXCEEDED:
		out->icmp6_type = ICMPV6_TIME_EXCEED;
		out->icmp6_code = code;
		out->icmp6_dataun.un_data32[0] = 0;
		return 2;
	}
	return 0;
}

// The first 8 bytes of an inner ICMP message: only echo is translated.
static __always_inline int inner_icmp(__u8 *l4, int to6)
{
	__u8 t = l4[0];

	if (to6) {
		if (t == ICMP_ECHO)
			l4[0] = ICMPV6_ECHO_REQUEST;
		else if (t == ICMP_ECHOREPLY)
			l4[0] = ICMPV6_ECHO_REPLY;
		else
			return 0;
		return 1;
	}
	if (t == ICMPV6_ECHO_REQUEST)
		l4[0] = ICMP_ECHO;
	else if (t == ICMPV6_ECHO_REPLY)
		l4[0] = ICMP_ECHOREPLY;
	else
		return 0;
	return 1;
}

// --- 6 to 4 --------------------------------------------------------------

// An ICMP message as it was read: the ICMP header and, for an error, the
// inner packet's headers.
struct err6 {
	struct icmp6hdr icmp;
	struct ipv6hdr inner;
	__u8 l4[INNER_L4];
};

struct err4 {
	struct icmphdr icmp;
	struct iphdr inner;
	__u8 l4[INNER_L4];
};

// l4_check is the offset of a TCP or UDP checksum from the start of its
// header.
static __always_inline __u32 l4_check(__u8 proto)
{
	return proto == IPPROTO_TCP ? offsetof(struct tcphdr, check) : offsetof(struct udphdr, check);
}

static __always_inline int xlat6to4(struct __sk_buff *skb)
{
	struct ipv6hdr h6;
	struct iphdr h4;

	if (bpf_skb_load_bytes(skb, L3, &h6, sizeof(h6)))
		return drop(DROP_MALFORMED);
	if (!is_xlat6(h6.saddr.in6_u.u6_addr32) || !in_prefix(h6.daddr.in6_u.u6_addr32))
		return drop(DROP_NOT_TRANSLATED);
	__u32 payload = bpf_ntohs(h6.payload_len);
	// A payload length of 0 is a jumbogram or a big-TCP super-packet, whose
	// length IPv4 cannot carry.
	if (!payload || skb->len < L3 + IP6_LEN + payload)
		return drop(DROP_MALFORMED);

	__u8 proto = h6.nexthdr;
	struct frag6 fh = {};
	int frag = 0, first = 1;
	if (proto == IPPROTO_FRAG6) {
		// The kernel fragments a datagram conntrack reassembled again on
		// its way here, to the sizes it arrived in.
		if (payload < FRAG_HDR || bpf_skb_load_bytes(skb, L3 + IP6_LEN, &fh, sizeof(fh)))
			return drop(DROP_MALFORMED);
		proto = fh.nexthdr;
		payload -= FRAG_HDR;
		frag = 1;
		first = !(bpf_ntohs(fh.frag_off) & ~7);
	}

	struct pseudo6 ph = {};
	struct err6 e6 = {};
	struct err4 e4 = {};
	int kind = 0;
	__s64 diff = 0;

	switch (proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		break;
	case IPPROTO_ICMPV6: {
		// A fragmented ICMPv6 message cannot be translated piece by
		// piece: its checksum covers a length no fragment carries.
		if (frag)
			return drop(DROP_UNSUPPORTED);
		if (bpf_skb_load_bytes(skb, L3 + IP6_LEN, &e6.icmp, sizeof(e6.icmp)))
			return drop(DROP_MALFORMED);
		kind = icmp6to4(&e6.icmp, &e4.icmp);
		if (!kind)
			return drop(DROP_UNSUPPORTED);
		proto = IPPROTO_ICMP;
		// ICMPv6 sums a pseudo-header; ICMPv4 does not. The checksum
		// fields of both headers carry the old value: diff the rest.
		__builtin_memcpy(ph.saddr, h6.saddr.in6_u.u6_addr32, 16);
		__builtin_memcpy(ph.daddr, h6.daddr.in6_u.u6_addr32, 16);
		ph.len = bpf_htonl(payload);
		ph.nexthdr = bpf_htonl(IPPROTO_ICMPV6);
		diff = bpf_csum_diff((__be32 *)&ph, sizeof(ph), 0, 0, 0);
		diff = bpf_csum_diff((__be32 *)&e6.icmp, sizeof(e6.icmp), (__be32 *)&e4.icmp, sizeof(e4.icmp), diff);
		if (kind == 2) {
			// The inner packet: its IPv6 header becomes an IPv4 one, 20
			// bytes shorter, and an inner echo changes its type.
			if (payload < ICMP_HDR + IP6_LEN + INNER_L4 ||
			    bpf_skb_load_bytes(skb, L3 + IP6_LEN + ICMP_HDR, &e6.inner, IP6_LEN + INNER_L4))
				return drop(DROP_MALFORMED);
			__u8 iproto = e6.inner.nexthdr;
			__builtin_memcpy(e4.l4, e6.l4, INNER_L4);
			if (iproto == IPPROTO_ICMPV6) {
				if (!inner_icmp(e4.l4, 0))
					return drop(DROP_UNSUPPORTED);
				iproto = IPPROTO_ICMP;
			} else if (iproto != IPPROTO_TCP && iproto != IPPROTO_UDP) {
				return drop(DROP_UNSUPPORTED);
			}
			__u32 ilen = bpf_ntohs(e6.inner.payload_len) + IP4_LEN;
			if (!hdr6to4(&e6.inner, &e4.inner, ilen > 0xffff ? 0xffff : ilen, iproto, 0))
				return drop(DROP_NOT_TRANSLATED);
			// The inner packet's own L4 checksum is left as it was: it
			// cannot be verified from a truncated copy, and stacks match
			// errors to sockets by addresses and ports.
			diff = bpf_csum_diff((__be32 *)&e6.inner, IP6_LEN + INNER_L4, (__be32 *)&e4.inner,
					     IP4_LEN + INNER_L4, diff);
			payload -= IP6_LEN - IP4_LEN;
		}
		break;
	}
	default:
		// Other extension headers are not translated.
		return drop(DROP_UNSUPPORTED);
	}

	if (payload + IP4_LEN > 0xffff || !hdr6to4(&h6, &h4, payload + IP4_LEN, proto, frag ? &fh : 0))
		return drop(DROP_MALFORMED);

	__u32 pseudo_from[8], pseudo_to[2];
	__builtin_memcpy(pseudo_from, h6.saddr.in6_u.u6_addr32, 16);
	__builtin_memcpy(&pseudo_from[4], h6.daddr.in6_u.u6_addr32, 16);
	pseudo_to[0] = h4.saddr;
	pseudo_to[1] = h4.daddr;

	// 20 bytes go with the change of header; a Fragment header or an
	// error's inner header shrinking by 20 take more after it.
	if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IP), 0))
		return drop(DROP_FAILED);
	__s32 shrink = frag ? FRAG_HDR : (kind == 2 ? IP6_LEN - IP4_LEN : 0);
	if (shrink && bpf_skb_adjust_room(skb, -shrink, BPF_ADJ_ROOM_NET, 0))
		return drop(DROP_FAILED);
	if (bpf_skb_store_bytes(skb, L3, &h4, sizeof(h4), 0))
		return drop(DROP_FAILED);

	__u32 l4 = L3 + IP4_LEN;
	switch (proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP: {
		// Only the first fragment carries the transport header; the
		// checksum covers the whole datagram, so the pseudo-header change
		// applies there alone.
		if (!first)
			break;
		__s64 d = bpf_csum_diff(pseudo_from, sizeof(pseudo_from), pseudo_to, sizeof(pseudo_to), 0);
		__u64 flags = BPF_F_PSEUDO_HDR | (proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0);

		if (bpf_l4_csum_replace(skb, l4 + l4_check(proto), 0, d, flags))
			return drop(DROP_FAILED);
		break;
	}
	case IPPROTO_ICMP:
		if (kind == 2) {
			if (bpf_skb_store_bytes(skb, l4, &e4, sizeof(e4), 0))
				return drop(DROP_FAILED);
		} else if (bpf_skb_store_bytes(skb, l4, &e4.icmp, sizeof(e4.icmp), 0)) {
			return drop(DROP_FAILED);
		}
		if (bpf_l4_csum_replace(skb, l4 + offsetof(struct icmphdr, checksum), 0, diff, 0))
			return drop(DROP_FAILED);
		break;
	}
	count(STAT_6TO4);
	return 1;
}

// --- 4 to 6 --------------------------------------------------------------

// plateau is the RFC 1191 plateau below a packet's length: the MTU to
// assume when a router asks for fragmentation without saying what fits.
static __always_inline __u32 plateau(__u32 len)
{
	if (len > 32000)
		return 32000;
	if (len > 17914)
		return 17914;
	if (len > 8166)
		return 8166;
	if (len > 4352)
		return 4352;
	if (len > 2002)
		return 2002;
	if (len > 1492)
		return 1492;
	if (len > 1006)
		return 1006;
	if (len > 508)
		return 508;
	if (len > 296)
		return 296;
	return MIN_IPV4_MTU;
}

static __always_inline int xlat4to6(struct __sk_buff *skb)
{
	struct iphdr h4;
	struct ipv6hdr h6;

	if (bpf_skb_load_bytes(skb, L3, &h4, sizeof(h4)))
		return drop(DROP_MALFORMED);
	if (h4.daddr != xlat4)
		return drop(DROP_NOT_TRANSLATED); // not a reply to a translated flow
	if (h4.ihl != 5)
		return drop(DROP_UNSUPPORTED); // IP options
	__u16 total = bpf_ntohs(h4.tot_len);
	if (total < IP4_LEN || skb->len < L3 + total)
		return drop(DROP_MALFORMED);
	__u32 payload = total - IP4_LEN;
	__u16 fo = bpf_ntohs(h4.frag_off);
	int frag = (fo & (IP_MF | IP_OFFSET)) != 0, first = !(fo & IP_OFFSET);

	__u8 proto = h4.protocol;
	struct pseudo6 ph = {};
	struct err4 e4 = {};
	struct err6 e6 = {};
	int kind = 0;
	__s64 diff = 0;

	switch (proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		break;
	case IPPROTO_ICMP:
		if (frag)
			return drop(DROP_UNSUPPORTED); // see xlat6to4
		if (bpf_skb_load_bytes(skb, L3 + IP4_LEN, &e4.icmp, sizeof(e4.icmp)))
			return drop(DROP_MALFORMED);
		kind = icmp4to6(&e4.icmp, &e6.icmp);
		if (!kind)
			return drop(DROP_UNSUPPORTED);
		proto = IPPROTO_ICMPV6;
		if (kind == 2) {
			if (payload < ICMP_HDR + IP4_LEN + INNER_L4 ||
			    bpf_skb_load_bytes(skb, L3 + IP4_LEN + ICMP_HDR, &e4.inner, IP4_LEN + INNER_L4))
				return drop(DROP_MALFORMED);
			if (e4.inner.ihl != 5)
				return drop(DROP_UNSUPPORTED);
			__u8 iproto = e4.inner.protocol;
			__builtin_memcpy(e6.l4, e4.l4, INNER_L4);
			if (iproto == IPPROTO_ICMP) {
				if (!inner_icmp(e6.l4, 1))
					return drop(DROP_UNSUPPORTED);
				iproto = IPPROTO_ICMPV6;
			} else if (iproto != IPPROTO_TCP && iproto != IPPROTO_UDP) {
				return drop(DROP_UNSUPPORTED);
			}
			__u16 itotal = bpf_ntohs(e4.inner.tot_len);
			hdr4to6(&e4.inner, &e6.inner, itotal > IP4_LEN ? itotal - IP4_LEN : 0, iproto);
			diff = bpf_csum_diff((__be32 *)&e4.inner, IP4_LEN + INNER_L4, (__be32 *)&e6.inner,
					     IP6_LEN + INNER_L4, diff);
			payload += IP6_LEN - IP4_LEN;
			if (e4.icmp.type == ICMP_DEST_UNREACH && e4.icmp.code == ICMP_FRAG_NEEDED && !e4.icmp.un.frag.mtu) {
				__u32 mtu = plateau(itotal) + 20;

				e6.icmp.icmp6_dataun.un_data32[0] = bpf_htonl(mtu < MIN_IPV6_MTU ? MIN_IPV6_MTU : mtu);
			}
		}
		diff = bpf_csum_diff((__be32 *)&e4.icmp, sizeof(e4.icmp), (__be32 *)&e6.icmp, sizeof(e6.icmp), diff);
		break;
	default:
		return drop(DROP_UNSUPPORTED);
	}

	// RFC 7915 section 4.1.1: a fragment gets a Fragment header with its
	// place and identification, and the next header inside it.
	struct frag6 fh = {};
	if (frag) {
		fh.nexthdr = proto;
		fh.frag_off = bpf_htons(((fo & IP_OFFSET) << 3) | ((fo & IP_MF) ? 1 : 0));
		fh.identification = bpf_htonl(bpf_ntohs(h4.id));
	}
	__u32 v6payload = payload + (frag ? FRAG_HDR : 0);
	if (v6payload > 0xffff)
		return drop(DROP_MALFORMED);
	hdr4to6(&h4, &h6, v6payload, frag ? IPPROTO_FRAG6 : proto);
	if (proto == IPPROTO_ICMPV6) {
		__builtin_memcpy(ph.saddr, h6.saddr.in6_u.u6_addr32, 16);
		__builtin_memcpy(ph.daddr, h6.daddr.in6_u.u6_addr32, 16);
		ph.len = bpf_htonl(payload);
		ph.nexthdr = bpf_htonl(IPPROTO_ICMPV6);
		diff = bpf_csum_diff(0, 0, (__be32 *)&ph, sizeof(ph), diff);
	}
	__u32 pseudo_from[2] = {h4.saddr, h4.daddr}, pseudo_to[8];
	__builtin_memcpy(pseudo_to, h6.saddr.in6_u.u6_addr32, 16);
	__builtin_memcpy(&pseudo_to[4], h6.daddr.in6_u.u6_addr32, 16);

	if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IPV6), 0))
		return drop(DROP_FAILED);
	__s32 grow = frag ? FRAG_HDR : (kind == 2 ? IP6_LEN - IP4_LEN : 0);
	if (grow && bpf_skb_adjust_room(skb, grow, BPF_ADJ_ROOM_NET, 0))
		return drop(DROP_FAILED);
	if (bpf_skb_store_bytes(skb, L3, &h6, sizeof(h6), 0))
		return drop(DROP_FAILED);
	if (frag && bpf_skb_store_bytes(skb, L3 + IP6_LEN, &fh, sizeof(fh), 0))
		return drop(DROP_FAILED);

	__u32 l4 = L3 + IP6_LEN + (frag ? FRAG_HDR : 0);
	switch (proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP: {
		if (!first)
			break;
		__u32 off = l4 + l4_check(proto);
		if (proto == IPPROTO_UDP) {
			// IPv4 may omit the UDP checksum; IPv6 may not, and a
			// translator cannot compute it from one fragment.
			__u16 c;

			if (bpf_skb_load_bytes(skb, off, &c, sizeof(c)) || !c)
				return drop(DROP_UNSUPPORTED);
		}
		__s64 d = bpf_csum_diff(pseudo_from, sizeof(pseudo_from), pseudo_to, sizeof(pseudo_to), 0);
		__u64 flags = BPF_F_PSEUDO_HDR | (proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0);

		if (bpf_l4_csum_replace(skb, off, 0, d, flags))
			return drop(DROP_FAILED);
		break;
	}
	case IPPROTO_ICMPV6:
		if (kind == 2) {
			if (bpf_skb_store_bytes(skb, l4, &e6, sizeof(e6), 0))
				return drop(DROP_FAILED);
		} else if (bpf_skb_store_bytes(skb, l4, &e6.icmp, sizeof(e6.icmp), 0)) {
			return drop(DROP_FAILED);
		}
		if (bpf_l4_csum_replace(skb, l4 + offsetof(struct icmp6hdr, icmp6_cksum), 0, diff, 0))
			return drop(DROP_FAILED);
		break;
	}
	count(STAT_4TO6);
	return 1;
}

// nj_xlat runs on the egress of the translator device and sends every
// translated packet back in through the device's ingress, where it meets the
// gateway namespace's rules again in its new family.
SEC("tc")
int nj_xlat(struct __sk_buff *skb)
{
	__u16 proto = skb->protocol;
	int ok;

	if (proto == bpf_htons(ETH_P_IPV6))
		ok = xlat6to4(skb);
	else if (proto == bpf_htons(ETH_P_IP))
		ok = xlat4to6(skb);
	else
		return drop(DROP_NOT_TRANSLATED);
	if (ok != 1)
		return NJ_TCX_DROP;

	// The device's ingress takes frames addressed to it, of the new family.
	struct ethhdr eth = {};
#pragma unroll
	for (int i = 0; i < ETH_ALEN; i++) {
		eth.h_dest[i] = xlat_mac[i];
		eth.h_source[i] = xlat_mac[i];
	}
	eth.h_proto = skb->protocol;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return drop(DROP_FAILED);
	// Conntrack and routing start afresh on the translated packet.
	skb->mark = 0;
	return bpf_redirect(xlat_ifindex, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
