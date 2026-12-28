/*
Copyright 2026 Tessarac, LLC.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package dataplane

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// A pod address on a link without an address on the host's side, as Calico
// builds them.
const unnumberedPodIP = "10.244.1.5"

// unnumberedPod builds a pod namespace whose host end has no address, as
// Calico's do: the host answers ARP for the pod's gateway by proxy and
// routes the pod's address to the link.
func unnumberedPod(t *testing.T) netns.NsHandle {
	t.Helper()
	p := newNS(t)
	must(t, netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "cali0"}, PeerName: "eth0", PeerNamespace: netlink.NsFd(p),
	}))
	t.Cleanup(func() {
		if l, err := netlink.LinkByName("cali0"); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	host, err := netlink.LinkByName("cali0")
	must(t, err)
	must(t, netlink.LinkSetUp(host))
	must(t, writeSysctl("net/ipv4/conf/cali0/proxy_arp", "1"))
	must(t, writeSysctl("net/ipv4/neigh/cali0/proxy_delay", "0"))
	must(t, writeSysctl("net/ipv4/conf/cali0/rp_filter", "1"))
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: host.Attrs().Index, Dst: hostPrefix(netip.MustParseAddr(unnumberedPodIP)), Scope: netlink.SCOPE_LINK}))
	inNS(t, p, func() error {
		eth, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(eth, ipnet(unnumberedPodIP+"/32")); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eth); err != nil {
			return err
		}
		gw := net.ParseIP("169.254.1.1")
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: &net.IPNet{IP: gw, Mask: net.CIDRMask(32, 32)}, Scope: netlink.SCOPE_LINK}); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: defaultDst(), Gw: gw})
	})
	return p
}

// reversePathDrops is the host's count of packets the reverse path filter
// dropped. Read through this thread: /proc/net is the thread group
// leader's, which a helper may have moved into another namespace.
func reversePathDrops(t *testing.T) uint64 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b, err := os.ReadFile("/proc/thread-self/net/netstat")
	must(t, err)
	lines := strings.Split(string(b), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		names, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(names) == 0 || names[0] != "TcpExt:" || len(values) != len(names) {
			continue
		}
		for j, n := range names {
			if n == "IPReversePathFilter" {
				v, err := strconv.ParseUint(values[j], 10, 64)
				must(t, err)
				return v
			}
		}
	}
	t.Fatal("no IPReversePathFilter counter in /proc/net/netstat")
	return 0
}

func txPackets(t *testing.T, name string) uint64 {
	t.Helper()
	l, err := netlink.LinkByName(name)
	must(t, err)
	return l.Attrs().Statistics.TxPackets
}

// TestOwnFlowsThroughAnotherGatewayWhileServing: a node that serves a slot
// still sends its own pods' flows that another gateway carries into the
// tunnel, from a pod whose host link has no address (Calico's), under a
// loose reverse path filter. The kernel checks such a packet's source by a
// lookup as if it came in on the tunnel device; the gateway's own rule for
// what comes out of the tunnel must not take that lookup into the gateway
// namespace, which would fail the check and drop the packet.
func TestOwnFlowsThroughAnotherGatewayWhileServing(t *testing.T) {
	privileged(t)
	must(t, writeSysctl("net/ipv4/ip_forward", "1"))
	must(t, writeSysctl("net/ipv4/conf/all/rp_filter", "2"))
	cfg := DefaultConfig()
	// Not t.TempDir: the gateway namespace stays pinned at exit, with the
	// slot inside, as it would on a node.
	state, err := os.MkdirTemp("", "natterjack")
	must(t, err)
	cfg.StateDir = state
	_, _ = world(t)
	p := unnumberedPod(t)
	node := nodeAddr(t)
	// The other gateway: an address on the node's network no one holds.
	// What matters is that the pod's packets enter the tunnel towards it.
	other := netip.AddrFrom4([4]byte{node.As4()[0], node.As4()[1], node.As4()[2], 250})
	const otherMark = firstMark + 0x00010000
	want := desired(node)
	want.Nodes = []netip.Addr{node, other}
	want.Gateways[otherMark] = other
	var ring [agent.Buckets]uint32
	for i := range ring {
		ring[i] = otherMark
	}
	want.Rings[poolName] = ring
	want.Steers = []agent.Steer{{Name: "cluster/all", Pool: poolName, Sources: []netip.Addr{netip.MustParseAddr(unnumberedPodIP)}}}

	dp, err := New(cfg, testr.New(t))
	must(t, err)
	t.Cleanup(func() { _ = dp.Teardown() })

	// send starts a flow from the pod to the internet host, three UDP
	// datagrams or a TCP connection's SYN, and reports how many packets
	// entered the tunnel and how many the reverse path filter dropped. No
	// reply comes: the other gateway does not exist.
	send := func(proto string, port int) (tunneled, dropped uint64) {
		t.Helper()
		tx, rp := txPackets(t, TunnelLink), reversePathDrops(t)
		inNS(t, p, func() error {
			to := net.JoinHostPort(internet, strconv.Itoa(port))
			if proto == "tcp" {
				// Answered by no one: the dial times out after its SYN.
				d := net.Dialer{Timeout: 300 * time.Millisecond}
				if c, err := d.DialContext(t.Context(), "tcp4", to); err == nil {
					_ = c.Close()
				}
				return nil
			}
			var d net.Dialer
			c, err := d.DialContext(t.Context(), "udp4", to)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			for range 3 {
				if _, err := c.Write([]byte("hi")); err != nil {
					return err
				}
				time.Sleep(20 * time.Millisecond)
			}
			return nil
		})
		time.Sleep(100 * time.Millisecond)
		return txPackets(t, TunnelLink) - tx, reversePathDrops(t) - rp
	}

	for _, step := range []struct {
		name    string
		gateway *agent.GatewayRole
	}{
		{"a node that does not serve", nil},
		{"a node that serves a slot", want.Gateway},
		{"a node that served a slot and no longer does", nil},
	} {
		w := *want
		w.Gateway = step.gateway
		st, err := dp.Apply(&w)
		must(t, err)
		if step.gateway != nil && !st.Serving {
			t.Fatalf("%s: not serving: %s", step.name, st.Reason)
		}
		// A new flow each time, so it is steered under this step's rules.
		for proto, sent := range map[string]uint64{"udp": 3, "tcp": 1} {
			tunneled, dropped := send(proto, echoPort+100+len(step.name))
			if tunneled < sent || dropped != 0 {
				rules, _ := netlink.RuleList(unix.AF_INET)
				t.Errorf("%s: of %d %s packets from its pod through the other gateway, %d entered the tunnel and the reverse path filter dropped %d; want %d and 0\nrules: %v", step.name, sent, proto, tunneled, dropped, sent, rules)
			}
		}
	}
}
