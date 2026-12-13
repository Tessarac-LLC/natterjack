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

package statesync

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/testr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// These tests change the kernel of the machine they run on. They run only
// as root with NATTERJACK_PRIVILEGED_TESTS=1, which hack/test-privileged.sh
// sets inside a throwaway privileged container.
func privileged(t testing.TB) {
	t.Helper()
	if os.Getuid() != 0 || os.Getenv("NATTERJACK_PRIVILEGED_TESTS") != "1" {
		t.Skip("needs root and NATTERJACK_PRIVILEGED_TESTS=1; run make test-privileged")
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// inNS runs fn on a thread inside ns. Sockets fn makes stay in ns.
func inNS(t testing.TB, ns netns.NsHandle, fn func() error) {
	t.Helper()
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		if err := netns.Set(ns); err != nil {
			ch <- err
			return
		}
		ch <- fn()
	}()
	must(t, <-ch)
}

func newNS(t testing.TB) netns.NsHandle {
	t.Helper()
	var ns netns.NsHandle
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread is left in ns
		var err error
		ns, err = netns.New()
		ch <- err
	}()
	must(t, <-ch)
	t.Cleanup(func() { _ = ns.Close() })
	return ns
}

// sh runs commands in ns, failing the test on the first error.
func sh(t testing.TB, ns netns.NsHandle, cmds ...string) {
	t.Helper()
	inNS(t, ns, func() error {
		for _, c := range cmds {
			args := strings.Fields(c)
			out, err := exec.CommandContext(context.Background(), args[0], args[1:]...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %w: %s", c, err, out)
			}
		}
		return nil
	})
}

func nft(t testing.TB, ns netns.NsHandle, ruleset string) {
	t.Helper()
	inNS(t, ns, func() error {
		cmd := exec.CommandContext(context.Background(), "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %w: %s", err, out)
		}
		return nil
	})
}

// veth links two namespaces: name1 in ns1 with addr1, name2 in ns2 with
// addr2 (prefix form), both up.
func veth(t testing.TB, ns1 netns.NsHandle, name1, addr1 string, ns2 netns.NsHandle, name2, addr2 string) {
	t.Helper()
	h, err := netlink.NewHandleAt(ns1)
	must(t, err)
	defer h.Close()
	must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name1}, PeerName: name2, PeerNamespace: netlink.NsFd(ns2)}))
	sh(t, ns1, "ip addr add "+addr1+" dev "+name1, "ip link set "+name1+" up", "ip link set lo up")
	sh(t, ns2, "ip addr add "+addr2+" dev "+name2, "ip link set "+name2+" up", "ip link set lo up")
}

func sysctls(t testing.TB, ns netns.NsHandle) {
	t.Helper()
	inNS(t, ns, func() error {
		for k, v := range map[string]string{"ipv4/ip_forward": "1", "ipv4/conf/all/rp_filter": "0", "ipv4/conf/default/rp_filter": "0"} {
			if err := os.WriteFile("/proc/sys/net/"+k, []byte(v), 0o600); err != nil {
				return err
			}
		}
		return nil
	})
}

const (
	serverIP = "203.0.113.10"
	egressIP = "192.0.2.1" // the slot's egress address, A's and then B's
	bOwnIP   = "192.0.2.2" // B's own egress address
	syncMark = 0x00010000
)

// labPolicy is the lab gateways': clients in 10.1.0.0/24, the private
// ranges excluded, the lab's mark bits and routedMark kept.
func labPolicy() Policy {
	return Policy{
		Sources:  prefixes("10.1.0.0/24"),
		Private:  prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.51.100.0/30", "198.51.101.0/30"),
		MarkMask: 0x00ff0001,
	}
}

// lab is a client, two gateways and a server:
//
//	client (10.1.0.2, 10.1.0.3) --cA-- A --wanA-- server (203.0.113.10)
//	                            --cB-- B --wanB--
//
// A translates to egressIP, B to bOwnIP. The client's default route and the
// server's route to egressIP go through A until a takeover moves them to B.
type lab struct {
	client, a, b, server netns.NsHandle
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{client: newNS(t), a: newNS(t), b: newNS(t), server: newNS(t)}
	veth(t, l.client, "cA", "10.1.1.2/24", l.a, "lan", "10.1.1.1/24")
	veth(t, l.client, "cB", "10.1.2.2/24", l.b, "lan", "10.1.2.1/24")
	veth(t, l.a, "wan", "198.51.100.1/30", l.server, "sA", "198.51.100.2/30")
	veth(t, l.b, "wan", "198.51.101.1/30", l.server, "sB", "198.51.101.2/30")
	for _, ns := range []netns.NsHandle{l.client, l.a, l.b, l.server} {
		sysctls(t, ns)
	}
	sh(t, l.client, "ip addr add 10.1.0.2/32 dev lo", "ip addr add 10.1.0.3/32 dev lo", "ip route add default via 10.1.1.1 dev cA")
	sh(t, l.server, "ip addr add "+serverIP+"/32 dev lo", "ip route add "+egressIP+"/32 via 198.51.100.1 dev sA", "ip route add "+bOwnIP+"/32 via 198.51.101.1 dev sB")
	sh(t, l.a, "ip addr add "+egressIP+"/32 dev wan", "ip route add 10.1.0.0/24 via 10.1.1.2", "ip route add "+serverIP+"/32 via 198.51.100.2")
	sh(t, l.b, "ip addr add "+bOwnIP+"/32 dev wan", "ip route add 10.1.0.0/24 via 10.1.2.2", "ip route add "+serverIP+"/32 via 198.51.101.2")
	nft(t, l.a, `table ip nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan" ct mark set `+strconv.Itoa(syncMark)+` snat to `+egressIP+`
	}
}
`)
	nft(t, l.b, `table ip nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan" snat to `+bOwnIP+`
	}
}
`)
	return l
}

// serve runs the server: on TCP 9000 each line "who" gets the connection's
// remote address and "bulk N" gets N bytes; on UDP 9001 each datagram gets
// the address it came from.
func (l *lab) serve(t *testing.T) {
	t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	inNS(t, l.server, func() error {
		var err error
		var lc net.ListenConfig
		if ln, err = lc.Listen(context.Background(), "tcp4", serverIP+":9000"); err != nil {
			return err
		}
		pc, err = lc.ListenPacket(context.Background(), "udp4", serverIP+":9001")
		return err
	})
	t.Cleanup(func() { _ = ln.Close(); _ = pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					f := strings.Fields(line)
					switch {
					case len(f) == 1 && f[0] == "who":
						_, _ = fmt.Fprintf(c, "%s\n", c.RemoteAddr())
					case len(f) == 2 && f[0] == "bulk":
						n, _ := strconv.Atoi(f[1])
						_, _ = io.CopyN(c, zeros{}, int64(n))
					}
				}
			}()
		}
	}()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if string(b[:n]) == "who" {
				_, _ = pc.WriteTo([]byte(from.String()), from)
			}
		}
	}()
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// flow is one client connection and what the server saw of it.
type flow struct {
	name string
	conn net.Conn
	r    *bufio.Reader
	seen string
}

func (f *flow) who(t *testing.T) string {
	t.Helper()
	got, err := f.ask()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// ask asks the server who it sees.
func (f *flow) ask() (string, error) {
	_ = f.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, ok := f.conn.(*net.UDPConn); ok {
		if _, err := f.conn.Write([]byte("who")); err != nil {
			return "", fmt.Errorf("%s: %w", f.name, err)
		}
		b := make([]byte, 64)
		n, err := f.conn.Read(b)
		if err != nil {
			return "", fmt.Errorf("%s: no answer: %w", f.name, err)
		}
		return string(b[:n]), nil
	}
	if _, err := fmt.Fprintln(f.conn, "who"); err != nil {
		return "", fmt.Errorf("%s: %w", f.name, err)
	}
	line, err := f.r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("%s: no answer: %w", f.name, err)
	}
	return strings.TrimSpace(line), nil
}

// slowBulk asks for n bytes and reads them at about 6 MB/s, so the
// transfer is still running when the gateway dies, and reports the result.
func (f *flow) slowBulk(n int) <-chan error {
	done := make(chan error, 1)
	go func() {
		_ = f.conn.SetDeadline(time.Now().Add(time.Minute))
		if _, err := fmt.Fprintf(f.conn, "bulk %d\n", n); err != nil {
			done <- err
			return
		}
		b := make([]byte, 64<<10)
		got := 0
		for got < n {
			k, err := f.r.Read(b[:min(len(b), n-got)])
			got += k
			if err != nil {
				done <- fmt.Errorf("%s: transfer stopped after %d of %d bytes: %w", f.name, got, n, err)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		done <- nil
	}()
	return done
}

func (f *flow) bulk(t *testing.T, n int) {
	t.Helper()
	_ = f.conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(f.conn, "bulk %d\n", n); err != nil {
		t.Fatalf("%s: %v", f.name, err)
	}
	if got, err := io.CopyN(io.Discard, f.r, int64(n)); err != nil {
		t.Fatalf("%s: bulk transfer stopped after %d of %d bytes: %v", f.name, got, n, err)
	}
}

func (l *lab) dial(t *testing.T, name, network, laddr, raddr string) *flow {
	t.Helper()
	f := &flow{name: name}
	inNS(t, l.client, func() error {
		la, err := netip.ParseAddrPort(laddr)
		if err != nil {
			return err
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		if network == "tcp4" {
			d.LocalAddr = net.TCPAddrFromAddrPort(la)
		} else {
			d.LocalAddr = net.UDPAddrFromAddrPort(la)
		}
		f.conn, err = d.DialContext(context.Background(), network, raddr)
		return err
	})
	t.Cleanup(func() { _ = f.conn.Close() })
	f.r = bufio.NewReader(f.conn)
	f.seen = f.who(t)
	return f
}

// conntrack lists a namespace's IPv4 entries.
func conntrack(t testing.TB, ns netns.NsHandle) []*netlink.ConntrackFlow {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	flows, err := h.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
	must(t, err)
	return flows
}

// TestTakeover: A NATs TCP and UDP flows (one of each remapped off a port
// another client holds) to the egress address and streams them over mutual
// TLS to B. A dies; B commits the cached flows, takes the egress address
// and the routes, and the flows carry on through B with the same public
// address and port, replies included.
func TestTakeover(t *testing.T) {
	privileged(t)
	l := newLab(t)
	l.serve(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// B's receiver and A's sender, over loopback in this namespace.
	ca := mustCA(t)
	rx := startServer(t, ca, "node-b", newAllow("node-a").allow, nil)
	src := NewSource(SourceConfig{NS: l.a, Log: testr.New(t), MarkMask: 0x00ff0000})
	src.SetEgress([]netip.Addr{netip.MustParseAddr(egressIP)})
	repl, err := NewReplicator(ReplicatorConfig{Credentials: mustCred(t, ca, "node-a"), Source: src, Log: testr.New(t), ResyncInterval: time.Hour})
	must(t, err)
	repl.SetPeers([]Peer{{Node: "node-b", Addr: rx.addr}})
	aCtx, killA := context.WithCancel(ctx)
	aDone := make(chan struct{}, 2)
	go func() { _ = repl.Run(aCtx); aDone <- struct{}{} }()
	go func() {
		if err := src.Run(aCtx, repl); err != nil {
			t.Errorf("source: %v", err)
		}
		aDone <- struct{}{}
	}()

	// Two clients, one source port each protocol: A keeps the first on its
	// port and remaps the second.
	tcp1 := l.dial(t, "tcp 1", "tcp4", "10.1.0.2:40000", serverIP+":9000")
	tcp2 := l.dial(t, "tcp 2", "tcp4", "10.1.0.3:40000", serverIP+":9000")
	udp1 := l.dial(t, "udp 1", "udp4", "10.1.0.2:40001", serverIP+":9001")
	udp2 := l.dial(t, "udp 2", "udp4", "10.1.0.3:40001", serverIP+":9001")
	gone := l.dial(t, "udp gone", "udp4", "10.1.0.2:40002", serverIP+":9001")
	long := l.dial(t, "tcp long", "tcp4", "10.1.0.2:40003", serverIP+":9000")
	flows := []*flow{tcp1, tcp2, udp1, udp2, long}
	if tcp1.seen != egressIP+":40000" || udp1.seen != egressIP+":40001" {
		t.Fatalf("A did not keep the first clients' ports: %s, %s", tcp1.seen, udp1.seen)
	}
	for _, f := range []*flow{tcp2, udp2} {
		if !strings.HasPrefix(f.seen, egressIP+":") || strings.HasSuffix(f.seen, ":40000") || strings.HasSuffix(f.seen, ":40001") {
			t.Fatalf("%s: A did not remap the colliding port: %s", f.name, f.seen)
		}
	}
	// Grow the TCP windows, as a long transfer would.
	tcp1.bulk(t, 4<<20)

	// B's cache holds every flow with A's NAT binding.
	egress := netip.MustParseAddr(egressIP)
	eventually(t, "B's cache to hold A's flows", func() bool { return rx.cache.Len(egress) == 6 })
	cached := map[string]CachedFlow{}
	for _, c := range rx.cache.Flows(egress, time.Now()) {
		cached[netip.AddrPortFrom(c.Key.Src, c.Key.SrcPort).String()+"/"+strconv.Itoa(int(c.Key.Proto))] = c
	}
	for _, f := range flows {
		proto := ProtoUDP
		if _, ok := f.conn.(*net.TCPConn); ok {
			proto = ProtoTCP
		}
		c, ok := cached[f.conn.LocalAddr().String()+"/"+strconv.Itoa(int(proto))]
		if !ok || c.NAT.String() != f.seen {
			t.Fatalf("%s: cached %+v, server saw %s", f.name, c, f.seen)
		}
		if c.Mark != syncMark || c.Status&StatusSeenReply == 0 {
			t.Fatalf("%s: mark %#x status %#x", f.name, c.Mark, c.Status)
		}
		if proto == ProtoTCP && (c.TCP.State != 3 || c.TCP.WScaleOrig == 0) { // 3: established
			t.Fatalf("%s: TCP info %+v", f.name, c.TCP)
		}
	}
	// A destroyed entry leaves B's cache.
	h, err := netlink.NewHandleAt(l.a)
	must(t, err)
	filter := &netlink.ConntrackFilter{}
	must(t, filter.AddProtocol(ProtoUDP))
	must(t, filter.AddPort(netlink.ConntrackOrigSrcPort, 40002))
	if n, err := h.ConntrackDeleteFilters(netlink.ConntrackTable, netlink.FAMILY_V4, filter); err != nil || n != 1 {
		t.Fatalf("delete one flow in A: %d %v", n, err)
	}
	h.Close()
	eventually(t, "the destroy to reach B", func() bool { return rx.cache.Len(egress) == 5 })
	_ = gone

	// A transfer from the server is under way when A dies: after the
	// takeover, B first sees the server's retransmissions, the reply side.
	transfer := long.slowBulk(32 << 20)
	time.Sleep(time.Second)

	// A dies: its sync stops, its links go down, its translation and its
	// egress address go.
	killA()
	<-aDone
	<-aDone
	sh(t, l.a, "ip link set wan down", "ip link set lan down", "nft delete table ip nat", "ip addr del "+egressIP+"/32 dev wan")

	// B takes over: commit first, so the first packet of each flow finds
	// its mapping, then the address and the routes.
	before := len(conntrack(t, l.b))
	committer := NewCommitter(l.b, rx.cache, testr.New(t))
	res, err := committer.Commit(egress, labPolicy())
	must(t, err)
	if res.Created != 5 || res.Existing != 0 || res.Failed != 0 {
		t.Fatalf("commit: %+v", res)
	}
	if got := len(conntrack(t, l.b)); got != before+5 {
		t.Fatalf("B has %d entries after the commit, want %d", got, before+5)
	}
	// Safe to call twice.
	res, err = committer.Commit(egress, labPolicy())
	must(t, err)
	if res.Created != 0 || res.Existing != 5 || res.Failed != 0 {
		t.Fatalf("second commit: %+v", res)
	}
	sh(t, l.b, "ip addr add "+egressIP+"/32 dev wan")
	sh(t, l.client, "ip route replace default via 10.1.2.1 dev cB")
	sh(t, l.server, "ip route replace "+egressIP+"/32 via 198.51.101.1 dev sB")

	// Every flow carries on through B with A's address and port: the TCP
	// connections answer (a server that saw another address or port would
	// reset them) and the UDP server sees the same source.
	if err := <-transfer; err != nil {
		t.Errorf("the transfer under way did not survive: %v", err)
	}
	for _, f := range flows {
		got, err := f.ask()
		if err != nil {
			t.Errorf("after the takeover: %v", err)
		} else if got != f.seen {
			t.Errorf("%s: after the takeover the server sees %s, before it saw %s", f.name, got, f.seen)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	tcp1.bulk(t, 4<<20)
	tcp2.bulk(t, 1<<20)
	// They went through B's committed entries, not new ones of B's own.
	for _, e := range conntrack(t, l.b) {
		if e.Reverse.DstIP.String() == bOwnIP {
			t.Fatalf("B translated a taken-over flow to its own address: %s", e)
		}
	}
	nat := 0
	for _, e := range conntrack(t, l.b) {
		if e.Reverse.DstIP.String() == egressIP && e.Mark == syncMark {
			nat++
		}
	}
	if nat != 5 {
		t.Fatalf("B has %d entries translating to %s with the mark, want 5", nat, egressIP)
	}
}

// Commit of an egress address the cache knows nothing of changes nothing.
func TestCommitUnknownEgress(t *testing.T) {
	privileged(t)
	l := newLab(t)
	cache := NewCache(CacheConfig{MaxFlows: 10, Grace: time.Minute})
	cache.Grant("node-a", []netip.Addr{netip.MustParseAddr(egressIP)})
	cache.Apply("node-a", 1, []Record{udpRecord("10.1.0.2:5000", serverIP+":9001", egressIP+":5000")}, time.Now())
	before := conntrack(t, l.b)
	res, err := NewCommitter(l.b, cache, testr.New(t)).Commit(netip.MustParseAddr("192.0.2.99"), labPolicy())
	must(t, err)
	if res.Created != 0 || res.Existing != 0 || res.Failed != 0 {
		t.Fatalf("commit of an unknown egress: %+v", res)
	}
	if after := conntrack(t, l.b); len(after) != len(before) {
		t.Fatalf("conntrack went from %d to %d entries", len(before), len(after))
	}
}

// BenchmarkCommit10k commits 10,000 cached UDP flows into an empty table.
func BenchmarkCommit10k(b *testing.B) {
	privileged(b)
	ns := newNS(b)
	sysctls(b, ns)
	nft(b, ns, "table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\n")
	cache := NewCache(CacheConfig{MaxFlows: 20000, Grace: time.Minute})
	recs := make([]Record, 10000)
	for i := range recs {
		recs[i] = udpRecord(fmt.Sprintf("10.%d.%d.%d:5000", i/62500, i/250%250, i%250+1), serverIP+":53", fmt.Sprintf("%s:%d", egressIP, 1024+i))
		recs[i].Timeout = 120
	}
	cache.Grant("node-a", []netip.Addr{netip.MustParseAddr(egressIP)})
	cache.Apply("node-a", 1, recs, time.Now())
	c := NewCommitter(ns, cache, logr.Discard())
	p := labPolicy()
	p.Sources = prefixes("10.0.0.0/8")
	p.Private = nil
	h, err := netlink.NewHandleAt(ns)
	must(b, err)
	defer h.Close()
	b.ResetTimer()
	for b.Loop() {
		b.StopTimer()
		must(b, h.ConntrackTableFlush(netlink.ConntrackTable))
		b.StartTimer()
		res, err := c.Commit(netip.MustParseAddr(egressIP), p)
		if err != nil || res.Created != len(recs) {
			b.Fatalf("%+v %v", res, err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(recs)), "ns/flow")
}
