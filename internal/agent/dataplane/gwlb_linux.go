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
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// gwlbObject is bpf/gwlb.c, built by `make bpf`.
//
//go:embed bpf/gwlb_bpfel.o
var gwlbObject []byte

// gwlbMTU is what the slot interface must carry for a Gateway Load
// Balancer: packets of up to 8,500 bytes and the 68 its encapsulation adds
// (AWS, "Gateway Load Balancers", MTU).
const gwlbMTU = 8500 + 68

// gwlbMTUFile keeps the slot interface's MAC and its MTU from before the
// agent raised it, to put back when the pool stops using a load balancer:
// on that interface only, not on one that replaced it meanwhile.
const gwlbMTUFile = "gwlb-mtu"

// The programs' names, as their filters carry them.
const (
	gwlbIn  = "nj_gwlb_in"
	gwlbOut = "nj_gwlb_out"
)

// applyGWLB makes the slot interface take a Gateway Load Balancer's
// traffic: its MTU, the programs and their maps, and the health check. The
// target addresses and the rules are set up with the slot's.
func (d *Dataplane) applyGWLB(nh *netlink.Handle, slot netlink.Link, lb *agent.LoadBalancer) error {
	// No one to take traffic from: nothing attached, and no health check
	// that would say otherwise. No target address is different: the
	// gateway serves with the programs attached and nothing to answer, so
	// that the controller can give it one (a standby gets target addresses
	// only when it takes a dead gateway's over).
	if len(lb.Sources) == 0 {
		if err := d.removeGWLB(nh, slot); err != nil {
			return err
		}
		return errors.New("the load balancer assignment has no source to take GENEVE from")
	}
	sources := slices.Clone(lb.Sources)
	d.lbSources.Store(&sources)
	if err := d.raiseMTU(nh, slot); err != nil {
		return err
	}
	if err := d.attachGWLB(nh, slot, lb); err != nil {
		return err
	}
	return d.syncHealth(lb)
}

// raiseMTU lifts the slot interface to gwlbMTU if it is below, remembering
// what it was.
func (d *Dataplane) raiseMTU(nh *netlink.Handle, slot netlink.Link) error {
	mtu := slot.Attrs().MTU
	if mtu >= gwlbMTU {
		return nil
	}
	path := filepath.Join(d.cfg.StateDir, gwlbMTUFile)
	// Kept once per interface: a record for another one (a slot that was
	// replaced meanwhile), or one that cannot be read, gives way. A rename
	// puts it in place whole; the state directory is a tmpfs that a reboot
	// empties, along with the MTU it would restore.
	mac := slot.Attrs().HardwareAddr.String()
	raw, err := os.ReadFile(path) // #nosec G304 -- the agent's own state directory, from its flags
	if _, ok := savedMTU(string(raw), mac); err != nil || !ok {
		tmp := path + ".new"
		if err := os.WriteFile(tmp, []byte(mac+" "+strconv.Itoa(mtu)), 0o600); err != nil {
			return fmt.Errorf("remember the slot interface's MTU: %w", err)
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("remember the slot interface's MTU: %w", err)
		}
	}
	if err := nh.LinkSetMTU(slot, gwlbMTU); err != nil {
		return fmt.Errorf("set %s MTU %d for the load balancer: %w", EgressLink, gwlbMTU, err)
	}
	return nil
}

// restoreMTU puts back the MTU raiseMTU found.
func (d *Dataplane) restoreMTU(nh *netlink.Handle, slot netlink.Link) error {
	path := filepath.Join(d.cfg.StateDir, gwlbMTUFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- the agent's own state directory, from its flags
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the slot interface's MTU: %w", err)
	}
	if mtu, ok := savedMTU(string(raw), slot.Attrs().HardwareAddr.String()); ok && slot.Attrs().MTU != mtu {
		if err := nh.LinkSetMTU(slot, mtu); err != nil {
			return fmt.Errorf("set %s MTU back to %d: %w", EgressLink, mtu, err)
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("forget the slot interface's MTU: %w", err)
	}
	return nil
}

// savedMTU reads what raiseMTU kept: the MTU, if it was kept for the
// interface with mac.
func savedMTU(raw, mac string) (int, bool) {
	f := strings.Fields(raw)
	if len(f) != 2 || !strings.EqualFold(f[0], mac) {
		return 0, false
	}
	mtu, err := strconv.Atoi(f[1])
	return mtu, err == nil && mtu >= 68
}

// attachGWLB loads the programs, unless this process already did, fills
// their maps and puts them on the slot interface. Replacing a filter swaps
// its program in one step, and the kernel keeps both attached while the
// agent restarts; a new agent takes over the flows the old one recorded.
func (d *Dataplane) attachGWLB(nh *netlink.Handle, slot netlink.Link, lb *agent.LoadBalancer) error {
	if d.gwlb == nil {
		coll, err := d.loadGWLB(nh, slot)
		if err != nil {
			return err
		}
		d.gwlb = coll
	}
	targets := map[[4]byte]bool{}
	for _, t := range lb.Targets {
		targets[t.As4()] = true
	}
	if err := syncMap(d.gwlb.Maps["nj_gwlb_targets"], targets); err != nil {
		return err
	}
	sources := map[lpmKey]bool{}
	for _, p := range lb.Sources {
		sources[lpmKey{Len: uint32(p.Bits()), Addr: be32(p.Addr())}] = true // #nosec G115 -- 0 to 32
	}
	if err := syncMap(d.gwlb.Maps["nj_gwlb_sources"], sources); err != nil {
		return err
	}
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: slot.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	}
	if err := nh.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact to %s: %w", EgressLink, err)
	}
	for _, f := range []struct {
		parent uint32
		prog   string
	}{{netlink.HANDLE_MIN_INGRESS, gwlbIn}, {netlink.HANDLE_MIN_EGRESS, gwlbOut}} {
		filter := &netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: slot.Attrs().Index, Parent: f.parent,
				Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL,
			},
			Fd: d.gwlb.Programs[f.prog].FD(), Name: f.prog, DirectAction: true,
		}
		if err := nh.FilterReplace(filter); err != nil {
			return fmt.Errorf("attach the load balancer program %s to %s: %w", f.prog, EgressLink, err)
		}
	}
	return nil
}

// loadGWLB loads the programs, with the flow map of the ones attached to
// the slot if there are any: an agent restart keeps every flow's way back.
func (d *Dataplane) loadGWLB(nh *netlink.Handle, slot netlink.Link) (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(gwlbObject))
	if err != nil {
		return nil, fmt.Errorf("read the load balancer programs: %w", err)
	}
	var opts ebpf.CollectionOptions
	if flows := attachedFlows(nh, slot); flows != nil {
		defer func() { _ = flows.Close() }()
		opts.MapReplacements = map[string]*ebpf.Map{"nj_gwlb_flows": flows}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		// An earlier version's flows: start afresh.
		d.log.Info("replacing the load balancer flows of an earlier version")
		coll, err = ebpf.NewCollection(spec)
	}
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load the load balancer programs: %w\n%s", err, fmt.Sprintf("%+v", ve))
		}
		return nil, fmt.Errorf("load the load balancer programs: %w", err)
	}
	return coll, nil
}

// attachedFlows is the flow map of the ingress program attached to the slot,
// or nil.
func attachedFlows(nh *netlink.Handle, slot netlink.Link) *ebpf.Map {
	filters, err := nh.FilterList(slot, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return nil
	}
	for _, f := range filters {
		bf, ok := f.(*netlink.BpfFilter)
		if !ok || !strings.HasPrefix(bf.Name, gwlbIn) || bf.Id <= 0 {
			continue
		}
		prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(bf.Id)) // #nosec G115 -- a positive kernel ID
		if err != nil {
			continue
		}
		info, err := prog.Info()
		_ = prog.Close()
		if err != nil {
			continue
		}
		ids, _ := info.MapIDs()
		for _, id := range ids {
			m, err := ebpf.NewMapFromID(id)
			if err != nil {
				continue
			}
			if mi, err := m.Info(); err == nil && mi.Name == "nj_gwlb_flows" {
				return m
			}
			_ = m.Close()
		}
	}
	return nil
}

// removeGWLB takes the load balancer away from the slot: the programs, the
// health check and the raised MTU. The target addresses and rules go with
// the slot's own configuration.
func (d *Dataplane) removeGWLB(nh *netlink.Handle, slot netlink.Link) error {
	d.closeGWLB()
	if slot == nil {
		return nil
	}
	var errs []error
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := nh.FilterList(slot, parent)
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s filters: %w", EgressLink, err))
			continue
		}
		for _, f := range filters {
			if bf, ok := f.(*netlink.BpfFilter); ok && strings.HasPrefix(bf.Name, "nj_gwlb_") {
				if err := nh.FilterDel(f); err != nil && !errors.Is(err, unix.ENOENT) {
					errs = append(errs, fmt.Errorf("detach %s from %s: %w", bf.Name, EgressLink, err))
				}
			}
		}
	}
	errs = append(errs, d.restoreMTU(nh, slot))
	return errors.Join(errs...)
}

// closeGWLB stops the health check and lets go of the programs; the kernel
// keeps them while they stay attached.
func (d *Dataplane) closeGWLB() {
	d.closeHealth(nil)
	if d.gwlb != nil {
		d.gwlb.Close()
		d.gwlb = nil
	}
}

// gwlbStats reads the counters of the programs this process loaded.
func (d *Dataplane) gwlbStats() (GWLBStats, error) {
	if d.gwlb == nil {
		return GWLBStats{}, nil
	}
	out := make([]uint64, 3+len(GWLBDropReasons))
	for i := range out {
		var per []uint64
		if err := d.gwlb.Maps["nj_gwlb_stats"].Lookup(uint32(i), &per); err != nil { //nolint:gosec // a handful of counters
			return GWLBStats{}, fmt.Errorf("read the load balancer counters: %w", err)
		}
		for _, v := range per {
			out[i] += v
		}
	}
	st := GWLBStats{Decapsulated: out[0], Encapsulated: out[1], Stale: out[2], Dropped: map[string]uint64{}}
	for i, reason := range GWLBDropReasons {
		st.Dropped[reason] = out[3+i]
	}
	return st, nil
}

// SetHealthy sets what the load balancer's health check answers: 200 while
// healthy, 503 otherwise.
func (d *Dataplane) SetHealthy(healthy bool) { d.healthy.Store(healthy) }

// isLBSource reports whether a is in the load balancer's subnets now.
func (d *Dataplane) isLBSource(a netip.Addr) bool {
	p := d.lbSources.Load()
	if p == nil {
		return false
	}
	for _, s := range *p {
		if s.Contains(a) {
			return true
		}
	}
	return false
}

// syncHealth listens on every target at the health port, and nowhere else.
func (d *Dataplane) syncHealth(lb *agent.LoadBalancer) error {
	want := map[netip.AddrPort]bool{}
	for _, t := range lb.Targets {
		want[netip.AddrPortFrom(t, lb.HealthPort)] = true
	}
	d.closeHealth(want)
	if d.health == nil {
		d.health = map[netip.AddrPort]*healthServer{}
	}
	var errs []error
	for ap := range want {
		if _, ok := d.health[ap]; ok {
			continue
		}
		var ln net.Listener
		// The socket belongs to the namespace it is made in.
		err := d.gw.Do(func() error {
			var err error
			ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp4", ap.String())
			return err //nolint:wrapcheck // wrapped below
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("listen for the load balancer's health check on %s: %w", ap, err))
			continue
		}
		var logged atomic.Int64
		hs := newHealthServer(ln, d.healthy.Load, d.isLBSource, func(err error) {
			// The first error, then one a minute: it may come thousands of
			// times a second.
			now := time.Now().Unix()
			if last := logged.Load(); now-last >= 60 && logged.CompareAndSwap(last, now) {
				d.log.Error(err, "accept a health check connection; retrying", "address", ap.String())
			}
		})
		d.health[ap] = hs
		go hs.serve()
		d.log.Info("answering the load balancer's health check", "address", ap.String())
	}
	return errors.Join(errs...)
}

// closeHealth stops the health servers not in keep.
func (d *Dataplane) closeHealth(keep map[netip.AddrPort]bool) {
	for ap, hs := range d.health {
		if keep[ap] {
			continue
		}
		hs.close()
		delete(d.health, ap)
	}
}
