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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// GatewayNS is the gateway network namespace. It is pinned by a bind mount
// under the state directory, so it outlives the agent process: a restart
// must not drop the slot interface back into the host namespace or cut the
// flows it carries.
type GatewayNS struct {
	path string
	ns   netns.NsHandle
}

func nsPath(stateDir string) string { return filepath.Join(stateDir, "netns", "gateway") }

// pinned reports whether a namespace is pinned at p.
func pinned(p string) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", p, err)
	}
	return st.Type == unix.NSFS_MAGIC, nil
}

// pinnedGatewayNS opens the pinned namespace, used or not, if there is one.
func pinnedGatewayNS(stateDir string) (*GatewayNS, error) {
	p := nsPath(stateDir)
	ok, err := pinned(p)
	if err != nil || !ok {
		return nil, err
	}
	ns, err := netns.GetFromPath(p)
	if err != nil {
		return nil, fmt.Errorf("open gateway namespace: %w", err)
	}
	return &GatewayNS{path: p, ns: ns}, nil
}

// openGatewayNS opens the pinned namespace if this node was serving a slot
// from it: the gateway's end of the veth is there. A namespace the pod's
// init container pinned, or one the agent emptied, is not in use.
func openGatewayNS(stateDir string) (*GatewayNS, error) {
	g, err := pinnedGatewayNS(stateDir)
	if err != nil || g == nil {
		return g, err
	}
	nh, err := netlink.NewHandleAt(g.ns)
	if err != nil {
		_ = g.Close()
		return nil, fmt.Errorf("netlink in gateway namespace: %w", err)
	}
	defer nh.Close()
	if _, err := nh.LinkByName(VethGateway); err != nil {
		_ = g.Close()
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("find %s: %w", VethGateway, err)
	}
	return g, nil
}

// Prepare does what an unprivileged agent cannot: it mounts the BPF
// filesystem where the fast path needs one, and pins the gateway namespace.
// The agent pod's init container runs it, privileged, with the state and
// BPF directories shared with the host; it changes nothing that is already
// in place.
func Prepare(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Mode != ModeNFTables {
		if err := ensureBPFFS(cfg.BPFDir, true); err != nil {
			return err
		}
	}
	ok, err := pinned(nsPath(cfg.StateDir))
	if err != nil || ok {
		return err
	}
	g, err := createGatewayNS(cfg.StateDir)
	if err != nil {
		return err
	}
	return g.Close()
}

// createGatewayNS makes and pins a new namespace. It runs on a locked thread
// that is thrown away if it cannot return to the host namespace.
func createGatewayNS(stateDir string) (*GatewayNS, error) {
	p := nsPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", filepath.Dir(p), err)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDONLY, 0o400) //nolint:gosec // under the configured state directory
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", p, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("create %s: %w", p, err)
	}

	type result struct {
		ns  netns.NsHandle
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		host, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("open host namespace: %w", err)}
			return
		}
		defer func() { _ = host.Close() }()
		ns, err := netns.New()
		if err != nil {
			ch <- result{err: fmt.Errorf("create gateway namespace: %w", err)}
			return // the thread may be in an unknown namespace: let it die
		}
		mountErr := unix.Mount(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), p, "", unix.MS_BIND, "")
		if err := netns.Set(host); err != nil {
			_ = ns.Close()
			ch <- result{err: fmt.Errorf("return to host namespace: %w", err)}
			return
		}
		runtime.UnlockOSThread()
		if mountErr != nil {
			_ = ns.Close()
			ch <- result{err: fmt.Errorf("pin gateway namespace at %s (is the state directory a shared host mount?): %w", p, mountErr)}
			return
		}
		ch <- result{ns: ns}
	}()
	r := <-ch
	if r.err != nil {
		return nil, r.err
	}
	return &GatewayNS{path: p, ns: r.ns}, nil
}

// Fd is the namespace file descriptor.
func (g *GatewayNS) Fd() int { return int(g.ns) }

// Do runs fn with its OS thread in the gateway namespace. Sockets fn opens
// belong to the gateway namespace; so do /proc/sys/net writes.
func (g *GatewayNS) Do(fn func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		host, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("open host namespace: %w", err)
			return
		}
		defer func() { _ = host.Close() }()
		if err := netns.Set(g.ns); err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("enter gateway namespace: %w", err)
			return
		}
		fnErr := fn()
		if err := netns.Set(host); err != nil {
			ch <- fmt.Errorf("return to host namespace: %w", err)
			return // keep the thread locked so it dies with the goroutine
		}
		runtime.UnlockOSThread()
		ch <- fnErr
	}()
	return <-ch
}

// Close releases the handle; the pinned namespace stays.
func (g *GatewayNS) Close() error {
	if err := g.ns.Close(); err != nil {
		return fmt.Errorf("close gateway namespace: %w", err)
	}
	return nil
}

// reset empties the namespace and leaves it pinned: the agent's links (the
// veth's end and the translator; the slot interface is detached before
// this), every policy routing rule but the kernel's, every nftables table
// and every flow. Routes go with their links; the kernel's own fallback
// tunnel devices, which every namespace has, stay. An agent that cannot
// unpin the namespace leaves it this way when its node stops serving.
func (g *GatewayNS) reset() error {
	nh, err := netlink.NewHandleAt(g.ns)
	if err != nil {
		return fmt.Errorf("netlink in gateway namespace: %w", err)
	}
	defer nh.Close()
	var errs []error
	for _, name := range []string{VethGateway, XlatLink} {
		l, err := nh.LinkByName(name)
		if isNotFound(err) {
			continue
		}
		if err == nil {
			err = nh.LinkDel(l)
		}
		if err != nil && !isNotFound(err) {
			errs = append(errs, fmt.Errorf("remove %s from the gateway namespace: %w", name, err))
		}
	}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := nh.RuleList(family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list gateway rules: %w", err))
			continue
		}
		for i := range rules {
			// The kernel's own: local, main and default.
			if p := rules[i].Priority; p == 0 || p == 32766 || p == 32767 {
				continue
			}
			if err := nh.RuleDel(&rules[i]); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("remove gateway rule: %w", err))
			}
		}
	}
	if c, err := nftables.New(nftables.WithNetNSFd(g.Fd())); err != nil {
		errs = append(errs, fmt.Errorf("nftables in gateway namespace: %w", err))
	} else if tables, err := c.ListTables(); err != nil {
		errs = append(errs, fmt.Errorf("list gateway nftables tables: %w", err))
	} else {
		for _, t := range tables {
			c.DelTable(t)
		}
		if err := c.Flush(); err != nil {
			errs = append(errs, fmt.Errorf("remove gateway nftables tables: %w", err))
		}
	}
	if err := nh.ConntrackTableFlush(netlink.ConntrackTable); err != nil {
		errs = append(errs, fmt.Errorf("flush gateway flows: %w", err))
	}
	return errors.Join(errs...)
}

// remove unpins the namespace. The kernel frees it once nothing holds it.
func (g *GatewayNS) remove() error {
	_ = g.Close()
	if err := unix.Unmount(g.path, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("unpin gateway namespace: %w", err)
	}
	if err := os.Remove(g.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", g.path, err)
	}
	return nil
}

// sysctlDir is the configured Config.SysctlDir: New sets it, before any
// sysctl is read or written. It is one setting per process.
var sysctlDir = "/proc/sys"

func writeSysctl(name, value string) error {
	p := filepath.Join(sysctlDir, filepath.FromSlash(name))
	if err := os.WriteFile(p, []byte(value), 0o600); err != nil { // sysctls exist; the mode is unused
		return fmt.Errorf("sysctl %s=%s: %w", name, value, err)
	}
	return nil
}

func readSysctl(name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(sysctlDir, filepath.FromSlash(name)))
	if err != nil {
		return "", fmt.Errorf("sysctl %s: %w", name, err)
	}
	return string(b[:len(b)-1]), nil
}
