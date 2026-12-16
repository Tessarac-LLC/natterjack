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

package daemon

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
	"github.com/Tessarac-LLC/natterjack/internal/agent/dataplane"
	"github.com/Tessarac-LLC/natterjack/internal/agent/statesync"
)

// SynRetryRunner is a gateway's re-port of unanswered SYNs:
// statesync.SynRetry on Linux. A seam for tests.
type SynRetryRunner interface {
	Run(ctx context.Context) error
	SetEgress(addrs []netip.Addr)
}

// SynRetrier runs the re-port of unanswered SYNs (statesync/synretry.go) in
// the gateway namespace while the node serves a slot, in every pool: a
// connection whose SYN the network loses after a slot moves is retried on
// a new port instead of meeting the same loss for as long as it lasts.
type SynRetrier struct {
	// After is how long a translated SYN waits for its answer.
	After time.Duration
	// StateDir locates the gateway namespace.
	StateDir string
	Log      logr.Logger
	// New makes the runner; nil makes the real one. Tests replace it.
	New func(ns netns.NsHandle, cfg statesync.SynRetryConfig) SynRetryRunner
	// Namespace identifies the gateway namespace a run belongs to, so one
	// made again under the same slot gets a new run; nil reads its inode.
	Namespace func() (string, error)

	mu  sync.Mutex
	run *synRetryRun
}

type synRetryRun struct {
	key    string
	ns     netns.NsHandle
	runner SynRetryRunner
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (s *SynRetrier) namespace() (string, error) {
	if s.Namespace != nil {
		return s.Namespace()
	}
	h, err := netns.GetFromPath(dataplane.GatewayNSPath(s.StateDir))
	if err != nil {
		return "", fmt.Errorf("open the gateway namespace: %w", err)
	}
	defer func() { _ = h.Close() }()
	return h.UniqueId(), nil
}

// Ensure runs the re-port while d's gateway serves its slot and stops it
// otherwise, and gives it the addresses the gateway translates to.
func (s *SynRetrier) Ensure(ctx context.Context, d *agent.Desired, serving bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.Gateway == nil || !serving {
		s.stopLocked()
		return nil
	}
	ns, err := s.namespace()
	if err != nil {
		s.stopLocked()
		return err
	}
	key := d.Gateway.SlotID + "|" + ns
	if s.run == nil || s.run.key != key {
		s.stopLocked()
		if err := s.start(ctx, key); err != nil {
			return err
		}
	}
	egress := slices.Clone(d.Gateway.Held)
	if a := d.Gateway.SNATTo(); a.IsValid() {
		egress = append(egress, a)
	}
	s.run.runner.SetEgress(egress)
	return nil
}

func (s *SynRetrier) start(ctx context.Context, key string) error {
	ns := netns.None()
	if runtime.GOOS == "linux" && s.New == nil {
		h, err := netns.GetFromPath(dataplane.GatewayNSPath(s.StateDir))
		if err != nil {
			return fmt.Errorf("open the gateway namespace: %w", err)
		}
		ns = h
	}
	cfg := statesync.SynRetryConfig{NS: ns, Log: s.Log, After: s.After}
	r := &synRetryRun{key: key, ns: ns}
	if s.New != nil {
		r.runner = s.New(ns, cfg)
	} else {
		r.runner = statesync.NewSynRetry(cfg)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r.cancel = cancel
	r.wg.Go(func() {
		// A lost socket must not end the re-port for the rest of the
		// assignment.
		for runCtx.Err() == nil {
			if err := r.runner.Run(runCtx); err != nil && runCtx.Err() == nil {
				s.Log.Error(err, "the re-port of unanswered SYNs failed; restarting it")
				select {
				case <-runCtx.Done():
				case <-time.After(time.Second):
				}
			}
		}
	})
	s.run = r
	s.Log.Info("re-porting unanswered SYNs", "after", s.After)
	return nil
}

// Stop ends the re-port.
func (s *SynRetrier) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *SynRetrier) stopLocked() {
	if s.run == nil {
		return
	}
	s.run.cancel()
	s.run.wg.Wait()
	if s.run.ns.IsOpen() {
		_ = s.run.ns.Close()
	}
	s.run = nil
}

// retrySyns runs the re-port of unanswered SYNs once the data path is
// applied.
func (a *Agent) retrySyns(ctx context.Context, d *agent.Desired, st dataplane.Status) {
	if a.SynRetry == nil {
		return
	}
	if err := a.SynRetry.Ensure(ctx, d, st.Serving); err != nil {
		a.logOnce("synretry", err.Error(), func() { a.Log.Error(err, "the re-port of unanswered SYNs is not running") })
	}
}
