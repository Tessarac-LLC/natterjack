//go:build !linux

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
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/go-logr/logr"
	"github.com/vishvananda/netns"
)

var errLinuxOnly = errors.New("conntrack state sync runs only on Linux")

// SourceConfig configures the source side; off Linux there is none.
type SourceConfig struct {
	NS              netns.NsHandle
	Log             logr.Logger
	MarkMask        uint32
	Xlat6           netip.Addr
	BatchInterval   time.Duration
	MaxPending      int
	MinResyncGap    time.Duration
	GainResyncDelay time.Duration
}

// Sink takes the source's batches.
type Sink interface {
	Publish([]Record)
	Resync()
}

// Source is unavailable off Linux; the type exists so the agent builds for
// development on other systems.
type Source struct{}

// NewSource returns a source that fails.
func NewSource(SourceConfig) *Source { return &Source{} }

// SetEgress does nothing off Linux.
func (*Source) SetEgress([]netip.Addr) {}

// Snapshot fails off Linux.
func (*Source) Snapshot(context.Context) ([]Record, error) { return nil, errLinuxOnly }

// Run fails off Linux.
func (*Source) Run(context.Context, Sink) error { return errLinuxOnly }

// Committer is unavailable off Linux.
type Committer struct{ MinTimeout time.Duration }

// NewCommitter returns a committer that fails.
func NewCommitter(netns.NsHandle, *Cache, logr.Logger) *Committer { return &Committer{} }

// Commit fails off Linux.
func (*Committer) Commit(netip.Addr, Policy) (CommitResult, error) {
	return CommitResult{}, errLinuxOnly
}

// SynRetryConfig configures a SynRetry; off Linux there is none.
type SynRetryConfig struct {
	NS         netns.NsHandle
	Log        logr.Logger
	After      time.Duration
	MaxWaiting int
}

// SynRetry is unavailable off Linux.
type SynRetry struct{}

// NewSynRetry returns a SynRetry that fails.
func NewSynRetry(SynRetryConfig) *SynRetry { return &SynRetry{} }

// SetEgress does nothing off Linux.
func (*SynRetry) SetEgress([]netip.Addr) {}

// Run fails off Linux.
func (*SynRetry) Run(context.Context) error { return errLinuxOnly }
