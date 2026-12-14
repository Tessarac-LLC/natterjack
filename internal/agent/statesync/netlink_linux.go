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
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Multicast groups of conntrack events, as bind(2) takes them: bit n-1 for
// NFNLGRP_CONNTRACK_NEW (1), _UPDATE (2) and _DESTROY (3).
const ctEventGroups = 1<<0 | 1<<1 | 1<<2

// nlSocket is a NETLINK_NETFILTER socket. It belongs to the network
// namespace it was made in, whichever thread uses it later.
type nlSocket struct {
	fd  int
	buf []byte
}

var errZeroNS = errors.New("namespace handle 0 is standard input, not a namespace; pass netns.None() for the agent's own")

// openNetlink makes a socket in ns (the caller's namespace for
// netns.None()), bound to groups.
func openNetlink(ns netns.NsHandle, groups uint32) (*nlSocket, error) {
	if ns == 0 {
		return nil, errZeroNS
	}
	type result struct {
		fd  int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if ns.IsOpen() {
			orig, err := netns.Get()
			if err != nil {
				runtime.UnlockOSThread()
				ch <- result{err: fmt.Errorf("current namespace: %w", err)}
				return
			}
			defer func() { _ = orig.Close() }()
			if err := netns.Set(ns); err != nil {
				runtime.UnlockOSThread()
				ch <- result{err: fmt.Errorf("enter namespace: %w", err)}
				return
			}
			// A thread that cannot go back stays locked and dies with the
			// goroutine, so no other goroutine runs in the wrong namespace.
			defer func() {
				if netns.Set(orig) == nil {
					runtime.UnlockOSThread()
				}
			}()
		} else {
			defer runtime.UnlockOSThread()
		}
		fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
		if err != nil {
			ch <- result{err: fmt.Errorf("netlink socket: %w", err)}
			return
		}
		if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
			_ = unix.Close(fd)
			ch <- result{err: fmt.Errorf("bind netlink socket: %w", err)}
			return
		}
		ch <- result{fd: fd}
	}()
	r := <-ch
	if r.err != nil {
		return nil, r.err
	}
	s := &nlSocket{fd: r.fd, buf: make([]byte, 1<<16)}
	// Acks without the request echoed back: an ack is then 36 bytes.
	_ = unix.SetsockoptInt(s.fd, unix.SOL_NETLINK, unix.NETLINK_CAP_ACK, 1)
	return s, nil
}

func (s *nlSocket) Close() error {
	if err := unix.Close(s.fd); err != nil {
		return fmt.Errorf("close netlink socket: %w", err)
	}
	return nil
}

// setRcvBuf asks for a receive buffer of n bytes, past the system limit when
// the process may (CAP_NET_ADMIN), else as large as the limit allows.
func (s *nlSocket) setRcvBuf(n int) {
	if unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, n) != nil {
		_ = unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_RCVBUF, n)
	}
}

func (s *nlSocket) setRecvTimeout(d time.Duration) error {
	tv := unix.NsecToTimeval(d.Nanoseconds())
	if err := unix.SetsockoptTimeval(s.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("set receive timeout: %w", err)
	}
	return nil
}

func (s *nlSocket) send(b []byte) error {
	if err := unix.Sendto(s.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink send: %w", err)
	}
	return nil
}

// recv reads one datagram and splits it into messages, valid until the next
// call.
func (s *nlSocket) recv() ([]nlMsg, error) {
	for {
		n, _, err := unix.Recvfrom(s.fd, s.buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err //nolint:wrapcheck // callers test for EAGAIN and ENOBUFS
		}
		return splitMessages(s.buf[:n])
	}
}

var errDumpInterrupted = errors.New("conntrack dump interrupted by a table change")

// dump reads one family's conntrack table, calling fn for each entry.
func (s *nlSocket) dump(seq uint32, family uint8, fn func(nlMsg)) error {
	var m msgBuilder
	appendDump(&m, seq, family)
	if err := s.send(m.b); err != nil {
		return err
	}
	intr := false
	for {
		msgs, err := s.recv()
		if err != nil {
			return fmt.Errorf("conntrack dump: %w", err)
		}
		for _, msg := range msgs {
			if msg.seq != seq {
				continue
			}
			if msg.flags&nlmFDumpIntr != 0 {
				intr = true
			}
			switch msg.typ {
			case nlmDone:
				if intr {
					return errDumpInterrupted
				}
				return nil
			case nlmError:
				code, err := errno(msg)
				if err != nil {
					return fmt.Errorf("conntrack dump: %w", err)
				}
				if code != 0 {
					return fmt.Errorf("conntrack dump: %w", errnoOf(code))
				}
			default:
				fn(msg)
			}
		}
	}
}
