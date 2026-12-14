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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// runProbe sends unsolicited traffic to an address, as an attacker on the
// internet (or in the VPC) would: a TCP connection to each of -tcp, and a
// datagram to each of -udp. It prints one line per probe that got any
// answer (a connection, a reset, a datagram back, or an ICMP error that
// refuses it), and "none answered" when none did: what reaches a slot's
// gateway namespace must be dropped there, silently.
func runProbe(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	target := fs.String("target", "", "address to probe")
	tcp := fs.String("tcp", "", "comma-separated TCP ports")
	udp := fs.String("udp", "", "comma-separated UDP ports")
	wait := fs.Duration("wait", 2*time.Second, "how long each probe waits for an answer")
	if err := fs.Parse(args); err != nil {
		return err //nolint:wrapcheck // the flag package says what is wrong
	}
	addr, err := netip.ParseAddr(*target)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}
	answered := 0
	for proto, list := range map[string]string{"tcp": *tcp, "udp": *udp} {
		for _, p := range strings.Split(list, ",") {
			if p == "" {
				continue
			}
			port, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return fmt.Errorf("port %q: %w", p, err)
			}
			if why := probeOnce(proto, netip.AddrPortFrom(addr, uint16(port)), *wait); why != "" {
				answered++
				_, _ = fmt.Fprintf(out, "%s %s: %s\n", proto, netip.AddrPortFrom(addr, uint16(port)), why)
			}
		}
	}
	if answered == 0 {
		_, _ = fmt.Fprintln(out, "none answered")
	}
	return nil
}

// probeOnce reports how a probe was answered, or "" when it was not.
func probeOnce(proto string, at netip.AddrPort, wait time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, proto, at.String())
	switch {
	case err == nil && proto == "tcp":
		_ = c.Close()
		return "connected"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused (a reset)"
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return "" // timed out: dropped
	case err != nil:
		// Unreachable, say: the probe proves nothing, which is a failure.
		return "could not probe: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("probe")); err != nil {
		return "write: " + err.Error()
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 64)
	_, err = c.Read(buf)
	var ne net.Error
	switch {
	case err == nil:
		return "a datagram back"
	case errors.As(err, &ne) && ne.Timeout():
		return ""
	default:
		return "refused: " + err.Error()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
