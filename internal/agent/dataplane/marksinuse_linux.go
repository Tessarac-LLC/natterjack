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
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// ctaMarkMask is CTA_MARK_MASK, which the netlink package does not name.
const ctaMarkMask = 21

// MarksInUse reports which of marks a conntrack entry of this node still
// carries, IPv4 and IPv6. The kernel filters each dump by the mark, so only
// the entries that carry it are read. A mark whose dump fails, or is
// interrupted, counts as in use: a ghost mark is let go only on a clean
// answer.
func (d *Dataplane) MarksInUse(marks []uint32) (map[uint32]bool, error) {
	families := []uint8{unix.AF_INET}
	if ipv6Available() {
		families = append(families, unix.AF_INET6)
	}
	out := map[uint32]bool{}
	var errs []error
	for _, m := range marks {
		for _, f := range families {
			n, err := countMark(f, m, d.cfg.MarkMask)
			if err != nil {
				errs = append(errs, fmt.Errorf("conntrack entries with mark %#x (family %d): %w", m, f, err))
				out[m] = true
				break
			}
			if n > 0 {
				out[m] = true
				break
			}
		}
	}
	return out, errors.Join(errs...)
}

// countMark counts the conntrack entries of family whose mark, masked with
// mask, is mark.
func countMark(family uint8, mark, mask uint32) (int, error) {
	req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: family, Version: nl.NFNETLINK_V0})
	be := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	req.AddData(nl.NewRtAttr(nl.CTA_MARK, be(mark&mask)))
	req.AddData(nl.NewRtAttr(ctaMarkMask, be(mask)))
	msgs, err := req.Execute(unix.NETLINK_NETFILTER, 0)
	if err != nil {
		return 0, err //nolint:wrapcheck // wrapped by MarksInUse
	}
	return len(msgs), nil
}
