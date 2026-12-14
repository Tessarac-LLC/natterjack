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
	"fmt"
	"net"
	"slices"

	"github.com/go-logr/logr"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/Tessarac-LLC/natterjack/internal/agent"
)

// SlotGuardTable is the host namespace's inet table that drops whatever
// arrives for a slot's MAC (slotGuard).
const SlotGuardTable = "natterjack-slots"

// slotGuard replaces the host namespace's slot guard: every packet that
// arrives addressed to one of macs is dropped, before anything else sees
// it. A slot the cloud attaches to this node appears here first, and the
// host's own tools (amazon-ec2-net-utils, say) may bring it up and give it
// its addresses, its egress address and Elastic IP among them, before the
// gateway moves it into the gateway namespace, which alone may use it: a
// state sync slot's security group admits all traffic, so nothing in the
// host namespace may take any. The guard holds every slot of every pool,
// from before any is attached here; in the gateway namespace it does not
// apply.
func slotGuard(c *nftables.Conn, macs []net.HardwareAddr, whole bool) error {
	// In place, as the agent's own tables are (refreshTable): the set is
	// never without its slots.
	r := refreshTable(c, nftables.TableFamilyINet, SlotGuardTable, 0, whole)
	set := &nftables.Set{Table: r.t, Name: "slots", KeyType: nftables.TypeEtherAddr}
	elems := make([]nftables.SetElement, 0, len(macs))
	for i, m := range macs {
		if len(m) != 6 || slices.ContainsFunc(macs[:i], func(o net.HardwareAddr) bool { return bytes.Equal(o, m) }) {
			continue
		}
		elems = append(elems, nftables.SetElement{Key: append([]byte(nil), m...)})
	}
	if err := r.addSet(set, elems); err != nil {
		return fmt.Errorf("slot guard set: %w", err)
	}
	ch := r.base("prerouting", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, int32(*nftables.ChainPriorityRaw), nil)
	r.c.AddRule(&nftables.Rule{Table: r.t, Chain: ch, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFTYPE, Register: reg1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: binaryutil.NativeEndian.PutUint16(unix.ARPHRD_ETHER)},
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseLLHeader, Offset: 0, Len: 6},
		&expr.Lookup{SourceRegister: reg1, SetName: set.Name, SetID: set.ID},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}})
	r.finish()
	return nil
}

// applySlotGuard applies the slot guard for want, alone in its own
// transaction: every slot of every pool (SlotMACs), and the slot this
// node's gateway was given, whatever the pools' status says yet.
func applySlotGuard(log logr.Logger, want *agent.Desired) error {
	macs := slices.Clone(want.SlotMACs)
	if want.Gateway != nil {
		if m, err := net.ParseMAC(want.Gateway.MAC); err == nil && len(m) == 6 {
			macs = append(macs, m)
		}
	}
	if _, err := applyTables(log, func() (*nftables.Conn, error) { return nftables.New() }, func(c *nftables.Conn, whole bool) error {
		return slotGuard(c, macs, whole)
	}); err != nil {
		return fmt.Errorf("apply the slot guard: %w", err)
	}
	return nil
}

// deleteSlotGuard removes the slot guard, for uninstall.
func deleteSlotGuard(c *nftables.Conn) {
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: SlotGuardTable})
}
