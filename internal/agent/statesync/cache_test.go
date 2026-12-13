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
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var (
	egressA = netip.MustParseAddr("192.0.2.1")
	egressB = netip.MustParseAddr("192.0.2.2")
	t0      = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
)

func TestCacheKeepsLatestPerFlowByEgress(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 100, Grace: time.Minute})
	c.Grant("n1", []netip.Addr{egressA, egressB})
	a := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")
	b := udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.2:2000")
	c.Apply("n1", 1, []Record{a, b}, t0)
	a2 := a
	a2.Timeout, a2.Status = 120, StatusSeenReply|StatusAssured
	c.Apply("n1", 1, []Record{a2}, t0.Add(time.Second))

	if c.Len(egressA) != 1 || c.Len(egressB) != 1 {
		t.Fatalf("lens %d %d", c.Len(egressA), c.Len(egressB))
	}
	got := c.Flows(egressA, t0.Add(11*time.Second))
	if len(got) != 1 || got[0].Record != a2 || got[0].Left != 110 {
		t.Fatalf("flows %+v", got)
	}
	if got := c.Flows(netip.MustParseAddr("192.0.2.9"), t0); len(got) != 0 {
		t.Fatalf("unknown egress has flows: %+v", got)
	}

	d := a
	d.Op = OpDestroy
	c.Apply("n1", 1, []Record{d, d}, t0)
	if c.Len(egressA) != 0 {
		t.Fatal("destroy left the flow")
	}
	if s := c.Stats(); s.Flows != 1 || s.Destroyed != 1 || s.Applied != 3 {
		t.Fatalf("stats %+v", s)
	}
}

func TestCacheBounded(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 3, Grace: time.Minute})
	c.Grant("n1", []netip.Addr{egressA})
	var recs []Record
	for i := range 5 {
		recs = append(recs, udpRecord(fmt.Sprintf("10.0.0.%d:1000", i+1), "198.51.100.1:53", "192.0.2.1:1000"))
	}
	c.Apply("n1", 1, recs, t0)
	if s := c.Stats(); s.Flows != 3 || s.Rejected != 2 {
		t.Fatalf("stats %+v", s)
	}
	// A full cache still takes updates of flows it holds.
	u := recs[0]
	u.Timeout = 99
	c.Apply("n1", 1, []Record{u}, t0)
	if f := c.Flows(egressA, t0); len(f) != 3 {
		t.Fatalf("flows %d", len(f))
	}
	if s := c.Stats(); s.Rejected != 2 || s.Applied != 4 {
		t.Fatalf("update of a held flow was refused: %+v", s)
	}
	// Room again after a destroy.
	d := recs[1]
	d.Op = OpDestroy
	c.Apply("n1", 1, []Record{d, recs[4]}, t0)
	if s := c.Stats(); s.Flows != 3 || s.Rejected != 2 {
		t.Fatalf("stats %+v", s)
	}
}

func TestCacheExpiryAfterTimeoutAndGrace(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 10, Grace: 30 * time.Second})
	c.Grant("n1", []netip.Addr{egressA})
	r := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000") // 29 s
	c.Apply("n1", 1, []Record{r}, t0)
	// Past its timeout, within grace: still there, with time left <= 0.
	if f := c.Flows(egressA, t0.Add(40*time.Second)); len(f) != 1 || f[0].Left != -11 {
		t.Fatalf("within grace: %+v", f)
	}
	if n := c.Expire(t0.Add(58 * time.Second)); n != 0 {
		t.Fatalf("expired %d early", n)
	}
	if f := c.Flows(egressA, t0.Add(59*time.Second)); len(f) != 0 {
		t.Fatalf("expired flow listed: %+v", f)
	}
	if n := c.Expire(t0.Add(59 * time.Second)); n != 1 {
		t.Fatalf("expired %d, want 1", n)
	}
	if s := c.Stats(); s.Flows != 0 || s.Expired != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestCacheSweepDropsOnlyThatPeersOldFlows(t *testing.T) {
	c := NewCache(CacheConfig{MaxFlows: 10, Grace: time.Minute})
	c.Grant("n1", []netip.Addr{egressA})
	c.Grant("n2", []netip.Addr{egressB})
	a := udpRecord("10.0.0.5:1000", "198.51.100.1:53", "192.0.2.1:1000")
	b := udpRecord("10.0.0.6:1000", "198.51.100.1:53", "192.0.2.1:1001")
	other := udpRecord("10.0.0.7:1000", "198.51.100.1:53", "192.0.2.2:1000")
	c.Apply("n1", 1, []Record{a, b}, t0)
	c.Apply("n2", 7, []Record{other}, t0)
	// n1 resyncs with gen 2 and names only a.
	c.Apply("n1", 2, []Record{a}, t0)
	if n := c.Sweep("n1", 2); n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	if c.Len(egressA) != 1 || c.Len(egressB) != 1 {
		t.Fatalf("lens %d %d", c.Len(egressA), c.Len(egressB))
	}
	if s := c.Stats(); s.Swept != 1 || s.Flows != 2 {
		t.Fatalf("stats %+v", s)
	}
}

// BenchmarkEncodeDecodeCacheInsert: a sender encodes 1024 records, a
// receiver decodes them and stores them, as new flows (insert) or as
// updates of flows it holds (update).
func BenchmarkEncodeDecodeCacheInsert(b *testing.B) {
	recs := make([]Record, 1024)
	for i := range recs {
		recs[i] = tcpRecord(fmt.Sprintf("10.0.%d.%d:40000", i/250, i%250+1), "198.51.100.1:443", fmt.Sprintf("192.0.2.1:%d", 1024+i))
	}
	for _, insert := range []bool{true, false} {
		name := "update"
		if insert {
			name = "insert"
		}
		b.Run(name, func(b *testing.B) {
			c := NewCache(CacheConfig{MaxFlows: 1 << 20, Grace: time.Minute})
			c.Grant("n1", []netip.Addr{egressA})
			var buf []byte
			b.ReportAllocs()
			for b.Loop() {
				if insert {
					b.StopTimer()
					c = NewCache(CacheConfig{MaxFlows: 1 << 20, Grace: time.Minute})
					c.Grant("n1", []netip.Addr{egressA})
					b.StartTimer()
				}
				buf, _ = AppendFrame(buf[:0], FrameRecords, recs)
				f, err := DecodeFrame(buf)
				if err != nil {
					b.Fatal(err)
				}
				c.Apply("n1", 1, f.Records, t0)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(recs)), "ns/record")
			b.ReportMetric(float64(len(buf))/float64(len(recs)), "bytes/record")
		})
	}
}
