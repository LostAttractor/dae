// SPDX-License-Identifier: AGPL-3.0-only

package keylog

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStreamHostFilterDomainAndWildcard(t *testing.T) {
	for _, test := range []struct {
		host    string
		literal bool
		glob    bool
	}{
		{host: "example.com", literal: true},
		{host: "API.Example.Com.", literal: true, glob: true},
		{host: "deep.api.example.com", literal: true, glob: true},
		{host: "notexample.com"},
		{host: "example.com.test"},
	} {
		for _, pattern := range []struct {
			value string
			want  bool
		}{{"example.com", test.literal}, {" *.Example.com. ", test.glob}} {
			filter, err := compileStreamFilter(StreamFilter{Hosts: []string{pattern.value}})
			if err != nil {
				t.Fatal(err)
			}
			if got := filter.matches(LegProxyOutbound, ConnMeta{Host: test.host}, [32]byte{}, time.Time{}); got != pattern.want {
				t.Errorf("%q matching %q = %t, want %t", pattern.value, test.host, got, pattern.want)
			}
		}
	}
	for _, pattern := range []string{"*", "*.", "a*.example.com", "example?.com", " "} {
		if _, err := compileStreamFilter(StreamFilter{Hosts: []string{pattern}}); err == nil {
			t.Errorf("unsupported host %q was accepted", pattern)
		}
	}
}

func TestManagerSubscribeBackfillLiveResumeAndZeroing(t *testing.T) {
	mgr := New()
	defer mgr.Close()

	if err := mgr.Configure(Config{Enabled: true, Legs: AllLegs, RingCapacity: 16}); err != nil {
		t.Fatal(err)
	}

	r1 := strings.Repeat("1", 64)
	r2 := strings.Repeat("2", 64)
	r3 := strings.Repeat("3", 64)
	line1 := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + r1 + " aabbccdd\n"
	line2 := "SERVER_HANDSHAKE_TRAFFIC_SECRET " + r1 + " 11223344\n"
	line3 := "CLIENT_TRAFFIC_SECRET_0 " + r2 + " 55667788\n"
	line4 := "SERVER_TRAFFIC_SECRET_0 " + r3 + " 9900aabb\n"

	_, _ = mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 10, ConnID: "c1", Host: "api.example.com"}).Write([]byte(line1 + line2))
	_, _ = mgr.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 20, ConnID: "c2", Host: "other.test"}).Write([]byte(line3))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sub, err := mgr.Subscribe(ctx, StreamFilter{
		Hosts:    []string{"example.com"},
		Backfill: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	if mgr.ActiveStreams() != 1 {
		t.Fatalf("ActiveStreams = %d, want 1", mgr.ActiveStreams())
	}

	// First event is status snapshot.
	ev := <-sub.Events()
	if ev.Type != StreamEventStatus || ev.Status == nil || !ev.Status.Enabled || ev.Status.ActiveStreams != 1 {
		t.Fatalf("unexpected initial event: %+v", ev)
	}

	// Backfilled lines matching host example.com.
	ev1 := <-sub.Events()
	ev2 := <-sub.Events()
	if ev1.Type != StreamEventLine || string(ev1.Line) != strings.TrimSuffix(line1, "\n") || ev1.Seq != 1 || ev1.Meta.FlowID != 10 {
		t.Fatalf("unexpected ev1: %+v (%q)", ev1, string(ev1.Line))
	}
	if ev2.Type != StreamEventLine || string(ev2.Line) != strings.TrimSuffix(line2, "\n") || ev2.Seq != 2 {
		t.Fatalf("unexpected ev2: %+v (%q)", ev2, string(ev2.Line))
	}

	// Write a non-matching host line, then a matching live line.
	_, _ = mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 30, Host: "ignored.org"}).Write([]byte(line4))
	liveLine := "CLIENT_TRAFFIC_SECRET_0 " + r1 + " deadbeef\n"
	_, _ = mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 10, ConnID: "c1", Host: "api.example.com"}).Write([]byte(liveLine))

	select {
	case ev3 := <-sub.Events():
		if ev3.Type != StreamEventLine || string(ev3.Line) != strings.TrimSuffix(liveLine, "\n") || ev3.Seq <= ev2.Seq {
			t.Fatalf("unexpected live event: %+v (%q)", ev3, string(ev3.Line))
		}
		// Resume from ev2.Seq should receive only ev3.
		resumeSub, err := mgr.Subscribe(ctx, StreamFilter{
			Hosts:    []string{"example.com"},
			AfterSeq: ev2.Seq,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer resumeSub.Close()
		<-resumeSub.Events() // status
		rev := <-resumeSub.Events()
		if rev.Type != StreamEventLine || rev.Seq != ev3.Seq || string(rev.Line) != string(ev3.Line) {
			t.Fatalf("unexpected resumed event: %+v", rev)
		}
		resumeSub.Close()
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live keylog line")
	}

	// Duplicate line should not be re-emitted.
	_, _ = mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 10, ConnID: "c1", Host: "api.example.com"}).Write([]byte(liveLine))
	select {
	case dup := <-sub.Events():
		t.Fatalf("unexpected duplicate event: %+v", dup)
	case <-time.After(30 * time.Millisecond):
	}

	// Clear broadcasts status and updates eviction boundary.
	mgr.Clear()
	select {
	case cleared := <-sub.Events():
		if cleared.Type != StreamEventStatus || cleared.Status.Handshakes != 0 {
			t.Fatalf("expected status after clear, got %+v", cleared)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for clear status")
	}

	sub.Close()
	if mgr.ActiveStreams() != 0 {
		t.Fatalf("ActiveStreams after Close = %d, want 0", mgr.ActiveStreams())
	}
}

func TestManagerSubscribeNeverBlocksOnFullBuffer(t *testing.T) {
	mgr := New()
	defer mgr.Close()
	if err := mgr.Configure(Config{Enabled: true, Legs: AllLegs, RingCapacity: 0}); err != nil {
		t.Fatal(err)
	}

	sub, err := mgr.Subscribe(t.Context(), StreamFilter{Backfill: false})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	// Fill the live queue without reading from sub.Events().
	w := mgr.ConnWriter(LegMITMDownstream, ConnMeta{Host: "burst.test"})
	total := defaultStreamBuffer + 128
	for i := range total {
		cr := fmt.Sprintf("%064x", i+1)
		_, _ = w.Write([]byte("CLIENT_RANDOM " + cr + " bbbbbbbbbbbbbbbb\n"))
	}

	if sub.dropped.Load() == 0 {
		t.Fatal("expected dropped count > 0 on stalled subscriber")
	}

	// Drain with ZERO subsequent writes: client MUST still receive an explicit StreamEventDropped.
	var sawDropped bool
	deadline := time.After(2 * time.Second)
	for !sawDropped {
		select {
		case ev := <-sub.Events():
			if ev.Type == StreamEventDropped && ev.Dropped > 0 {
				if ev.Seq != 0 {
					t.Fatalf("dropped control frame must have Seq == 0, got %d", ev.Seq)
				}
				sawDropped = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for explicit StreamEventDropped with zero subsequent writes")
		}
	}
}

func TestManagerSubscribeStatusSeqZeroAndMonotonicInterleavedBackfill(t *testing.T) {
	mgr := New()
	defer mgr.Close()
	if err := mgr.Configure(Config{Enabled: true, Legs: AllLegs, RingCapacity: 64}); err != nil {
		t.Fatal(err)
	}

	rA := strings.Repeat("a", 64)
	rB := strings.Repeat("b", 64)
	wA := mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 1, Host: "a.example"})
	wB := mgr.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 2, Host: "b.example"})

	// Interleave two handshakes: A(seq 1), B(seq 2), A(seq 3), B(seq 4).
	_, _ = wA.Write([]byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + rA + " 1111\n"))
	_, _ = wB.Write([]byte("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + rB + " 2222\n"))
	_, _ = wA.Write([]byte("SERVER_HANDSHAKE_TRAFFIC_SECRET " + rA + " 3333\n"))
	_, _ = wB.Write([]byte("SERVER_HANDSHAKE_TRAFFIC_SECRET " + rB + " 4444\n"))

	// (a) Disconnect after receiving ONLY the status frame: status must have Seq == 0 so
	// Last-Event-ID is NOT advanced and reconnect still receives all 4 lines.
	sub1, err := mgr.Subscribe(t.Context(), StreamFilter{Backfill: true})
	if err != nil {
		t.Fatal(err)
	}
	stEv := <-sub1.Events()
	if stEv.Type != StreamEventStatus {
		t.Fatalf("first event = %v, want StreamEventStatus", stEv.Type)
	}
	if stEv.Seq != 0 {
		t.Fatalf("status event Seq = %d, want 0 so Last-Event-ID is not advanced", stEv.Seq)
	}
	sub1.Close()

	// Reconnect with AfterSeq == stEv.Seq (0) -> must receive all 4 lines in strictly monotonic order.
	sub2, err := mgr.Subscribe(t.Context(), StreamFilter{Backfill: true, AfterSeq: stEv.Seq})
	if err != nil {
		t.Fatal(err)
	}
	_ = <-sub2.Events() // status
	ev1 := <-sub2.Events()
	ev2 := <-sub2.Events()
	if ev1.Type != StreamEventLine || ev2.Type != StreamEventLine || !(ev1.Seq < ev2.Seq) {
		t.Fatalf("first two backfill lines not monotonic: %+v, %+v", ev1, ev2)
	}
	midSeq := ev2.Seq
	// (b) Disconnect mid-backfill after receiving 2 of 4 interleaved lines.
	sub2.Close()

	// Reconnect with Last-Event-ID = midSeq -> must receive remaining 2 lines monotonically.
	sub3, err := mgr.Subscribe(t.Context(), StreamFilter{Backfill: true, AfterSeq: midSeq})
	if err != nil {
		t.Fatal(err)
	}
	defer sub3.Close()
	_ = <-sub3.Events() // status
	ev3 := <-sub3.Events()
	ev4 := <-sub3.Events()
	if ev3.Type != StreamEventLine || ev4.Type != StreamEventLine {
		t.Fatalf("expected remaining line events, got %+v, %+v", ev3, ev4)
	}
	if !(midSeq < ev3.Seq && ev3.Seq < ev4.Seq) {
		t.Fatalf("resumed backfill seqs not strictly monotonic after %d: %d, %d", midSeq, ev3.Seq, ev4.Seq)
	}
	gotAll := []uint64{ev1.Seq, ev2.Seq, ev3.Seq, ev4.Seq}
	if gotAll[0] != 1 || gotAll[1] != 2 || gotAll[2] != 3 || gotAll[3] != 4 {
		t.Fatalf("backfill seqs = %v, want [1 2 3 4]", gotAll)
	}
}

func TestManagerSubscribeLargeHistoryBackfillOver2048Lines(t *testing.T) {
	mgr := New()
	defer mgr.Close()
	if err := mgr.Configure(Config{
		Enabled:      true,
		Legs:         AllLegs,
		RingCapacity: 1024,
		RingMaxBytes: 4 << 20,
	}); err != nil {
		t.Fatal(err)
	}

	const handshakes = 600
	const linesPerHandshake = 4 // 2,400 lines (> defaultStreamBuffer 2048)
	labels := [...]string{
		"CLIENT_HANDSHAKE_TRAFFIC_SECRET",
		"SERVER_HANDSHAKE_TRAFFIC_SECRET",
		"CLIENT_TRAFFIC_SECRET_0",
		"SERVER_TRAFFIC_SECRET_0",
	}
	w := mgr.ConnWriter(LegProxyOutbound, ConnMeta{Host: "history.example"})
	for i := range handshakes {
		cr := fmt.Sprintf("%064x", i+1)
		for _, lbl := range labels {
			_, _ = w.Write([]byte(lbl + " " + cr + " aabbccddeeff0011\n"))
		}
	}

	wantTotal := handshakes * linesPerHandshake
	sub, err := mgr.Subscribe(t.Context(), StreamFilter{Backfill: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	// Zero subsequent writes after Subscribe — all 2,400 lines must arrive completely in monotonic order.
	var received int
	var prevSeq uint64
	deadline := time.After(5 * time.Second)
	for received < wantTotal {
		select {
		case ev, open := <-sub.Events():
			if !open {
				t.Fatalf("channel closed after %d/%d backfill lines", received, wantTotal)
			}
			if ev.Type == StreamEventStatus {
				continue
			}
			if ev.Type == StreamEventDropped {
				t.Fatalf("unexpected dropped event during history backfill after %d lines: %+v", received, ev)
			}
			if ev.Seq <= prevSeq {
				t.Fatalf("non-monotonic backfill seq %d after %d", ev.Seq, prevSeq)
			}
			prevSeq = ev.Seq
			received++
		case <-deadline:
			t.Fatalf("timed out after %d/%d backfill lines", received, wantTotal)
		}
	}
}

func TestManagerSubscribeCancelCloseRace(t *testing.T) {
	for range 10 {
		mgr := New()
		if err := mgr.Configure(Config{Enabled: true, Legs: AllLegs, RingCapacity: 32}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				sub, err := mgr.Subscribe(ctx, StreamFilter{Backfill: true})
				if err != nil {
					return
				}
				if i%2 == 0 {
					go cancel()
				} else {
					go sub.Close()
				}
				for range sub.Events() {
				}
			})
		}
		wg.Go(func() {
			w := mgr.ConnWriter(LegProxyOutbound, ConnMeta{Host: "race.example"})
			for i := range 32 {
				cr := fmt.Sprintf("%064x", i+1)
				_, _ = w.Write([]byte("CLIENT_RANDOM " + cr + " deadbeef\n"))
			}
		})
		wg.Go(func() {
			_ = mgr.Close()
		})
		wg.Wait()
	}
}

func TestParseFormatCursorAndEpochMismatchResync(t *testing.T) {
	if ep, seq, err := ParseCursor(""); err != nil || ep != "" || seq != 0 {
		t.Fatalf("ParseCursor empty = (%q, %d, %v)", ep, seq, err)
	}
	if ep, seq, err := ParseCursor("deadbeef01234567:42"); err != nil || ep != "deadbeef01234567" || seq != 42 {
		t.Fatalf("ParseCursor valid = (%q, %d, %v)", ep, seq, err)
	}
	for _, bad := range []string{"42", ":42", "abc:", "abc:0", "abc:-1", "bad epoch:1", "abc:def"} {
		if _, _, err := ParseCursor(bad); err == nil {
			t.Fatalf("ParseCursor(%q) succeeded, want error", bad)
		}
	}

	// Simulate two daemon lifetimes with distinct epochs.
	oldMgr := New()
	defer oldMgr.Close()
	newMgr := New()
	defer newMgr.Close()
	if oldMgr.Epoch() == "" || newMgr.Epoch() == "" || oldMgr.Epoch() == newMgr.Epoch() {
		t.Fatalf("expected distinct non-empty epochs: old=%q new=%q", oldMgr.Epoch(), newMgr.Epoch())
	}
	if err := newMgr.Configure(Config{Enabled: true, Legs: AllLegs, RingCapacity: 16}); err != nil {
		t.Fatal(err)
	}

	w := newMgr.ConnWriter(LegProxyOutbound, ConnMeta{Host: "new.example"})
	for i := range 3 {
		cr := fmt.Sprintf("%064x", i+1)
		_, _ = w.Write([]byte("CLIENT_RANDOM " + cr + " aabbccdd\n"))
	}

	cases := []struct {
		name   string
		oldSeq uint64
	}{
		{name: "old_seq_greater_than_new", oldSeq: 100},
		{name: "old_seq_equal_to_new", oldSeq: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub, err := newMgr.Subscribe(t.Context(), StreamFilter{
				Backfill:   false, // even with backfill=false, epoch mismatch must replay available buffer
				AfterEpoch: oldMgr.Epoch(),
				AfterSeq:   tc.oldSeq,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Close()

			stEv := <-sub.Events()
			if stEv.Type != StreamEventStatus || stEv.Epoch != newMgr.Epoch() || stEv.Seq != 0 {
				t.Fatalf("unexpected status event: %+v", stEv)
			}
			dropEv := <-sub.Events()
			if dropEv.Type != StreamEventDropped || dropEv.Seq != 0 || dropEv.Dropped == 0 ||
				dropEv.Reason != DropReasonEpochMismatch || dropEv.Epoch != newMgr.Epoch() {
				t.Fatalf("expected epoch_mismatch dropped notice, got %+v", dropEv)
			}
			var gotSeqs []uint64
			for range 3 {
				ev := <-sub.Events()
				if ev.Type != StreamEventLine || ev.Epoch != newMgr.Epoch() {
					t.Fatalf("expected replayed line with new epoch %q, got %+v", newMgr.Epoch(), ev)
				}
				gotSeqs = append(gotSeqs, ev.Seq)
			}
			if len(gotSeqs) != 3 || gotSeqs[0] != 1 || gotSeqs[1] != 2 || gotSeqs[2] != 3 {
				t.Fatalf("replayed seqs = %v, want [1 2 3]", gotSeqs)
			}
		})
	}
}

func TestManagerAutoEnableLeasesConcurrentAndAdminEdits(t *testing.T) {
	mgr := New()
	defer mgr.Close()
	if err := mgr.Configure(Config{Enabled: false, Legs: LegProxyOutbound, RingCapacity: 32}); err != nil {
		t.Fatal(err)
	}

	// Client A enables capture with dns_upstream + purge_on_exit.
	subA, err := mgr.Subscribe(t.Context(), StreamFilter{
		Leg:         LegDNSUpstream,
		AutoEnable:  true,
		PurgeOnExit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	stA := <-subA.Events()
	if stA.Type != StreamEventStatus || stA.Status == nil || !stA.Status.Enabled || stA.Status.ActiveLeases != 1 {
		t.Fatalf("unexpected status after lease A: %+v", stA)
	}
	if !mgr.LegEnabled(LegDNSUpstream) || !mgr.LegEnabled(LegProxyOutbound) {
		t.Fatalf("expected dns_upstream and base proxy_outbound enabled, got legs=%s", mgr.Status().Legs)
	}

	// Client B joins with the same leg.
	subB, err := mgr.Subscribe(t.Context(), StreamFilter{
		Leg:        LegDNSUpstream,
		AutoEnable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = <-subB.Events() // initial status for B
	if got := mgr.Status().ActiveLeases; got != 2 {
		t.Fatalf("ActiveLeases = %d, want 2", got)
	}

	// Record a line before A disconnects.
	r1 := strings.Repeat("a", 64)
	_, _ = mgr.ConnWriter(LegDNSUpstream, ConnMeta{Host: "dns1.example"}).Write([]byte("CLIENT_RANDOM " + r1 + " 1111\n"))
	<-subA.Events() // status broadcast from B or line; drain until r1
	evB1 := <-subB.Events()
	if evB1.Type != StreamEventLine {
		t.Fatalf("expected line on B, got %+v", evB1)
	}

	// Client A disconnects: capture MUST stay enabled for B, no purge, B continues receiving new lines!
	subA.Close()
	if !mgr.Enabled() || !mgr.LegEnabled(LegDNSUpstream) || mgr.Status().ActiveLeases != 1 {
		t.Fatalf("after A disconnect: status=%+v, want enabled=true dns_upstream active leases=1", mgr.Status())
	}
	if mgr.Status().Handshakes == 0 {
		t.Fatal("A disconnect purged buffered handshakes while B was still active")
	}

	r2 := strings.Repeat("b", 64)
	_, _ = mgr.ConnWriter(LegDNSUpstream, ConnMeta{Host: "dns2.example"}).Write([]byte("CLIENT_RANDOM " + r2 + " 2222\n"))
	var gotR2 bool
	deadline := time.After(time.Second)
	for !gotR2 {
		select {
		case ev := <-subB.Events():
			if ev.Type == StreamEventLine && strings.Contains(string(ev.Line), r2) {
				gotR2 = true
			}
		case <-deadline:
			t.Fatal("Client B stopped receiving records after Client A disconnected")
		}
	}

	// Independent admin modification during B's lease: update base legs to LegMITMDownstream (still disabled).
	base := mgr.BaseConfig()
	base.Legs = LegMITMDownstream
	if err := mgr.Configure(base); err != nil {
		t.Fatal(err)
	}
	if !mgr.Enabled() || !mgr.LegEnabled(LegMITMDownstream) || !mgr.LegEnabled(LegDNSUpstream) {
		t.Fatalf("during B lease after admin edit: status=%+v", mgr.Status())
	}

	// Final lease B disconnects -> restores base config WITH admin's leg edit preserved!
	subB.Close()
	stAfter := mgr.Status()
	if stAfter.Enabled || stAfter.ActiveLeases != 0 || stAfter.LegMask != LegMITMDownstream {
		t.Fatalf("after final lease exit: status=%+v, want enabled=false leases=0 legs=mitm_downstream", stAfter)
	}

	// Verify admin enabling during lease is preserved when final lease exits (even with PurgeOnExit).
	subC, err := mgr.Subscribe(t.Context(), StreamFilter{
		Leg:         LegProxyOutbound,
		AutoEnable:  true,
		PurgeOnExit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = <-subC.Events()
	base = mgr.BaseConfig()
	base.Enabled = true
	if err := mgr.Configure(base); err != nil {
		t.Fatal(err)
	}
	subC.Close()
	stPreserved := mgr.Status()
	if !stPreserved.Enabled || stPreserved.LegMask != LegMITMDownstream || stPreserved.Handshakes == 0 {
		t.Fatalf("admin enable clobbered on lease exit: status=%+v", stPreserved)
	}

	// Disable base, open single lease with PurgeOnExit, verify purge runs when final lease disables capture.
	base = mgr.BaseConfig()
	base.Enabled = false
	if err := mgr.Configure(base); err != nil {
		t.Fatal(err)
	}
	subD, err := mgr.Subscribe(t.Context(), StreamFilter{
		Leg:         LegProxyOutbound,
		AutoEnable:  true,
		PurgeOnExit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = <-subD.Events()
	r3 := strings.Repeat("c", 64)
	_, _ = mgr.ConnWriter(LegProxyOutbound, ConnMeta{Host: "purge.example"}).Write([]byte("CLIENT_RANDOM " + r3 + " 3333\n"))
	subD.Close()
	if mgr.Enabled() || mgr.Status().Handshakes != 0 {
		t.Fatalf("expected disabled + purged after PurgeOnExit final lease, got %+v", mgr.Status())
	}
}

func TestManagerAutoEnableLeaseConcurrencyRace(t *testing.T) {
	for range 8 {
		mgr := New()
		if err := mgr.Configure(Config{Enabled: false, Legs: LegProxyOutbound, RingCapacity: 32}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				leg := LegDNSUpstream
				if i%2 == 0 {
					leg = LegMITMDownstream
				}
				sub, err := mgr.Subscribe(ctx, StreamFilter{
					Leg:         leg,
					AutoEnable:  true,
					PurgeOnExit: i%3 == 0,
				})
				if err != nil {
					return
				}
				if i%2 == 0 {
					go cancel()
				} else {
					go sub.Close()
				}
				for range sub.Events() {
				}
			})
		}
		wg.Go(func() {
			for i := range 8 {
				base := mgr.BaseConfig()
				base.Enabled = i%2 == 0
				_ = mgr.Configure(base)
			}
		})
		wg.Go(func() {
			w := mgr.ConnWriter(LegDNSUpstream, ConnMeta{Host: "race.example"})
			for i := range 16 {
				cr := fmt.Sprintf("%064x", i+1)
				_, _ = w.Write([]byte("CLIENT_RANDOM " + cr + " deadbeef\n"))
			}
		})
		wg.Go(func() {
			_ = mgr.Close()
		})
		wg.Wait()
	}
}

func TestExplicitDisableRevokesActiveLeases(t *testing.T) {
	for _, purge := range []bool{false, true} {
		m, err := NewManager(Config{RingCapacity: 8, Legs: DefaultLegs})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := m.Subscribe(t.Context(), StreamFilter{AutoEnable: true, PurgeOnExit: purge})
		if err != nil {
			t.Fatal(err)
		}
		if !m.Enabled() {
			t.Fatal("missing lease")
		}
		_, _ = m.LegWriter(LegProxyOutbound).Write([]byte(makeValidLine("CLIENT_RANDOM", 1, 2, 48)))
		if err := m.Disable(m.BaseConfig()); err != nil {
			t.Fatal(err)
		}
		sub.Close()
		if m.Enabled() || m.Status().ActiveLeases != 0 || (m.Status().Handshakes == 0) != purge {
			t.Fatalf("purge=%t: %+v", purge, m.Status())
		}
		m.Close()
	}
}

func TestLiveStreamByteBudgets(t *testing.T) {
	for _, count := range []int{1, 5} {
		t.Run(fmt.Sprintf("subscribers_%d", count), func(t *testing.T) {
			m, err := NewManager(Config{Enabled: true, Legs: AllLegs})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			var subs []*Subscription
			for range count {
				sub, err := m.Subscribe(t.Context(), StreamFilter{})
				if err != nil {
					t.Fatal(err)
				}
				subs = append(subs, sub)
			}

			// Each pump is waiting to deliver initial status. Large lines hit
			// the byte limit before any individual channel runs out of slots.
			line := makeValidLine("CLIENT_RANDOM", 1, 2, 512)
			w := m.LegWriter(LegMITMDownstream)
			for range maxLiveBytesPerStream/(len(line)-1) + 2 {
				_, _ = io.WriteString(w, line)
			}
			want := int64(min(count*maxLiveBytesPerStream, maxLiveBytesTotal))
			if got := m.liveBytes.Load(); got > want || want-got >= int64(len(line)) {
				t.Fatalf("queued %d secret bytes with a %d byte limit", got, want)
			}
			for _, sub := range subs {
				if sub.liveBytes.Load() > maxLiveBytesPerStream || sub.dropped.Load() == 0 {
					t.Fatalf("queued=%d dropped=%d", sub.liveBytes.Load(), sub.dropped.Load())
				}
			}
			// Keep a reference to an unread queue entry and put it back. Close
			// must scrub its owned bytes as well as release its budget.
			ev := <-subs[0].live
			subs[0].live <- ev
			for _, sub := range subs {
				sub.Close()
			}
			if got := m.liveBytes.Load(); got != 0 {
				t.Fatalf("after close: queued=%d", got)
			}
			assertAllZero(t, ev.Line, "unread live line")
		})
	}
}

func TestReplayBudgetOrdersHistoryBeforeLive(t *testing.T) {
	for _, after := range []uint64{0, 1} {
		t.Run(fmt.Sprintf("after_%d", after), func(t *testing.T) {
			m, err := NewManager(Config{Enabled: true, Legs: AllLegs, RingCapacity: 8})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			w := m.LegWriter(LegMITMDownstream)
			var lines []string
			for i, random := range []byte{1, 2, 1, 2, 3} {
				lines = append(lines, makeValidLine("CLIENT_RANDOM", random, byte(i), 32))
			}
			for _, line := range lines[:4] {
				_, _ = io.WriteString(w, line)
			}
			base := m.BaseConfig()
			base.Enabled = false
			if err := m.Configure(base); err != nil {
				t.Fatal(err)
			}

			// All bytes are held by another subscriber. Grant one line at a
			// time to the replay of interleaved handshakes [1,3], [2,4].
			if !m.replayBudget.TryAcquire(maxReplayBytesTotal) {
				t.Fatal("expected empty replay budget")
			}
			sub, err := m.Subscribe(t.Context(), StreamFilter{Backfill: true, AfterSeq: after,
				AutoEnable: true, PurgeOnExit: true})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(w, lines[4]) // live arrives before replay can start
			if ev := <-sub.Events(); ev.Type != StreamEventStatus {
				t.Fatalf("initial type %v", ev.Type)
			}
			select {
			case ev := <-sub.Events():
				t.Fatalf("event %v overtook replay at zero budget", ev.Type)
			default:
			}
			lineSize := int64(len(lines[0]) - 1)
			m.replayBudget.Release(lineSize)
			for seq := after + 1; seq <= 5; seq++ {
				ev := <-sub.Events()
				if ev.Type != StreamEventLine || ev.Seq != seq || string(ev.Line) != strings.TrimSuffix(lines[seq-1], "\n") {
					t.Fatalf("expected line %d, got event type %v seq %d", seq, ev.Type, ev.Seq)
				}
				clear(ev.Line)
			}
			if status := m.Status(); status.ActiveLeases != 1 || status.Lines != 5 {
				t.Fatalf("lost capture lease or retained history: %+v", status)
			}
			sub.Close()
			if status := m.Status(); status.Enabled || status.Lines != 0 {
				t.Fatalf("explicitly closing the final purging lease: %+v", status)
			}
			m.replayBudget.Release(maxReplayBytesTotal - lineSize)
			if !m.replayBudget.TryAcquire(maxReplayBytesTotal) {
				t.Fatal("replay retained capacity")
			}
			m.replayBudget.Release(maxReplayBytesTotal)
		})
	}
}

func TestDeferredReplayHandlesClearAndCancellation(t *testing.T) {
	m, err := NewManager(Config{Enabled: true, Legs: AllLegs, RingCapacity: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	w := m.LegWriter(LegMITMDownstream)
	_, _ = io.WriteString(w, makeValidLine("CLIENT_RANDOM", 1, 1, 32))
	if !m.replayBudget.TryAcquire(maxReplayBytesTotal) {
		t.Fatal("expected empty replay budget")
	}
	for _, cancel := range []bool{true, false} {
		sub, err := m.Subscribe(t.Context(), StreamFilter{Backfill: true})
		if err != nil {
			t.Fatal(err)
		}
		<-sub.Events() // initial status
		if cancel {
			sub.Close() // must wake a waiter even with no available credit
			continue
		}
		m.Clear()
		_, _ = io.WriteString(w, makeValidLine("CLIENT_RANDOM", 2, 2, 32))
		m.replayBudget.Release(maxReplayBytesTotal)
		ev := <-sub.Events()
		if ev.Type != StreamEventDropped || ev.Seq != 0 || ev.Reason != DropReasonEvicted || ev.Dropped != 1 {
			t.Fatalf("missing replay eviction: %+v", ev)
		}
		// Clear publishes status before the new live line.
		if (<-sub.Events()).Type != StreamEventStatus {
			t.Fatal("missing clear status")
		}
		live := <-sub.Events()
		if live.Type != StreamEventLine || live.Seq != 2 {
			t.Fatalf("unexpected live event type=%v seq=%d", live.Type, live.Seq)
		}
		clear(live.Line)
		sub.Close()
	}
}
