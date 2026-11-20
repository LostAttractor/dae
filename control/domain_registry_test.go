// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/plugin"
	dns "github.com/miekg/dns"
)

type fakeKernelDomainMaps struct {
	bump    map[netip.Addr][]uint32
	routing map[netip.Addr][]uint32
}

func newFakeKernelDomainMaps() *fakeKernelDomainMaps {
	return &fakeKernelDomainMaps{make(map[netip.Addr][]uint32), make(map[netip.Addr][]uint32)}
}
func (f *fakeKernelDomainMaps) update(ip netip.Addr, bump, routing []uint32) error {
	f.bump[ip], f.routing[ip] = slices.Clone(bump), slices.Clone(routing)
	return nil
}
func (f *fakeKernelDomainMaps) remove(ip netip.Addr) error {
	delete(f.bump, ip)
	delete(f.routing, ip)
	return nil
}
func (f *fakeKernelDomainMaps) has(ip netip.Addr) bool { _, ok := f.bump[ip]; return ok }
func testBitmap(rules ...int) []uint32 {
	b := make([]uint32, domainBitmapWords())
	for _, r := range rules {
		b[r/32] |= 1 << (r % 32)
	}
	return b
}
func bitmapHas(b []uint32, rule int) bool { return b != nil && b[rule/32]>>(rule%32)&1 == 1 }
func newTestRegistry(kernelMax int, window time.Duration) (*DomainRegistry, *fakeKernelDomainMaps) {
	fake := newFakeKernelDomainMaps()
	g := newDomainRegistry(kernelMax, window, fake.update, fake.remove)
	return g, fake
}
func newRoutingDomainRegistry() *DomainRegistry {
	g, _ := newTestRegistry(32, time.Second)
	return g
}
func (g *DomainRegistry) Upsert(name string, ip netip.Addr, bitmap []uint32, ttl int, now time.Time) {
	g.observeJournaled([]domainObservation{{name: name, ips: []netip.Addr{ip}, bitmap: bitmap, ttl: ttl}}, now)
}

// observeJournaled registers observations and journals their new pairs, as
// DNS delivery does once the reply is sent.
func (g *DomainRegistry) observeJournaled(observations []domainObservation, at time.Time) {
	if journal := g.ObserveDNS(observations, at); journal != nil {
		journal()
	}
}
func (g *DomainRegistry) Size() int { return g.Usage().UserUsed }

// evidence copies every pair deadline for comparisons across read-only paths.
func (g *DomainRegistry) evidence() map[string]map[netip.Addr]time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	evidence := make(map[string]map[netip.Addr]time.Time, len(g.byName))
	for name, r := range g.byName {
		evidence[name] = make(map[netip.Addr]time.Time, len(r.addresses))
		for ip, pair := range r.addresses {
			evidence[name][ip] = pair.retainUntil
		}
	}
	return evidence
}

func (g *DomainRegistry) retention(name string, ip netip.Addr) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r := g.byName[name]; r != nil {
		if pair := r.addresses[ip]; pair != nil {
			return pair.retainUntil
		}
	}
	return time.Time{}
}
func checkInvariants(t *testing.T, g *DomainRegistry, fake *fakeKernelDomainMaps) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	names := make(map[*domainRecord]bool)
	if len(g.due) != len(g.byName) {
		t.Fatal("expiry heap and name index disagree")
	}
	for i, r := range g.due {
		if r.slot != i+1 || i > 0 && r.expiry.Before(g.due[(i-1)/2].expiry) {
			t.Fatal("expiry heap order or slot is stale")
		}
	}
	var pairs, ipv4 int
	var memory int64
	for name, r := range g.byName {
		pairs += len(r.addresses)
		memory += domainNameMemory(name, r.bitmap) + domainPairMemory*int64(len(r.addresses))
		names[r] = true
		if len(r.addresses) == 0 {
			t.Fatal("empty name bucket")
		}
		if r.name != name || r.slot == 0 || g.due[r.slot-1] != r {
			t.Fatal("record is missing from the expiry heap")
		}
		for ip, pair := range r.addresses {
			if r.expiry.After(pair.retainUntil) {
				t.Fatal("record expiry can miss a retained deadline")
			}
			if s := g.byIP[ip]; s == nil || pair.record != r || pair.ipSlot >= len(s.pairs) || s.pairs[pair.ipSlot] != pair {
				t.Fatal("domain and IP indexes disagree on pair identity")
			}
		}
	}
	for ip, s := range g.byIP {
		if ip.Is4() {
			ipv4++
		}
		if len(s.pairs) == 0 {
			t.Fatal("empty IP bucket")
		}
		matched := 0
		for slot, pair := range s.pairs {
			r := pair.record
			if !domainBitmapAllZero(r.bitmap) {
				matched++
			}
			if !names[r] || r.addresses[ip] != pair || pair.ipSlot != slot {
				t.Fatal("IP index retained a removed pair")
			}
		}
		if matched != s.matched {
			t.Fatal("cached count of rule-bearing members is stale")
		}
		memory += domainIPMemory
		if matched != 0 {
			memory += domainIPBitmapMemory()
		}
	}
	if memory != g.memoryUsed || memory > g.memoryLimit {
		t.Fatalf("index costs %d bytes, charged %d, budget %d", memory, g.memoryUsed, g.memoryLimit)
	}
	if len(g.kernel.resident) > g.kernel.max || len(fake.bump) != len(g.kernel.resident) || len(fake.routing) != len(g.kernel.resident) {
		t.Fatal("kernel occupancy mismatch")
	}
	if len(g.byName) == 0 && len(g.byIP) != 0 {
		t.Fatal("empty registry retained index state")
	}
	// Compare every cached IP, including omitted candidates, against a full
	// fold of canonical pairs. This also checks priority decreases after GC.
	var ranked []netip.Addr
	priorities := make(map[netip.Addr]time.Time)
	for ip, s := range g.byIP {
		intersection := testBitmap()
		for i := range intersection {
			intersection[i] = ^uint32(0)
		}
		union := testBitmap()
		var priority time.Time
		for _, r := range g.byName {
			pair := r.addresses[ip]
			if pair == nil {
				continue
			}
			for i, bits := range r.bitmap {
				union[i] |= bits
				intersection[i] &= bits
			}
			if len(r.bitmap) == 0 {
				clear(intersection)
			}
			if !domainBitmapAllZero(r.bitmap) && pair.retainUntil.After(priority) {
				priority = pair.retainUntil
			}
		}
		wantsProjection := !domainBitmapAllZero(union)
		if !s.priority.Equal(priority) ||
			(wantsProjection && (!slices.Equal(s.bump, union) || !slices.Equal(s.routing, intersection))) ||
			(!wantsProjection && (s.bump != nil || s.routing != nil)) {
			t.Fatal("cached IP aggregate disagrees with complete pair evidence")
		}
		if wantsProjection && g.projectable(ip) {
			ranked = append(ranked, ip)
			priorities[ip] = priority
		}
		if fake.has(ip) && (!slices.Equal(union, fake.bump[ip]) || !slices.Equal(intersection, fake.routing[ip])) {
			t.Fatal("kernel does not contain the current complete-IP aggregate")
		}
	}
	slices.SortFunc(ranked, func(a, b netip.Addr) int {
		if c := priorities[b].Compare(priorities[a]); c != 0 {
			return c
		}
		return a.Compare(b)
	})
	if len(g.kernel.resident) != min(len(ranked), g.kernel.max) {
		t.Fatal("projection has unfilled slots")
	}
	if g.pairs != pairs || g.ipv4 != ipv4 || g.kernel.omitted != max(0, len(ranked)-g.kernel.max) {
		t.Fatalf("stale counts: %d pairs, %d IPv4, %d omitted; indexes have %d pairs, %d IPv4, %d candidates", g.pairs, g.ipv4, g.kernel.omitted, pairs, ipv4, len(ranked))
	}
	for _, ip := range ranked[:min(len(ranked), g.kernel.max)] {
		if _, resident := g.kernel.resident[ip]; !resident || !fake.has(ip) {
			t.Fatal("projection did not retain the highest-ranked complete IPs")
		}
	}
}

func TestDomainRoutingMapValueLayout(t *testing.T) {
	var value bpfDomainRouting
	bitmapBytes := uintptr(consts.MaxMatchSetLen / 8)
	if unsafe.Offsetof(value.Bump) != 0 || unsafe.Offsetof(value.Routing) != bitmapBytes || unsafe.Sizeof(value) != 2*bitmapBytes {
		t.Fatal("domain map layout mismatch")
	}
}

func TestDomainRetentionWindowAndGC(t *testing.T) {
	window := 7 * 24 * time.Hour
	now := time.Now()
	g, fake := newTestRegistry(1, window)
	ip := netip.MustParseAddr("192.0.2.1")
	name := "example.org."
	g.Upsert(name, ip, testBitmap(0), 60, now)
	if !g.retention(name, ip).Equal(now.Add(window)) {
		t.Fatal("window is not the TTL floor")
	}
	for range 10 {
		g.Verify(name, ip)
	}
	if !g.retention(name, ip).Equal(now.Add(window)) {
		t.Fatal("verification refreshed evidence")
	}
	g.Upsert(name, ip, testBitmap(0), int((2*window)/time.Second), now)
	g.Upsert(name, ip, testBitmap(0), 1, now.Add(time.Hour))
	if !g.retention(name, ip).Equal(now.Add(2 * window)) {
		t.Fatal("shorter refresh reduced retention")
	}
	g.Sweep(now.Add(2*window - time.Second))
	if !g.Verify(name, ip).Paired || !fake.has(ip) {
		t.Fatal("collected too early")
	}
	g.Sweep(now.Add(2 * window))
	if g.Verify(name, ip).Registered || fake.has(ip) || g.Usage().GC != 1 {
		t.Fatal("deadline did not collect both indexes and kernel state")
	}
	g.activity.observe(ip, name, now.Add(2*window))
	if g.Size() != 0 {
		t.Fatal("traffic recreated DNS evidence")
	}
	checkInvariants(t, g, fake)
}

func TestDomainTrafficRefreshPrecision(t *testing.T) {
	for _, ip := range []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")} {
		t.Run(ip.String(), func(t *testing.T) {
			now := time.Now()
			g, fake := newTestRegistry(2, time.Hour)
			a, b := "a.example.", "b.example."
			g.Upsert(a, ip, testBitmap(0), 1, now)
			g.Upsert(b, ip, testBitmap(), 1, now)
			g.activity.observe(ip, "A.EXAMPLE", now.Add(30*time.Minute))
			if !g.retention(a, ip).Equal(now.Add(90*time.Minute)) || !g.retention(b, ip).Equal(now.Add(time.Hour)) {
				t.Fatal("precise activity refreshed unrelated pair")
			}
			g.activity.observe(ip, "unknown.example", now.Add(40*time.Minute))
			if g.Size() != 2 || !g.retention(b, ip).Equal(now.Add(time.Hour)) {
				t.Fatal("unknown sniff created or broadly refreshed evidence")
			}
			g.activity.observe(ip, "", now.Add(50*time.Minute))
			if !g.retention(a, ip).Equal(now.Add(110*time.Minute)) || !g.retention(b, ip).Equal(now.Add(110*time.Minute)) {
				t.Fatal("IP activity did not refresh all pairs")
			}
			checkInvariants(t, g, fake)
		})
	}
}

func TestDomainVerificationAddressFamily(t *testing.T) {
	ip4, ip6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, only := range []netip.Addr{ip4, ip6} {
		t.Run(only.String(), func(t *testing.T) {
			g, _ := newTestRegistry(2, time.Minute)
			now := time.Now()
			name := "dual.example."
			g.Upsert(name, only, testBitmap(0), 120, now)
			for _, destination := range []netip.Addr{ip4, ip6, netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("::ffff:192.0.2.1")} {
				paired := destination.Unmap() == only
				want := DomainVerification{Registered: destination.Unmap().Is4() == only.Is4(), Paired: paired}
				if got := g.Verify(name, destination); got != want {
					t.Fatalf("destination %s: got %+v, want %+v", destination, got, want)
				}
			}
			// Both families share a name bucket, but each pair owns its deadline.
			other := ip4
			if only == ip4 {
				other = ip6
			}
			g.Upsert(name, other, testBitmap(0), 60, now)
			g.activity.observe(other, name, now.Add(30*time.Second))
			if !g.retention(name, other).Equal(now.Add(90*time.Second)) ||
				!g.retention(name, only).Equal(now.Add(120*time.Second)) {
				t.Fatal("named activity changed the other address family's retention")
			}
			g.Sweep(now.Add(90 * time.Second))
			if got := g.Verify(name, other); got != (DomainVerification{}) {
				t.Fatalf("other family still counts as registered after GC: %+v", got)
			}
			if got := g.Verify(name, only); got != (DomainVerification{Registered: true, Paired: true}) {
				t.Fatalf("GC removed the surviving family: %+v", got)
			}
		})
	}
}

func TestDomainActivityBeforeCollection(t *testing.T) {
	now := time.Now()
	g, _ := newTestRegistry(1, time.Minute)
	ip := netip.MustParseAddr("192.0.2.1")
	name := "example.org."
	g.Upsert(name, ip, testBitmap(0), 1, now)
	// A GC deadline is not DNS trust expiry. If activity wins the lock before
	// collection, retain the evidence still present according to the formula.
	g.activity.observe(ip, name, now.Add(61*time.Second))
	if !g.retention(name, ip).Equal(now.Add(121 * time.Second)) {
		t.Fatal("existing evidence was discarded before applying activity")
	}
	g.Sweep(now.Add(121 * time.Second))
	g.activity.observe(ip, name, now.Add(122*time.Second))
	if g.Size() != 0 {
		t.Fatal("activity recreated a collected pair")
	}
}

func TestDomainDelayedObservationDoesNotReviveCollectedEvidence(t *testing.T) {
	now := time.Now()
	g, fake := newTestRegistry(1, time.Minute)
	ip := netip.MustParseAddr("192.0.2.1")
	g.Upsert("delayed.example.", ip, testBitmap(0), 60, now)
	g.Sweep(now.Add(2 * time.Minute))
	// An observation can wait behind a newer event before acquiring the lock.
	g.Upsert("delayed.example.", ip, testBitmap(0), 60, now.Add(10*time.Second))
	if g.Size() != 0 || fake.has(ip) {
		t.Fatal("delayed observation revived already collected evidence")
	}
}

func TestDomainKernelRankingAndBackfill(t *testing.T) {
	now := time.Now()
	g, fake := newTestRegistry(1, time.Second)
	shared, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	g.Upsert("short.example.", shared, testBitmap(0), 10, now)
	g.Upsert("long.example.", shared, testBitmap(0, 1), 100, now)
	g.Upsert("zero.example.", shared, testBitmap(), 1000, now)
	g.Upsert("other.example.", other, testBitmap(1), 80, now)
	if !fake.has(shared) || fake.has(other) || !domainBitmapAllZero(fake.routing[shared]) {
		t.Fatal("ranking must use latest relevant deadline and complete AND")
	}
	if !g.Verify("other.example.", other).Paired {
		t.Fatal("capacity eviction destroyed evidence")
	}
	// Traffic to the omitted candidate promotes it and evicts the entire old IP.
	g.activity.observe(other, "other.example", now.Add(79*time.Second))
	g.Upsert("other.example.", other, testBitmap(1), 60, now.Add(79*time.Second))
	if !fake.has(other) || fake.has(shared) {
		t.Fatal("updated nonresident candidate was not admitted")
	}
	// A long-lived zero bitmap must not keep an IP ranked after its relevant
	// registrations expire. It still remains available for verification.
	g.Sweep(now.Add(101 * time.Second))
	if g.Usage().KernelCandidates != 1 || !g.Verify("zero.example.", shared).Paired {
		t.Fatal("irrelevant evidence changed candidate count")
	}
	checkInvariants(t, g, fake)

	g2, f2 := newTestRegistry(1, time.Second)
	g2.Upsert("first.", shared, testBitmap(0), 60, now)
	g2.Upsert("next.", other, testBitmap(1), 50, now)
	// Delete the higher-ranked name via elapsed time after the lower-ranked
	// candidate's retention has been extended by IP traffic.
	g2.activity.observe(other, "", now.Add(49*time.Second))
	g2.window = time.Minute
	g2.activity.observe(other, "", now.Add(49*time.Second))
	if !f2.has(other) {
		t.Fatal("activity did not reconsider omitted IP")
	}
	g2.Sweep(now.Add(61 * time.Second))
	checkInvariants(t, g2, f2)
}

func TestDomainSharedIPGCRecomputesAND(t *testing.T) {
	now := time.Now()
	g, fake := newTestRegistry(1, time.Second)
	ip := netip.MustParseAddr("192.0.2.1")
	g.Upsert("match.example.", ip, testBitmap(0), 20, now)
	g.Upsert("unrelated.example.", ip, testBitmap(), 10, now)
	if bitmapHas(fake.routing[ip], 0) {
		t.Fatal("zero evidence did not clear AND")
	}
	g.Sweep(now.Add(10 * time.Second))
	if !bitmapHas(fake.routing[ip], 0) {
		t.Fatal("expired pair still clears AND")
	}
	g.Sweep(now.Add(20 * time.Second))
	if fake.has(ip) {
		t.Fatal("empty IP retained")
	}
}

func TestVerifySniffTrustsCapacityEvictedPair(t *testing.T) {
	g, _ := newTestRegistry(0, time.Hour)
	ip := netip.MustParseAddr("192.0.2.1")
	g.Upsert("example.com.", ip, testBitmap(0), 1, time.Now())
	c := &ControlPlane{core: &controlPlaneCore{domainRegistry: g}, sniffVerifyMode: consts.SniffVerifyMode_Strict}
	verified, err := c.verifySniff(context.Background(), netip.AddrPortFrom(ip, 443), "example.com")
	if err != nil || !verified {
		t.Fatalf("verification=%v error=%v", verified, err)
	}
}

func TestDomainRegistryUserspaceIndependentOfKernelCapacity(t *testing.T) {
	g, fake := newTestRegistry(1, time.Hour)
	now := time.Now()
	for i := range 300 {
		g.Upsert(fmt.Sprintf("%d.example.", i), netip.MustParseAddr("192.0.2.1"), testBitmap(), 1, now)
	}
	if g.Size() != 300 || len(fake.bump) != 0 {
		t.Fatal("zero-only evidence was bounded or published")
	}
	checkInvariants(t, g, fake)
}

func TestDomainRegistryForkAndActivityHandoff(t *testing.T) {
	now := time.Now()
	old, oldFake := newTestRegistry(1, time.Minute)
	ip := netip.MustParseAddr("192.0.2.1")
	name := "example.com."
	old.Upsert(name, ip, testBitmap(0), 1, now)
	activity := old.activity
	next, fake := newTestRegistry(1, time.Minute)
	next.ForkFrom(old, func(string) []uint32 { return testBitmap(2) }, now)
	if !bitmapHas(oldFake.routing[ip], 0) || bitmapHas(oldFake.routing[ip], 2) {
		t.Fatal("fork rewrote the old kernel projection")
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	activity.observe(ip, name, now.Add(100*time.Second))
	activity.observe(ip, name, now.Add(50*time.Second))
	if !old.retention(name, ip).Equal(now.Add(time.Minute)) {
		t.Fatal("retired registry was mutated")
	}
	next.Sweep(now.Add(120 * time.Second))
	if !next.retention(name, ip).Equal(now.Add(160*time.Second)) || !bitmapHas(fake.routing[ip], 2) || bitmapHas(fake.bump[ip], 0) {
		t.Fatal("handoff lost evidence, deadlines or bitmap recomputation")
	}
	activity.observe(ip, name, now.Add(150*time.Second))
	if !next.retention(name, ip).Equal(now.Add(210 * time.Second)) {
		t.Fatal("surviving connection still targets old registry")
	}
	checkInvariants(t, next, fake)
}

// A reload joins the old registry's worker before it blocks DNS delivery, so a
// slow job on that worker does not hold up replies, whose evidence the
// successor still receives.
func TestRuntimeDNSFanoutWhileOldWorkerBusy(t *testing.T) {
	dir := t.TempDir() // removed after the registries close
	r := NewRuntime()
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", "domain(suffix:example) -> proxy"))
	plane := func(generation uint32) *ControlPlane {
		g, _ := newTestRegistry(16, time.Hour)
		t.Cleanup(func() { _ = g.Close() })
		return &ControlPlane{core: &controlPlaneCore{bpf: &BPFState{Runtime: r}, domainRegistry: g}, routingMatcher: matcher, routingGeneration: generation}
	}
	old, next := plane(1), plane(2)
	r.current, r.planes[1] = old, old
	g := old.core.domainRegistry
	persistTestRegistry(t, g, dir, time.Now())
	// The worker's pending job waits for the journal lock, like a slow write.
	l := g.persist
	l.io.Lock()
	g.Start()
	for len(g.persistWake) != 0 {
		runtime.Gosched()
	}
	forked := make(chan error, 1)
	go func() {
		_, err := r.forkGeneration(next)
		forked <- err
	}()
	<-g.stopCh
	name, ip := "a.example.", netip.MustParseAddr("192.0.2.1")
	request := dnsTestRequest(t, name, 1)
	m := new(dns.Msg).SetReply(request.MessageCopy())
	m.Answer = []dns.RR{testARecord(name, ip.String())}
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		if journal := old.observeDNS(request, &plugin.DNSResponse{DNSPacket: plugin.DNSMessage(m)}, time.Now()); journal != nil {
			journal()
		}
	}()
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		l.io.Unlock()
		t.Fatal("DNS delivery waited for the old registry's worker")
	}
	l.io.Unlock()
	if err := <-forked; err != nil {
		t.Fatal(err)
	}
	if !next.core.domainRegistry.Verify(name, ip).Paired {
		t.Fatal("the successor missed evidence delivered while the reload waited")
	}
}

// While the candidate builds its projection, the old registry still serves
// verification and activity, and the activity reaches whichever registry owns
// the queue afterwards.
func TestDomainRegistryForkReleasesOldDuringProjection(t *testing.T) {
	for _, admit := range []bool{true, false} {
		t.Run(fmt.Sprint("admit=", admit), func(t *testing.T) {
			now := time.Now()
			name, ip := "a.example.", netip.MustParseAddr("192.0.2.1")
			old, _ := newTestRegistry(4, time.Minute)
			old.Upsert(name, ip, testBitmap(0), 60, now)
			entered, release := make(chan struct{}, 1), make(chan struct{})
			fake := newFakeKernelDomainMaps()
			next := newDomainRegistry(4, time.Minute, func(ip netip.Addr, bump, routing []uint32) error {
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
				if !admit {
					return errors.New("injected")
				}
				return fake.update(ip, bump, routing)
			}, fake.remove)
			forked := make(chan error, 1)
			go func() { forked <- next.ForkFrom(old, func(string) []uint32 { return testBitmap(1) }, now) }()
			<-entered
			served := make(chan struct{})
			go func() {
				defer close(served)
				old.Verify(name, ip)
				old.activity.observe(ip, name, now.Add(30*time.Second))
			}()
			select {
			case <-served:
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("the old registry waited for the candidate's projection")
			}
			close(release)
			if err := <-forked; (err == nil) != admit {
				t.Fatalf("fork error = %v", err)
			}
			owner := old
			if admit {
				owner = next
			}
			owner.flushActivity()
			if !owner.retention(name, ip).Equal(now.Add(90 * time.Second)) {
				t.Fatal("activity observed during the projection was lost")
			}
		})
	}
}

func TestDomainRegistryConcurrent(t *testing.T) {
	g, fake := newTestRegistry(4, time.Hour)
	now := time.Now()
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(worker + 1)})
			name := fmt.Sprintf("%d.example.", worker)
			for range 20 {
				g.Upsert(name, ip, testBitmap(worker), 60, now)
				g.activity.observe(ip, name, now)
				g.Verify(name, ip)
				g.Sweep(now)
			}
		})
	}
	wg.Wait()
	checkInvariants(t, g, fake)
	if g.Size() != 8 {
		t.Fatal("lost concurrent evidence")
	}
}

func TestDomainGCDeadlineAfterExtensionAndInsertion(t *testing.T) {
	g, fake := newTestRegistry(4, time.Second)
	now := time.Now()
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	g.Upsert("a.example.", a, testBitmap(0), 60, now)
	g.Upsert("b.example.", b, testBitmap(1), 120, now)
	// Extending the earliest pair must neither collect it at its old deadline
	// nor hide the next pair's deadline.
	g.Upsert("a.example.", a, testBitmap(0), 300, now.Add(30*time.Second))
	g.Sweep(now.Add(60 * time.Second))
	if g.Size() != 2 || g.Usage().GC != 0 {
		t.Fatal("old deadline collected extended evidence")
	}
	// A new deadline can precede all retained deadlines after that scan.
	g.Upsert("c.example.", c, testBitmap(2), 10, now.Add(61*time.Second))
	g.Sweep(now.Add(71*time.Second - time.Nanosecond))
	if !fake.has(c) {
		t.Fatal("new evidence collected before its deadline")
	}
	g.Sweep(now.Add(71 * time.Second))
	if fake.has(c) || g.Verify("c.example.", c).Paired || g.Usage().GC != 1 {
		t.Fatal("earlier inserted deadline was missed")
	}
	g.Sweep(now.Add(120 * time.Second))
	if fake.has(b) || !fake.has(a) || g.Usage().GC != 2 {
		t.Fatal("extension hid another pair's deadline")
	}
	g.Sweep(now.Add(330 * time.Second))
	if g.Size() != 0 || len(fake.bump) != 0 {
		t.Fatal("extended deadline was missed")
	}
	g.Upsert("a.example.", a, testBitmap(0), 10, now.Add(400*time.Second))
	g.Sweep(now.Add(410 * time.Second))
	if g.Size() != 0 || len(fake.bump) != 0 || g.Usage().GC != 4 {
		t.Fatal("repopulated registry did not resume collection")
	}
	checkInvariants(t, g, fake)
}

// Extensions leave a record's expiry behind. Passing it rescans that record,
// collecting only expired members and requeuing the earliest retained deadline.
func TestDomainGCRescansRecordAtStaleExpiry(t *testing.T) {
	g, fake := newTestRegistry(4, time.Second)
	now := time.Now()
	name := "multi.example."
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	g.ObserveDNS([]domainObservation{{name: name, ips: []netip.Addr{a, b}, bitmap: testBitmap(0), ttl: 60}}, now)
	g.Upsert(name, c, testBitmap(0), 90, now)
	g.Upsert(name, a, testBitmap(0), 300, now.Add(30*time.Second))
	g.Sweep(now.Add(60 * time.Second))
	if g.Verify(name, b).Paired || !g.Verify(name, a).Paired || !g.Verify(name, c).Paired || g.Usage().GC != 1 {
		t.Fatal("stale record expiry collected the wrong members")
	}
	checkInvariants(t, g, fake)
	g.Sweep(now.Add(90*time.Second - time.Nanosecond))
	if !g.Verify(name, c).Paired {
		t.Fatal("requeued expiry collected evidence early")
	}
	g.Sweep(now.Add(90 * time.Second))
	if g.Verify(name, c).Paired || !g.Verify(name, a).Paired || g.Usage().GC != 2 {
		t.Fatal("requeued expiry missed the next deadline")
	}
	g.Sweep(now.Add(330 * time.Second))
	if g.Size() != 0 || len(g.due) != 0 || len(fake.bump) != 0 {
		t.Fatal("emptied record stayed queued")
	}
	checkInvariants(t, g, fake)
}

func TestDomainUnchangedObservationStillCollects(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for _, observation := range []struct {
		name string
		run  func(*DomainRegistry, time.Time)
	}{
		{"unknown-name", func(g *DomainRegistry, at time.Time) { g.activity.observe(ip, "unknown.example.", at) }},
		{"unknown-ip", func(g *DomainRegistry, at time.Time) { g.activity.observe(netip.MustParseAddr("192.0.2.2"), "", at) }},
		{"unchanged-activity", func(g *DomainRegistry, at time.Time) { g.activity.observe(ip, "match.example.", at) }},
		{"unchanged-dns", func(g *DomainRegistry, at time.Time) { g.Upsert("match.example.", ip, testBitmap(0), 1, at) }},
		{"sweep", func(g *DomainRegistry, at time.Time) { g.Sweep(at) }},
	} {
		t.Run(observation.name, func(t *testing.T) {
			g, fake := newTestRegistry(1, time.Second)
			now := time.Now()
			g.Upsert("match.example.", ip, testBitmap(0), 60, now)
			g.Upsert("zero.example.", ip, testBitmap(), 10, now)
			evidence := g.evidence()
			observation.run(g, now.Add(9*time.Second))
			if !maps.EqualFunc(g.evidence(), evidence, maps.Equal) || bitmapHas(fake.routing[ip], 0) {
				t.Fatal("unchanged observation modified retained evidence")
			}
			observation.run(g, now.Add(10*time.Second))
			if g.Verify("zero.example.", ip).Paired || g.Usage().GC != 1 || !bitmapHas(fake.routing[ip], 0) {
				t.Fatal("unchanged observation failed to collect and republish the shared IP")
			}
			// Even an observation that changed no pair must advance the watermark.
			g.Upsert("delayed.example.", ip, testBitmap(2), 5, now)
			if g.Verify("delayed.example.", ip).Paired {
				t.Fatal("unchanged observation failed to advance the watermark")
			}
			checkInvariants(t, g, fake)
		})
	}
}

func TestDomainZeroBitmapStorage(t *testing.T) {
	g, fake := newTestRegistry(1, time.Second)
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.1")
	const zero, matched = "zero.example.", "matched.example."
	g.Upsert(zero, ip, testBitmap(), 30, now)
	if g.byName[zero].bitmap != nil || g.byIP[ip].bump != nil || g.byIP[ip].routing != nil ||
		fake.has(ip) || !g.Verify(zero, ip).Paired {
		t.Fatal("pure-zero evidence allocated bitmap storage, was projected, or lost verification")
	}
	g.Upsert(matched, ip, testBitmap(0), 1, now)
	if !slices.Equal(fake.bump[ip], testBitmap(0)) || !slices.Equal(fake.routing[ip], testBitmap()) {
		t.Fatal("zero domain did not suppress AND on a mixed IP")
	}
	g.Sweep(now.Add(time.Second))
	if g.byIP[ip].bump != nil || g.byIP[ip].routing != nil || fake.has(ip) || !g.Verify(zero, ip).Paired {
		t.Fatal("GC did not release projection storage while keeping zero evidence")
	}
	next, nextMap := newTestRegistry(1, time.Second)
	if err := next.ForkFrom(g, func(string) []uint32 { return testBitmap(1) }, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nextMap.routing[ip], testBitmap(1)) || !next.Verify(zero, ip).Paired {
		t.Fatal("reload did not rebuild from zero evidence under the new matcher")
	}
}

func BenchmarkDomainIPBitmapStorage(b *testing.B) {
	for _, tc := range []struct {
		name   string
		bitmap []uint32
	}{{"zero", testBitmap()}, {"matched", testBitmap(0)}} {
		b.Run(tc.name, func(b *testing.B) {
			pairs := []*domainPair{
				{record: &domainRecord{bitmap: cloneDomainBitmap(tc.bitmap)}, retainUntil: time.Now()},
			}
			b.ReportAllocs()
			for b.Loop() {
				s := ipRecord{pairs: pairs}
				s.rebuild()
			}
		})
	}
}

func TestDomainPriorityRefreshAndZeroMembers(t *testing.T) {
	g, fake := newTestRegistry(1, time.Minute)
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	g.Upsert("a.example.", a, testBitmap(0), 100, now)
	g.Upsert("zero.example.", a, testBitmap(), 60, now)
	g.Upsert("b.example.", b, testBitmap(1), 90, now)
	writes, removes := 0, 0
	g.kernel.update = func(ip netip.Addr, bump, routing []uint32) error {
		if !fake.has(ip) && len(fake.bump) == 1 {
			t.Fatal("replacement was inserted before freeing its kernel slot")
		}
		writes++
		fake.update(ip, bump, routing)
		return nil
	}
	g.kernel.remove = func(ip netip.Addr) error { removes++; return fake.remove(ip) }
	g.activity.observe(a, "a.example.", now.Add(50*time.Second)) // priority 110
	g.activity.observe(b, "b.example.", now.Add(45*time.Second)) // priority 105
	if !fake.has(a) || fake.has(b) || writes != 0 || removes != 0 {
		t.Fatal("resident priority was stale or a deadline change rewrote bitmaps")
	}
	g.activity.observe(a, "zero.example.", now.Add(55*time.Second)) // zero pair 115, priority still 110
	g.activity.observe(b, "b.example.", now.Add(54*time.Second))    // priority 114, now wins
	if fake.has(a) || !fake.has(b) || writes != 1 || removes != 1 {
		t.Fatal("zero-bit retention affected ranking or replacement was not local")
	}
	checkInvariants(t, g, fake)
	g.Sweep(now.Add(110 * time.Second))
	if g.Usage().KernelCandidates != 1 || !g.Verify("zero.example.", a).Paired {
		t.Fatal("GC left a stale candidate or removed surviving zero-bit evidence")
	}
	checkInvariants(t, g, fake)
}

func TestDomainBatchCollectsAndRecreatesResident(t *testing.T) {
	g, fake := newTestRegistry(1, time.Second)
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	g.Upsert("a.example.", a, testBitmap(0), 5, now)
	g.Upsert("b.example.", b, testBitmap(1), 4, now)
	g.ObserveDNS([]domainObservation{
		{name: "a.example.", ips: []netip.Addr{a, a}, bitmap: testBitmap(2), ttl: 100},
		{name: "b.example.", ips: []netip.Addr{b}, bitmap: testBitmap(3), ttl: 50},
	}, now.Add(5*time.Second))
	if g.Size() != 2 || g.Usage().GC != 2 || fake.has(b) || !bitmapHas(fake.routing[a], 2) || bitmapHas(fake.bump[a], 0) {
		t.Fatal("batch reused expired pair state or lost a replacement publication")
	}
	checkInvariants(t, g, fake)
	g.Sweep(now.Add(105 * time.Second))
	checkInvariants(t, g, fake)
}

func TestDomainIndexesAndProjectionUnderChurn(t *testing.T) {
	for _, capacity := range []int{0, 1, 8, 32} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			g, fake := newTestRegistry(capacity, 5*time.Second)
			random := rand.New(rand.NewPCG(1, 2))
			base := time.Now()
			names := make([]string, 24)
			bitmaps := make(map[string][]uint32)
			for i := range names {
				names[i] = fmt.Sprintf("d%d.example.", i)
				bitmaps[names[i]] = testBitmap(i % 8)
				if i%4 == 0 {
					bitmaps[names[i]] = testBitmap()
				}
			}
			address := func(i int) netip.Addr {
				if i%2 == 0 {
					return netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
				}
				return netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 15: byte(i + 1)})
			}
			match := func(name string) []uint32 { return bitmaps[name] }
			for step := range 512 {
				now := base.Add(time.Duration(step/4) * time.Second)
				at := now.Add(-time.Duration(random.IntN(8)) * time.Second)
				name, ip := names[random.IntN(len(names))], address(random.IntN(16))
				switch random.IntN(6) {
				case 0, 1, 2:
					other := names[random.IntN(len(names))]
					ips := []netip.Addr{ip, address(random.IntN(16))}
					g.ObserveDNS([]domainObservation{
						{name: name, ips: ips, bitmap: match(name), ttl: random.IntN(30)},
						{name: other, ips: ips, bitmap: match(other), ttl: random.IntN(30)},
					}, at)
				case 3:
					g.activity.observe(ip, name, at)
				case 4:
					g.activity.observe(ip, "", at)
				case 5:
					g.Sweep(now)
				}
				checkInvariants(t, g, fake)
				if step%128 == 127 {
					// New rule bitmaps and a new window, with queued observations
					// replayed into fresh pair objects before collection.
					activity := g.activity
					activity.observe(ip, "", now)
					for i, name := range names {
						bitmaps[name] = testBitmap((i + step/128) % 8)
						if i%4 == step/128 {
							bitmaps[name] = testBitmap()
						}
					}
					next, nextFake := newTestRegistry(capacity, time.Duration(2+step/128)*time.Second)
					next.ForkFrom(g, match, now)
					if err := g.Close(); err != nil {
						t.Fatal(err)
					}
					g, fake = next, nextFake
					checkInvariants(t, g, fake)
				}
			}
		})
	}
}

func TestDomainRegistryKeepsEvidenceForLateActivity(t *testing.T) {
	g, _ := newTestRegistry(4, time.Second)
	g.activityLag = time.Second
	ip := netip.MustParseAddr("192.0.2.1")
	name := "late.example."
	start := time.Now()
	g.Upsert(name, ip, testBitmap(0), 1, start)
	g.Sweep(start.Add(1500 * time.Millisecond))
	if !g.Verify(name, ip).Paired {
		t.Fatal("collected evidence before late activity could renew it")
	}
	g.activity.observe(ip, name, start.Add(1500*time.Millisecond))
	g.Sweep(start.Add(3 * time.Second))
	if !g.Verify(name, ip).Paired {
		t.Fatal("late activity did not renew evidence")
	}
	g.Sweep(start.Add(4 * time.Second))
	if g.Verify(name, ip).Paired {
		t.Fatal("evidence outlived its deadline and the activity lag")
	}
}
