// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"io"
	"path"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/daeuniverse/dae/component/network"
	"github.com/vishvananda/netlink"
)

func TestKernelLinksSurviveReloadAndPruneRemovedInterfaces(t *testing.T) {
	links := new(kernelLinks)
	closed := make(map[int]int)
	for _, index := range []int{1, 2} {
		links.ownHostTCXLink(hostTCXLink{linkIndex: index, role: hostTCXLanIngress,
			close: func() error { closed[index]++; return nil }})
	}
	for range 3 {
		links.beginRebind()
		if !links.useHostTCXLink(1, hostTCXLanIngress) {
			t.Fatal("reload lost existing interface attachment")
		}
		if err := links.finishRebind(); err != nil {
			t.Fatal(err)
		}
		if closed[1] != 0 || closed[2] != 1 {
			t.Fatalf("reload closed wrong attachments: %v", closed)
		}
	}
	if err := links.Close(false); err != nil {
		t.Fatal(err)
	}
	if closed[1] != 1 || closed[2] != 1 {
		t.Fatalf("terminal cleanup = %v", closed)
	}
}

func TestReplacementRejectsWANAttachmentRetry(t *testing.T) {
	core := &hostBinder{kernelLinks: &kernelLinks{preparing: true}, closed: t.Context(),
		bpf: &BPFState{bpfObjects: new(bpfObjects)}, wanBindings: make(map[int]*wanBinding)}
	for _, role := range []hostTCXRole{hostTCXWanIngress, hostTCXWanEgress} {
		core.ownHostTCXLink(hostTCXLink{linkIndex: 2, role: role})
	}
	core.beginRebind()
	core.seedAutoWanBindings()
	snapshot := &network.HostNetworkSnapshot{Interfaces: []network.DefaultRouteInterface{
		{Index: 2, Name: "wan0", IPv4Default: true, MainDefault: true},
		{Index: 3, Name: "wan1", IPv4Default: true, MainDefault: true},
	}}
	retry := core.reconcileWanWith(snapshot, nil, func(index int) (netlink.Link, error) {
		return &netlink.Dummy{Index: index, Name: map[int]string{2: "wan0", 3: "wan1"}[index], EncapType: "ether"}, nil
	})
	if !retry {
		t.Fatal("new WAN unexpectedly attached during preparation")
	}
	if err := core.finishRebind(); err == nil {
		t.Fatal("candidate accepted an incomplete WAN attachment set")
	}
}

func TestReloadKeepsWANAttachmentsWhileDiscoveryRetries(t *testing.T) {
	for _, preparationFails := range []bool{false, true} {
		core := &hostBinder{kernelLinks: new(kernelLinks), closed: t.Context(), wanBindings: make(map[int]*wanBinding)}
		closed := 0
		for _, role := range []hostTCXRole{hostTCXWanIngress, hostTCXWanEgress} {
			core.ownHostTCXLink(hostTCXLink{linkIndex: 2, role: role, program: new(ebpf.Program), close: func() error { closed++; return nil }})
		}
		core.beginRebind()
		core.seedAutoWanBindings()
		lookup := func(int) (netlink.Link, error) { return &netlink.Dummy{Index: 2, Name: "wan0"}, nil }
		retry := core.reconcileWanWith(nil, func(string) error {
			if preparationFails {
				return errors.New("temporary sysctl failure")
			}
			return nil
		}, lookup)
		if err := core.finishRebind(); err != nil || closed != 0 || retry != preparationFails {
			t.Fatalf("reload lost inherited WAN while discovery retried: closed=%d retry=%v err=%v", closed, retry, err)
		}
		core.beginRebind()
		replacement := &network.HostNetworkSnapshot{Interfaces: []network.DefaultRouteInterface{{Index: 3, Name: "new-wan", IPv4Default: true, MainDefault: true}}}
		core.reconcileWanWith(replacement, nil, func(int) (netlink.Link, error) {
			return nil, errors.New("replacement interface temporarily unavailable")
		})
		if err := core.finishRebind(); err != nil || closed != 0 {
			t.Fatalf("reload dropped the old WAN before its replacement was ready: closed=%d err=%v", closed, err)
		}
		// A policy-only default must not retain inherited automatic capture.
		policyOnly := &network.HostNetworkSnapshot{Interfaces: []network.DefaultRouteInterface{{Index: 2, Name: "wan0", IPv4Default: true}}}
		core.reconcileWanWith(policyOnly, nil, lookup)
		if closed != 2 {
			t.Fatalf("discovery retained obsolete WAN attachments: closed=%d", closed)
		}
	}
}

type persistentTestLink struct {
	link.Link
	closed, unpinned int
	unpinErr         error
	update           func(*ebpf.Program) error
}

func (l *persistentTestLink) Close() error              { l.closed++; return nil }
func (l *persistentTestLink) Unpin() error              { l.unpinned++; return l.unpinErr }
func (l *persistentTestLink) Info() (*link.Info, error) { return &link.Info{}, nil }

func (l *persistentTestLink) Update(p *ebpf.Program) error {
	if l.update == nil {
		return errors.New("unexpected test link update")
	}
	return l.update(p)
}

func TestReloadUpdatesClassifiersBeforeReleasingBridgeObserver(t *testing.T) {
	scope := new(network.InterfaceManager).NewScope()
	observer := new(persistentTestLink)
	k := &kernelLinks{bridgeObserver: observer}
	old, next := new(bpfObjects), new(bpfObjects)
	old.LanIngressL2, old.TproxyWanIngressL2 = new(ebpf.Program), new(ebpf.Program)
	next.LanIngressL2, next.TproxyWanIngressL2 = new(ebpf.Program), new(ebpf.Program)

	removed := new(persistentTestLink)
	k.ownHostTCXLink(hostTCXLink{linkIndex: 7, role: hostTCXLanIngress, program: old.LanIngressL2, link: removed, close: removed.Close})
	updated := false
	wan := &persistentTestLink{update: func(p *ebpf.Program) error {
		if observer.closed != 0 || p != next.TproxyWanIngressL2 {
			t.Error("surviving classifier switched after losing its bridge observer or to the wrong program")
		}
		updated = true
		return nil
	}}
	k.ownHostTCXLink(hostTCXLink{linkIndex: 8, role: hostTCXWanIngress, program: old.TproxyWanIngressL2, link: wan, close: wan.Close})
	plane := &ControlPlane{core: &controlPlaneCore{bpf: &BPFState{bpfObjects: next}, kernelLinks: k, ifmgr: scope,
		hostBinder: &hostBinder{kernelLinks: k, closed: t.Context(), ifmgr: scope}}}
	previous := &ControlPlane{core: &controlPlaneCore{bpf: &BPFState{bpfObjects: old}}}

	k.beginRebind()
	plane.lanInterface = []string{"["}
	if err := plane.bindHostInterfaces(previous); !errors.Is(err, path.ErrBadPattern) || updated || removed.closed != 0 || observer.closed != 0 {
		t.Fatalf("failed LAN preparation touched live attachments: update=%t removed=%d observer=%d err=%v", updated, removed.closed, observer.closed, err)
	}
	plane.lanInterface = nil
	// WAN discovery may retain a link without refreshing its program.
	k.useHostTCXLink(8, hostTCXWanIngress)
	if err := plane.bindHostInterfaces(previous); err != nil {
		t.Fatal(err)
	}
	if !updated || removed.closed != 1 || observer.closed != 1 {
		t.Fatalf("after reload: update=%t removed=%d observer=%d", updated, removed.closed, observer.closed)
	}
}

func TestBridgeObserverLifecycle(t *testing.T) {
	k := new(kernelLinks)
	matcher := &RoutingMatcher{interfaceRulePatches: []routingInterfaceRulePatch{{ifname: "lan0"}}}
	binder := &hostBinder{kernelLinks: k, routingMatcher: matcher}
	var links []*persistentTestLink
	attempts := 0
	attach := func() (io.Closer, error) {
		attempts++
		if attempts <= 2 {
			return nil, errors.New("tracepoint unavailable")
		}
		l := new(persistentTestLink)
		links = append(links, l)
		return l, nil
	}
	bridge := &netlink.Bridge{Index: 7, Name: "br0"}
	dummy := &netlink.Dummy{Index: 7, Name: "lan0"}
	probe := func(dev netlink.Link) {
		if binder.needsBridgeObserver(dev) {
			k.setBridgeObserver(attach)
		} else {
			k.setBridgeObserver(nil)
		}
	}
	probe(dummy)
	if attempts != 0 {
		t.Fatal("ordinary LAN started a bridge observer")
	}
	probe(bridge)
	if !k.bridgeObserverWarned || k.bridgeObserver != nil {
		t.Fatal("failed optional observer retained ownership")
	}
	probe(bridge)
	probe(bridge)
	if attempts != 1 {
		t.Fatal("reconciliation retried a failed observer")
	}
	probe(dummy)
	probe(bridge)
	if attempts != 2 {
		t.Fatal("new bridge demand did not retry the observer")
	}
	k.beginRebind()
	probe(bridge)
	k.beginRebind()
	probe(bridge)
	if attempts != 3 || links[0].closed != 0 {
		t.Fatal("reload replaced the existing observer")
	}
	k.frozen = true
	k.setBridgeObserver(nil)
	if links[0].closed != 0 {
		t.Fatal("frozen replacement lost the predecessor's observer")
	}
	k.frozen = false
	binder.routingMatcher = nil
	probe(bridge)
	if links[0].closed != 1 || k.bridgeObserver != nil {
		t.Fatal("removing interface predicates retained the observer on an unchanged bridge")
	}
	binder.routingMatcher = matcher
	probe(bridge)
	probe(dummy)
	if links[1].closed != 1 || k.bridgeObserver != nil {
		t.Fatal("ordinary LAN reusing a bridge ifindex retained its observer")
	}
	k.preparing = true
	probe(bridge)
	if err := k.Close(true); err != nil || len(links) != 3 || links[2].closed != 1 {
		t.Fatalf("private replacement cleanup: links=%v err=%v", links, err)
	}
	if err := k.Close(true); err != nil || links[2].closed != 1 {
		t.Fatal("observer cleanup was not idempotent")
	}
}

func TestThawedLinkRetriesUnpin(t *testing.T) {
	busy := errors.New("temporary unpin failure")
	host := &persistentTestLink{unpinErr: busy}
	binder := &hostBinder{closed: t.Context(), kernelLinks: &kernelLinks{pinPath: t.TempDir(), recheckHost: true}}
	binder.ownHostTCXLink(hostTCXLink{linkIndex: 1, role: hostTCXLanIngress, link: host, close: host.Close})
	if err := binder.reconcileThawedLinks(nil); !errors.Is(err, busy) {
		t.Fatalf("first reconcile: %v", err)
	}
	if host.closed != 0 || len(binder.hostTCXLinks) != 1 || !binder.recheckHost {
		t.Fatalf("failed unpin lost ownership: closes=%d links=%d recheck=%v", host.closed, len(binder.hostTCXLinks), binder.recheckHost)
	}
	host.unpinErr = nil
	if err := binder.reconcileThawedLinks(nil); err != nil {
		t.Fatal(err)
	}
	if host.unpinned != 2 || host.closed != 1 || len(binder.hostTCXLinks) != 0 || binder.recheckHost {
		t.Fatalf("after retry: unpins=%d closes=%d links=%d recheck=%v", host.unpinned, host.closed, len(binder.hostTCXLinks), binder.recheckHost)
	}
}

func TestKernelCloseReleasesPersistentAttachments(t *testing.T) {
	host, internal, pid, exit := new(persistentTestLink), new(persistentTestLink), new(persistentTestLink), new(persistentTestLink)
	links := &kernelLinks{pinPath: t.TempDir(), netnsLinks: []link.Link{internal}, pidLinks: []link.Link{pid}, exitLink: exit}
	links.ownHostTCXLink(hostTCXLink{linkIndex: 1, role: hostTCXLanIngress, link: host,
		close: host.Close})
	if err := links.Close(false); err != nil {
		t.Fatal(err)
	}
	if host.closed != 1 || internal.closed != 1 || pid.closed != 1 || exit.closed != 1 {
		t.Fatal("Close did not release every userspace descriptor")
	}
	if host.unpinned != 0 || pid.unpinned != 0 || internal.unpinned != 0 {
		t.Fatalf("host unpins=%d pid unpins=%d netns unpins=%d", host.unpinned, pid.unpinned, internal.unpinned)
	}
	if err := links.Close(false); err != nil || host.closed != 1 || pid.closed != 1 {
		t.Fatalf("Close was not idempotent: %v", err)
	}
}

func TestKernelLinksDetachHostTCX(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		for _, rebind := range []bool{false, true} {
			host := new(persistentTestLink)
			links := new(kernelLinks)
			if pinned {
				links.pinPath = t.TempDir()
			}
			links.ownHostTCXLink(hostTCXLink{linkIndex: 1, role: hostTCXLanIngress, link: host, close: host.Close})
			var err error
			if rebind {
				links.beginRebind()
				err = links.finishRebind()
			} else {
				err = links.closeHostTCXLinks(1)
			}
			if err != nil || host.closed != 1 || (host.unpinned == 1) != pinned || len(links.hostTCXLinks) != 0 {
				t.Fatalf("pinned=%v rebind=%v: closes=%d unpins=%d err=%v", pinned, rebind, host.closed, host.unpinned, err)
			}
		}
	}
}
