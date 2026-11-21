// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

func TestFailoverUsesFreshSameTierSamples(t *testing.T) {
	for _, source := range []string{"explicit", "manual", "shared monitoring"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				primary, peer := new(failoverTransport), new(failoverTransport)
				primary.delay.Store(int64(20 * time.Millisecond))
				peer.delay.Store(int64(40 * time.Millisecond))
				g := newFailoverTestGroup(t, testFailoverPolicy(), nil, true, primary, peer)
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				if g.SelectedDialer(testNetworkType) != g.Dialers[0] {
					t.Fatal("initial primary was not selected")
				}
				before := peer.attempts.Load()
				before4, before6 := peer.tcp4Attempts.Load(), peer.tcp6Attempts.Load()
				peer.delay.Store(int64(5 * time.Millisecond))
				var owner *DialerGroup
				switch source {
				case "explicit":
					release, err := g.Dialers[1].Check(t.Context(), common.NetworkTCP4, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					release()
				case "manual":
					g.Dialers[1].RequestManualCheck()
				case "shared monitoring":
					alias, ok := g.Dialers[1].Share(g.Dialers[1].Property, "monitor")
					if !ok {
						t.Fatal("could not share peer")
					}
					owner = NewDialerGroup(alias.GlobalOption, "monitor", GroupKindSelector, []*dialer.Dialer{alias}, emptyAnnotations(1),
						dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Selector})
					defer owner.Close()
					start := make(chan struct{})
					if _, err := owner.StartConnectivityChecks(start); err != nil {
						t.Fatal(err)
					}
					close(start)
				}
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				if g.SelectedDialer(testNetworkType) != g.Dialers[1] {
					t.Fatalf("fresh faster peer was not selected: probes=%d status=%+v snapshot=%+v", peer.attempts.Load()-before, g.Dialers[1].RuntimeStatus(), g.Dialers[1].SelectionSnapshot(testNetworkType))
				}
				if got := peer.attempts.Load() - before; got != 1 || peer.tcp4Attempts.Load() != before4 || peer.tcp6Attempts.Load()-before6 != 1 {
					t.Fatalf("promotion must reuse one representative probe across both families: probes=%d", got)
				}
				if owner != nil {
					_ = owner.Close()
				}
				before = primary.attempts.Load() + peer.attempts.Load()
				time.Sleep(time.Minute)
				synctest.Wait()
				if got := primary.attempts.Load() + peer.attempts.Load(); got != before {
					t.Fatal("sample-driven reselection enabled periodic failover checks")
				}
			})
		})
	}
}

func TestFailoverSwitchesToAlivePeerThenVerifies(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[offline], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Without recreation the unmonitored peer stays awake: alive on
				// an earlier observation, as a shared or retained path can be.
				primary, peer := new(failoverTransport), new(failoverTransport)
				primary.delay.Store(int64(5 * time.Millisecond))
				peer.delay.Store(int64(20 * time.Millisecond))
				g := failoverGroup(t, testFailoverPolicy(), nil, primary, peer)
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				before := peer.attempts.Load()
				primary.delay.Store(int64(40 * time.Millisecond))
				peer.delay.Store(int64(30 * time.Millisecond))
				peer.offline.Store(offline)
				g.Dialers[0].RequestManualCheck()
				time.Sleep(45 * time.Millisecond)
				synctest.Wait()
				began := time.Now()
				selected, err := g.Select(t.Context(), testNetworkType)
				if err != nil || selected != g.Dialers[1] || time.Since(began) != 0 {
					t.Fatal("a worse sample did not switch to the alive peer before its verification")
				}
				time.Sleep(100 * time.Millisecond)
				synctest.Wait()
				want := g.Dialers[1]
				checks := int32(1)
				if offline {
					want = g.Dialers[0]
					checks++ // The failed verification retries once; recovery waits for the path's schedule.
				}
				if g.SelectedDialer(testNetworkType) != want || peer.attempts.Load()-before != checks {
					t.Fatalf("peer verification: selected=%v checks=%d, want checks=%d", g.SelectedDialer(testNetworkType), peer.attempts.Load()-before, checks)
				}
			})
		})
	}
}

func TestFailoverObservesRecoveredSameTierPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, peer := new(failoverTransport), new(failoverTransport)
		primary.delay.Store(int64(20 * time.Millisecond))
		peer.delay.Store(int64(5 * time.Millisecond))
		peer.offline.Store(true)
		policy := testFailoverPolicy()
		g := newFailoverTestGroup(t, policy, nil, true, primary, peer)
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		peer.offline.Store(false)
		g.Dialers[1].RequestManualCheck()
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		status := g.Dialers[1].RuntimeStatus()
		if !status.Healthy || !status.Degraded || !status.CheckEnabled || g.SelectedDialer(testNetworkType) != g.Dialers[0] {
			t.Fatalf("same-tier recovery did not retain a bounded observation window: %+v", status)
		}
		time.Sleep(policy.FailureRecovery)
		synctest.Wait()
		if g.SelectedDialer(testNetworkType) != g.Dialers[1] || g.Dialers[1].RuntimeStatus().Degraded {
			t.Fatal("recovered faster same-tier peer was not selected")
		}
		before := primary.attempts.Load() + peer.attempts.Load()
		time.Sleep(time.Minute)
		synctest.Wait()
		if primary.attempts.Load()+peer.attempts.Load() != before {
			t.Fatal("completed observation enabled periodic failover probes")
		}
	})
}

func TestSelectionSwitchMetricsDistinguishFailoverReselectAndManual(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, backup := new(failoverTransport), new(failoverTransport)
		primary.delay.Store(int64(10 * time.Millisecond))
		backup.delay.Store(int64(30 * time.Millisecond))
		g := newFailoverTestGroup(t, testFailoverPolicy(), nil, true, primary, backup)
		stats.DefaultStore.Reconcile(nil, map[string]bool{g.Name: true, "manual-selector-metrics": true})
		t.Cleanup(func() { stats.DefaultStore.Reconcile(nil, nil) })

		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		if g.SelectedDialer(testNetworkType) != g.Dialers[0] {
			t.Fatal("initial primary was not selected")
		}
		// Initial selection at startup must not count as a switch or failover.
		if sw := stats.DefaultStore.GetGroup(g.Name).Switches; sw.Total != 0 {
			t.Fatalf("initial selection counted as switch: %+v", sw)
		}

		// Primary goes offline -> failover to backup on both TCP4 and TCP6.
		primary.offline.Store(true)
		g.Dialers[0].RequestManualCheck()
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if g.SelectedDialer(common.NetworkTCP4.NetworkType()) != g.Dialers[1] || g.SelectedDialer(common.NetworkTCP6.NetworkType()) != g.Dialers[1] {
			t.Fatal("backup did not take over on both families after primary failure")
		}
		sw := stats.DefaultStore.GetGroup(g.Name).Switches
		if sw.FailoversTotal != 2 || sw.Failovers24h != 2 || sw.ReselectsTotal != 0 || sw.LastFailoverAt.IsZero() {
			t.Fatalf("expected 2 per-network failovers after dual-stack primary failure, got %+v", sw)
		}

		// Primary recovers and beats backup on latency -> reselect (not failover) on both families.
		primary.offline.Store(false)
		g.Dialers[0].RequestManualCheck()
		time.Sleep(testFailoverPolicy().FailureRecovery + 200*time.Millisecond)
		synctest.Wait()
		if g.SelectedDialer(common.NetworkTCP4.NetworkType()) != g.Dialers[0] || g.SelectedDialer(common.NetworkTCP6.NetworkType()) != g.Dialers[0] {
			t.Fatal("recovered faster primary was not reselected on both families")
		}
		sw = stats.DefaultStore.GetGroup(g.Name).Switches
		if sw.FailoversTotal != 2 || sw.ReselectsTotal != 2 || sw.Total != 4 {
			t.Fatalf("expected 2 failovers + 2 reselects, got %+v", sw)
		}

		// Manual selector switch counts under manual_switches.
		manualGroup := NewDialerGroup(g.Dialers[0].GlobalOption, "manual-selector-metrics", GroupKindSelector,
			[]*dialer.Dialer{g.Dialers[0], g.Dialers[1]}, emptyAnnotations(2),
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Selector})
		defer manualGroup.Close()
		if err := manualGroup.SetSelection(g.Dialers[1].StatsID()); err != nil {
			t.Fatal(err)
		}
		manualSw := stats.DefaultStore.GetGroup("manual-selector-metrics").Switches
		if manualSw.ManualSwitchesTotal != 1 || manualSw.ManualSwitches24h != 1 || manualSw.FailoversTotal != 0 || manualSw.LastSwitchAt.IsZero() {
			t.Fatalf("expected 1 manual switch, got %+v", manualSw)
		}
	})
}

func TestSelectionSwitchMetricsCountDualStackFailoverConsistently(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recreate bool
	}{
		{name: "warm_peers", recreate: false},
		{name: "wakeup_peers", recreate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				primary := new(failoverTransport)
				backupV6 := &failoverTransport{ipv6Only: true}
				backupV4 := new(failoverTransport)
				primary.delay.Store(int64(5 * time.Millisecond))
				backupV6.delay.Store(int64(20 * time.Millisecond))
				backupV4.delay.Store(int64(20 * time.Millisecond))
				backupV4.ipv6Offline.Store(true)

				g := newFailoverTestGroup(t, testFailoverPolicy(), nil, tc.recreate, primary, backupV6, backupV4)
				stats.DefaultStore.Reconcile(nil, map[string]bool{g.Name: true})
				t.Cleanup(func() { stats.DefaultStore.Reconcile(nil, nil) })

				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				if g.SelectedDialer(common.NetworkTCP4.NetworkType()) != g.Dialers[0] || g.SelectedDialer(common.NetworkTCP6.NetworkType()) != g.Dialers[0] {
					t.Fatalf("initial primary was not selected on both families: tcp4=%v tcp6=%v",
						g.SelectedDialer(common.NetworkTCP4.NetworkType()), g.SelectedDialer(common.NetworkTCP6.NetworkType()))
				}

				primary.offline.Store(true)
				g.Dialers[0].RequestManualCheck()
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()

				if g.SelectedDialer(common.NetworkTCP4.NetworkType()) != g.Dialers[2] || g.SelectedDialer(common.NetworkTCP6.NetworkType()) != g.Dialers[1] {
					t.Fatalf("expected tcp4->backupV4 and tcp6->backupV6, got tcp4=%v tcp6=%v",
						g.SelectedDialer(common.NetworkTCP4.NetworkType()), g.SelectedDialer(common.NetworkTCP6.NetworkType()))
				}
				sw := stats.DefaultStore.GetGroup(g.Name).Switches
				if sw.FailoversTotal != 2 || sw.Failovers24h != 2 || sw.ReselectsTotal != 0 || sw.Total != 2 {
					t.Fatalf("expected consistent per-network count of 2 failovers for %s, got %+v", tc.name, sw)
				}
			})
		})
	}
}

func TestSelectionSwitchMetricsIgnoreRandomPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := new(failoverTransport), new(failoverTransport)
		first.delay.Store(int64(5 * time.Millisecond))
		second.delay.Store(int64(20 * time.Millisecond))
		policy := testFailoverPolicy()
		policy.Policy = consts.DialerSelectionPolicy_Random
		g := newFailoverTestGroup(t, policy, nil, false, first, second)
		stats.DefaultStore.Reconcile(nil, map[string]bool{g.Name: true})
		t.Cleanup(func() { stats.DefaultStore.Reconcile(nil, nil) })

		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		if g.SelectedDialer(common.NetworkTCP4.NetworkType()) != nil || g.SelectedDialer(common.NetworkTCP6.NetworkType()) != nil {
			t.Fatal("random group must not expose a fixed SelectedDialer")
		}

		// Taking down either node must not record a failover or reselect.
		first.offline.Store(true)
		g.Dialers[0].RequestManualCheck()
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()

		first.offline.Store(false)
		g.Dialers[0].RequestManualCheck()
		time.Sleep(policy.FailureRecovery + 200*time.Millisecond)
		synctest.Wait()

		second.offline.Store(true)
		g.Dialers[1].RequestManualCheck()
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()

		sw := stats.DefaultStore.GetGroup(g.Name).Switches
		if sw.Total != 0 || sw.FailoversTotal != 0 || sw.ReselectsTotal != 0 || sw.Failovers24h != 0 {
			t.Fatalf("random policy must not record selection switches, got %+v", sw)
		}
	})
}

func TestSelectConnectionDoesNotWaitForUnavailableFamilyWhenOtherFamilyReady(t *testing.T) {
	t.Run("ipv6_already_available", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v4Hung := new(failoverTransport)
			v4Hung.ipv6Offline.Store(true)
			v4Hung.delay.Store(int64(time.Minute)) // IPv4 check stays pending across the full 15s SelectionTimeout
			v6Ready := &failoverTransport{ipv6Only: true}
			v6Ready.delay.Store(int64(10 * time.Millisecond))

			policy := testFailoverPolicy()
			policy.SelectionTimeout = 15 * time.Second
			policy.ProbeTimeout = 15 * time.Second
			g := newFailoverTestGroup(t, policy, nil, false, v4Hung, v6Ready)

			// Let IPv6 finish electing while IPv4 remains blocked in its election.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			if g.SelectedDialer(common.NetworkTCP6.NetworkType()) != g.Dialers[1] {
				t.Fatal("IPv6 peer was not available")
			}

			started := time.Now()
			selection, err := g.SelectConnection(t.Context(), *common.NetworkTCP4.NetworkType(), false)
			elapsed := time.Since(started)
			if err != nil || selection.Dialer != g.Dialers[1] || selection.Network != *common.NetworkTCP6.NetworkType() {
				t.Fatalf("domain selection = %+v, err=%v; want IPv6 dialer", selection, err)
			}
			if elapsed != 0 {
				t.Fatalf("domain selection waited %v for IPv4 while IPv6 was already available", elapsed)
			}
		})
	})

	t.Run("ipv6_finishes_while_both_electing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v4Hung := new(failoverTransport)
			v4Hung.ipv6Offline.Store(true)
			v4Hung.delay.Store(int64(time.Minute))
			v6Fast := &failoverTransport{ipv6Only: true}
			v6Fast.delay.Store(int64(25 * time.Millisecond))

			policy := testFailoverPolicy()
			policy.SelectionTimeout = 15 * time.Second
			policy.ProbeTimeout = 15 * time.Second
			g := newFailoverTestGroup(t, policy, nil, false, v4Hung, v6Fast)

			started := time.Now()
			selection, err := g.SelectConnection(t.Context(), *common.NetworkTCP4.NetworkType(), false)
			elapsed := time.Since(started)
			if err != nil || selection.Dialer != g.Dialers[1] || selection.Network != *common.NetworkTCP6.NetworkType() {
				t.Fatalf("domain selection = %+v, err=%v; want IPv6 dialer", selection, err)
			}
			if elapsed >= time.Second {
				t.Fatalf("domain selection waited %v instead of continuing when IPv6 became ready", elapsed)
			}
		})
	})
}
