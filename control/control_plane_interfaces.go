/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/network"
	log "github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
)

func splitWanInterfaces(ifnames []string) (manual []string, auto bool) {
	for _, ifname := range uniqueInterfaceNames(ifnames) {
		if ifname == "auto" {
			auto = true
			continue
		}
		manual = append(manual, ifname)
	}
	return manual, auto
}

func (c *ControlPlane) bindHostInterfaces(old *ControlPlane) error {
	core := c.core
	core.hostBinder.routingMatcher = c.routingMatcher
	core.ifmgr.SetResetCallback(core.hostBinder.resetHostTCXLinks)
	hostEnabled := len(c.lanInterface) > 0 || len(c.wanInterface) > 0 || c.autoWan
	if hostEnabled {
		core.ifmgr.SetChangeCallback(c.requestHostReconcile)
	}
	if len(c.lanInterface) > 0 {
		if c.autoConfigKernelParameter {
			if err := SetIpv4forward("1"); err != nil {
				return fmt.Errorf("configure host forwarding: %w", err)
			}
			if err := setForwarding("all", consts.IpVersionStr_6, "1"); err != nil {
				return fmt.Errorf("configure host forwarding: %w", err)
			}
		}
		for _, ifname := range c.lanInterface {
			if err := core.hostBinder.bindLan(ifname, c.autoConfigKernelParameter); err != nil {
				return err
			}
		}
	}
	wanEnabled := len(c.wanInterface) > 0 || c.autoWan
	retryHost := false
	if wanEnabled {
		if err := core.ifmgr.RegisterWithPatternSync("*", nil, nil, core.hostBinder.invalidateWanLink); err != nil {
			return fmt.Errorf("register WAN link deletion handler: %w", err)
		}
		for _, ifname := range c.wanInterface {
			if err := core.hostBinder.bindWan(ifname, c.prepareWanInterface); err != nil {
				return err
			}
		}
		if c.autoWan {
			core.hostBinder.seedAutoWanBindings()
		}
		retryHost = c.reconcileWan()
		if retryHost && core.bpf.staged {
			return fmt.Errorf("WAN attachments are not ready for replacement")
		}
	}
	if err := core.finishRebind(); err != nil {
		return fmt.Errorf("retire removed interface attachments: %w", err)
	}
	// Keep the old observer until all surviving classifiers use the new rules.
	if old != nil {
		if err := core.updatePrograms(old.core.bpf.bpfObjects, core.bpf.bpfObjects); err != nil {
			return err
		}
	}
	core.hostBinder.pruneBridgeObserver(c.lanInterface)
	if hostEnabled {
		c.hostReconcileDone = make(chan struct{})
		go c.runHostReconciler()
		if retryHost {
			c.requestHostReconcile()
		}
	}
	return nil
}

func (c *ControlPlane) prepareWanInterface(ifname string) error {
	if len(c.lanInterface) == 0 || !c.autoConfigKernelParameter {
		return nil
	}
	// IPv6 forwarding suppresses accept_ra=1. Routers that also consume an
	// upstream RA need mode 2 instead.
	acceptRa := sysctl.Keyf("net.ipv6.conf.%v.accept_ra", ifname)
	return prepareWanAcceptRA(ifname, acceptRa.Get, func(value string) error {
		return acceptRa.Set(value, false)
	})
}

func prepareWanAcceptRA(ifname string, get func() (string, error), set func(string) error) error {
	name := fmt.Sprintf("net.ipv6.conf.%s.accept_ra", ifname)
	value, err := get()
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	if value != "1" {
		return nil
	}
	if err := set("2"); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

func (c *ControlPlane) reconcileWan() bool {
	if c.ctx.Err() != nil {
		return false
	}
	var snapshot *network.HostNetworkSnapshot
	if c.autoWan {
		current := c.core.netmon.Snapshot()
		if current.Revision() != 0 {
			snapshot = &current
		}
	}
	return c.core.hostBinder.reconcileWan(snapshot, c.prepareWanInterface)
}

func reconcileLanLinks(links []netlink.Link, bind func(netlink.Link) error) (retry bool) {
	for _, link := range links {
		if link.Attrs().Name == hostLinkName {
			continue
		}
		if err := bind(link); err != nil {
			log.WithError(err).WithField("interface", link.Attrs().Name).Error("Could not attach LAN programs")
			retry = true
		}
	}
	return retry
}

func (c *ControlPlane) reconcileLan() bool {
	if c.ctx.Err() != nil || len(c.lanInterface) == 0 {
		return false
	}
	links := c.core.hostBinder.pruneBridgeObserver(c.lanInterface)
	return reconcileLanLinks(links, func(link netlink.Link) error {
		return c.core.hostBinder.prepareAndBindLanLink(link, c.autoConfigKernelParameter)
	})
}

func (c *ControlPlane) reconcileHostInterfaces() bool {
	if err := c.core.hostBinder.reconcileThawedLinks(c.lanInterface); err != nil {
		log.WithError(err).Error("Could not reconcile thawed host attachments")
		return true
	}
	retry := c.reconcileLan()
	return c.reconcileWan() || retry
}

func (c *ControlPlane) requestHostReconcile() {
	if c.ctx.Err() != nil {
		return
	}
	select {
	case c.hostReconcileCh <- struct{}{}:
	default:
	}
}

func (c *ControlPlane) runHostReconciler() {
	defer close(c.hostReconcileDone)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var retryCh <-chan time.Time
	reconcile := func() {
		if c.reconcileHostInterfaces() {
			if retryCh == nil {
				timer.Reset(5 * time.Second)
				retryCh = timer.C
			}
			return
		}
		timer.Stop()
		retryCh = nil
	}
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.core.closed.Done():
			return
		case <-c.hostReconcileCh:
			reconcile()
		case <-retryCh:
			retryCh = nil
			reconcile()
		}
	}
}

func uniqueInterfaceNames(list []string) []string {
	if list == nil {
		return nil
	}
	res := make([]string, 0, len(list))
	m := make(map[string]struct{})
	for _, v := range list {
		if _, ok := m[v]; ok {
			continue
		}
		m[v] = struct{}{}
		res = append(res, v)
	}
	return res
}
