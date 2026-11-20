// SPDX-License-Identifier: AGPL-3.0-only

package network

import (
	"slices"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/vishvananda/netlink"
)

type pluginInterfaceMonitor struct {
	mgr *InterfaceManager
}

// NewPluginInterfaceMonitor adapts a host-owned InterfaceManager to the narrow
// plugin.InterfaceMonitor contract without exposing Close or netlink types.
func NewPluginInterfaceMonitor(mgr *InterfaceManager) plugin.InterfaceMonitor {
	if mgr == nil {
		return nil
	}
	return &pluginInterfaceMonitor{mgr: mgr}
}

func (m *pluginInterfaceMonitor) NewScope() plugin.InterfaceScope {
	return &pluginInterfaceScope{scope: m.mgr.NewScope()}
}

type pluginInterfaceScope struct {
	scope *InterfaceScope
}

func linkToPlugin(l netlink.Link) plugin.NetworkLink {
	if l == nil {
		return plugin.NetworkLink{}
	}
	attrs := l.Attrs()
	return plugin.NetworkLink{
		Index:        attrs.Index,
		Name:         attrs.Name,
		MasterIndex:  attrs.MasterIndex,
		Flags:        attrs.Flags,
		HardwareAddr: slices.Clone(attrs.HardwareAddr),
	}
}

func (s *pluginInterfaceScope) NameByIndex(index int) string {
	return s.scope.NameByIndex(index)
}

func (s *pluginInterfaceScope) MatchingLinks(patterns []string) []plugin.NetworkLink {
	links := s.scope.MatchingLinks(patterns)
	out := make([]plugin.NetworkLink, len(links))
	for i, l := range links {
		out[i] = linkToPlugin(l)
	}
	return out
}

func wrapLinkInitial(fn func(plugin.NetworkLink) error) func(netlink.Link) error {
	if fn == nil {
		return nil
	}
	return func(l netlink.Link) error { return fn(linkToPlugin(l)) }
}

func wrapLinkCallback(fn func(plugin.NetworkLink)) func(netlink.Link) {
	if fn == nil {
		return nil
	}
	return func(l netlink.Link) { fn(linkToPlugin(l)) }
}

func (s *pluginInterfaceScope) RegisterSync(name string, initial func(plugin.NetworkLink) error, added, removed func(plugin.NetworkLink)) error {
	return s.scope.RegisterSync(name, wrapLinkInitial(initial), wrapLinkCallback(added), wrapLinkCallback(removed))
}

func (s *pluginInterfaceScope) RegisterWithPatternSync(pattern string, initial func(plugin.NetworkLink) error, added, removed func(plugin.NetworkLink)) error {
	return s.scope.RegisterWithPatternSync(pattern, wrapLinkInitial(initial), wrapLinkCallback(added), wrapLinkCallback(removed))
}

func (s *pluginInterfaceScope) SetChangeCallback(fn func()) { s.scope.SetChangeCallback(fn) }
func (s *pluginInterfaceScope) SetResetCallback(fn func())  { s.scope.SetResetCallback(fn) }
func (s *pluginInterfaceScope) Close() error                { return s.scope.Close() }
