/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/dae/pkg/outbound/dialer"
)

// GlobalOption contains validated configuration. Connectivity workers require
// positive CheckInterval and CheckIntervalMax; config validation owns those bounds.
type GlobalOption struct {
	D.ExtraOption
	SoMarkFromDae     uint32
	Mptcp             bool
	TCPFastOpen       bool
	DNSResolver       string
	CheckDnsOptionRaw CheckDnsOptionRaw
	CheckInterval     time.Duration
	CheckIntervalMax  time.Duration
	CheckTolerance    time.Duration
	KeyLog            *keylog.Manager
}

func NewGlobalOption(global *config.Global) *GlobalOption {
	return &GlobalOption{
		SoMarkFromDae:       global.SoMarkFromDae,
		Mptcp:               global.Mptcp,
		TCPFastOpen:         global.TCPFastOpen,
		DNSResolver:         global.DNSResolver,
		AllowInsecure:       global.AllowInsecure,
		TlsImplementation:   global.TlsImplementation,
		UtlsImitate:         global.UtlsImitate,
		BandwidthMaxTx:      global.BandwidthMaxTx,
		BandwidthMaxRx:      global.BandwidthMaxRx,
		TlsFragment:         global.TlsFragment,
		TlsFragmentLength:   global.TlsFragmentLength,
		TlsFragmentInterval: global.TlsFragmentInterval,
		UDPHopInterval:      global.UDPHopInterval,
		CheckDnsOptionRaw:   CheckDnsOptionRaw{Raw: global.UdpCheckDns},
		CheckInterval:       global.CheckInterval,
		CheckIntervalMax:    global.CheckIntervalMax,
		CheckTolerance:      global.CheckTolerance,
	}
}
