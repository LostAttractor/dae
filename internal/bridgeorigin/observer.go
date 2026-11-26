// SPDX-License-Identifier: AGPL-3.0-only

// Package bridgeorigin observes a bridge member before the receive core replaces skb_iif.
package bridgeorigin

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"
)

type Observer struct {
	Receive, Exit, ListExit link.Link
	xdpCopy                 []link.Link
	samples                 *ebpf.Map
}

func Attach(samples *ebpf.Map) (*Observer, error) {
	spec, err := loadBpf()
	if err != nil {
		return nil, err
	}
	samples, err = samples.Clone()
	if err != nil {
		return nil, err
	}
	// Install both halves of XDP replacement tracking or leave it disabled.
	cow, cowErr := attachPrograms(spec, samples, bpfProgBridgeCowOut, bpfProgBridgeCowIn)
	// Start publishing samples only after the receive cleanup hooks are live.
	rx, err := attachPrograms(spec, samples, bpfProgBridgeRxExit, bpfProgBridgeListExit, bpfProgBridgeRx)
	if err != nil {
		return nil, errors.Join(err, closeLinks(cow), samples.Close())
	}
	if cowErr != nil {
		log.WithError(cowErr).Warn("Bridge port observation cannot follow skb replacements by generic XDP")
	}
	return &Observer{Exit: rx[0], ListExit: rx[1], Receive: rx[2], xdpCopy: cow, samples: samples}, nil
}

func attachPrograms(spec *ebpf.CollectionSpec, samples *ebpf.Map, names ...string) ([]link.Link, error) {
	group := *spec
	group.Programs = make(map[string]*ebpf.ProgramSpec, len(names))
	for _, name := range names {
		group.Programs[name] = spec.Programs[name]
	}
	obj, err := ebpf.NewCollectionWithOptions(&group, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{bpfMapBridgeRxMap: samples},
	})
	if err != nil {
		return nil, err
	}
	defer obj.Close()
	var links []link.Link
	for _, name := range names {
		event, err := link.AttachTracing(link.TracingOptions{Program: obj.Programs[name]})
		if err != nil {
			return nil, errors.Join(err, closeLinks(links))
		}
		links = append(links, event)
	}
	return links, nil
}

func closeLinks(links []link.Link) (err error) {
	for i := len(links) - 1; i >= 0; i-- {
		err = errors.Join(err, links[i].Close())
	}
	return err
}

func (o *Observer) Close() error {
	// The runtime can reuse this map when another LAN bridge appears.
	return errors.Join(o.Receive.Close(), closeLinks(o.xdpCopy), o.Exit.Close(), o.ListExit.Close(),
		o.samples.Put(uint32(0), []bpfBridgeRxSample(nil)), o.samples.Close())
}
