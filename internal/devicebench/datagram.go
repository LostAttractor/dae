// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"

	hyclient "github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2/client"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/juicity"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/tuic"
)

const (
	datagramPayloadSize = 4 << 10
	datagramWireLimit   = 1200
	datagramTarget      = "192.0.2.1:443"
)

type datagramCodec struct {
	append func(*bytes.Buffer, []byte, string, int) ([][]byte, error)
	decode func([]byte, [][]byte) (int, net.Addr, error)
}

func codecForDatagramProfile(profile string) (datagramCodec, error) {
	switch profile {
	case "hysteria2":
		return datagramCodec{hyclient.AppendBenchmarkDatagrams, hyclient.DecodeBenchmarkDatagrams}, nil
	case "tuic":
		return datagramCodec{tuic.AppendBenchmarkDatagrams, tuic.DecodeBenchmarkDatagrams}, nil
	case "juicity":
		return datagramCodec{juicity.AppendBenchmarkDatagrams, juicity.DecodeBenchmarkDatagrams}, nil
	default:
		return datagramCodec{}, fmt.Errorf("unknown datagram benchmark profile %q", profile)
	}
}

// NewDatagramFlow prepares one offline UDP framing or parsing flow. Each
// completed operation reports one payload; callers run operations serially per flow.
func NewDatagramFlow(profile string, download bool) (Operation, func(), error) {
	codec, err := codecForDatagramProfile(profile)
	if err != nil {
		return nil, nil, err
	}
	payload := make([]byte, datagramPayloadSize)
	rand.Read(payload)
	var wire bytes.Buffer
	frames, err := codec.append(&wire, payload, datagramTarget, datagramWireLimit)
	if err != nil {
		return nil, nil, err
	}
	decoded := make([]byte, len(payload))
	n, addr, err := codec.decode(decoded, frames)
	if err != nil {
		return nil, nil, err
	}
	if n != len(payload) || !bytes.Equal(decoded, payload) || addr == nil || addr.String() != datagramTarget {
		return nil, nil, fmt.Errorf("%s benchmark UDP round trip failed", profile)
	}
	run := func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if download {
			n, _, err := codec.decode(decoded, frames)
			if err != nil {
				return 0, err
			}
			if n != len(decoded) {
				return 0, fmt.Errorf("%s benchmark decoded %d of %d payload bytes", profile, n, len(decoded))
			}
			return int64(n), nil
		}
		if _, err := codec.append(&wire, payload, datagramTarget, datagramWireLimit); err != nil {
			return 0, err
		}
		return int64(len(payload)), nil
	}
	return run, func() {}, nil
}
