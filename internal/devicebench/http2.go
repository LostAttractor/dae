// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/net/http2"
)

// NewHTTP2Data measures the x/net/http2 DATA framer with in-memory I/O.
func NewHTTP2Data(download bool) (Operation, func(), error) {
	payload := make([]byte, 16<<10)
	rand.Read(payload)
	var wire bytes.Buffer
	if err := http2.NewFramer(&wire, nil).WriteData(1, false, payload); err != nil {
		return nil, nil, err
	}
	r := bytes.NewReader(wire.Bytes())
	framer := http2.NewFramer(io.Discard, r)
	read := func() ([]byte, error) {
		r.Reset(wire.Bytes())
		frame, err := framer.ReadFrame()
		if err != nil {
			return nil, err
		}
		data, ok := frame.(*http2.DataFrame)
		if !ok || data.StreamID != 1 || len(data.Data()) != len(payload) {
			return nil, errors.New("unexpected HTTP/2 benchmark DATA frame")
		}
		return data.Data(), nil
	}
	data, err := read()
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(data, payload) {
		return nil, nil, errors.New("HTTP/2 DATA frame changed the payload")
	}
	return func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if download {
			data, err := read()
			return int64(len(data)), err
		}
		if err := framer.WriteData(1, false, payload); err != nil {
			return 0, err
		}
		return int64(len(payload)), nil
	}, func() {}, nil
}
