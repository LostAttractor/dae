// Package tlsrecord tracks inner TLS record boundaries across stream reads and writes.
package tlsrecord

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

type Cursor struct {
	header          [5]byte
	used, remaining int
	err             error
}

func (c *Cursor) AtBoundary() bool { return c.used == 0 && c.remaining == 0 }

// Walk reports whether b consisted entirely of complete TLS 1.3 application
// records. In random direct mode only their headers consume the ongoing mask.
func (c *Cursor) Walk(b []byte, mask cipher.Stream, decode bool) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	complete := len(b) > 0 && c.AtBoundary()
	for len(b) > 0 {
		if c.remaining > 0 {
			n := min(c.remaining, len(b))
			b = b[n:]
			c.remaining -= n
			continue
		}
		n := min(len(c.header)-c.used, len(b))
		part := b[:n]
		if mask != nil && decode {
			mask.XORKeyStream(part, part)
		}
		copy(c.header[c.used:], part)
		if mask != nil && !decode {
			mask.XORKeyStream(part, part)
		}
		b = b[n:]
		c.used += n
		if c.used != len(c.header) {
			continue
		}
		c.used = 0
		c.remaining = int(binary.BigEndian.Uint16(c.header[3:]))
		app := c.header[0] == 23 && c.header[2] == 3 && c.remaining >= 17 && c.remaining <= 16640
		if c.header[0] < 20 || c.header[0] > 23 || c.header[1] != 3 || c.header[2] < 1 || c.header[2] > 3 ||
			c.remaining > 18432 || (mask != nil && !app) {
			c.err = errors.New("invalid inner TLS record header")
			return false, c.err
		}
		complete = complete && app
	}
	return complete && c.AtBoundary(), nil
}
