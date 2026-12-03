/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
)

var (
	httpSpace     = []byte(" ")
	httpCRLF      = []byte("\r\n")
	httpColon     = []byte{':'}
	httpHostField = []byte("host")
)

func (s *Sniffer) SniffHttp() (d string, err error) {
	if s.buf.Len() == 0 {
		return "", ErrNotApplicable
	}

	// Search method.
	search := s.buf.Bytes()
	if len(search) > 12 {
		search = search[:12]
	}
	method, _, found := bytes.Cut(search, httpSpace)
	if !found {
		// A read may end in the method itself. Only uppercase prefixes can
		// still become one of the supported methods on the next read.
		for _, c := range search {
			if c < 'A' || c > 'Z' {
				return "", ErrNotApplicable
			}
		}
		if len(search) == 12 {
			return "", ErrNotApplicable
		}
		return "", ErrNeedMore
	}
	if !isValidHTTPMethod(string(method)) {
		return "", ErrNotApplicable
	}

	// Skip the request line before scanning headers.
	_, remaining, complete := bytes.Cut(s.buf.Bytes(), httpCRLF)
	if !complete {
		return "", ErrNeedMore
	}
	// Inspect complete lines only. A partial Host value must never become
	// a routing decision, and an incomplete header is not a missing Host.
	for {
		line, rest, complete := bytes.Cut(remaining, httpCRLF)
		if !complete {
			return "", ErrNeedMore
		}
		if len(line) == 0 {
			return "", ErrNotFound
		}
		remaining = rest
		key, value, found := bytes.Cut(line, httpColon)
		if !found {
			// Bad key value.
			continue
		}
		if bytes.EqualFold(key, httpHostField) {
			value = bytes.Trim(value, " \t")
			if len(value) == 0 {
				continue
			}
			return string(value), nil
		}
	}
}

func isValidHTTPMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "COPY", "HEAD", "OPTIONS", "LINK", "UNLINK", "PURGE", "LOCK", "UNLOCK", "PROPFIND", "CONNECT", "TRACE":
		return true
	default:
		return false
	}
}
