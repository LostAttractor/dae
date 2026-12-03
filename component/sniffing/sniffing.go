/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

var (
	Error            = fmt.Errorf("sniffing error")
	ErrNotApplicable = fmt.Errorf("%w: not applicable", Error)
	ErrNeedMore      = fmt.Errorf("%w: need more", Error)
	ErrNotFound      = fmt.Errorf("%w: not found", Error)
)

func IsSniffingError(err error) bool {
	return errors.Is(err, Error)
}

func NormalizeDomain(host string) string {
	host = strings.Trim(host, " \t")
	if !httpguts.ValidHostHeader(host) {
		return ""
	}
	host = strings.ToLower(host)
	if strings.ContainsAny(host, "[]:") {
		domain, port, err := net.SplitHostPort(host)
		if err == nil {
			if port != "" {
				if _, err := strconv.ParseUint(port, 10, 16); err != nil {
					return ""
				}
			}
			if !strings.HasPrefix(host, "[") {
				return strings.TrimSuffix(domain, ".")
			}
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			domain = host[1 : len(host)-1]
		} else {
			domain = host
		}
		if ip, err := netip.ParseAddr(domain); err == nil && ip.Is6() {
			return domain
		}
		return ""
	}
	return strings.TrimSuffix(host, ".")
}
