// SPDX-License-Identifier: AGPL-3.0-only

package httpencoding

import (
	"net/http"
	"strconv"
	"strings"
)

// Qualities returns the negotiated weights of the gzip and identity representations.
func Qualities(header http.Header) (gzip, identity float64) {
	values := header.Values("Accept-Encoding")
	if len(values) == 0 {
		return 0, 1
	}
	qualities := make(map[string]float64)
	for entry := range strings.SplitSeq(strings.Join(values, ","), ",") {
		coding, params, _ := strings.Cut(entry, ";")
		quality := 1.0
		for param := range strings.SplitSeq(params, ";") {
			key, value, _ := strings.Cut(strings.TrimSpace(param), "=")
			if strings.EqualFold(strings.TrimSpace(key), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || !(parsed >= 0 && parsed <= 1) {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		qualities[strings.ToLower(strings.TrimSpace(coding))] = quality
	}
	gzip, present := qualities["gzip"]
	if !present {
		gzip = qualities["*"]
	}
	identity, present = qualities["identity"]
	if !present {
		identity = 1
		if wildcard, exists := qualities["*"]; exists && wildcard == 0 {
			identity = 0
		}
	}
	return gzip, identity
}
