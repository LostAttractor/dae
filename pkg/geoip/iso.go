// SPDX-License-Identifier: AGPL-3.0-only

package geoip

// isoAlpha2Index maps each recognized code to its 1-based countryCentroids index.
var isoAlpha2Index [26][26]uint16

func init() {
	for i, country := range countryCentroids {
		isoAlpha2Index[country.Code[0]-'A'][country.Code[1]-'A'] = uint16(i + 1)
	}
}

func asciiUpperByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func countryByCode(code string) *CountryCentroid {
	if len(code) != 2 {
		return nil
	}
	c0, c1 := asciiUpperByte(code[0]), asciiUpperByte(code[1])
	if c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z' {
		return nil
	}
	idx := isoAlpha2Index[c0-'A'][c1-'A']
	if idx == 0 {
		return nil
	}
	return &countryCentroids[idx-1]
}

// isoAlpha2Code returns the canonical uppercase code from the static table.
func isoAlpha2Code(code string) (string, bool) {
	if c := countryByCode(code); c != nil {
		return c.Code, true
	}
	return "", false
}

// isoAlpha2CodeBytes is the zero-allocation []byte variant for wire decoders.
func isoAlpha2CodeBytes(code []byte) (string, bool) {
	return isoAlpha2Code(string(code))
}

// IsValidCountryCode reports whether code is a recognized ISO-3166-1 alpha-2 code.
func IsValidCountryCode(code string) bool {
	_, ok := isoAlpha2Code(code)
	return ok
}
