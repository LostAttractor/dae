// SPDX-License-Identifier: AGPL-3.0-only

package geoip

// isoAlpha2Codes packs all 250 recognized ISO-3166-1 alpha-2 codes (including XK)
// into a single 500-byte constant string for zero-allocation validation and
// static string interning.
const isoAlpha2Codes = "" +
	"ADAEAFAGAIALAMAOAQARASATAUAWAXAZ" +
	"BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ" +
	"CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ" +
	"DEDJDKDMDODZ" +
	"ECEEEGEHERESET" +
	"FIFJFKFMFOFR" +
	"GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY" +
	"HKHMHNHRHTHU" +
	"IDIEILIMINIOIQIRISIT" +
	"JEJMJOJP" +
	"KEKGKHKIKMKNKPKRKWKYKZ" +
	"LALBLCLILKLRLSLTLULVLY" +
	"MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ" +
	"NANCNENFNGNINLNONPNRNUNZ" +
	"OM" +
	"PAPEPFPGPHPKPLPMPNPRPSPTPWPY" +
	"QA" +
	"RERORSRURW" +
	"SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ" +
	"TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ" +
	"UAUGUMUSUYUZ" +
	"VAVCVEVGVIVNVU" +
	"WFWS" +
	"XK" +
	"YEYT" +
	"ZAZMZW"

// isoAlpha2Index maps (c0-'A', c1-'A') -> 1-based byte offset into isoAlpha2Codes.
var isoAlpha2Index [26][26]uint16

func init() {
	for i := 0; i < len(isoAlpha2Codes); i += 2 {
		c0 := isoAlpha2Codes[i] - 'A'
		c1 := isoAlpha2Codes[i+1] - 'A'
		isoAlpha2Index[c0][c1] = uint16(i + 1)
	}
}

func asciiUpperByte(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

// isoAlpha2Code validates a case-insensitive ISO-3166-1 alpha-2 code and returns
// its canonical uppercase static string with zero allocations.
func isoAlpha2Code(code string) (string, bool) {
	if len(code) != 2 {
		return "", false
	}
	c0 := asciiUpperByte(code[0])
	c1 := asciiUpperByte(code[1])
	if c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z' {
		return "", false
	}
	idx := isoAlpha2Index[c0-'A'][c1-'A']
	if idx == 0 {
		return "", false
	}
	off := int(idx - 1)
	return isoAlpha2Codes[off : off+2], true
}

// isoAlpha2CodeBytes is the zero-allocation []byte variant for wire decoders.
func isoAlpha2CodeBytes(code []byte) (string, bool) {
	if len(code) != 2 {
		return "", false
	}
	c0 := asciiUpperByte(code[0])
	c1 := asciiUpperByte(code[1])
	if c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z' {
		return "", false
	}
	idx := isoAlpha2Index[c0-'A'][c1-'A']
	if idx == 0 {
		return "", false
	}
	off := int(idx - 1)
	return isoAlpha2Codes[off : off+2], true
}

// IsValidCountryCode reports whether code is a recognized ISO-3166-1 alpha-2 code.
func IsValidCountryCode(code string) bool {
	_, ok := isoAlpha2Code(code)
	return ok
}
