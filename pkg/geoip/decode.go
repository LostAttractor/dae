// SPDX-License-Identifier: AGPL-3.0-only

package geoip

import (
	"fmt"
	"math"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2/mmdbdata"
)

const (
	// Per-record work budget to guard custom cursor traversal against
	// adversarial or malformed MMDB payloads.
	maxRecordWorkEntries = 4096
	maxRecordStringBytes = 4096
)

func normalizeCode(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Fast path: validate & intern ISO-3166-1 alpha-2 codes to static strings (0 alloc).
	if interned, ok := isoAlpha2Code(s); ok {
		return interned
	}
	allUpper := true
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || c >= 0x80 {
			allUpper = false
			break
		}
	}
	if allUpper {
		return s
	}
	return strings.ToUpper(s)
}

// geoRecordDecoder is a zero-reflection mmdbdata.CursorUnmarshaler supporting
// MaxMind/GeoLite2/DB-IP Country, City, Enterprise, and ASN schemas as well as
// sing-box/MetaCubeX/Clash root-string and flat-map GeoIP MMDB records.
// Country and ASN queries leave location details disabled.
type geoRecordDecoder struct {
	countryCode string
	asOrg       string
	location    *geoLocation
	asn         uint32
	budget      int32
}

func (d *geoRecordDecoder) record() geoRecord {
	return geoRecord{
		geoAttribution: geoAttribution{CountryCode: d.countryCode, ASOrg: d.asOrg, ASN: d.asn},
		location:       d.location,
	}
}

func (d *geoRecordDecoder) consumeBudget() error {
	d.budget--
	if d.budget < 0 {
		return fmt.Errorf("geoip: mmdb record exceeds entry work budget")
	}
	return nil
}

func (d *geoRecordDecoder) UnmarshalMaxMindDBCursor(cursor mmdbdata.Cursor) (mmdbdata.Cursor, error) {
	if d.budget <= 0 {
		d.budget = maxRecordWorkEntries
	}
	kind, err := cursor.Kind()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}
	if kind == mmdbdata.KindString {
		s, next, err := cursor.ReadStringMaxSize(maxRecordStringBytes)
		if err != nil {
			return mmdbdata.Cursor{}, err
		}
		d.countryCode = normalizeCode(s)
		return next, nil
	}
	if kind != mmdbdata.KindMap {
		return cursor.Skip()
	}

	mc, err := cursor.Map()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}

	var (
		countryCode, countryName       string
		regCountryCode, regCountryName string
		repCountryCode, repCountryName string
		flatCountry                    string
		fallbackSubdivision            string
		fallbackASN                    uint32
		fallbackASOrg                  string
	)

	loc := d.location
	var next mmdbdata.Cursor
	for key, val, ok := mc.Next(next); ok; key, val, ok = mc.Next(next) {
		if err := d.consumeBudget(); err != nil {
			return mmdbdata.Cursor{}, err
		}
		switch string(key) {
		case "country":
			vk, kerr := val.Kind()
			if kerr != nil {
				return mmdbdata.Cursor{}, kerr
			}
			switch vk {
			case mmdbdata.KindMap:
				countryCode, countryName, next, err = d.decodeCountry(val)
			case mmdbdata.KindString:
				flatCountry, next, err = val.ReadStringMaxSize(maxRecordStringBytes)
			default:
				next, err = val.Skip()
			}
		case "registered_country":
			if countryCode != "" || regCountryCode != "" {
				next, err = val.Skip()
			} else {
				vk, kerr := val.Kind()
				if kerr != nil {
					return mmdbdata.Cursor{}, kerr
				}
				if vk == mmdbdata.KindMap {
					regCountryCode, regCountryName, next, err = d.decodeCountry(val)
				} else {
					next, err = val.Skip()
				}
			}
		case "represented_country":
			if countryCode != "" || regCountryCode != "" || repCountryCode != "" {
				next, err = val.Skip()
			} else {
				vk, kerr := val.Kind()
				if kerr != nil {
					return mmdbdata.Cursor{}, kerr
				}
				if vk == mmdbdata.KindMap {
					repCountryCode, repCountryName, next, err = d.decodeCountry(val)
				} else {
					next, err = val.Skip()
				}
			}
		case "continent", "city":
			if loc == nil {
				next, err = val.Skip()
				break
			}
			if string(key) == "continent" {
				loc.continent, next, err = d.decodeText(val, "code")
				loc.continent = normalizeCode(loc.continent)
			} else {
				loc.city, next, err = d.decodeText(val, "names", "en")
			}
		case "subdivisions":
			if loc == nil || loc.city != "" || fallbackSubdivision != "" {
				next, err = val.Skip()
			} else {
				fallbackSubdivision, next, err = d.decodeFirstSubdivision(val)
			}
		case "location":
			if loc == nil {
				next, err = val.Skip()
			} else {
				next, err = d.decodeCoordinates(val, loc)
			}
		case "autonomous_system_number":
			var asn uint32
			asn, next, err = decodeASNNumber(val)
			if err == nil && asn > 0 {
				d.asn = asn
			}
		case "asn":
			if d.asn != 0 {
				next, err = val.Skip()
			} else {
				var asn uint32
				asn, next, err = decodeASNNumber(val)
				if err == nil && asn > 0 {
					fallbackASN = asn
				}
			}
		case "autonomous_system_organization":
			vk, kerr := val.Kind()
			if kerr != nil {
				return mmdbdata.Cursor{}, kerr
			}
			if vk == mmdbdata.KindString {
				d.asOrg, next, err = val.ReadStringMaxSize(maxRecordStringBytes)
			} else {
				next, err = val.Skip()
			}
		case "as_org", "organization":
			if d.asOrg != "" {
				next, err = val.Skip()
			} else {
				vk, kerr := val.Kind()
				if kerr != nil {
					return mmdbdata.Cursor{}, kerr
				}
				if vk == mmdbdata.KindString {
					fallbackASOrg, next, err = val.ReadStringMaxSize(maxRecordStringBytes)
				} else {
					next, err = val.Skip()
				}
			}
		case "iso_code", "country_code":
			if countryCode != "" {
				next, err = val.Skip()
			} else {
				vk, kerr := val.Kind()
				if kerr != nil {
					return mmdbdata.Cursor{}, kerr
				}
				if vk == mmdbdata.KindString {
					flatCountry, next, err = val.ReadStringMaxSize(maxRecordStringBytes)
				} else {
					next, err = val.Skip()
				}
			}
		default:
			next, err = val.Skip()
		}
		if err != nil {
			return mmdbdata.Cursor{}, err
		}
	}

	endCursor, err := mc.End()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}

	switch {
	case countryCode != "":
		d.countryCode = normalizeCode(countryCode)
	case regCountryCode != "":
		d.countryCode = normalizeCode(regCountryCode)
		countryName = regCountryName
	case repCountryCode != "":
		d.countryCode = normalizeCode(repCountryCode)
		countryName = repCountryName
	case flatCountry != "":
		d.countryCode = normalizeCode(flatCountry)
	}

	if loc != nil {
		loc.countryName = countryName
		if loc.city == "" && fallbackSubdivision != "" {
			loc.city = fallbackSubdivision
		}
	}
	if d.asn == 0 && fallbackASN != 0 {
		d.asn = fallbackASN
	}
	if d.asOrg == "" && fallbackASOrg != "" {
		d.asOrg = fallbackASOrg
	}

	return endCursor, nil
}

func (d *geoRecordDecoder) decodeCountry(cursor mmdbdata.Cursor) (isoCode, name string, next mmdbdata.Cursor, err error) {
	mc, err := cursor.Map()
	if err != nil {
		return "", "", mmdbdata.Cursor{}, err
	}
	var cur mmdbdata.Cursor
	for key, val, ok := mc.Next(cur); ok; key, val, ok = mc.Next(cur) {
		if err := d.consumeBudget(); err != nil {
			return "", "", mmdbdata.Cursor{}, err
		}
		switch {
		case isoCode == "" && string(key) == "iso_code":
			kind, kerr := val.Kind()
			if kerr != nil {
				return "", "", mmdbdata.Cursor{}, kerr
			}
			if kind == mmdbdata.KindString {
				isoCode, cur, err = val.ReadStringMaxSize(maxRecordStringBytes)
			} else {
				cur, err = val.Skip()
			}
		case d.location != nil && string(key) == "names":
			name, cur, err = d.decodeText(val, "en")
		default:
			cur, err = val.Skip()
		}
		if err != nil {
			return "", "", mmdbdata.Cursor{}, err
		}
	}
	end, err := mc.End()
	return isoCode, name, end, err
}

func (d *geoRecordDecoder) decodeFirstSubdivision(cursor mmdbdata.Cursor) (string, mmdbdata.Cursor, error) {
	kind, err := cursor.Kind()
	if err != nil {
		return "", mmdbdata.Cursor{}, err
	}
	switch kind {
	case mmdbdata.KindSlice:
		sc, err := cursor.Slice()
		if err != nil {
			return "", mmdbdata.Cursor{}, err
		}
		var value string
		var cur mmdbdata.Cursor
		for _, elem, ok := sc.Next(cur); ok; _, elem, ok = sc.Next(cur) {
			if err := d.consumeBudget(); err != nil {
				return "", mmdbdata.Cursor{}, err
			}
			if value == "" {
				value, cur, err = d.decodeText(elem, "names", "en")
			} else {
				cur, err = elem.Skip()
			}
			if err != nil {
				return "", mmdbdata.Cursor{}, err
			}
		}
		end, err := sc.End()
		return value, end, err
	case mmdbdata.KindMap, mmdbdata.KindString:
		return d.decodeText(cursor, "names", "en")
	default:
		next, err := cursor.Skip()
		return "", next, err
	}
}

// decodeText accepts either a string or a text field within the expected maps.
func (d *geoRecordDecoder) decodeText(cursor mmdbdata.Cursor, path ...string) (string, mmdbdata.Cursor, error) {
	kind, err := cursor.Kind()
	if err != nil {
		return "", mmdbdata.Cursor{}, err
	}
	if kind == mmdbdata.KindString {
		return cursor.ReadStringMaxSize(maxRecordStringBytes)
	}
	if kind != mmdbdata.KindMap || len(path) == 0 {
		next, err := cursor.Skip()
		return "", next, err
	}
	mc, err := cursor.Map()
	if err != nil {
		return "", mmdbdata.Cursor{}, err
	}
	var value string
	var next mmdbdata.Cursor
	for key, val, ok := mc.Next(next); ok; key, val, ok = mc.Next(next) {
		if err := d.consumeBudget(); err != nil {
			return "", mmdbdata.Cursor{}, err
		}
		if value == "" && string(key) == path[0] {
			value, next, err = d.decodeText(val, path[1:]...)
		} else {
			next, err = val.Skip()
		}
		if err != nil {
			return "", mmdbdata.Cursor{}, err
		}
	}
	end, err := mc.End()
	return value, end, err
}

func (d *geoRecordDecoder) decodeCoordinates(cursor mmdbdata.Cursor, loc *geoLocation) (mmdbdata.Cursor, error) {
	kind, err := cursor.Kind()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}
	if kind != mmdbdata.KindMap {
		return cursor.Skip()
	}
	mc, err := cursor.Map()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}
	var lat, lon float64
	var hasLat, hasLon bool
	var next mmdbdata.Cursor
	for key, val, ok := mc.Next(next); ok; key, val, ok = mc.Next(next) {
		if err := d.consumeBudget(); err != nil {
			return mmdbdata.Cursor{}, err
		}
		name := string(key)
		if name == "latitude" || name == "longitude" {
			kind, kerr := val.Kind()
			if kerr != nil {
				return mmdbdata.Cursor{}, kerr
			}
			if kind == mmdbdata.KindFloat64 || kind == mmdbdata.KindFloat32 {
				var coord float64
				coord, next, err = val.ReadFloat()
				if name == "latitude" {
					lat, hasLat = coord, coord >= -90 && coord <= 90
				} else {
					lon, hasLon = coord, coord >= -180 && coord <= 180
				}
			} else {
				next, err = val.Skip()
			}
		} else {
			next, err = val.Skip()
		}
		if err != nil {
			return mmdbdata.Cursor{}, err
		}
	}
	if hasLat && hasLon {
		loc.latitude, loc.longitude, loc.hasCoords = lat, lon, true
	}
	return mc.End()
}

func decodeASNNumber(val mmdbdata.Cursor) (uint32, mmdbdata.Cursor, error) {
	vk, err := val.Kind()
	if err != nil {
		return 0, mmdbdata.Cursor{}, err
	}
	switch vk {
	case mmdbdata.KindUint16, mmdbdata.KindUint32, mmdbdata.KindUint64:
		u, next, err := val.ReadUint()
		if err != nil {
			return 0, mmdbdata.Cursor{}, err
		}
		if u > math.MaxUint32 {
			return 0, next, nil
		}
		return uint32(u), next, nil
	case mmdbdata.KindInt32:
		i, next, err := val.ReadInt32()
		if err != nil {
			return 0, mmdbdata.Cursor{}, err
		}
		if i <= 0 {
			return 0, next, nil
		}
		return uint32(i), next, nil
	default:
		next, err := val.Skip()
		return 0, next, err
	}
}
