/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/geodata"
	"github.com/mohae/deepcopy"
	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/oschwald/maxminddb-golang/v2/mmdbdata"
	log "github.com/sirupsen/logrus"
)

type RulesOptimizer interface {
	Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error)
}

func DeepCloneRules(rules []*config_parser.RoutingRule) (newRules []*config_parser.RoutingRule) {
	return deepcopy.Copy(rules).([]*config_parser.RoutingRule)
}

func ApplyRulesOptimizers(rules []*config_parser.RoutingRule, optimizers ...RulesOptimizer) ([]*config_parser.RoutingRule, error) {
	rules = DeepCloneRules(rules)
	var err error
	for _, opt := range optimizers {
		if rules, err = opt.Optimize(rules); err != nil {
			return nil, err
		}
	}
	return rules, err
}

type AliasOptimizer struct {
}

func (o *AliasOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	for _, rule := range rules {
		for _, function := range rule.AndFunctions {
			if function.Name != consts.Function_Domain {
				continue
			}
			// A domain without a key matches its suffix.
			for _, param := range function.Params {
				if param.Key == "" {
					param.Key = string(consts.RoutingDomainKey_Suffix)
				}
			}
		}
	}
	return rules, nil
}

type MergeAndSortRulesOptimizer struct {
}

func (o *MergeAndSortRulesOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	if len(rules) == 0 {
		return rules, nil
	}
	// Sort AndFunctions by FunctionName.
	for _, rule := range rules {
		slices.SortStableFunc(rule.AndFunctions, func(a, b *config_parser.Function) int {
			return cmp.Compare(a.Name, b.Name)
		})
	}
	// Merge singleton rules with the same outbound.
	var newRules []*config_parser.RoutingRule
	mergingRule := rules[0]
	for i := 1; i < len(rules); i++ {
		// client() names one dynamic set; keep separate references intact.
		if len(mergingRule.AndFunctions) == 1 &&
			len(rules[i].AndFunctions) == 1 &&
			!mergingRule.AndFunctions[0].Not && // !A OR !B is not !(A OR B).
			mergingRule.AndFunctions[0].Name != consts.Function_Client &&
			mergingRule.AndFunctions[0].Name == rules[i].AndFunctions[0].Name &&
			mergingRule.AndFunctions[0].Not == rules[i].AndFunctions[0].Not &&
			rules[i].Outbound.String(true, false, true) == mergingRule.Outbound.String(true, false, true) {
			first, next := mergingRule.AndFunctions[0], rules[i].AndFunctions[0]
			if len(first.DisplayParams) != 0 || len(next.DisplayParams) != 0 {
				if len(first.DisplayParams) == 0 {
					first.DisplayParams = slices.Clone(first.Params)
				}
				first.DisplayParams = append(first.DisplayParams, next.DisplayParamList()...)
			}
			first.Params = append(first.Params, next.Params...)
			mergingRule.Sources = append(mergingRule.Sources, rules[i].Sources...)
		} else {
			newRules = append(newRules, mergingRule)
			mergingRule = rules[i]
		}
	}
	newRules = append(newRules, mergingRule)
	// Sort ParamList.
	for i := range newRules {
		for _, function := range newRules[i].AndFunctions {
			if function.Name == consts.Function_DestIp || function.Name == consts.Function_SourceIp {
				// Sort by IPv4, IPv6, vals.
				slices.SortStableFunc(function.Params, func(a, b *config_parser.Param) int {
					vi, vj := 4, 4
					if strings.Contains(a.Val, ":") {
						vi = 6
					}
					if strings.Contains(b.Val, ":") {
						vj = 6
					}
					return cmp.Or(cmp.Compare(vi, vj), cmp.Compare(a.Val, b.Val))
				})
			} else {
				// Sort by keys, vals.
				slices.SortStableFunc(function.Params, func(a, b *config_parser.Param) int {
					return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.Val, b.Val))
				})
			}
		}
	}
	return newRules, nil
}

type DeduplicateParamsOptimizer struct {
}

func deduplicateParams(list []*config_parser.Param) []*config_parser.Param {
	res := make([]*config_parser.Param, 0, len(list))
	m := make(map[string]struct{})
	for _, v := range list {
		key := v.String(true, false)
		if _, ok := m[key]; ok {
			continue
		}
		m[key] = struct{}{}
		res = append(res, v)
	}
	return res
}

func (o *DeduplicateParamsOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	for _, rule := range rules {
		for _, f := range rule.AndFunctions {
			f.Params = deduplicateParams(f.Params)
			if len(f.DisplayParams) != 0 {
				f.DisplayParams = deduplicateParams(f.DisplayParams)
			}
		}
	}
	return rules, nil
}

type DatReaderOptimizer struct {
	LocationFinder    *assets.LocationFinder
	mmdbCaches        map[string]map[string]map[string]*mmdbNetworks // filename -> field -> value -> networks
	mmdbHandles       map[string]*maxminddb.Reader                   // preparation-scoped open readers during Optimize
	pendingMMDBFields map[string][]string                            // filename -> unique fields referenced in Optimize
	inOptimize        bool
	datParams         map[datParamsKey][]datParam
	datParamsBytes    int
	ctx               context.Context
}

func (o *DatReaderOptimizer) closeMMDBHandles() {
	for path, db := range o.mmdbHandles {
		_ = db.Close()
		delete(o.mmdbHandles, path)
	}
	o.pendingMMDBFields = nil
	o.inOptimize = false
}

type mmdbNetworks struct {
	prefixes []netip.Prefix
	subnets  []string
}

func (n *mmdbNetworks) params() []*config_parser.Param {
	if n == nil {
		return nil
	}
	if n.subnets == nil {
		n.subnets = make([]string, len(n.prefixes))
		for i, prefix := range n.prefixes {
			n.subnets[i] = prefix.String()
		}
		n.prefixes = nil
	}
	return paramsFromSubnets(n.subnets)
}

// NewDatReaderOptimizer creates an optimizer with preparation-scoped geodata
// caches. Like the mutable rules it optimizes, it is used sequentially.
func NewDatReaderOptimizer(ctx context.Context, locationFinder *assets.LocationFinder) *DatReaderOptimizer {
	return &DatReaderOptimizer{
		LocationFinder: locationFinder,
		mmdbCaches:     make(map[string]map[string]map[string]*mmdbNetworks),
		ctx:            ctx,
	}
}

func (o *DatReaderOptimizer) context() context.Context {
	if o.ctx == nil {
		return context.Background()
	}
	return o.ctx
}

func (o *DatReaderOptimizer) contextErr() error { return o.context().Err() }

func paramsFromSubnets(subnets []string) []*config_parser.Param {
	params := make([]*config_parser.Param, 0, len(subnets))
	for _, subnet := range subnets {
		params = append(params, &config_parser.Param{Val: subnet})
	}
	return params
}

func (o *DatReaderOptimizer) loadGeoSite(filename string, code string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".dat") {
		filename += ".dat"
	}
	filePath, err := o.LocationFinder.GetLocationAssetContext(o.context(), filename)
	if err != nil {
		return nil, fmt.Errorf("read geosite %q: %w", filename, err)
	}
	log.Debugf("Read geosite \"%v:%v\" from %v", filename, code, filePath)
	code, attr, _ := strings.Cut(code, "@")
	return o.cachedDatParams(filePath, code, "GeoSite", attr, func(data []byte) (params []*config_parser.Param, err error) {
		geoSite := new(geodata.GeoSite)
		if data == nil {
			geoSite, err = geodata.UnmarshalGeoSiteContext(o.context(), filePath, code)
		} else {
			err = decodeDatEntry(data, geoSite, filePath, code, "GeoSite")
		}
		if err != nil {
			return nil, err
		}
		if err := o.contextErr(); err != nil {
			return nil, err
		}
		for i, item := range geoSite.Domain {
			if i&1023 == 0 {
				if err := o.contextErr(); err != nil {
					return nil, err
				}
			}
			if attr != "" {
				// Filter by attr.
				attrHit := false
				for _, itemAttr := range item.Attribute {
					if strings.EqualFold(itemAttr.Key, attr) {
						attrHit = true
						break
					}
				}
				if !attrHit {
					continue
				}
			}

			switch item.Type {
			case geodata.Domain_Full:
				// Full.
				params = append(params, &config_parser.Param{
					Key: string(consts.RoutingDomainKey_Full),
					Val: item.Value,
				})
			case geodata.Domain_RootDomain:
				// Suffix.
				params = append(params, &config_parser.Param{
					Key: string(consts.RoutingDomainKey_Suffix),
					Val: item.Value,
				})
			case geodata.Domain_Plain:
				// Keyword.
				params = append(params, &config_parser.Param{
					Key: string(consts.RoutingDomainKey_Keyword),
					Val: item.Value,
				})
			case geodata.Domain_Regex:
				// Regex.
				params = append(params, &config_parser.Param{
					Key: string(consts.RoutingDomainKey_Regex),
					Val: item.Value,
				})
			}
		}
		if err := o.contextErr(); err != nil {
			return nil, err
		}
		return params, nil
	})
}

func (o *DatReaderOptimizer) loadGeoIp(filename string, code string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".dat") {
		filename += ".dat"
	}
	filePath, err := o.LocationFinder.GetLocationAssetContext(o.context(), filename)
	if err != nil {
		return nil, fmt.Errorf("read geoip %q: %w", filename, err)
	}
	log.Debugf("Read geoip \"%v:%v\" from %v", filename, code, filePath)
	return o.cachedDatParams(filePath, code, "GeoIP", "", func(data []byte) (params []*config_parser.Param, err error) {
		geoIp := new(geodata.GeoIP)
		if data == nil {
			geoIp, err = geodata.UnmarshalGeoIpContext(o.context(), filePath, code)
		} else {
			err = decodeDatEntry(data, geoIp, filePath, code, "GeoIP")
		}
		if err != nil {
			return nil, err
		}
		if err := o.contextErr(); err != nil {
			return nil, err
		}
		if geoIp.InverseMatch {
			return nil, fmt.Errorf("not support inverse match yet")
		}
		for i, item := range geoIp.Cidr {
			if i&1023 == 0 {
				if err := o.contextErr(); err != nil {
					return nil, err
				}
			}
			ip, ok := netip.AddrFromSlice(item.Ip)
			if !ok {
				return nil, fmt.Errorf("bad geoip file: %v", filename)
			}
			params = append(params, &config_parser.Param{
				Key: "",
				Val: netip.PrefixFrom(ip, int(item.Prefix)).String(),
			})
		}
		if err := o.contextErr(); err != nil {
			return nil, err
		}
		return params, nil
	})
}

func (o *DatReaderOptimizer) openMMDBHandle(filePath string) (*maxminddb.Reader, bool, error) {
	if o.inOptimize {
		if existing, ok := o.mmdbHandles[filePath]; ok {
			return existing, false, nil
		}
	}
	var db *maxminddb.Reader
	var err error
	if resource.HasInputs(o.context()) {
		data, readErr := assets.ReadFileContext(o.context(), filePath)
		if readErr != nil {
			return nil, false, readErr
		}
		db, err = maxminddb.OpenBytes(data)
	} else {
		db, err = maxminddb.Open(filePath)
	}
	if err != nil {
		return nil, false, err
	}
	if o.inOptimize {
		if o.mmdbHandles == nil {
			o.mmdbHandles = make(map[string]*maxminddb.Reader)
		}
		o.mmdbHandles[filePath] = db
		return db, false, nil
	}
	return db, true, nil
}

func (o *DatReaderOptimizer) loadMMDB(filename string, field string, value string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".mmdb") {
		filename += ".mmdb"
	}

	filePath, err := o.LocationFinder.GetLocationAssetContext(o.context(), filename)
	if err != nil {
		return nil, fmt.Errorf("read mmdb %q: %w", filename, err)
	}
	log.Debugf("Read mmdb \"%v:%v=%v\" from %v", filename, field, value, filePath)

	if err := o.contextErr(); err != nil {
		return nil, err
	}
	if o.mmdbCaches == nil {
		o.mmdbCaches = make(map[string]map[string]map[string]*mmdbNetworks)
	}
	if fileCache, ok := o.mmdbCaches[filePath]; ok {
		if fieldCache, ok := fileCache[field]; ok {
			return fieldCache[value].params(), nil
		}
	}

	db, shouldClose, err := o.openMMDBHandle(filePath)
	if err != nil {
		return nil, err
	}
	if shouldClose {
		defer db.Close()
	}

	// When Optimize() references multiple fields from the same MMDB file, scan
	// the search tree once and populate all uncached fields together.
	batchFields := o.uncachedBatchFields(filePath, filename, field)
	if len(batchFields) > 1 {
		if batched, ok, err := o.scanMMDBFields(db, batchFields); err != nil {
			if ok {
				return nil, err
			}
			// A sibling field failed to decode; fall back to scanning only the
			// requested field so rule error ordering stays deterministic.
		} else {
			fileCache := o.mmdbCaches[filePath]
			if fileCache == nil {
				fileCache = make(map[string]map[string]*mmdbNetworks, len(batchFields))
			}
			for i, f := range batchFields {
				fileCache[f] = batched[i]
			}
			o.mmdbCaches[filePath] = fileCache
			return fileCache[field][value].params(), nil
		}
	}

	fieldCache, err := o.scanMMDBField(db, field)
	if err != nil {
		return nil, err
	}

	fileCache := o.mmdbCaches[filePath]
	if fileCache == nil {
		fileCache = make(map[string]map[string]*mmdbNetworks)
	}
	fileCache[field] = fieldCache
	o.mmdbCaches[filePath] = fileCache
	return fieldCache[value].params(), nil
}

func (o *DatReaderOptimizer) uncachedBatchFields(filePath, filename, requestedField string) []string {
	if !o.inOptimize || len(o.pendingMMDBFields) == 0 {
		return nil
	}
	pending := o.pendingMMDBFields[filename]
	if len(pending) <= 1 {
		return nil
	}
	existing := o.mmdbCaches[filePath]
	var fields []string
	hasRequested := false
	for _, f := range pending {
		if existing != nil {
			if _, cached := existing[f]; cached {
				continue
			}
		}
		if f == requestedField {
			hasRequested = true
		}
		fields = append(fields, f)
	}
	if !hasRequested {
		fields = append(fields, requestedField)
	}
	return fields
}

// mmdbFieldsDecoder extracts the literal string fields named by routing rules.
type mmdbFieldsDecoder struct {
	fields []string
	values []string
}

func (d *mmdbFieldsDecoder) UnmarshalMaxMindDBCursor(cursor mmdbdata.Cursor) (mmdbdata.Cursor, error) {
	clear(d.values)
	m, err := cursor.Map()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}
	if m.Size() > 4096 {
		return mmdbdata.Cursor{}, fmt.Errorf("mmdb map exceeds entry work budget")
	}
	var next mmdbdata.Cursor
	remaining := uint64(2 << 20)
	for key, val, ok := m.Next(next); ok; key, val, ok = m.Next(next) {
		if i := slices.Index(d.fields, string(key)); i >= 0 {
			d.values[i], next, err = val.ReadStringMaxSize(remaining)
			remaining -= uint64(len(d.values[i]))
		} else {
			next, err = val.Skip()
		}
		if err != nil {
			return mmdbdata.Cursor{}, err
		}
	}
	return m.End()
}

func (o *DatReaderOptimizer) scanMMDBField(db *maxminddb.Reader, field string) (map[string]*mmdbNetworks, error) {
	fieldCache := make(map[string]*mmdbNetworks)
	// Many networks share the same data record. Decode each offset once with a
	// zero-reflection mmdbdata cursor decoder, and only format prefixes for
	// values actually referenced by the configuration.
	records := make(map[uintptr]*mmdbNetworks)
	dec := mmdbFieldsDecoder{fields: []string{field}, values: make([]string, 1)}
	var count int
	for result := range db.Networks() {
		if count&1023 == 0 {
			if err := o.contextErr(); err != nil {
				return nil, err
			}
		}
		count++
		if err := result.Err(); err != nil {
			return nil, err
		}
		offset := result.Offset()
		networks, ok := records[offset]
		if !ok {
			if err := result.Decode(&dec); err != nil {
				return nil, err
			}
			if dec.values[0] != "" {
				val := strings.ToLower(dec.values[0])
				networks = fieldCache[val]
				if networks == nil {
					networks = new(mmdbNetworks)
					fieldCache[val] = networks
				}
			}
			records[offset] = networks
		}
		if networks != nil {
			networks.prefixes = append(networks.prefixes, result.Prefix())
		}
	}
	if err := o.contextErr(); err != nil {
		return nil, err
	}
	return fieldCache, nil
}

// scanMMDBFields populates multiple fields in a single Networks() pass.
// fatalErr is true when the failure is a tree/context error rather than a
// field-specific decode mismatch.
func (o *DatReaderOptimizer) scanMMDBFields(db *maxminddb.Reader, fields []string) ([]map[string]*mmdbNetworks, bool, error) {
	caches := make([]map[string]*mmdbNetworks, len(fields))
	for i := range caches {
		caches[i] = make(map[string]*mmdbNetworks)
	}
	records := make(map[uintptr][]*mmdbNetworks)
	dec := mmdbFieldsDecoder{fields: fields, values: make([]string, len(fields))}
	var count int
	for result := range db.Networks() {
		if count&1023 == 0 {
			if err := o.contextErr(); err != nil {
				return nil, true, err
			}
		}
		count++
		if err := result.Err(); err != nil {
			return nil, true, err
		}
		offset := result.Offset()
		targets, ok := records[offset]
		if !ok {
			if err := result.Decode(&dec); err != nil {
				return nil, false, err
			}
			targets = make([]*mmdbNetworks, len(fields))
			for i := range fields {
				if dec.values[i] == "" {
					continue
				}
				val := strings.ToLower(dec.values[i])
				networks := caches[i][val]
				if networks == nil {
					networks = new(mmdbNetworks)
					caches[i][val] = networks
				}
				targets[i] = networks
			}
			records[offset] = targets
		}
		prefix := result.Prefix()
		for _, networks := range targets {
			if networks != nil {
				networks.prefixes = append(networks.prefixes, prefix)
			}
		}
	}
	if err := o.contextErr(); err != nil {
		return nil, true, err
	}
	return caches, false, nil
}

func (o *DatReaderOptimizer) collectPendingMMDBFields(rules []*config_parser.RoutingRule) error {
	var count int
	var seen map[string]map[string]struct{}
	for _, rule := range rules {
		for _, f := range rule.AndFunctions {
			for _, param := range f.Params {
				if count&1023 == 0 {
					if err := o.contextErr(); err != nil {
						return err
					}
				}
				count++
				if param.Key != "mmdb" {
					continue
				}
				field, value, ok := strings.Cut(param.Val, "=")
				if !ok || field == "" || value == "" {
					continue
				}
				field = strings.ToLower(field)
				const filename = "geoip.mmdb"
				if seen == nil {
					seen = make(map[string]map[string]struct{})
				}
				if seen[filename] == nil {
					seen[filename] = make(map[string]struct{})
				}
				if _, exists := seen[filename][field]; !exists {
					seen[filename][field] = struct{}{}
					if o.pendingMMDBFields == nil {
						o.pendingMMDBFields = make(map[string][]string)
					}
					o.pendingMMDBFields[filename] = append(o.pendingMMDBFields[filename], field)
				}
			}
		}
	}
	return o.contextErr()
}

func (o *DatReaderOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	o.inOptimize = true
	defer o.closeMMDBHandles()
	if err := o.collectPendingMMDBFields(rules); err != nil {
		return nil, err
	}

	var err error
	for _, rule := range rules {
		for _, f := range rule.AndFunctions {
			expanded := false
			for _, param := range f.Params {
				switch param.Key {
				case "geosite", "geoip", "mmdb", "ext":
					expanded = true
				}
			}
			if expanded && len(f.DisplayParams) == 0 {
				f.DisplayParams = slices.Clone(f.Params)
			}
			var newParams []*config_parser.Param
			for _, param := range f.Params {
				if err := o.contextErr(); err != nil {
					return nil, err
				}
				// Parse this param and replace it with more.
				var params []*config_parser.Param
				switch param.Key {
				case "geosite":
					params, err = o.loadGeoSite("geosite", param.Val)
				case "geoip":
					params, err = o.loadGeoIp("geoip", param.Val)
				case "mmdb":
					field, value, ok := strings.Cut(param.Val, "=")
					if !ok || field == "" || value == "" {
						return nil, fmt.Errorf("invalid mmdb parameter %q: expected <field>=<value>", param.Val)
					}
					params, err = o.loadMMDB("geoip", strings.ToLower(field), strings.ToLower(value))
				case "ext":
					filename, code, ok := strings.Cut(param.Val, ":")
					if !ok || filename == "" || code == "" {
						return nil, fmt.Errorf("invalid ext parameter %q: expected <filename>:<code>", param.Val)
					}
					switch f.Name {
					case consts.Function_Domain, consts.Function_QName:
						params, err = o.loadGeoSite(filename, code)
					case consts.Function_DestIp, consts.Function_SourceIp:
						params, err = o.loadGeoIp(filename, code)
					default:
						return nil, fmt.Errorf("unsupported extension file extraction in function %v", f.Name)
					}
				default:
					// Keep this param.
					params = []*config_parser.Param{param}
				}
				if err != nil {
					return nil, err
				}
				newParams = append(newParams, params...)
			}
			f.Params = newParams
		}
	}
	return rules, nil
}
