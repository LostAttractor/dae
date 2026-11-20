// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"fmt"
	"reflect"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

// RepeatSection wraps a section decoder for DecodeSettingsFields to accept
// multiple subsections with the same name.
type RepeatSection func(*config_parser.Section) error

// DecodeEmptySettings rejects any items inside section without leaking values.
func DecodeEmptySettings(section *config_parser.Section) error {
	return DecodeSettingsFields(section, nil)
}

// DecodeSettings applies default tags and settings to a struct pointer.
// Exported fields declare configuration names with `plugin:"name"` tags;
// `plugin:"-"` skips an exported field; `plugin:"_"` receives routing rules
// (`[]*config_parser.RoutingRule`). Unexported fields are ignored automatically
// unless tagged with `plugin:"..."` (which is an error). Nested struct fields
// decode named child sections recursively. Validation belongs to the caller.
// Errors never include values, since plugin configuration may contain credentials.
func DecodeSettings(section *config_parser.Section, target any) error {
	if section == nil {
		return fmt.Errorf("plugin configuration is required")
	}
	value := reflect.ValueOf(target)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("plugin settings target must be a non-nil struct pointer")
	}
	fields, err := collectStructFields(value.Elem())
	if err != nil {
		return err
	}
	return DecodeSettingsFields(section, fields)
}

func collectStructFields(value reflect.Value) (map[string]any, error) {
	fields := make(map[string]any, value.NumField())
	for i := range value.NumField() {
		field := value.Field(i)
		definition := value.Type().Field(i)
		key, hasTag := definition.Tag.Lookup("plugin")
		if !definition.IsExported() {
			if hasTag && key != "-" {
				return nil, fmt.Errorf("settings field %q requires an exported field", definition.Name)
			}
			continue
		}
		if key == "-" {
			continue
		}
		if key == "" {
			return nil, fmt.Errorf("settings field %q requires a plugin tag", definition.Name)
		}
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("duplicate settings field %q", key)
		}
		if key == "_" {
			rules, ok := field.Addr().Interface().(*[]*config_parser.RoutingRule)
			if !ok {
				return nil, fmt.Errorf("settings field %q with plugin:\"_\" must be []*config_parser.RoutingRule", definition.Name)
			}
			fields["_"] = rules
			continue
		}
		if isNestedStruct(field) {
			if _, ok := definition.Tag.Lookup("default"); ok {
				return nil, fmt.Errorf("nested struct setting %q cannot have a default tag", key)
			}
			// Apply defaults to nested struct even when its section is omitted.
			if _, err := collectStructFields(field); err != nil {
				return nil, fmt.Errorf("setting %q: %w", key, err)
			}
			nested := field.Addr().Interface()
			fields[key] = func(child *config_parser.Section) error {
				return DecodeSettings(child, nested)
			}
			continue
		}
		fields[key] = field.Addr().Interface()
		if initial, ok := definition.Tag.Lookup("default"); ok {
			if !config_parser.FuzzyDecode(fields[key], initial) {
				return nil, fmt.Errorf("invalid default for setting %q", key)
			}
		}
	}
	return fields, nil
}

func isNestedStruct(v reflect.Value) bool {
	return v.Kind() == reflect.Struct && v.Type() != reflect.TypeFor[time.Time]()
}

// DecodeSettingsFields decodes unique settings into scalar pointers, nested section
// decoders (func(*config_parser.Section) error), repeatable section decoders
// (RepeatSection), or parameter decoders (func(*config_parser.Param) error).
// String slices also accept list sections. A "_" entry may receive routing rules.
// Custom decoders must also omit configuration values from their errors.
// Defaults and validation belong to the caller. Errors never include values,
// since plugin configuration may contain credentials.
func DecodeSettingsFields(section *config_parser.Section, fields map[string]any) error {
	if section == nil {
		return fmt.Errorf("plugin configuration is required")
	}
	seen := make(map[string]bool)
	for _, item := range section.Items {
		var key string
		switch value := item.Value.(type) {
		case *config_parser.Param:
			if value.Key == "" || len(value.Annotation) != 0 {
				return fmt.Errorf("expected settings without annotations")
			}
			key = value.Key
		case *config_parser.Section:
			key = value.Name
		case *config_parser.RoutingRule:
			rules, ok := fields["_"].(*[]*config_parser.RoutingRule)
			if !ok {
				return fmt.Errorf("routing rules are not allowed in this section")
			}
			*rules = append(*rules, value)
			continue
		default:
			return fmt.Errorf("unsupported setting type")
		}
		field, ok := fields[key]
		if !ok || key == "_" {
			return fmt.Errorf("unknown setting %q", key)
		}
		_, repeatable := field.(RepeatSection)
		if !repeatable {
			if seen[key] {
				return fmt.Errorf("duplicate setting %q", key)
			}
			seen[key] = true
		}
		switch value := item.Value.(type) {
		case *config_parser.Section:
			if list, ok := field.(*[]string); ok {
				values, err := DecodeStringList(value)
				if err != nil {
					return fmt.Errorf("setting %q: %w", key, err)
				}
				*list = values
				continue
			}
			if decode, ok := field.(RepeatSection); ok {
				if err := decode(value); err != nil {
					return fmt.Errorf("setting %q: %w", key, err)
				}
				continue
			}
			decode, ok := field.(func(*config_parser.Section) error)
			if !ok {
				return fmt.Errorf("setting %q does not accept a section", key)
			}
			if err := decode(value); err != nil {
				return fmt.Errorf("setting %q: %w", key, err)
			}
		case *config_parser.Param:
			if decode, ok := field.(func(*config_parser.Param) error); ok {
				if err := decode(value); err != nil {
					return fmt.Errorf("setting %q: %w", key, err)
				}
				continue
			}
			if _, isSection := field.(func(*config_parser.Section) error); isSection || repeatable {
				return fmt.Errorf("setting %q requires a section", key)
			}
			if value.AndFunctions != nil || !config_parser.FuzzyDecode(field, value.Val) {
				return fmt.Errorf("invalid value for setting %q", key)
			}
		}
	}
	return nil
}

// DecodeStringList reads a section of optionally keyed strings without exposing
// values in structural errors. Defaults and value validation belong to the caller.
func DecodeStringList(section *config_parser.Section) ([]string, error) {
	var values []string
	for _, item := range section.Items {
		param, ok := item.Value.(*config_parser.Param)
		if !ok || param.AndFunctions != nil || len(param.Annotation) != 0 {
			return nil, fmt.Errorf("expected a list of strings without annotations")
		}
		values = append(values, param.String(true, false))
	}
	return values, nil
}
