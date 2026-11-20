// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestDecodeSettingsDefaultsNestedAndOverrides(t *testing.T) {
	type nested struct {
		Host string `plugin:"host" default:"localhost"`
		Port uint16 `plugin:"port" default:"8080"`
	}
	type settings struct {
		Enabled  bool                         `plugin:"enabled" default:"true"`
		Limit    int                          `plugin:"limit" default:"7"`
		Timeout  time.Duration                `plugin:"timeout" default:"3s"`
		Name     string                       `plugin:"name" default:"fixture"`
		Labels   []string                     `plugin:"labels" default:"first,second"`
		Backend  nested                       `plugin:"backend"`
		Rules    []*config_parser.RoutingRule `plugin:"_"`
		Custom   map[string]int               `plugin:"-"`
		internal string
	}
	for _, tc := range []struct {
		name, source string
		want         settings
	}{
		{
			"defaults", "",
			settings{
				Enabled: true, Limit: 7, Timeout: 3 * time.Second, Name: "fixture",
				Labels:  []string{"first", "second"},
				Backend: nested{Host: "localhost", Port: 8080},
			},
		},
		{
			"explicit zero values", "enabled:false limit:0 timeout:0s name:'' labels:''",
			settings{Backend: nested{Host: "localhost", Port: 8080}},
		},
		{
			"overrides and nested",
			"limit:9 timeout:5s name:custom labels:'third,fourth' backend { port:9090 }",
			settings{
				Enabled: true, Limit: 9, Timeout: 5 * time.Second, Name: "custom",
				Labels:  []string{"third", "fourth"},
				Backend: nested{Host: "localhost", Port: 9090},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "fixture { " + tc.source + " }"
			sections, err := config_parser.Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			original, err := config_parser.Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			got := settings{Custom: map[string]int{"module": 1}, internal: "keep"}
			if err := DecodeSettings(sections[0], &got); err != nil {
				t.Fatal(err)
			}
			tc.want.Custom = map[string]int{"module": 1}
			tc.want.internal = "keep"
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("decoded %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(sections, original) {
				t.Fatal("decoding changed the input section")
			}
		})
	}
}

func TestDecodeEmptySettingsAndRepeatSection(t *testing.T) {
	sections, err := config_parser.Parse("fixture {}")
	if err != nil {
		t.Fatal(err)
	}
	if err := DecodeEmptySettings(sections[0]); err != nil {
		t.Fatal(err)
	}
	nonEmpty, err := config_parser.Parse("fixture { secret: 'value' }")
	if err != nil {
		t.Fatal(err)
	}
	if err := DecodeEmptySettings(nonEmpty[0]); err == nil || strings.Contains(err.Error(), "value") {
		t.Fatalf("unexpected error: %v", err)
	}

	repeated, err := config_parser.Parse("fixture { mod { a: 1 } mod { a: 2 } }")
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = DecodeSettingsFields(repeated[0], map[string]any{
		"mod": RepeatSection(func(s *config_parser.Section) error {
			count++
			var item struct {
				A int `plugin:"a"`
			}
			return DecodeSettings(s, &item)
		}),
	})
	if err != nil || count != 2 {
		t.Fatalf("RepeatSection count=%d err=%v", count, err)
	}
}

func TestDecodeSettingsRejectsInvalidInputWithoutValues(t *testing.T) {
	for _, source := range []string{
		"enabled:true enabled:false",
		"unknown:'private-value'",
		"enabled:'private-value'",
		"enabled:source(private-value)",
		"enabled:true [name:'private-value']",
		"nested { token:'private-value' }",
		"'private-value'",
	} {
		t.Run(source, func(t *testing.T) {
			sections, err := config_parser.Parse("fixture { " + source + " }")
			if err != nil {
				t.Fatal(err)
			}
			var target struct {
				Enabled bool `plugin:"enabled"`
			}
			if err := DecodeSettings(sections[0], &target); err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("invalid or unsafe diagnostic: %v", err)
			}
		})
	}
}

func TestDecodeSettingsRejectsInvalidDefinitions(t *testing.T) {
	var nilTarget *struct{}
	for _, target := range []any{
		nil,
		nilTarget,
		struct{}{},
		new(1),
		&struct{ Untagged bool }{},
		&struct {
			hidden bool `plugin:"enabled"`
		}{},
		&struct {
			First  bool `plugin:"enabled"`
			Second bool `plugin:"enabled"`
		}{},
		&struct {
			Enabled bool `plugin:"enabled" default:"private-value"`
		}{},
		&struct {
			BadRules string `plugin:"_"`
		}{},
	} {
		if err := DecodeSettings(&config_parser.Section{}, target); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Fatalf("invalid target %T: %v", target, err)
		}
	}
	if err := DecodeSettings(nil, &struct{}{}); err == nil {
		t.Fatal("accepted a missing configuration section")
	}
}
