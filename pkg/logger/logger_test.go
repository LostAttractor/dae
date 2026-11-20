package logger

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

func TestSetLoggerRendersStableNonTTYFormat(t *testing.T) {
	standard := log.StandardLogger()
	oldLevel := standard.Level
	oldFormatter := standard.Formatter
	oldOutput := standard.Out
	defer func() {
		standard.SetLevel(oldLevel)
		standard.SetFormatter(oldFormatter)
		standard.SetOutput(oldOutput)
	}()

	standard.SetOutput(&bytes.Buffer{})
	SetLogger("info", false, nil)
	entry := &log.Entry{
		Logger: standard,
		Data: log.Fields{
			"action":      "forward",
			"application": "dns",
			"component":   "test",
			"destination": "10.0.0.1:53",
			"network":     "udp4",
			"source":      "10.0.0.2:1234",
		},
		Time:    time.Date(2026, time.August, 14, 1, 2, 3, 0, time.UTC),
		Level:   log.InfoLevel,
		Message: "route",
	}

	rendered, err := standard.Formatter.Format(entry)
	if err != nil {
		t.Fatal(err)
	}
	want := "time=2026-08-14 01:02:03 level=info msg=route network=udp4 application=dns action=forward source=10.0.0.2:1234 destination=10.0.0.1:53 component=test\n"
	if string(rendered) != want {
		t.Fatalf("rendered log = %q, want %q", rendered, want)
	}
	entry.Data["datapath"] = "kernel"
	want = strings.Replace(want, "msg=route ", "msg=route datapath=kernel ", 1)
	entry.Data["source"], entry.Data["destination"] = "laptop:1234", "router:53"
	entry.Data["source_ip"], entry.Data["destination_ip"] = "10.0.0.2:1234", "10.0.0.1:53"
	want = strings.Replace(want, "source=10.0.0.2:1234 destination=10.0.0.1:53", "source=laptop:1234 destination=router:53 source_ip=10.0.0.2:1234 destination_ip=10.0.0.1:53", 1)
	entry.Data["plugin_instance"] = "personal"
	for _, disableTimestamp := range []bool{false, true} {
		SetLogger("info", disableTimestamp, nil)
		rendered, err = standard.Formatter.Format(entry)
		if err != nil {
			t.Fatal(err)
		}
		timestamp := "time=2026-08-14 01:02:03 "
		wantInstance := "plugin_instance=personal " + strings.TrimPrefix(want, timestamp)
		if !disableTimestamp {
			wantInstance = timestamp + wantInstance
		}
		if string(rendered) != wantInstance {
			t.Fatalf("instance context must precede severity and message: %q, want %q", rendered, wantInstance)
		}
	}
}

func TestSetLoggerPreservesSpecialCharacters(t *testing.T) {
	standard := log.StandardLogger()
	oldLevel := standard.Level
	oldFormatter := standard.Formatter
	oldOutput := standard.Out
	defer func() {
		standard.SetLevel(oldLevel)
		standard.SetFormatter(oldFormatter)
		standard.SetOutput(oldOutput)
	}()

	standard.SetOutput(&bytes.Buffer{})
	SetLogger("info", true, nil)
	entry := &log.Entry{
		Logger: standard,
		Data: log.Fields{
			"detail": "field \"value\"\tindented",
			"error":  errors.New(`compile routing: routing block "main": compile routing block "application": predicate functions require arguments`),
		},
		Level:   log.InfoLevel,
		Message: "message \"value\"\tindented\nnext line",
	}

	rendered, err := standard.Formatter.Format(entry)
	if err != nil {
		t.Fatal(err)
	}
	want := "level=info msg=message \"value\"\tindented\nnext line detail=field \"value\"\tindented" +
		` error=compile routing: routing block "main": compile routing block "application": predicate functions require arguments` + "\n"
	if string(rendered) != want {
		t.Fatalf("rendered log = %q, want %q", rendered, want)
	}
}

func TestTextFormatterRemovesExternalTerminalControls(t *testing.T) {
	const payload = "remote\x1b]52;c;YWJj\a\r\u009b2J"
	for _, color := range []bool{false, true} {
		f := NewTextFormatter(true).(*textFormatter)
		f.base.ForceColors = color
		entry := &log.Entry{Logger: log.New(), Level: log.InfoLevel, Message: payload,
			Data: log.Fields{"module": payload, "error": errors.New(payload)}}
		got, err := f.Format(entry)
		if err != nil {
			t.Fatal(err)
		}
		// Only the formatter's own coloring may survive in TTY output.
		plain := strings.ReplaceAll(strings.ReplaceAll(string(got), "\x1b[36m", ""), "\x1b[0m", "")
		if strings.ContainsAny(plain, "\x1b\a\r\u009b") || strings.Count(plain, "remote") != 3 {
			t.Fatalf("unsafe or missing log text: %q", got)
		}
		if entry.Message != payload || entry.Data["module"] != payload {
			t.Fatal("text formatter mutated structured log data")
		}
	}
}

type logStringValue string

func (v logStringValue) String() string { return string(v) }

type logFormattedValue struct{}

func (logFormattedValue) String() string { return "unused String method" }
func (logFormattedValue) Format(s fmt.State, _ rune) {
	fmt.Fprint(s, "formatted \x1b[31mvalue\x1b[0m")
}

func TestTextFormatterFieldValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
		want  string
	}{
		{"string", "ordinary text", "ordinary text"},
		{"empty", "", ""},
		{"unicode", "中文🙂", "中文🙂"},
		{"controls", "re\x1b[31mmote\x1b[0m\r", "remote"},
		{"invalid UTF-8", "a\xffb", "a\ufffdb"},
		{"integer", uint32(1234), "1234"},
		{"boolean", true, "true"},
		{"nil", nil, "<nil>"},
		{"bytes", []byte("hi"), "[104 105]"},
		{"error", errors.New("bad\rvalue"), "badvalue"},
		{"stringer", logStringValue("re\x1b[31mmote\x1b[0m"), "remote"},
		{"formatter", logFormattedValue{}, "formatted value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, color := range []bool{false, true} {
				f := NewTextFormatter(true).(*textFormatter)
				f.base.ForceColors = color
				const key = "de\x1b[31mtail\x1b[0m\nname"
				entry := &log.Entry{Logger: log.New(), Level: log.InfoLevel, Message: "check",
					Data: log.Fields{key: test.value}}
				want := "level=info msg=check detail name=" + test.want + "\n"
				if color {
					want = "\x1b[36mINFO\x1b[0m check \x1b[36mdetail name\x1b[0m=" + test.want + "\n"
				}
				got, err := f.Format(entry)
				if err != nil || string(got) != want {
					t.Fatalf("color=%v: got %q, %v; want %q", color, got, err, want)
				}
				if len(entry.Data) != 1 || !reflect.DeepEqual(entry.Data[key], test.value) || entry.Message != "check" {
					t.Fatal("formatter changed the original typed fields or message")
				}
			}
		})
	}
}

func TestTextFormatterKeepsReservedFields(t *testing.T) {
	for _, color := range []bool{false, true} {
		formatter := NewTextFormatter(true).(*textFormatter)
		formatter.base.ForceColors = color
		want := "level=info msg=check delta=-12 enabled=true fields.level=notice generation=123\n"
		if color {
			want = "\x1b[36mINFO\x1b[0m check \x1b[36mdelta\x1b[0m=-12 \x1b[36menabled\x1b[0m=true " +
				"\x1b[36mfields.level\x1b[0m=notice \x1b[36mgeneration\x1b[0m=123\n"
		}
		for _, key := range []string{"level", "le\x1b[31mvel\x1b[0m"} {
			fields := log.Fields{key: "notice", "enabled": true, "delta": int64(-12), "generation": uint32(123)}
			entry := &log.Entry{Logger: log.New(), Level: log.InfoLevel, Message: "check", Data: fields}
			got, err := formatter.Format(entry)
			if err != nil || string(got) != want {
				t.Fatalf("color=%v key=%q: got %q, %v; want %q", color, key, got, err, want)
			}
			if _, ok := entry.Data["fields.level"]; ok || entry.Data[key] != "notice" || entry.Data["generation"] != uint32(123) {
				t.Fatalf("formatter mutated original fields: %v", entry.Data)
			}
		}
	}
}

func BenchmarkTextFormatter(b *testing.B) {
	for _, test := range []struct {
		name, message string
		fields        log.Fields
	}{
		{"Route", "route", log.Fields{
			"network": "tcp4", "action": "forward", "source": "192.0.2.1:1234",
			"destination": "198.51.100.2:443", "interface": "lan0", "outbound": "direct",
			"direction": "lan_ingress", "datapath": "kernel", "reason": "policy",
			"generation": uint32(123), "profile_id": uint32(5), "mark": uint32(0),
		}},
		{"Diagnostic", "Read kernel route event ring", log.Fields{
			"error": errors.New("bad \x1b[31mrecord\x1b[0m"), "interface": "lan0", "generation": uint32(123),
		}},
	} {
		b.Run(test.name, func(b *testing.B) {
			formatter := NewTextFormatter(false)
			entry := &log.Entry{Logger: log.New(), Level: log.InfoLevel, Message: test.message,
				Data: test.fields, Buffer: new(bytes.Buffer), Time: time.Date(2026, time.August, 14, 1, 2, 3, 0, time.UTC)}
			b.ReportAllocs()
			for b.Loop() {
				entry.Buffer.Reset()
				if _, err := formatter.Format(entry); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
