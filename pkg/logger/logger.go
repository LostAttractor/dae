/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/daeuniverse/dae/pkg/terminaltext"
	log "github.com/sirupsen/logrus"
	"gopkg.in/natefinch/lumberjack.v2"
)

var fieldPriority = map[string]int{
	"time":                    0,
	"plugin_instance":         1,
	"level":                   2,
	"msg":                     3,
	"datapath":                4,
	"network":                 5,
	"application":             6,
	"action":                  7,
	"source":                  8,
	"destination":             9,
	"source_ip":               10,
	"destination_ip":          11,
	"destination_name_source": 12,
	"interface":               13,
	"qname":                   14,
	"qtype":                   15,
}

func sortFields(keys []string) {
	slices.SortFunc(keys, func(a, b string) int {
		left, leftPrioritized := fieldPriority[a]
		right, rightPrioritized := fieldPriority[b]
		if leftPrioritized != rightPrioritized {
			if leftPrioritized {
				return -1
			}
			return 1
		}
		if leftPrioritized && left != right {
			return cmp.Compare(left, right)
		}
		return cmp.Compare(a, b)
	})
}

// NewTextFormatter keeps command diagnostics and daemon logs in the same format.
func NewTextFormatter(disableTimestamp bool) log.Formatter {
	return &textFormatter{base: log.TextFormatter{
		DisableTimestamp: disableTimestamp,
		DisableQuote:     true,
		FullTimestamp:    true,
		TimestampFormat:  "2006-01-02 15:04:05",
		SortingFunc:      sortFields,
	}}
}

type textFormatter struct {
	base log.TextFormatter
}

func (f *textFormatter) Format(entry *log.Entry) ([]byte, error) {
	start := 0
	if entry.Buffer != nil {
		start = entry.Buffer.Len()
	}
	// Sanitize only text output, before logrus adds its own terminal colors.
	// Keep the original message and typed fields intact for other log consumers.
	local := *entry
	local.Message = terminaltext.Plain(entry.Message)
	local.Data = textFields(entry.Data)
	rendered, err := f.base.Format(&local)
	if err != nil || !bytes.HasPrefix(rendered[start:], []byte("\x1b[")) {
		return rendered, err
	}

	// logrus v1.9 formats colored messages with "%-44s ". It offers no switch
	// for this padding. Locate the message from the fixed header configured
	// above, never by searching/trimming user text (which may contain spaces,
	// line breaks, or text identical to a field). Field quoting, ordering,
	// terminal detection and colors remain the responsibility of logrus.
	headerEnd := start + bytes.Index(rendered[start:], []byte("\x1b[0m")) + len("\x1b[0m")
	if !f.base.DisableTimestamp {
		headerEnd += len(local.Time.Format(f.base.TimestampFormat)) + 2 // [timestamp]
	}
	if local.HasCaller() {
		headerEnd += len(fmt.Sprintf("%s:%d %s()", local.Caller.File, local.Caller.Line, local.Caller.Function))
	}
	messageEnd := headerEnd + 1 + len(local.Message)
	// Each field already supplies its own leading space. Remove logrus's extra
	// separator too, including when there are no fields or the message is long.
	padding := max(0, 44-utf8.RuneCountInString(local.Message)) + 1
	copy(rendered[messageEnd:], rendered[messageEnd+padding:])
	rendered = rendered[:len(rendered)-padding]
	if entry.Buffer != nil {
		entry.Buffer.Truncate(len(rendered))
	}
	return rendered, nil
}

func plainField(value any) (any, bool) {
	switch v := value.(type) {
	case string:
		if plain := terminaltext.Plain(v); plain != v {
			return plain, true
		}
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr:
		// logrus and fmt.Sprint render these types identically.
	default:
		return terminaltext.Plain(fmt.Sprint(v)), true
	}
	return value, false
}

func textFields(fields log.Fields) log.Fields {
	// logrus copies Data before resolving field name clashes.
	var sanitized log.Fields
	for key, value := range fields {
		plainKey := terminaltext.Line(key)
		plain, changed := plainField(value)
		if sanitized == nil && (plainKey != key || changed) {
			sanitized = maps.Clone(fields)
		}
		if sanitized != nil {
			if plainKey != key {
				delete(sanitized, key)
			}
			// Write every remaining field in iteration order when sanitized keys collide.
			sanitized[plainKey] = plain
		}
	}
	if sanitized == nil {
		return fields
	}
	return sanitized
}

// EffectiveLevel resolves a configured level, defaulting to info.
func EffectiveLevel(logLevel string) log.Level {
	level, err := log.ParseLevel(logLevel)
	if err != nil {
		return log.InfoLevel
	}
	return level
}

// SetLevel applies the configured level without replacing log output or formatting.
func SetLevel(logLevel string) {
	log.SetLevel(EffectiveLevel(logLevel))
}

func SetLogger(logLevel string, disableTimestamp bool, logFileOpt *lumberjack.Logger) {
	SetLevel(logLevel)
	log.SetFormatter(NewTextFormatter(disableTimestamp))
	if logFileOpt != nil {
		log.SetOutput(logFileOpt)
	}
}
