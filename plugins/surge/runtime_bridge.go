// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/pkg/membuffer"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	log "github.com/sirupsen/logrus"
	"golang.org/x/text/encoding/unicode"
)

// scriptExecution belongs to one invocation. HTTP goroutines only send events;
// host calls and callbacks update this state on the invocation's goroutine.
type scriptExecution struct {
	httpWorkers                        sync.WaitGroup
	runtime                            *Runtime
	ctx                                context.Context
	client                             *http.Client
	timeout                            time.Duration
	dom                                *runtimeDOM
	events                             chan runtimeEvent
	timers                             []runtimeTimer
	httpCancels                        map[int]context.CancelFunc
	result                             *Result
	bodyMemory                         *membuffer.Budget
	bodyLimit                          int64
	bodyError                          error
	moduleName, scriptName, scriptType string
	sessionID                          string
	scope                              ScriptScope
}

type runtimeEvent struct {
	id     int
	data   string
	memory membuffer.Reservation
}

type runtimeTimer struct {
	id       int
	when     time.Time
	delay    time.Duration
	interval bool
	firing   bool // Keeps an executing interval's timer slot reserved.
}

const maxScriptLogText = 4096

func (s *scriptExecution) log(level log.Level, parts ...string) {
	if s.runtime.opts.Logger == nil || !s.runtime.opts.Logger.Logger.IsLevelEnabled(level) {
		return
	}
	var text strings.Builder
	truncated := false
	for i, part := range parts {
		if i > 0 {
			if text.Len() == maxScriptLogText {
				truncated = true
				break
			}
			text.WriteByte(' ')
		}
		value, cut := truncateScriptText(part, maxScriptLogText-text.Len())
		text.WriteString(value)
		if cut {
			truncated = true
			break
		}
	}
	entry := s.runtime.opts.Logger.WithFields(log.Fields{"script": s.scriptName, "module": s.moduleName, "session_id": s.sessionID, "scope": s.scope.name(), "mac": s.scope.deviceName()})
	if truncated {
		entry = entry.WithField("truncated", true)
	}
	entry.Log(level, text.String())
}

func (s *scriptExecution) hostCall(args []string) (any, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	arg := func(i int) string {
		if i >= len(args) {
			return ""
		}
		return args[i]
	}
	switch arg(0) {
	case "url":
		return runtimeURL(arg(1), arg(2), arg(3), arg(4))
	case "ungzip":
		value, err := runtimeUngzip(s.ctx, arg(1), min(s.runtime.opts.MemoryLimit/4, 32<<20))
		if err != nil {
			return nil, nil
		}
		return value, nil
	case "dom":
		return s.dom.call(arg(1), arg(2), arg(3))
	case "done":
		if s.result == nil {
			result, err := decodeScriptResult([]byte(arg(1)), s.bodyMemory, s.bodyLimit)
			if err != nil {
				s.bodyError = err
				return nil, err
			}
			s.result = result
		}
		return nil, nil
	case "log":
		level, err := log.ParseLevel(arg(1))
		if err != nil || level < log.ErrorLevel {
			return nil, errors.New("invalid script log level")
		}
		s.log(level, arg(2))
		return nil, nil
	case "notify":
		s.runtime.notifications.add(surgeapi.SurgeNotification{
			Scope: s.scope.name(), MAC: s.scope.deviceName(), Module: s.moduleName, Script: s.scriptName, ScriptType: s.scriptType,
			Title: arg(1), Subtitle: arg(2), Body: arg(3),
		})
		s.log(log.InfoLevel, arg(1), arg(2), arg(3))
		return nil, nil
	case "read":
		return s.runtime.data.read(s.ctx, s.scope, arg(1))
	case "write":
		return s.runtime.data.write(s.ctx, s.scope, arg(1), arg(2), arg(3) == "delete"), nil
	case "encode":
		return base64.StdEncoding.EncodeToString([]byte(arg(1))), nil
	case "decode":
		data, err := base64.StdEncoding.DecodeString(arg(1))
		if err != nil {
			return nil, err
		}
		text := string(data)
		if !utf8.Valid(data) {
			if arg(2) == "fatal" {
				return nil, errors.New("invalid UTF-8 data")
			}
			// Web decoding replaces each ill-formed subsequence separately.
			// ToValidUTF8 collapses adjacent invalid bytes into one replacement.
			text, err = unicode.UTF8.NewDecoder().String(text)
			if err != nil {
				return nil, err
			}
		}
		if arg(3) != "keep-bom" {
			text = strings.TrimPrefix(text, "\ufeff")
		}
		return text, nil
	case "timer":
		if len(s.timers) >= 64 {
			return nil, errors.New("too many pending script timers")
		}
		id, _ := strconv.Atoi(arg(1))
		ms, parseErr := strconv.ParseInt(arg(2), 10, 64)
		if parseErr != nil || ms < 0 {
			ms = 0
		}
		ms = min(ms, s.timeout.Milliseconds()+1)
		delay := time.Duration(ms) * time.Millisecond
		s.timers = append(s.timers, runtimeTimer{
			id:       id,
			when:     time.Now().Add(delay),
			delay:    delay,
			interval: arg(3) == "interval",
		})
		return nil, nil
	case "clear-timer":
		id, _ := strconv.Atoi(arg(1))
		for i := range s.timers {
			if s.timers[i].id == id {
				s.timers = append(s.timers[:i], s.timers[i+1:]...)
				break
			}
		}
		return nil, nil
	case "cancel-http":
		id, _ := strconv.Atoi(arg(1))
		if cancel := s.httpCancels[id]; cancel != nil {
			cancel()
		}
		return nil, nil
	case "http":
		if len(s.httpCancels) >= 20 {
			return nil, errors.New("script HTTP request limit exceeded")
		}
		id, _ := strconv.Atoi(arg(1))
		spec := arg(2)
		ctx, cancel := context.WithCancel(s.ctx)
		s.httpCancels[id] = cancel
		s.httpWorkers.Go(func() {
			defer cancel()
			data, memory, err := scriptHTTP(ctx, s.client, spec, min(s.runtime.opts.MemoryLimit/4, 32<<20), s.bodyMemory)
			if err != nil {
				failure, _ := json.Marshal(map[string]any{"error": err.Error()})
				data = string(failure)
			}
			select {
			case s.events <- runtimeEvent{id: id, data: data, memory: memory}:
			case <-s.ctx.Done():
				memory.Close()
			}
		})
		return nil, nil
	default:
		return nil, errors.New("unknown script host operation")
	}
}

func (s *scriptExecution) waitResult(vm scriptVM) (*Result, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		if err := vm.ExecutePendingJobs(); err != nil {
			return nil, fmt.Errorf("execute Surge script promise: %w", err)
		}
		if s.result != nil {
			return s.result, nil
		}
		var timerC <-chan time.Time
		next := -1
		for i := range s.timers {
			if s.timers[i].firing {
				continue
			}
			if next == -1 || s.timers[i].when.Before(s.timers[next].when) {
				next = i
			}
		}
		if next >= 0 {
			wait := max(time.Until(s.timers[next].when), 0)
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				timer.Reset(wait)
			}
			timerC = timer.C
		}
		var event runtimeEvent
		firingIntervalID := 0
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-timerC:
			t := &s.timers[next]
			event = runtimeEvent{id: t.id, data: "null"}
			if t.interval {
				// Keep the interval in s.timers while its callback executes so
				// its timer quota slot remains reserved until cleared or done.
				t.firing = true
				firingIntervalID = t.id
			} else {
				s.timers = append(s.timers[:next], s.timers[next+1:]...)
			}
		case event = <-s.events:
			delete(s.httpCancels, event.id)
		}
		if timer != nil {
			timer.Stop()
		}
		err := vm.Dispatch(event.id, event.data)
		event.memory.Close()
		if err != nil {
			return nil, fmt.Errorf("execute Surge script callback: %w", err)
		}
		if firingIntervalID != 0 && s.result == nil {
			for i := range s.timers {
				if s.timers[i].id == firingIntervalID {
					s.timers[i].firing = false
					s.timers[i].when = time.Now().Add(s.timers[i].delay)
					break
				}
			}
		}
	}
}
