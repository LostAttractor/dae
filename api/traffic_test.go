// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"testing"
	"time"
)

func TestNormalizeTrafficWindow(t *testing.T) {
	tests := []struct {
		raw      string
		wantWin  string
		wantDur  time.Duration
		wantStep int
		wantErr  bool
	}{
		{raw: "", wantWin: TrafficWindow1m, wantDur: time.Minute, wantStep: 5},
		{raw: "1m", wantWin: TrafficWindow1m, wantDur: time.Minute, wantStep: 5},
		{raw: " 1M ", wantWin: TrafficWindow1m, wantDur: time.Minute, wantStep: 5},
		{raw: "15m", wantWin: TrafficWindow15m, wantDur: 15 * time.Minute, wantStep: 10},
		{raw: "1h", wantWin: TrafficWindow1h, wantDur: time.Hour, wantStep: 60},
		{raw: "24h", wantWin: TrafficWindow24h, wantDur: 24 * time.Hour, wantStep: 600},
		{raw: "all", wantErr: true},
		{raw: "5m", wantErr: true},
		{raw: "7d", wantErr: true},
	}
	for _, tc := range tests {
		win, dur, step, err := NormalizeTrafficWindow(tc.raw)
		if tc.wantErr {
			if err == nil || !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("NormalizeTrafficWindow(%q): err=%v, want ErrInvalidWindow", tc.raw, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeTrafficWindow(%q): unexpected err=%v", tc.raw, err)
		}
		if win != tc.wantWin || dur != tc.wantDur || step != tc.wantStep {
			t.Fatalf("NormalizeTrafficWindow(%q) = (%q, %v, %d), want (%q, %v, %d)",
				tc.raw, win, dur, step, tc.wantWin, tc.wantDur, tc.wantStep)
		}
	}
}

func TestNormalizeObserveWindow(t *testing.T) {
	tests := []struct {
		raw      string
		wantWin  string
		wantDur  time.Duration
		wantStep int
		wantAll  bool
		wantErr  bool
	}{
		{raw: "", wantWin: TrafficWindow1m, wantDur: time.Minute, wantStep: 5, wantAll: false},
		{raw: "1m", wantWin: TrafficWindow1m, wantDur: time.Minute, wantStep: 5, wantAll: false},
		{raw: "15m", wantWin: TrafficWindow15m, wantDur: 15 * time.Minute, wantStep: 10, wantAll: false},
		{raw: "1h", wantWin: TrafficWindow1h, wantDur: time.Hour, wantStep: 60, wantAll: false},
		{raw: "24h", wantWin: TrafficWindow24h, wantDur: 24 * time.Hour, wantStep: 600, wantAll: false},
		{raw: "all", wantWin: ObserveWindowAll, wantDur: 0, wantStep: 600, wantAll: true},
		{raw: " ALL ", wantWin: ObserveWindowAll, wantDur: 0, wantStep: 600, wantAll: true},
		{raw: "30m", wantErr: true},
	}
	for _, tc := range tests {
		win, dur, step, all, err := NormalizeObserveWindow(tc.raw)
		if tc.wantErr {
			if err == nil || !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("NormalizeObserveWindow(%q): err=%v, want ErrInvalidWindow", tc.raw, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeObserveWindow(%q): unexpected err=%v", tc.raw, err)
		}
		if win != tc.wantWin || dur != tc.wantDur || step != tc.wantStep || all != tc.wantAll {
			t.Fatalf("NormalizeObserveWindow(%q) = (%q, %v, %d, %v), want (%q, %v, %d, %v)",
				tc.raw, win, dur, step, all, tc.wantWin, tc.wantDur, tc.wantStep, tc.wantAll)
		}
	}
}
