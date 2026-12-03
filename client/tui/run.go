// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
)

type asyncMsg struct {
	gen   uint64
	ctx   context.Context
	apply func(*App)
}

func (m asyncMsg) current(app *App) bool {
	return app.AcceptGen(m.gen) && m.ctx.Err() == nil
}

type streamMsg struct {
	gen uint64
	ev  api.ObserveStreamEvent
}

type stateMsg struct {
	gen uint64
	st  StreamState
	err error
}

func isClientError(err error) bool {
	apiErr, ok := errors.AsType[*apiclient.Error](err)
	return ok && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
}

func refreshResult[T any](resp *T, err error, apply func(*App, *T)) func(*App) {
	return func(a *App) {
		if err == nil {
			apply(a, resp)
		} else if isClientError(err) {
			if a.streamState != StreamFailed {
				a.requestError = err.Error()
			}
		} else {
			a.SetToast(err.Error(), true)
		}
	}
}

// Run opens the terminal in raw alt-screen mode and executes the interactive
// Moon console until the user quits or ctx is canceled.
func Run(ctx context.Context, in io.Reader, out io.Writer, backend Backend, cfg Config) error {
	termSess, err := openTerminal(in, out)
	if err != nil {
		return err
	}
	defer termSess.Close()

	w, h := termSess.Size()
	screen := NewScreen(w, h, cfg.Color)
	app := NewApp(cfg)

	runCtx, cancel := context.WithCancel(ctx)

	keyCh := make(chan KeyEvent, 64)
	stopKeys, err := startTerminalKeys(runCtx, in.(*os.File), keyCh)
	if err != nil {
		cancel()
		return err
	}
	defer func() {
		cancel()
		stopKeys()
	}()

	msgCh := make(chan asyncMsg, 256)
	streamCh := make(chan streamMsg, 256)
	stateCh := make(chan stateMsg, 16)

	var streamMu sync.Mutex
	var streamCancel context.CancelFunc

	startStream := func(gen uint64) {
		streamMu.Lock()
		if streamCancel != nil {
			streamCancel()
		}
		subCtx, subCancel := context.WithCancel(runCtx)
		streamCancel = subCancel
		req := app.StreamRequest()
		streamMu.Unlock()

		go runStreamLoop(subCtx, gen, backend, req, streamCh, stateCh)
	}

	dispatchContext := func(ctx context.Context, gen uint64, fn func(context.Context) func(*App)) {
		go func() {
			apply := fn(ctx)
			if apply == nil {
				return
			}
			select {
			case msgCh <- asyncMsg{gen: gen, ctx: ctx, apply: apply}:
			case <-ctx.Done():
			}
		}()
	}

	dispatch := func(gen uint64, fn func(context.Context) func(*App)) {
		dispatchContext(runCtx, gen, fn)
	}

	var historyCtx context.Context
	var cancelHistory context.CancelFunc
	var historyPending bool
	refreshHistory := func(gen uint64) {
		if cancelHistory != nil {
			cancelHistory()
		}
		historyPending = app.paused
		if historyPending {
			return
		}
		historyCtx, cancelHistory = context.WithCancel(runCtx)
		l7Req := api.L7QueryRequest{Filter: app.EffectiveL7Filter(), Limit: 200}
		dnsReq := api.DNSQueryRequest{Filter: app.EffectiveDNSFilter(), Limit: 200}
		dispatchContext(historyCtx, gen, func(c context.Context) func(*App) {
			resp, err := backend.QueryL7(c, l7Req)
			return refreshResult(resp, err, (*App).ApplyL7Query)
		})
		dispatchContext(historyCtx, gen, func(c context.Context) func(*App) {
			resp, err := backend.QueryDNS(c, dnsReq)
			return refreshResult(resp, err, (*App).ApplyDNSQuery)
		})
	}

	refreshAll := func(gen uint64) {
		flowReq := api.FlowQueryRequest{
			Filter: app.EffectiveFlowFilter(),
			SortBy: app.sortBy,
			Order:  app.order,
			Limit:  cmp.Or(cfg.FlowQueryLimit, 200),
		}
		statsReq := api.ObserveStatsRequest{Window: app.window, TopK: 10, Filter: app.EffectiveFlowFilter()}

		dispatch(gen, func(c context.Context) func(*App) {
			resp, err := backend.QueryFlows(c, flowReq)
			return refreshResult(resp, err, (*App).ApplyFlowQuery)
		})
		dispatch(gen, func(c context.Context) func(*App) {
			resp, err := backend.ObserveStats(c, statsReq)
			return refreshResult(resp, err, (*App).ApplyStats)
		})
		dispatch(gen, func(c context.Context) func(*App) {
			st, err := backend.InspectStatus(c)
			return refreshResult(st, err, (*App).ApplyInspectStatus)
		})
		dispatch(gen, func(c context.Context) func(*App) {
			st, err := backend.KeylogStatus(c)
			return refreshResult(st, err, (*App).ApplyKeylogStatus)
		})
		dispatch(gen, func(c context.Context) func(*App) {
			caps, err := backend.ObserveCapabilities(c)
			return refreshResult(caps, err, (*App).ApplyCapabilities)
		})
	}

	reloadGeneration := func() {
		gen := app.NextFilterGen()
		if cancelHistory != nil {
			cancelHistory()
		}
		historyPending = false
		app.SetStreamStateForGen(gen, StreamConnecting)
		refreshAll(gen)
		startStream(gen)
	}

	executeAction := func(act Action) bool {
		switch act.Kind {
		case ActionQuit:
			return true
		case ActionResubscribe:
			reloadGeneration()
		case ActionRefreshAll:
			screen.Invalidate()
			reloadGeneration()
		case ActionLoadFlowExplain:
			id := act.Target
			dispatch(app.FilterGen(), func(c context.Context) func(*App) {
				resp, err := backend.ExplainFlow(c, id, &api.FlowExplainRequest{Detail: "predicates"})
				return func(a *App) { a.ApplyFlowExplain(id, resp, err) }
			})
			if app.inspFlow != nil {
				break
			}
			fallthrough
		case ActionLoadFlowDetail:
			id := act.Target
			dispatch(app.FilterGen(), func(c context.Context) func(*App) {
				resp, err := backend.Flow(c, id)
				return func(a *App) { a.ApplyFlowDetail(id, resp, err) }
			})
		case ActionLoadL7Body:
			id := act.Target
			dispatch(app.FilterGen(), func(c context.Context) func(*App) {
				resp, err := backend.L7Body(c, id)
				return func(a *App) { a.ApplyL7Body(id, resp, err) }
			})
			if app.inspL7 != nil {
				break
			}
			fallthrough
		case ActionLoadL7Detail:
			id := act.Target
			dispatch(app.FilterGen(), func(c context.Context) func(*App) {
				resp, err := backend.L7Exchange(c, id)
				return func(a *App) { a.ApplyL7Detail(id, resp, err) }
			})
		case ActionToggleInspect:
			next := true
			if app.inspectSt != nil && app.inspectSt.Config.Enabled {
				next = false
			}
			dispatch(0, func(c context.Context) func(*App) {
				st, err := backend.UpdateInspect(c, api.InspectUpdateRequest{Enabled: new(next)})
				return func(a *App) {
					if err != nil {
						a.SetToast("Inspect toggle failed: "+err.Error(), true)
						return
					}
					a.ApplyInspectStatus(st)
					if st.Active {
						a.SetToast("MITM L7 inspect enabled", false)
					} else {
						a.SetToast("MITM L7 inspect disabled", false)
					}
				}
			})
		case ActionInspectHost:
			host := act.Target
			dispatch(0, func(c context.Context) func(*App) {
				st, err := backend.UpdateInspect(c, api.InspectUpdateRequest{
					Enabled:  new(true),
					AddHosts: []string{host},
				})
				return func(a *App) {
					if err != nil {
						a.SetToast("Inspect host failed: "+err.Error(), true)
						return
					}
					a.ApplyInspectStatus(st)
					a.SetToast("Enabled MITM L7 inspect for "+host, false)
				}
			})
		case ActionExport:
			snap := act.Export
			if snap == nil {
				return false
			}
			dispatch(0, func(c context.Context) func(*App) {
				err := ExecuteExport(c, snap, backend)
				return func(a *App) {
					if err != nil {
						a.SetToast("Export failed: "+err.Error(), true)
						return
					}
					a.SetToast("Exported to "+snap.Path, false)
				}
			})
		case ActionToggleKeylog:
			next := true
			if app.keylogSt != nil && app.keylogSt.Enabled {
				next = false
			}
			dispatch(0, func(c context.Context) func(*App) {
				st, err := backend.UpdateKeylog(c, api.KeylogUpdateRequest{Enabled: new(next)})
				return func(a *App) {
					if err != nil {
						a.SetToast("Keylog toggle failed: "+err.Error(), true)
						return
					}
					a.ApplyKeylogStatus(st)
					if st.Enabled {
						a.SetToast("TLS keylog capture enabled", false)
					} else {
						a.SetToast("TLS keylog capture disabled", false)
					}
				}
			})
		}
		return false
	}

	initGen := app.FilterGen()
	refreshAll(initGen)
	startStream(initGen)

	// Coalesce high-rate traffic frames to ~30fps.
	renderTicker := time.NewTicker(33 * time.Millisecond)
	defer renderTicker.Stop()

	app.Render(screen)
	if err := screen.Flush(out); err != nil {
		return err
	}
	dirty := false

	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-termSess.ResizeCh():
			nw, nh := termSess.Size()
			screen.Resize(nw, nh)
			dirty = true
		case ev, ok := <-keyCh:
			if !ok {
				return nil
			}
			if executeAction(app.HandleKey(ev)) {
				return nil
			}
			if historyPending && !app.paused {
				refreshHistory(app.FilterGen())
			}
			app.Render(screen)
			if err := screen.Flush(out); err != nil {
				return err
			}
			dirty = false
		case msg := <-msgCh:
			if msg.current(app) {
				if msg.ctx == historyCtx && app.paused {
					historyPending = true
					continue
				}
				msg.apply(app)
				dirty = true
			}
		case st := <-stateCh:
			// SSE only replays flows. Load DNS/L7 after subscribing, or once if startup fails.
			loadHistory := app.streamState == StreamConnecting || st.st == StreamLive
			if app.SetStreamStateForGen(st.gen, st.st) {
				if loadHistory {
					refreshHistory(st.gen)
				}
				if st.err != nil {
					app.requestError = st.err.Error()
				}
				dirty = true
			}
		case ev := <-streamCh:
			if app.ApplyStreamEventForGen(ev.gen, ev.ev) {
				dirty = true
			}
			// Drain up to 64 queued stream events in one batch.
		drain:
			for range 64 {
				select {
				case more := <-streamCh:
					if app.ApplyStreamEventForGen(more.gen, more.ev) {
						dirty = true
					}
				default:
					break drain
				}
			}
		case <-renderTicker.C:
			if dirty {
				app.Render(screen)
				if err := screen.Flush(out); err != nil {
					return err
				}
				dirty = false
			}
		}
	}
}

func runStreamLoop(ctx context.Context, gen uint64, backend Backend, req api.ObserveStreamRequest, out chan<- streamMsg, stateCh chan<- stateMsg) {
	backoff := 250 * time.Millisecond
	lastID := ""
	for {
		if ctx.Err() != nil {
			return
		}
		stream, err := backend.StreamObserve(ctx, req, lastID)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isClientError(err) {
				select {
				case stateCh <- stateMsg{gen: gen, st: StreamFailed, err: err}:
				case <-ctx.Done():
				}
				return
			}
			select {
			case stateCh <- stateMsg{gen: gen, st: StreamReconnecting}:
			case <-ctx.Done():
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}
		backoff = 250 * time.Millisecond
		select {
		case stateCh <- stateMsg{gen: gen, st: StreamLive}:
		case <-ctx.Done():
			_ = stream.Close()
			return
		}
		for {
			ev, err := stream.Next()
			if err != nil {
				if id := stream.LastEventID(); id != "" {
					lastID = id
				}
				_ = stream.Close()
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, io.EOF) {
					select {
					case stateCh <- stateMsg{gen: gen, st: StreamReconnecting}:
					default:
					}
				}
				break
			}
			if id := stream.LastEventID(); id != "" {
				lastID = id
			}
			select {
			case out <- streamMsg{gen: gen, ev: ev}:
			case <-ctx.Done():
				_ = stream.Close()
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

// ExecuteExport writes a snapshotted TUI export atomically via a same-directory
// mode-0600 temp file and rename, preserving any existing destination file on error.
func ExecuteExport(ctx context.Context, snap *ExportSnapshot, backend Backend) error {
	if snap == nil || snap.Path == "" {
		return fmt.Errorf("export path is required")
	}
	clean := filepath.Clean(snap.Path)
	switch strings.ToLower(filepath.Ext(clean)) {
	case ".csv":
		if snap.View != ViewFlows {
			return fmt.Errorf("CSV export is only available for flows")
		}
	case ".har":
		if snap.View != ViewL7 {
			return fmt.Errorf("HAR export is only available for L7 exchanges")
		}
	}
	dir := filepath.Dir(clean)
	tmp, err := os.CreateTemp(dir, ".dae-export-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}

	writeJSONLine := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = tmp.Write(append(b, '\n'))
		return err
	}

	switch snap.View {
	case ViewFlows:
		format := "jsonl"
		if strings.EqualFold(filepath.Ext(snap.Path), ".csv") {
			format = "csv"
		}
		if err := api.WriteFlowRecords(ctx, tmp, snap.Flows, format); err != nil {
			return err
		}
	case ViewL7:
		if backend == nil {
			return fmt.Errorf("export backend unavailable")
		}
		if err := backend.ExportL7(ctx, snap.L7Req, tmp); err != nil {
			return err
		}
	case ViewDNS:
		for _, rec := range snap.DNS {
			if err := writeJSONLine(rec); err != nil {
				return err
			}
		}
	case ViewStats:
		if snap.Stats != nil {
			if err := writeJSONLine(snap.Stats); err != nil {
				return err
			}
		}
	}

	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return err
	}
	renamed = true
	return nil
}
