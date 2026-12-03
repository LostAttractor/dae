// SPDX-License-Identifier: AGPL-3.0-only

package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/terminaltext"
)

// Render draws the complete Moon TUI frame onto s.
func (a *App) Render(s *Screen) {
	w, h := s.Width(), s.Height()
	s.Clear(DefaultStyle())
	if w < 24 || h < 8 {
		s.PutTruncated(0, 0, w, "Terminal too small for Moon UI (min 24x8)", DefaultStyle().WithFG(ColorYellow))
		return
	}

	a.renderHeader(s, w)
	a.renderTabBar(s, w)

	bodyTop := 2
	bodyH := h - 3 // 2 header lines + 1 footer line
	if a.promptError != "" {
		bodyH--
		s.PutTruncated(0, h-2, w, a.promptError, DefaultStyle().WithFG(ColorYellow))
	} else if a.inputMode == InputExportPrompt && a.view == ViewL7 {
		bodyH--
		label := "Bodies off  ·  Tab to include captured bodies"
		if a.exportBodies {
			label = "Bodies on   ·  Tab to omit captured bodies"
		}
		s.PutTruncated(0, h-2, w, label, DefaultStyle().WithFG(ColorHiCyan))
	}
	if bodyH < 3 {
		bodyH = 3
	}

	switch a.view {
	case ViewStats:
		a.renderStatsView(s, 0, bodyTop, w, bodyH)
	default:
		a.renderSplitWorkspace(s, 0, bodyTop, w, bodyH)
	}

	a.renderFooter(s, w, h-1)

	if a.inputMode == InputHelp {
		a.renderHelpOverlay(s, w, h)
	}
}

func (a *App) renderHeader(s *Screen, w int) {
	barBg := DefaultStyle().WithBG(235).WithFG(ColorHiWhite)
	s.FillRect(0, 0, w, 1, ' ', barBg)

	x := 0
	badge := DefaultStyle().WithBG(ColorCyan).WithFG(ColorBlack).WithBold()
	x += s.PutString(x, 0, 8, " MOON ", badge)
	x++

	ep := cmp.Or(a.cfg.Endpoint, "local")
	x += s.PutTruncated(x, 0, max(10, min(28, w/4)), ep, barBg.WithFG(ColorWhite))
	if a.generation > 0 {
		x += s.PutString(x, 0, 12, fmt.Sprintf(" gen:%d", a.generation), barBg.WithFG(ColorGray))
	}

	// Stream status pill
	x++
	var stLabel string
	var stStyle Style
	switch a.streamState {
	case StreamLive:
		stLabel = " ● LIVE "
		stStyle = DefaultStyle().WithBG(ColorGreen).WithFG(ColorBlack).WithBold()
	case StreamPaused:
		if a.pausedDropped > 0 {
			stLabel = fmt.Sprintf(" ⏸ PAUSED(+%d, !%d) ", len(a.pausedEvents), a.pausedDropped)
		} else {
			stLabel = fmt.Sprintf(" ⏸ PAUSED(+%d) ", len(a.pausedEvents))
		}
		stStyle = DefaultStyle().WithBG(ColorYellow).WithFG(ColorBlack).WithBold()
	case StreamFailed:
		stLabel = " × STREAM ERROR "
		stStyle = DefaultStyle().WithBG(ColorRed).WithFG(ColorHiWhite).WithBold()
	case StreamReconnecting:
		stLabel = " ↻ RECONNECT "
		stStyle = DefaultStyle().WithBG(ColorRed).WithFG(ColorHiWhite).WithBold()
	default:
		stLabel = " … CONNECTING "
		stStyle = DefaultStyle().WithBG(ColorGray).WithFG(ColorHiWhite)
	}
	x += s.PutString(x, 0, 32, stLabel, stStyle)

	// Capture indicators
	if a.inspectSt != nil && a.inspectSt.Active && x+12 < w {
		x++
		x += s.PutString(x, 0, 14, " L7:ON ", DefaultStyle().WithBG(ColorMagenta).WithFG(ColorHiWhite).WithBold())
	}
	if a.keylogSt != nil && a.keylogSt.Enabled && x+12 < w {
		x++
		x += s.PutString(x, 0, 14, " KEYLOG:ON ", DefaultStyle().WithBG(ColorRed).WithFG(ColorHiWhite).WithBold())
	}
	if a.stats != nil && a.stats.InboundProbes != nil {
		p := a.stats.InboundProbes
		if totalProbes := p.TCPSYNNoLocalListener + p.UDPNoLocalListener + p.BudgetDropped; totalProbes > 0 && x+16 < w {
			x++
			x += s.PutString(x, 0, 18, fmt.Sprintf(" PROBES:%d ", totalProbes), DefaultStyle().WithBG(ColorYellow).WithFG(ColorBlack).WithBold())
		}
	}

	// Right-aligned live throughput & flow counts
	var rightParts []string
	if a.stats != nil {
		sm := a.stats.Summary
		rightParts = append(rightParts, fmt.Sprintf("↑%s/s ↓%s/s", fmtBytes(sm.UploadRateBPS), fmtBytes(sm.DownloadRateBPS)))
		rightParts = append(rightParts, fmt.Sprintf("active:%d", sm.ActiveConnections))
	}
	rightParts = append(rightParts, fmt.Sprintf("flows:%d", len(a.flows)))
	rightStr := strings.Join(rightParts, " · ") + " "
	rw := DisplayWidth(rightStr)
	if x+rw+1 <= w {
		s.PutString(w-rw, 0, rw, rightStr, barBg.WithFG(ColorHiCyan))
	}
}

func (a *App) renderTabBar(s *Screen, w int) {
	bg := DefaultStyle().WithBG(236).WithFG(ColorWhite)
	s.FillRect(0, 1, w, 1, ' ', bg)

	x := 1
	tabs := []struct {
		key  string
		mode ViewMode
		cnt  int
	}{
		{"1", ViewFlows, len(a.flows)},
		{"2", ViewL7, len(a.l7.rows)},
		{"3", ViewDNS, len(a.dns.rows)},
		{"4", ViewStats, -1},
	}
	for _, tab := range tabs {
		label := fmt.Sprintf(" [%s] %s ", tab.key, tab.mode.Name())
		if tab.cnt > 0 {
			label = fmt.Sprintf(" [%s] %s(%d) ", tab.key, tab.mode.Name(), tab.cnt)
		}
		st := bg.WithFG(ColorGray)
		if a.view == tab.mode {
			st = DefaultStyle().WithBG(ColorBlue).WithFG(ColorHiWhite).WithBold()
		}
		x += s.PutString(x, 1, w-x, label, st)
		x++
	}

	// Active filter & sort badges on the right — scoped to the active view so
	// the filter bar always matches the current tab's REST query & SSE stream.
	var chips []string
	chips = append(chips, "win:"+a.window)
	switch a.view {
	case ViewFlows, ViewStats:
		if a.view == ViewFlows {
			dir := "↓"
			if a.order == "asc" {
				dir = "↑"
			}
			chips = append(chips, "sort:"+a.sortBy+dir)
		}
		if a.activeOnly {
			chips = append(chips, "ACTIVE")
		}
		if a.mitmOnly {
			chips = append(chips, "MITM")
		}
		if a.inboundOnly {
			chips = append(chips, "INBOUND")
		}
		if a.flowQuickFilter != "" {
			chips = append(chips, "/"+a.flowQuickFilter)
		}
		if a.exprFilter != "" {
			chips = append(chips, "-e:"+a.exprFilter)
		}
	case ViewL7:
		if a.l7QuickFilter != "" {
			chips = append(chips, "/"+a.l7QuickFilter)
		}
	case ViewDNS:
		if a.dnsQuickFilter != "" {
			chips = append(chips, "/"+a.dnsQuickFilter)
		}
	}
	chipStr := strings.Join(chips, " · ") + " "
	avail := w - x - 1
	if avail > 8 {
		cw := min(DisplayWidth(chipStr), avail)
		s.PutTruncated(w-cw, 1, cw, chipStr, bg.WithFG(ColorYellow))
	}
}

func (a *App) renderSplitWorkspace(s *Screen, x, y, w, h int) {
	switch a.split {
	case SplitNone:
		a.lastListRows = max(1, h-1)
		a.renderListPane(s, x, y, w, h)
	case SplitFull:
		a.lastListRows = max(1, h-1)
		a.renderInspectorPane(s, x, y, w, h)
	case SplitBottom:
		listH := max(4, (h*55)/100)
		inspH := h - listH
		if inspH < 5 {
			inspH = min(5, h-3)
			listH = h - inspH
		}
		a.lastListRows = max(1, listH-1)
		a.renderListPane(s, x, y, w, listH)
		a.renderInspectorPane(s, x, y+listH, w, inspH)
	case SplitRight:
		if w < 70 {
			// Fallback gracefully to bottom split on narrow terminals.
			listH := max(4, (h*55)/100)
			a.lastListRows = max(1, listH-1)
			a.renderListPane(s, x, y, w, listH)
			a.renderInspectorPane(s, x, y+listH, w, h-listH)
			return
		}
		listW := (w * 56) / 100
		inspW := w - listW - 1
		a.lastListRows = max(1, h-1)
		a.renderListPane(s, x, y, listW, h)
		s.DrawVLine(x+listW, y, h, '│', DefaultStyle().WithFG(ColorGray))
		a.renderInspectorPane(s, x+listW+1, y, inspW, h)
	}
}

func (a *App) renderListPane(s *Screen, x, y, w, h int) {
	switch a.view {
	case ViewFlows:
		a.renderFlowsList(s, x, y, w, h)
	case ViewL7:
		a.renderL7List(s, x, y, w, h)
	case ViewDNS:
		a.renderDNSList(s, x, y, w, h)
	}
}

func (a *App) renderFlowsList(s *Screen, x, y, w, h int) {
	hdrStyle := DefaultStyle().WithFG(ColorCyan).WithBold().WithUnderline()
	if a.focus == FocusList {
		hdrStyle = DefaultStyle().WithFG(ColorHiCyan).WithBold().WithUnderline()
	}
	s.FillRect(x, y, w, 1, ' ', hdrStyle)

	// Responsive column layout
	wide := w >= 115
	medium := w >= 80
	colTime := 8
	colProto := 5
	colVerdict := 14
	colIface := 16
	colTraffic := 15
	colDur := 6
	colFlags := 4
	fixed := colTime + 1 + colProto + 1 + colVerdict + 1 + colTraffic + 1 + colDur + 1 + colFlags + 3
	if wide {
		fixed += colIface + 1
	}
	if !medium {
		colTraffic = 11
		colVerdict = 10
		fixed = colTime + 1 + colProto + 1 + colVerdict + 1 + colTraffic + 3
	}
	rem := max(16, w-fixed)
	colSrc := max(10, (rem*38)/100)
	colDst := max(12, rem-colSrc)
	if wide && colSrc > 26 {
		colDst += colSrc - 26
		colSrc = 26
	}

	cx := x
	s.PutString(cx, y, colTime, "TIME", hdrStyle)
	cx += colTime + 1
	s.PutString(cx, y, colVerdict, "VERDICT", hdrStyle)
	cx += colVerdict + 1
	s.PutString(cx, y, colSrc, "SOURCE", hdrStyle)
	cx += colSrc + 2
	s.PutString(cx, y, colDst, "DESTINATION", hdrStyle)
	cx += colDst + 1
	if wide {
		s.PutString(cx, y, colIface, "IFACE", hdrStyle)
		cx += colIface + 1
	}
	s.PutString(cx, y, colProto, "PROTO", hdrStyle)
	cx += colProto + 1
	s.PutString(cx, y, colTraffic, "TRAFFIC", hdrStyle)
	if medium {
		cx += colTraffic + 1
		s.PutString(cx, y, colDur, "DUR", hdrStyle)
		cx += colDur + 1
		s.PutString(cx, y, colFlags, "FLG", hdrStyle)
	}

	if len(a.flows) == 0 {
		msg := "No matching flows yet. Waiting for traffic..."
		if a.flowQuickFilter != "" || a.exprFilter != "" || a.activeOnly || a.mitmOnly || a.inboundOnly {
			msg = "No flows match the active filter. Press 'c' to clear."
		}
		s.PutTruncated(x+2, y+2, w-4, msg, DefaultStyle().WithFG(ColorGray))
		return
	}

	rows := h - 1
	a.clampSelection()
	for i := range rows {
		idx := a.flowScroll + i
		if idx >= len(a.flows) {
			break
		}
		f := a.flows[idx]
		rowY := y + 1 + i
		selected := idx == a.flowSel
		base := DefaultStyle()
		if selected {
			if a.focus == FocusList {
				base = DefaultStyle().WithBG(238).WithFG(ColorHiWhite).WithBold()
			} else {
				base = DefaultStyle().WithBG(236).WithFG(ColorWhite)
			}
			s.FillRect(x, rowY, w, 1, ' ', base)
		} else if f.State == "closed" {
			base = DefaultStyle().WithFG(ColorGray)
		}

		ts := f.UpdatedAt
		if ts.IsZero() {
			ts = f.StartedAt
		}
		verdictText, vStyle := flowVerdictBadge(f, base)
		src := formatSource(f)
		dst := formatDest(f)
		proto := cmp.Or(f.L7Protocol, f.Protocol)
		traffic := fmt.Sprintf("↑%s ↓%s", fmtBytesCompact(f.UploadBytes), fmtBytesCompact(f.DownloadBytes))
		dur := fmtDurMS(f.DurationMS)
		flags := flowFlags(f)

		cx = x
		s.PutString(cx, rowY, colTime, ts.Format("15:04:05"), base.WithDim())
		cx += colTime + 1
		s.PutTruncated(cx, rowY, colVerdict, verdictText, vStyle)
		cx += colVerdict + 1
		s.PutTruncated(cx, rowY, colSrc, src, base)
		cx += colSrc
		s.PutString(cx, rowY, 2, "→ ", base.WithFG(ColorGray))
		cx += 2
		s.PutTruncated(cx, rowY, colDst, dst, base.WithFG(ColorHiWhite))
		cx += colDst + 1
		if wide {
			s.PutTruncated(cx, rowY, colIface, cmp.Or(formatFlowIfacePath(f), "-"), base.WithFG(ColorGray))
			cx += colIface + 1
		}
		s.PutTruncated(cx, rowY, colProto, proto, base.WithFG(ColorCyan))
		cx += colProto + 1
		s.PutTruncated(cx, rowY, colTraffic, traffic, base)
		if medium {
			cx += colTraffic + 1
			s.PutRight(cx, rowY, colDur, dur, base.WithDim())
			cx += colDur + 1
			flagSt := base.WithFG(ColorYellow).WithBold()
			s.PutString(cx, rowY, colFlags, flags, flagSt)
		}
	}
}

func (a *App) renderL7List(s *Screen, x, y, w, h int) {
	hdrStyle := DefaultStyle().WithFG(ColorHiCyan).WithBold().WithUnderline()
	s.FillRect(x, y, w, 1, ' ', hdrStyle)

	colTime, colMethod, colStatus, colProto, colSize, colDur := 8, 7, 6, 7, 9, 7
	fixed := colTime + 1 + colMethod + 1 + colStatus + 1 + colProto + 1 + colSize + 1 + colDur + 2
	colTarget := max(14, w-fixed)

	cx := x
	s.PutString(cx, y, colTime, "TIME", hdrStyle)
	cx += colTime + 1
	s.PutString(cx, y, colMethod, "METHOD", hdrStyle)
	cx += colMethod + 1
	s.PutString(cx, y, colStatus, "STATUS", hdrStyle)
	cx += colStatus + 1
	s.PutString(cx, y, colProto, "PROTO", hdrStyle)
	cx += colProto + 1
	s.PutString(cx, y, colTarget, "HOST + PATH", hdrStyle)
	cx += colTarget + 1
	s.PutString(cx, y, colSize, "SIZE", hdrStyle)
	cx += colSize + 1
	s.PutString(cx, y, colDur, "DUR", hdrStyle)

	if len(a.l7.rows) == 0 {
		msg := "No L7 HTTP/WS/gRPC exchanges captured yet. Press 'I' to enable MITM inspect."
		if a.l7QuickFilter != "" {
			msg = "No L7 exchanges match the active filter. Press 'c' to clear."
		}
		s.PutTruncated(x+2, y+2, w-4, msg, DefaultStyle().WithFG(ColorGray))
		return
	}

	rows := h - 1
	a.clampSelection()
	for i := range rows {
		idx := a.l7Scroll + i
		if idx >= len(a.l7.rows) {
			break
		}
		ex := a.l7.at(idx)
		rowY := y + 1 + i
		selected := idx == a.l7Sel
		base := DefaultStyle()
		if selected {
			base = DefaultStyle().WithBG(238).WithFG(ColorHiWhite).WithBold()
			s.FillRect(x, rowY, w, 1, ' ', base)
		}

		statusStr := strconv.Itoa(ex.Status)
		if ex.Status == 0 {
			statusStr = cmp.Or(ex.Outcome, "-")
		}
		stStyle := base
		switch {
		case ex.Status >= 500 || ex.Outcome == "error":
			stStyle = base.WithFG(ColorHiRed).WithBold()
		case ex.Status >= 400:
			stStyle = base.WithFG(ColorYellow).WithBold()
		case ex.Status >= 300:
			stStyle = base.WithFG(ColorCyan)
		case ex.Status >= 200:
			stStyle = base.WithFG(ColorGreen)
		}
		target := ex.Host + ex.Path
		if ex.PluginMutated {
			target = "* " + target
		}

		cx = x
		s.PutString(cx, rowY, colTime, ex.StartedAt.Format("15:04:05"), base.WithDim())
		cx += colTime + 1
		s.PutTruncated(cx, rowY, colMethod, ex.Method, base.WithFG(ColorHiBlue).WithBold())
		cx += colMethod + 1
		s.PutTruncated(cx, rowY, colStatus, statusStr, stStyle)
		cx += colStatus + 1
		s.PutTruncated(cx, rowY, colProto, shortL7Proto(ex.Protocol, ex.Kind), base.WithFG(ColorMagenta))
		cx += colProto + 1
		s.PutTruncated(cx, rowY, colTarget, target, base)
		cx += colTarget + 1
		s.PutRight(cx, rowY, colSize, fmtBytesCompact(uint64(max(0, ex.ResponseBytes))), base)
		cx += colSize + 1
		s.PutRight(cx, rowY, colDur, fmt.Sprintf("%.0fms", ex.DurationMS), base.WithDim())
	}
}

func (a *App) renderDNSList(s *Screen, x, y, w, h int) {
	hdrStyle := DefaultStyle().WithFG(ColorHiCyan).WithBold().WithUnderline()
	s.FillRect(x, y, w, 1, ' ', hdrStyle)

	colTime, colClient, colType, colRCode, colDur := 8, 16, 6, 9, 7
	fixed := colTime + 1 + colClient + 1 + colType + 1 + colRCode + 1 + colDur + 3
	rem := max(20, w-fixed)
	colQName := max(12, (rem*48)/100)
	colAns := max(8, rem-colQName)

	cx := x
	s.PutString(cx, y, colTime, "TIME", hdrStyle)
	cx += colTime + 1
	s.PutString(cx, y, colClient, "CLIENT", hdrStyle)
	cx += colClient + 1
	s.PutString(cx, y, colQName, "QNAME", hdrStyle)
	cx += colQName + 1
	s.PutString(cx, y, colType, "TYPE", hdrStyle)
	cx += colType + 1
	s.PutString(cx, y, colRCode, "RCODE", hdrStyle)
	cx += colRCode + 1
	s.PutString(cx, y, colAns, "ANSWERS", hdrStyle)
	cx += colAns + 1
	s.PutString(cx, y, colDur, "DUR", hdrStyle)

	if len(a.dns.rows) == 0 {
		msg := "No DNS queries observed yet."
		if a.dnsQuickFilter != "" {
			msg = "No DNS queries match the active filter. Press 'c' to clear."
		}
		s.PutTruncated(x+2, y+2, w-4, msg, DefaultStyle().WithFG(ColorGray))
		return
	}

	rows := h - 1
	a.clampSelection()
	for i := range rows {
		idx := a.dnsScroll + i
		if idx >= len(a.dns.rows) {
			break
		}
		q := a.dns.at(idx)
		rowY := y + 1 + i
		selected := idx == a.dnsSel
		base := DefaultStyle()
		if selected {
			base = DefaultStyle().WithBG(238).WithFG(ColorHiWhite).WithBold()
			s.FillRect(x, rowY, w, 1, ' ', base)
		}
		rcStyle := base.WithFG(ColorGreen)
		if q.RCode != "" && q.RCode != "NOERROR" {
			rcStyle = base.WithFG(ColorYellow).WithBold()
		}
		if q.Error != "" || q.RCode == "SERVFAIL" {
			rcStyle = base.WithFG(ColorHiRed).WithBold()
		}
		client := cmp.Or(q.Hostname, q.ClientIP, q.ClientMAC, "-")
		ans := strings.Join(q.AnswerIPs, ", ")
		if ans == "" && len(q.Answers) > 0 {
			ans = q.Answers[0].Value
		}
		if ans == "" {
			ans = cmp.Or(q.Error, "-")
		}

		cx = x
		s.PutString(cx, rowY, colTime, q.Timestamp.Format("15:04:05"), base.WithDim())
		cx += colTime + 1
		s.PutTruncated(cx, rowY, colClient, client, base)
		cx += colClient + 1
		s.PutTruncated(cx, rowY, colQName, q.QName, base.WithFG(ColorHiWhite))
		cx += colQName + 1
		s.PutTruncated(cx, rowY, colType, q.QType, base.WithFG(ColorCyan))
		cx += colType + 1
		s.PutTruncated(cx, rowY, colRCode, cmp.Or(q.RCode, "-"), rcStyle)
		cx += colRCode + 1
		s.PutTruncated(cx, rowY, colAns, ans, base)
		cx += colAns + 1
		s.PutRight(cx, rowY, colDur, fmt.Sprintf("%.1fms", q.DurationMS), base.WithDim())
	}
}

func (a *App) renderInspectorPane(s *Screen, x, y, w, h int) {
	if h < 3 || w < 16 {
		return
	}
	borderStyle := DefaultStyle().WithFG(ColorGray)
	if a.focus == FocusInspector {
		borderStyle = DefaultStyle().WithFG(ColorHiCyan)
	}
	s.DrawHLine(x, y, w, '─', borderStyle)

	var tabs []string
	var title string
	switch a.view {
	case ViewFlows:
		tabs = []string{"Overview", "Network & Rule", "DNS & Evidence", "L7"}
		title = "Flow " + a.inspFlowID
	case ViewL7:
		tabs = []string{"Request", "Response", "Timings & Plugins", "WS / gRPC"}
		title = "L7 " + a.inspL7ID
	case ViewDNS:
		tabs = []string{"Query Details"}
		title = "DNS Inspector"
	}

	cx := x + 1
	cx += s.PutString(cx, y, min(22, w/3), " "+title+" ", DefaultStyle().WithFG(ColorHiWhite).WithBold())
	for i, t := range tabs {
		st := DefaultStyle().WithFG(ColorGray)
		if i == a.inspTab%len(tabs) {
			st = DefaultStyle().WithBG(ColorCyan).WithFG(ColorBlack).WithBold()
		}
		if cx+len(t)+3 >= w {
			break
		}
		cx += s.PutString(cx, y, w-cx, " "+t+" ", st)
		cx++
	}

	lines := a.buildInspectorLines(w - 2)
	contentH := h - 1
	maxScroll := max(0, len(lines)-contentH)
	a.inspScroll = min(a.inspScroll, maxScroll)

	for i := range contentH {
		idx := a.inspScroll + i
		if idx >= len(lines) {
			break
		}
		ln := lines[idx]
		s.PutTruncated(x+1, y+1+i, w-2, ln.text, ln.style)
	}
}

type styledLine struct {
	text  string
	style Style
}

func (a *App) buildInspectorLines(width int) []styledLine {
	if a.inspLoading {
		return []styledLine{{text: "Loading details...", style: DefaultStyle().WithFG(ColorYellow)}}
	}
	if a.inspErr != "" {
		return []styledLine{{text: "Error: " + a.inspErr, style: DefaultStyle().WithFG(ColorHiRed)}}
	}
	switch a.view {
	case ViewFlows:
		return a.buildFlowInspectorLines()
	case ViewL7:
		return a.buildL7InspectorLines(width)
	case ViewDNS:
		return a.buildDNSInspectorLines()
	}
	return nil
}

func (a *App) buildFlowInspectorLines() []styledLine {
	var f api.FlowRecord
	if a.inspFlow != nil {
		f = a.inspFlow.Flow
	} else if sel, ok := a.selectedFlow(); ok {
		f = sel
	} else {
		return []styledLine{{text: "No flow selected.", style: DefaultStyle().WithFG(ColorGray)}}
	}

	kv := func(k, v string, st Style) styledLine {
		return styledLine{text: fmt.Sprintf("%-16s %s", k+":", v), style: st}
	}
	sec := func(title string) styledLine {
		return styledLine{text: "── " + title + " ──", style: DefaultStyle().WithFG(ColorHiCyan).WithBold()}
	}
	plain := DefaultStyle()
	dim := DefaultStyle().WithFG(ColorGray)

	switch a.inspTab % 4 {
	case 0: // Overview
		dirSuffix := ""
		if f.Direction != "" {
			dirSuffix = " · " + f.Direction
		}
		out := []styledLine{
			kv("Flow ID", fmt.Sprintf("%s (state=%s · %s · %s%s)", f.ID, f.State, f.Protocol, f.Datapath, dirSuffix), plain),
			kv("Source", fmt.Sprintf("%s:%d (%s)", f.SourceIP, f.SourcePort, cmp.Or(f.Hostname, f.MAC, "-")), plain),
			kv("Destination", fmt.Sprintf("%s:%d  domain=%s  sni=%s", f.DestIP, f.DestPort, cmp.Or(f.Domain, "-"), cmp.Or(f.SNI, "-")), plain.WithFG(ColorHiWhite)),
			kv("Verdict", fmt.Sprintf("%s · outbound=%s · node=%s", f.Verdict, cmp.Or(f.Outbound, "-"), cmp.Or(f.NodeName, "-")), plain.WithFG(ColorCyan)),
			kv("Traffic", fmt.Sprintf("↑%s (%s/s)  ↓%s (%s/s)  dur=%s", fmtBytes(f.UploadBytes), fmtBytes(f.UploadRateBPS), fmtBytes(f.DownloadBytes), fmtBytes(f.DownloadRateBPS), fmtDurMS(f.DurationMS)), plain),
		}
		if iface := formatFlowIfacePath(f); iface != "" {
			out = append(out, kv("Interfaces", iface, plain.WithFG(ColorCyan)))
		}
		if f.NATDestIP != "" {
			natDst := f.NATDestIP
			if f.NATDestPort > 0 {
				natDst = fmt.Sprintf("%s:%d", natDst, f.NATDestPort)
			}
			out = append(out, kv("DNAT Original", fmt.Sprintf("%s → %s:%d", natDst, f.DestIP, f.DestPort), plain.WithFG(ColorYellow)))
		}
		if f.ProcessName != "" || f.PID > 0 {
			out = append(out, kv("Process", fmt.Sprintf("%s (pid %d)", cmp.Or(f.ProcessName, "-"), f.PID), plain))
		}
		if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
			out = append(out, kv("Destination Geo", fmt.Sprintf("%s %s · AS%d %s", f.DestGeo.CountryCode, f.DestGeo.City, f.DestGeo.ASN, f.DestGeo.ASOrg), plain))
		}
		if f.MITM || f.L7Count > 0 || f.ALPN != "" || f.TLSVersion != "" {
			tlsPart := ""
			if f.TLSVersion != "" {
				tlsPart = " · tls=" + f.TLSVersion
				if f.TLSCipher != "" {
					tlsPart += "/" + f.TLSCipher
				}
			}
			out = append(out, kv("TLS / L7", fmt.Sprintf("mitm=%v · alpn=%s · l7=%s (%d)%s", f.MITM, cmp.Or(f.ALPN, "-"), cmp.Or(f.L7Protocol, "-"), f.L7Count, tlsPart), plain.WithFG(ColorMagenta)))
		}
		if f.DNSMS > 0 || f.DialMS > 0 || f.TTFBMS > 0 {
			out = append(out, kv("Latencies", fmt.Sprintf("dns=%.1fms · dial=%.1fms · ttfb=%.1fms", f.DNSMS, f.DialMS, f.TTFBMS), plain.WithFG(ColorCyan)))
		}
		if a.inspFlow != nil && a.inspFlow.Keylog != nil && a.inspFlow.Keylog.Available {
			kl := a.inspFlow.Keylog
			out = append(out, kv("TLS Keylog", fmt.Sprintf("%d handshake(s) · legs=%s", kl.HandshakeCount, strings.Join(kl.Legs, ",")), plain.WithFG(ColorYellow)))
		}
		if f.CloseReason != "" {
			out = append(out, kv("Close Reason", f.CloseReason, dim))
		}
		if f.Error != "" {
			out = append(out, kv("Error", f.Error, DefaultStyle().WithFG(ColorHiRed).WithBold()))
		}
		out = append(out, styledLine{text: "Tip: [e] live Explain · [H] inspect this host · [[ / ]] switch tabs · [v] split", style: dim})
		return out

	case 1: // Network & Rule
		var out []styledLine
		if f.Rule != nil && f.Rule.Expression != "" {
			out = append(out, sec("Captured Rule"))
			out = append(out, kv("Expression", f.Rule.Expression, plain.WithFG(ColorHiWhite)))
			out = append(out, kv("Policy / Gen", fmt.Sprintf("%s (gen %d, id=%s)", cmp.Or(f.Rule.Policy, "-"), f.Rule.Generation, cmp.Or(f.Rule.RuleID, "-")), plain))
		}
		if a.inspFlow != nil && a.inspFlow.Network != nil {
			n := a.inspFlow.Network
			out = append(out, sec("Network Context"))
			if n.Direction != "" {
				out = append(out, kv("Direction", n.Direction, plain.WithFG(ColorCyan)))
			}
			out = append(out, kv("Interface", fmt.Sprintf("%s (ifindex %d) / phys %s (%d)", cmp.Or(n.InInterface, "-"), n.IfIndex, cmp.Or(n.PhysInInterface, "-"), n.PhysInIf), plain))
			if n.BridgePort != "" || n.BridgePortIfIndex > 0 {
				bp := fmt.Sprintf("%s (ifindex %d)", cmp.Or(n.BridgePort, "-"), n.BridgePortIfIndex)
				if n.BridgeVLAN > 0 {
					bp += fmt.Sprintf(" · vlan %d", n.BridgeVLAN)
				}
				out = append(out, kv("Bridge Port", bp, plain))
			}
			if n.EgressInterface != "" || n.EgressIfIndex > 0 {
				out = append(out, kv("Egress Interface", fmt.Sprintf("%s (ifindex %d)", cmp.Or(n.EgressInterface, "-"), n.EgressIfIndex), plain))
			}
			if n.NATDestIP != "" {
				natDst := n.NATDestIP
				if n.NATDestPort > 0 {
					natDst = fmt.Sprintf("%s:%d", natDst, n.NATDestPort)
				}
				out = append(out, kv("DNAT Original", natDst, plain.WithFG(ColorYellow)))
			}
			out = append(out, kv("Mark / DSCP", fmt.Sprintf("0x%x / %d · IPv%d · origin=%s", n.Mark, n.DSCP, n.IPVersion, cmp.Or(n.Origin, "-")), plain))
			if n.DialTarget != "" {
				out = append(out, kv("Dial Target", n.DialTarget, plain))
			}
			if n.OriginalOutbound != "" {
				fo := n.OriginalOutbound
				if n.Failover {
					fo += " (failover)"
				}
				out = append(out, kv("Orig Outbound", fo, plain.WithFG(ColorYellow)))
			}
		}
		if a.inspExplain != nil {
			out = append(out, sec("Live Routing Explain"))
			if a.inspExplain.Drifted {
				out = append(out, styledLine{text: "⚠ Config drifted since flow capture", style: DefaultStyle().WithFG(ColorYellow).WithBold()})
			}
			if a.inspExplain.Explain != nil {
				d := a.inspExplain.Explain.Current.Decision
				out = append(out, kv("Live Verdict", fmt.Sprintf("%s → %s (complete=%v)", d.Verdict, cmp.Or(d.Outbound, "-"), d.Complete), plain.WithFG(ColorGreen)))
			}
			for _, step := range a.inspExplain.L7PluginSteps {
				out = append(out, styledLine{text: fmt.Sprintf("  plugin %s (%s): %s (%.1fms) %s", step.InstanceID, step.Type, step.Action, step.DurationMS, cmp.Or(step.RewrittenURL, step.Error)), style: plain})
			}
		} else {
			out = append(out, styledLine{text: "Press 'e' to run live routing Explain against current rules.", style: dim})
		}
		return out

	case 2: // DNS & Evidence
		var out []styledLine
		if a.inspFlow == nil {
			return []styledLine{{text: "Loading correlated DNS...", style: dim}}
		}
		out = append(out, sec(fmt.Sprintf("Correlated DNS (%d)", len(a.inspFlow.DNSQueries))))
		for _, q := range a.inspFlow.DNSQueries {
			out = append(out, styledLine{
				text:  fmt.Sprintf("%s %-5s %-8s %s → %s (%.1fms via %s)", q.Timestamp.Format("15:04:05"), q.QType, q.RCode, q.QName, strings.Join(q.AnswerIPs, ","), q.DurationMS, cmp.Or(q.Upstream, q.Protocol)),
				style: plain,
			})
		}
		if len(a.inspFlow.DomainEvidence) > 0 {
			out = append(out, sec(fmt.Sprintf("Domain Registry Evidence (%d)", len(a.inspFlow.DomainEvidence))))
			for _, ev := range a.inspFlow.DomainEvidence {
				st := "active"
				if ev.Stale {
					st = "stale"
				}
				out = append(out, styledLine{
					text:  fmt.Sprintf("  %-30s %-16s ttl=%ds (%s) [%s]", ev.Domain, ev.IP, ev.TTLSeconds, st, strings.Join(ev.Sources, ",")),
					style: plain,
				})
			}
		}
		return out

	default: // L7 exchanges for flow
		if a.inspFlow == nil {
			return []styledLine{{text: "Loading L7 exchanges...", style: dim}}
		}
		if len(a.inspFlow.L7Exchanges) == 0 {
			return []styledLine{{text: "No L7 exchanges captured for this flow. Press 'H' to inspect this host.", style: dim}}
		}
		out := []styledLine{sec(fmt.Sprintf("L7 Exchanges (%d)", len(a.inspFlow.L7Exchanges)))}
		for _, ex := range a.inspFlow.L7Exchanges {
			out = append(out, styledLine{
				text:  fmt.Sprintf("%s %-6s %3d %-7s %s%s  %s (%.1fms)", ex.StartedAt.Format("15:04:05"), ex.Method, ex.Status, ex.Protocol, ex.Host, ex.Path, fmtBytesCompact(uint64(max(0, ex.ResponseBytes))), ex.DurationMS),
				style: plain,
			})
		}
		return out
	}
}

func (a *App) buildL7InspectorLines(width int) []styledLine {
	if a.inspL7 == nil {
		if ex, ok := a.selectedL7(); ok {
			return []styledLine{
				{text: fmt.Sprintf("%s %s (%s) → %d", ex.Method, ex.URL, ex.Protocol, ex.Status), style: DefaultStyle().WithFG(ColorHiWhite)},
				{text: "Loading exchange details...", style: DefaultStyle().WithFG(ColorGray)},
			}
		}
		return []styledLine{{text: "No L7 exchange selected.", style: DefaultStyle().WithFG(ColorGray)}}
	}
	d := a.inspL7
	ex := d.Exchange
	plain := DefaultStyle()
	dim := DefaultStyle().WithFG(ColorGray)
	sec := func(title string) styledLine {
		return styledLine{text: "── " + title + " ──", style: DefaultStyle().WithFG(ColorHiCyan).WithBold()}
	}

	switch a.inspTab % 4 {
	case 0: // Request
		out := []styledLine{
			{text: fmt.Sprintf("%s %s %s", ex.Method, ex.URL, ex.Protocol), style: DefaultStyle().WithFG(ColorHiWhite).WithBold()},
		}
		if ex.TLSClientRandom != "" {
			out = append(out, styledLine{text: "TLS ClientRandom: " + ex.TLSClientRandom, style: dim})
		}
		out = append(out, sec(fmt.Sprintf("Request Headers (%d)", len(d.RequestHeaders))))
		for _, h := range d.RequestHeaders {
			val := h.Value
			st := plain
			if h.Redacted {
				st = DefaultStyle().WithFG(ColorYellow)
			}
			out = append(out, styledLine{text: fmt.Sprintf("  %s: %s", h.Name, val), style: st})
		}
		if a.inspBody != nil && a.inspBody.Request != nil {
			out = append(out, sec(fmt.Sprintf("Request Body (%s, %d/%d B)", a.inspBody.Request.Encoding, a.inspBody.Request.CapturedBytes, a.inspBody.Request.RawBytes)))
			for line := range strings.SplitSeq(terminaltext.Plain(a.inspBody.Request.Data), "\n") {
				out = append(out, styledLine{text: "  " + line, style: plain})
			}
		} else if ex.HasRequestBody {
			out = append(out, styledLine{text: "Press 'b' to load captured request/response bodies.", style: dim})
		}
		return out

	case 1: // Response
		out := []styledLine{
			{text: fmt.Sprintf("%s %d (%s) · %s · %s", ex.Protocol, ex.Status, ex.Outcome, cmp.Or(ex.ContentType, "-"), fmtBytes(uint64(max(0, ex.ResponseBytes)))), style: DefaultStyle().WithFG(ColorHiWhite).WithBold()},
		}
		out = append(out, sec(fmt.Sprintf("Response Headers (%d)", len(d.ResponseHeaders))))
		for _, h := range d.ResponseHeaders {
			st := plain
			if h.Redacted {
				st = DefaultStyle().WithFG(ColorYellow)
			}
			out = append(out, styledLine{text: fmt.Sprintf("  %s: %s", h.Name, h.Value), style: st})
		}
		if len(d.ResponseTrailers) > 0 {
			out = append(out, sec("Response Trailers"))
			for _, h := range d.ResponseTrailers {
				out = append(out, styledLine{text: fmt.Sprintf("  %s: %s", h.Name, h.Value), style: dim})
			}
		}
		if a.inspBody != nil && a.inspBody.Response != nil {
			out = append(out, sec(fmt.Sprintf("Response Body (%s, %d/%d B)", a.inspBody.Response.Encoding, a.inspBody.Response.CapturedBytes, a.inspBody.Response.RawBytes)))
			for line := range strings.SplitSeq(terminaltext.Plain(a.inspBody.Response.Data), "\n") {
				out = append(out, styledLine{text: "  " + line, style: plain})
			}
		} else if ex.HasResponseBody {
			out = append(out, styledLine{text: "Press 'b' to load captured request/response bodies.", style: dim})
		}
		return out

	case 2: // Timings & Plugins
		t := d.Timings
		total := max(ex.DurationMS, t.TLSMS+t.PluginReqMS+t.DialMS+t.TTFBMS+t.PluginRespMS+t.TransferMS)
		barW := max(10, min(32, width-34))
		bar := func(label string, ms float64, c Color) styledLine {
			filled := 0
			if total > 0 && ms > 0 {
				filled = max(1, int((ms/total)*float64(barW)))
			}
			return styledLine{
				text:  fmt.Sprintf("  %-14s %7.1fms  %s", label, ms, strings.Repeat("█", min(filled, barW))),
				style: DefaultStyle().WithFG(c),
			}
		}
		out := []styledLine{
			sec(fmt.Sprintf("Timing Waterfall (total %.1fms)", ex.DurationMS)),
			bar("TLS Handshake", t.TLSMS, ColorMagenta),
			bar("Plugin Req", t.PluginReqMS, ColorYellow),
			bar("Upstream Dial", t.DialMS, ColorBlue),
			bar("TTFB", t.TTFBMS, ColorCyan),
			bar("Plugin Resp", t.PluginRespMS, ColorYellow),
			bar("Transfer", t.TransferMS, ColorGreen),
		}
		if len(d.PluginSteps) > 0 {
			out = append(out, sec(fmt.Sprintf("Plugin Steps (%d)", len(d.PluginSteps))))
			for _, step := range d.PluginSteps {
				out = append(out, styledLine{
					text:  fmt.Sprintf("  %s [%s] %s (%.1fms) %s", step.InstanceID, step.Type, step.Action, step.DurationMS, cmp.Or(step.RewrittenURL, step.Error)),
					style: plain,
				})
				for _, diff := range step.HeaderChanges {
					out = append(out, styledLine{text: fmt.Sprintf("    %s %s header: %s", diff.Side, diff.Action, diff.Name), style: dim})
				}
			}
		}
		return out

	default: // WS / gRPC
		var out []styledLine
		if d.GRPC != nil {
			g := d.GRPC
			out = append(out, sec("gRPC Metadata"))
			out = append(out, styledLine{text: fmt.Sprintf("  %s/%s · status=%s · req=%d resp=%d frames", g.Service, g.Method, g.Status, g.RequestFrames, g.ResponseFrames), style: plain})
			if g.Message != "" {
				out = append(out, styledLine{text: "  message: " + g.Message, style: DefaultStyle().WithFG(ColorYellow)})
			}
		}
		if len(d.WSFrames) > 0 || d.WSRxFrames > 0 || d.WSTxFrames > 0 {
			out = append(out, sec(fmt.Sprintf("WebSocket Frames (tx=%d/%s rx=%d/%s)", d.WSTxFrames, fmtBytes(d.WSTxBytes), d.WSRxFrames, fmtBytes(d.WSRxBytes))))
			for _, fr := range d.WSFrames {
				out = append(out, styledLine{
					text:  fmt.Sprintf("  #%d %s %-6s %dB  %s", fr.Seq, strings.ToUpper(fr.Direction), fr.Opcode, fr.PayloadLen, terminaltext.Compact(fr.Preview)),
					style: plain,
				})
			}
		}
		if len(out) == 0 {
			out = append(out, styledLine{text: "Not a WebSocket or gRPC exchange.", style: dim})
		}
		return out
	}
}

func (a *App) buildDNSInspectorLines() []styledLine {
	q, ok := a.selectedDNS()
	if !ok {
		return []styledLine{{text: "No DNS query selected.", style: DefaultStyle().WithFG(ColorGray)}}
	}
	plain := DefaultStyle()
	out := []styledLine{
		{text: fmt.Sprintf("Query:     %s (%s) → %s in %.1fms", q.QName, q.QType, q.RCode, q.DurationMS), style: DefaultStyle().WithFG(ColorHiWhite).WithBold()},
		{text: fmt.Sprintf("Client:    %s (%s · %s)", cmp.Or(q.Hostname, "-"), cmp.Or(q.ClientIP, "-"), cmp.Or(q.ClientMAC, "-")), style: plain},
		{text: fmt.Sprintf("Upstream:  %s (%s) · outbound=%s · cache=%v", cmp.Or(q.Upstream, "-"), q.Protocol, cmp.Or(q.Outbound, "-"), q.CacheHit), style: plain},
	}
	if q.RuleSummary != "" {
		out = append(out, styledLine{text: "Rule:      " + q.RuleSummary, style: DefaultStyle().WithFG(ColorCyan)})
	}
	if len(q.CNAMEs) > 0 {
		out = append(out, styledLine{text: "CNAMEs:    " + strings.Join(q.CNAMEs, " → "), style: plain})
	}
	for _, ans := range q.Answers {
		out = append(out, styledLine{text: fmt.Sprintf("  %-6s %-32s TTL=%ds", ans.Type, ans.Value, ans.TTL), style: DefaultStyle().WithFG(ColorGreen)})
	}
	if q.Error != "" {
		out = append(out, styledLine{text: "Error:     " + q.Error, style: DefaultStyle().WithFG(ColorHiRed)})
	}
	return out
}

func (a *App) renderStatsView(s *Screen, x, y, w, h int) {
	if a.stats == nil {
		s.PutTruncated(x+2, y+2, w-4, "Waiting for traffic statistics...", DefaultStyle().WithFG(ColorGray))
		return
	}
	st := a.stats
	sm := st.Summary
	row := y

	// KPI strip
	kpi := fmt.Sprintf("Window: %s · Active: %d · Flows: %d (direct %d · proxy %d · block %d · mitm %d · err %d) · Devices: %d · Countries: %d",
		st.Window, sm.ActiveConnections, sm.TotalFlows, sm.DirectFlows, sm.ProxyFlows, sm.BlockedFlows, sm.MITMFlows, sm.ErrorFlows, sm.ActiveDevices, sm.Countries)
	s.PutTruncated(x+1, row, w-2, kpi, DefaultStyle().WithFG(ColorHiWhite).WithBold())
	row++

	rate := fmt.Sprintf("Rate: ↑%s/s  ↓%s/s  ·  Observed: ↑%s  ↓%s",
		fmtBytes(sm.UploadRateBPS), fmtBytes(sm.DownloadRateBPS), fmtBytes(sm.UploadBytes), fmtBytes(sm.DownloadBytes))
	if sm.AvgDialMS > 0 || sm.AvgDNSMS > 0 {
		rate += fmt.Sprintf("  ·  Avg dns %.1fms · dial %.1fms", sm.AvgDNSMS, sm.AvgDialMS)
	}
	if st.DNS != nil && st.DNS.Queries > 0 {
		rate += fmt.Sprintf("  ·  DNS %d (%d err, p95 %.1fms)", st.DNS.Queries, st.DNS.Errors, st.DNS.P95MS)
	}
	s.PutTruncated(x+1, row, w-2, rate, DefaultStyle().WithFG(ColorHiCyan))
	row++
	if sm.InboundFlows > 0 || sm.InboundActiveFlows > 0 || (st.InboundProbes != nil && (st.InboundProbes.TCPSYNNoLocalListener > 0 || st.InboundProbes.UDPNoLocalListener > 0 || st.InboundProbes.BudgetDropped > 0)) {
		inLine := fmt.Sprintf("Inbound: %d flows (%d active) · ↑%s/s ↓%s/s",
			sm.InboundFlows, sm.InboundActiveFlows, fmtBytes(sm.InboundUploadRateBPS), fmtBytes(sm.InboundDownloadRateBPS))
		if p := st.InboundProbes; p != nil && (p.TCPSYNNoLocalListener > 0 || p.UDPNoLocalListener > 0 || p.BudgetDropped > 0) {
			inLine += fmt.Sprintf("  ·  No local socket: syn=%d udp=%d", p.TCPSYNNoLocalListener, p.UDPNoLocalListener)
			if p.BudgetDropped > 0 {
				inLine += fmt.Sprintf(" budget drop=%d", p.BudgetDropped)
			}
		}
		s.PutTruncated(x+1, row, w-2, inLine, DefaultStyle().WithFG(ColorMagenta))
		row++
	}
	row++

	// Throughput sparkline from Series
	if len(st.Series) > 0 && row+2 < y+h {
		sparkW := min(len(st.Series), max(16, w-18))
		points := st.Series[len(st.Series)-sparkW:]
		var maxDown, maxUp uint64
		for _, p := range points {
			maxDown = max(maxDown, p.DownloadBPS)
			maxUp = max(maxUp, p.UploadBPS)
		}
		s.PutString(x+1, row, 14, "↓ Throughput: ", DefaultStyle().WithFG(ColorGreen).WithBold())
		s.PutString(x+15, row, sparkW, renderSparkline(points, maxDown, false), DefaultStyle().WithFG(ColorGreen))
		row++
		s.PutString(x+1, row, 14, "↑ Throughput: ", DefaultStyle().WithFG(ColorCyan).WithBold())
		s.PutString(x+15, row, sparkW, renderSparkline(points, maxUp, true), DefaultStyle().WithFG(ColorCyan))
		row += 2
	}

	// Top-K tables side-by-side when wide, or tabbed when narrow
	if row >= y+h-2 {
		return
	}
	remH := y + h - row
	if w >= 96 {
		colW := (w - 4) / 2
		a.renderTopTable(s, x+1, row, colW, remH/2, "Top Domains", st.TopDomains)
		a.renderTopTable(s, x+2+colW, row, colW, remH/2, "Top Outbounds & Nodes", append(slices.Clone(st.TopOutbounds), st.TopNodes...))
		row2 := row + remH/2 + 1
		if row2 < y+h-2 {
			a.renderTopTable(s, x+1, row2, colW, y+h-row2, "Top Devices", st.TopDevices)
			a.renderGeoTable(s, x+2+colW, row2, colW, y+h-row2, st.Geo)
		}
		return
	}

	// Narrow screen: cycle breakdown with [ / ]
	switch a.statsTab % 6 {
	case 0:
		a.renderTopTable(s, x+1, row, w-2, remH, "Top Domains ([ / ] cycle)", st.TopDomains)
	case 1:
		a.renderTopTable(s, x+1, row, w-2, remH, "Top Outbounds ([ / ] cycle)", st.TopOutbounds)
	case 2:
		a.renderTopTable(s, x+1, row, w-2, remH, "Top Nodes ([ / ] cycle)", st.TopNodes)
	case 3:
		a.renderTopTable(s, x+1, row, w-2, remH, "Top Devices ([ / ] cycle)", st.TopDevices)
	case 4:
		a.renderTopTable(s, x+1, row, w-2, remH, "Top Rules ([ / ] cycle)", st.TopRules)
	default:
		a.renderGeoTable(s, x+1, row, w-2, remH, st.Geo)
	}
}

func (a *App) renderTopTable(s *Screen, x, y, w, h int, title string, entries []api.ObserveTopEntry) {
	if h < 2 || w < 20 {
		return
	}
	s.PutTruncated(x, y, w, "── "+title+" ──", DefaultStyle().WithFG(ColorHiCyan).WithBold())
	for i := range min(h-1, len(entries)) {
		e := entries[i]
		nameW := max(8, w-24)
		s.PutTruncated(x, y+1+i, nameW, e.Label, DefaultStyle())
		stats := fmt.Sprintf("%4d ↑%-6s ↓%-6s", e.Flows, fmtBytesCompact(e.UploadBytes), fmtBytesCompact(e.DownloadBytes))
		s.PutRight(x+nameW, y+1+i, w-nameW, stats, DefaultStyle().WithFG(ColorGray))
	}
}

func (a *App) renderGeoTable(s *Screen, x, y, w, h int, geo []api.ObserveGeoStat) {
	if h < 2 || w < 20 {
		return
	}
	s.PutTruncated(x, y, w, "── Top Countries ──", DefaultStyle().WithFG(ColorHiCyan).WithBold())
	for i := range min(h-1, len(geo)) {
		g := geo[i]
		nameW := max(8, w-24)
		s.PutTruncated(x, y+1+i, nameW, fmt.Sprintf("%s (%s)", g.CountryName, g.CountryCode), DefaultStyle())
		stats := fmt.Sprintf("%4d ↑%-6s ↓%-6s", g.Flows, fmtBytesCompact(g.UploadBytes), fmtBytesCompact(g.DownloadBytes))
		s.PutRight(x+nameW, y+1+i, w-nameW, stats, DefaultStyle().WithFG(ColorGray))
	}
}

func (a *App) renderFooter(s *Screen, w, y int) {
	bg := DefaultStyle().WithBG(235).WithFG(ColorWhite)
	s.FillRect(0, y, w, 1, ' ', bg)

	if a.inputMode == InputQuickFilter || a.inputMode == InputExprFilter || a.inputMode == InputExportPrompt {
		prompt := fmt.Sprintf(" %s: ", a.promptLabel)
		px := s.PutString(0, y, min(24, w/2), prompt, DefaultStyle().WithBG(ColorCyan).WithFG(ColorBlack).WithBold())
		text := string(a.inputBuf)
		before := string(a.inputBuf[:a.inputCursor])
		px += s.PutString(px, y, w-px, before, bg.WithFG(ColorHiWhite))
		curCh := " "
		after := ""
		if a.inputCursor < len(a.inputBuf) {
			curCh = string(a.inputBuf[a.inputCursor : a.inputCursor+1])
			after = string(a.inputBuf[a.inputCursor+1:])
		}
		px += s.PutString(px, y, max(0, w-px), curCh, DefaultStyle().WithBG(ColorHiWhite).WithFG(ColorBlack))
		if after != "" && px < w {
			s.PutTruncated(px, y, w-px, after, bg.WithFG(ColorHiWhite))
		}
		_ = text
		return
	}

	if a.requestError != "" {
		s.PutTruncated(0, y, w, " "+a.requestError, bg.WithFG(ColorYellow).WithBold())
		return
	}

	if a.toast != "" && time.Now().Before(a.toastExp) {
		st := DefaultStyle().WithBG(ColorGreen).WithFG(ColorBlack).WithBold()
		if a.toastWarn {
			st = DefaultStyle().WithBG(ColorYellow).WithFG(ColorBlack).WithBold()
		}
		s.PutTruncated(0, y, w, " "+a.toast+" ", st)
		return
	}

	hints := " j/k:move  Enter:inspect  /:filter  f:expr  Space:pause  a:active  i:inbound  m:mitm  s/S:sort  w:win  I:L7  K:keylog  W:export  ?:help  q:quit"
	s.PutTruncated(0, y, w, hints, bg.WithFG(ColorGray))
}

func (a *App) renderHelpOverlay(s *Screen, w, h int) {
	boxW := min(w-4, 78)
	boxH := min(h-4, 22)
	if boxW < 30 || boxH < 10 {
		return
	}
	bx := (w - boxW) / 2
	by := (h - boxH) / 2
	bg := DefaultStyle().WithBG(234).WithFG(ColorWhite)
	s.FillRect(bx, by, boxW, boxH, ' ', bg)
	s.DrawBox(bx, by, boxW, boxH, "Moon Interactive CLI — Keybindings (Esc/? to close)", bg.WithFG(ColorHiCyan), bg.WithFG(ColorHiWhite).WithBold())

	helpLines := []string{
		"NAVIGATION                         FILTERING & SORTING",
		"  j / k / ↑ / ↓   Move selection     /       Quick filter (dir:inbound in:br-lan)",
		"  PgUp / PgDn     Half-page scroll   f       Routing expression (-e)",
		"  g / G           Top / Bottom       a/i/m   Toggle active / inbound / MITM",
		"  1 / 2 / 3 / 4   Flows/L7/DNS/Stats c       Clear all filters",
		"  Enter / Esc     Open/close detail  s / S   Cycle sort field / flip asc-desc",
		"  Tab             Switch pane focus  w       Cycle time window (1m..all)",
		"  v               Cycle split mode",
		"  [ / ] or h / l  Inspector tabs     CAPTURE, INSPECT & EXPORT",
		"                                     Space/p Pause / resume live stream",
		"INSPECTOR ACTIONS                    x       Clear local buffer",
		"  e   Live Explain selected flow     I       Toggle dynamic MITM L7 inspect",
		"  H   Add flow host to L7 inspect    K       Toggle TLS keylog capture",
		"  b   Fetch captured L7 bodies       W       Export current view",
		"  r   Force refresh / reconnect      q       Quit",
	}
	for i, line := range helpLines {
		if by+1+i >= by+boxH-1 {
			break
		}
		st := bg
		if i == 0 || i == 10 {
			st = bg.WithFG(ColorHiCyan).WithBold()
		}
		s.PutTruncated(bx+2, by+1+i, boxW-4, line, st)
	}
}

func flowVerdictBadge(f api.FlowRecord, base Style) (string, Style) {
	label := f.Verdict
	if f.Direction == "inbound" {
		label = "IN/" + label
	}
	if f.Outbound != "" && f.Outbound != f.Verdict {
		label += " " + f.Outbound
	}
	if f.NodeName != "" {
		label += "/" + f.NodeName
	}
	switch f.Verdict {
	case "direct":
		if f.Direction == "inbound" {
			return label, base.WithFG(ColorMagenta)
		}
		return label, base.WithFG(ColorGreen)
	case "proxy":
		return label, base.WithFG(ColorCyan)
	case "block":
		return label, base.WithFG(ColorHiRed).WithBold()
	case "mitm":
		return label, base.WithFG(ColorYellow)
	default:
		return label, base
	}
}

func formatFlowIfacePath(f api.FlowRecord) string {
	inIf := cmp.Or(f.IngressInterface, f.Interface)
	if f.BridgePort != "" {
		bp := f.BridgePort
		if f.BridgeVLAN > 0 {
			bp = fmt.Sprintf("%s.%d", bp, f.BridgeVLAN)
		}
		if inIf != "" && inIf != bp {
			inIf += "/" + bp
		} else {
			inIf = bp
		}
	}
	switch {
	case inIf != "" && f.EgressInterface != "":
		return inIf + " → " + f.EgressInterface
	case inIf != "":
		return inIf
	case f.EgressInterface != "":
		return "→ " + f.EgressInterface
	default:
		return ""
	}
}

func formatSource(f api.FlowRecord) string {
	host := cmp.Or(f.Hostname, f.SourceIP)
	if f.ProcessName != "" {
		return host + " (" + f.ProcessName + ")"
	}
	return host
}

func formatDest(f api.FlowRecord) string {
	host := cmp.Or(f.Domain, f.SNI, f.DestIP)
	if f.DestPort > 0 {
		host = fmt.Sprintf("%s:%d", host, f.DestPort)
	}
	if f.DestGeo != nil && f.DestGeo.CountryCode != "" {
		host += " [" + f.DestGeo.CountryCode + "]"
	}
	return host
}

func flowFlags(f api.FlowRecord) string {
	var b [4]byte
	n := 0
	if f.Direction == "inbound" {
		b[n] = 'I'
		n++
	}
	if f.MITM {
		b[n] = 'M'
		n++
	}
	if f.HasKeylog {
		b[n] = 'K'
		n++
	}
	if f.Error != "" || f.CloseReason == "error" || f.CloseReason == "rst" {
		b[n] = '!'
		n++
	}
	if n == 0 {
		return "-"
	}
	return string(b[:n])
}

func shortL7Proto(proto, kind string) string {
	switch kind {
	case "websocket":
		return "ws"
	case "grpc":
		return "grpc"
	}
	switch proto {
	case "HTTP/1.1":
		return "h1"
	case "HTTP/2.0":
		return "h2"
	case "HTTP/3.0":
		return "h3"
	default:
		return cmp.Or(proto, kind, "-")
	}
}

var sparkBlocks = []rune("▁▂▃▄▅▆▇█")

func renderSparkline(points []api.ObserveSeriesPoint, maxVal uint64, upload bool) string {
	var b strings.Builder
	for _, p := range points {
		v := p.DownloadBPS
		if upload {
			v = p.UploadBPS
		}
		if maxVal == 0 || v == 0 {
			b.WriteRune(sparkBlocks[0])
			continue
		}
		idx := int((v * uint64(len(sparkBlocks)-1)) / maxVal)
		b.WriteRune(sparkBlocks[min(idx, len(sparkBlocks)-1)])
	}
	return b.String()
}

func fmtBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fGiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func fmtBytesCompact(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func fmtDurMS(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return (time.Duration(ms) * time.Millisecond).Round(100 * time.Millisecond).String()
}
