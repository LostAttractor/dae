import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { TopBreakdownContent, type TopBreakdownRow } from "../src/top-breakdown.tsx";
import {
  computeOverviewInsightGridSpans,
  DEFAULT_OVERVIEW_INSIGHTS_LAYOUT,
  loadOverviewInsightsLayout,
  moveOverviewInsightCard,
  normalizeOverviewInsightsLayout,
  OVERVIEW_INSIGHTS_STORAGE_KEY,
  overviewInsightsLayoutsEqual,
  reorderOverviewInsightCards,
  resetOverviewInsightsLayout,
  saveOverviewInsightsLayout,
  setOverviewInsightCardSize,
  toggleOverviewInsightCard,
  type OverviewInsightCardId,
} from "../src/url-state.ts";

test("rankings share one unit and denominator across visible values, chart marks and tooltips", () => {
  const rows: TopBreakdownRow[] = [
    { key: "a", label: "A", totalBytes: 100, flows: 1, activeFlows: 0 },
    { key: "b", label: "B", totalBytes: 0, flows: 100, activeFlows: 0 },
  ];
  const check = (items: TopBreakdownRow[], unit: string, label: string, first: string, second: string, widths: number[]) => {
    const markup = renderToStaticMarkup(createElement(TopBreakdownContent, { rows: items, emptyText: "No traffic" }));
    const visible = markup.replace(/<[^>]+>/g, "");
    assert.ok(visible.includes(`Share of shown ${unit}`), visible);
    assert.ok(visible.includes(first) && visible.includes(second), visible);
    if (widths.length) assert.ok(markup.includes(label), markup);
    assert.deepEqual([...markup.matchAll(/width:([\d.]+)%/g)].map(match => Number(match[1])), widths);
  };
  check(rows, "bytes", "A: 100 B (100%)", "100 B (100%)", "0 B (0%)", [100]);
  check(rows.map(row => ({ ...row, totalBytes: 0, flows: row.key === "a" ? 3 : 1 })),
    "flows", "A: 3 flows (75%)", "3 flows (75%)", "1 flow (25%)", [75, 25]);
  check(rows.map(row => ({ ...row, totalBytes: 0, flows: 0 })),
    "flows", "", "0 flows (0%)", "0 flows (0%)", []);
});

function createMemoryStorage() {
  const map = new Map<string, string>();
  return {
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    raw: map,
  };
}

function parseXlSpan(cls: string): number {
  const m = cls.match(/xl:col-span-(\d+)/);
  assert.ok(m?.[1], `missing xl:col-span in "${cls}"`);
  return Number(m[1]);
}

function parseMdSpan(cls: string): number {
  const m = cls.match(/md:col-span-(\d+)/);
  assert.ok(m?.[1], `missing md:col-span in "${cls}"`);
  return Number(m[1]);
}

test("Overview insights layout normalizes invalid, partial, and duplicate inputs safely", () => {
  assert.deepEqual(normalizeOverviewInsightsLayout(null), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);
  assert.deepEqual(normalizeOverviewInsightsLayout("broken"), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);

  const normalized = normalizeOverviewInsightsLayout({
    order: ["top", "unknown", "top", "globe"],
    hidden: ["flows", "bogus", "flows"],
    sizes: { globe: "wide", flows: "huge", top: "compact" },
  });
  assert.deepEqual(normalized, {
    order: ["top", "globe", "flows"],
    hidden: ["flows"],
    sizes: { globe: "wide", flows: "compact", top: "compact" },
  });
});

test("Overview insights layout persists cleanly to storage and survives storage errors", () => {
  const storage = createMemoryStorage();
  assert.deepEqual(loadOverviewInsightsLayout(storage), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);

  let layout = resetOverviewInsightsLayout();
  layout = toggleOverviewInsightCard(layout, "flows");
  layout = moveOverviewInsightCard(layout, "top", -1);
  layout = setOverviewInsightCardSize(layout, "globe", "wide");

  assert.equal(saveOverviewInsightsLayout(layout, storage), true);
  assert.ok(storage.raw.has(OVERVIEW_INSIGHTS_STORAGE_KEY));
  const reloaded = loadOverviewInsightsLayout(storage);
  assert.deepEqual(reloaded, layout);
  assert.equal(overviewInsightsLayoutsEqual(reloaded, layout), true);
  assert.equal(overviewInsightsLayoutsEqual(reloaded, DEFAULT_OVERVIEW_INSIGHTS_LAYOUT), false);

  // Corrupted JSON falls back cleanly.
  storage.setItem(OVERVIEW_INSIGHTS_STORAGE_KEY, "{not-json");
  assert.deepEqual(loadOverviewInsightsLayout(storage), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);

  // Throwing storage (e.g. private browsing quota/security errors) never throws.
  const throwingStorage = {
    getItem() {
      throw new Error("denied");
    },
    setItem() {
      throw new Error("quota");
    },
  };
  assert.deepEqual(loadOverviewInsightsLayout(throwingStorage), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);
  assert.equal(saveOverviewInsightsLayout(layout, throwingStorage), false);
});

test("Overview insights toggle, move, drag-reorder, resize, and reset behave predictably", () => {
  const initial = resetOverviewInsightsLayout();
  assert.deepEqual(initial.order, ["globe", "flows", "top"]);
  assert.deepEqual(initial.hidden, []);

  // Toggle hide and show
  const hiddenFlows = toggleOverviewInsightCard(initial, "flows");
  assert.deepEqual(hiddenFlows.hidden, ["flows"]);
  const shownFlows = toggleOverviewInsightCard(hiddenFlows, "flows");
  assert.deepEqual(shownFlows.hidden, []);

  // Move left/right including boundary no-ops
  assert.deepEqual(moveOverviewInsightCard(initial, "globe", -1).order, ["globe", "flows", "top"]);
  assert.deepEqual(moveOverviewInsightCard(initial, "top", 1).order, ["globe", "flows", "top"]);
  const movedRight = moveOverviewInsightCard(initial, "globe", 1);
  assert.deepEqual(movedRight.order, ["flows", "globe", "top"]);
  const movedLeft = moveOverviewInsightCard(movedRight, "top", -1);
  assert.deepEqual(movedLeft.order, ["flows", "top", "globe"]);

  // Drag-and-drop reorder forward and backward
  const draggedForward = reorderOverviewInsightCards(initial, "globe", "top");
  assert.deepEqual(draggedForward.order, ["flows", "top", "globe"]);
  const draggedBackward = reorderOverviewInsightCards(draggedForward, "globe", "flows");
  assert.deepEqual(draggedBackward.order, ["globe", "flows", "top"]);

  // Resize compact/wide
  const wideFlows = setOverviewInsightCardSize(initial, "flows", "wide");
  assert.equal(wideFlows.sizes.flows, "wide");
  assert.equal(wideFlows.sizes.globe, "compact");
  const backCompact = setOverviewInsightCardSize(wideFlows, "flows", "compact");
  assert.equal(overviewInsightsLayoutsEqual(backCompact, initial), true);

  // Reset returns clean defaults
  assert.deepEqual(resetOverviewInsightsLayout(), DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);
});

test("computeOverviewInsightGridSpans packs every row cleanly to 12 cols on xl and 2 cols on md", () => {
  const allCards: OverviewInsightCardId[] = ["globe", "flows", "top"];

  // Default 3 compact cards -> 4 + 4 + 4 on xl; 1 + 1 + 2 on md
  const defaultSpans = computeOverviewInsightGridSpans(DEFAULT_OVERVIEW_INSIGHTS_LAYOUT);
  assert.deepEqual(
    allCards.map(id => parseXlSpan(defaultSpans[id])),
    [4, 4, 4],
  );
  assert.deepEqual(
    allCards.map(id => parseMdSpan(defaultSpans[id])),
    [1, 1, 2],
  );

  // 2 visible compact cards -> 6 + 6 on xl; 1 + 1 on md
  const twoCompact = toggleOverviewInsightCard(DEFAULT_OVERVIEW_INSIGHTS_LAYOUT, "top");
  const twoCompactSpans = computeOverviewInsightGridSpans(twoCompact);
  assert.equal(parseXlSpan(twoCompactSpans.globe), 6);
  assert.equal(parseXlSpan(twoCompactSpans.flows), 6);
  assert.equal(parseMdSpan(twoCompactSpans.globe), 1);
  assert.equal(parseMdSpan(twoCompactSpans.flows), 1);

  // 2 visible: 1 wide + 1 compact -> 8 + 4 on xl; 2 + 2 on md
  const twoMixed = setOverviewInsightCardSize(twoCompact, "flows", "wide");
  const twoMixedSpans = computeOverviewInsightGridSpans(twoMixed);
  assert.equal(parseXlSpan(twoMixedSpans.globe), 4);
  assert.equal(parseXlSpan(twoMixedSpans.flows), 8);
  assert.equal(parseMdSpan(twoMixedSpans.globe), 2);
  assert.equal(parseMdSpan(twoMixedSpans.flows), 2);

  // 3 visible: [compact, wide, compact] -> Row 1: 4+8=12, Row 2: 12
  const middleWide = setOverviewInsightCardSize(DEFAULT_OVERVIEW_INSIGHTS_LAYOUT, "flows", "wide");
  const middleWideSpans = computeOverviewInsightGridSpans(middleWide);
  assert.deepEqual(
    allCards.map(id => parseXlSpan(middleWideSpans[id])),
    [4, 8, 12],
  );

  // 3 visible: [compact, compact, wide] -> Row 1: 6+6=12, Row 2: 12
  const lastWide = setOverviewInsightCardSize(DEFAULT_OVERVIEW_INSIGHTS_LAYOUT, "top", "wide");
  const lastWideSpans = computeOverviewInsightGridSpans(lastWide);
  assert.deepEqual(
    allCards.map(id => parseXlSpan(lastWideSpans[id])),
    [6, 6, 12],
  );

  // 1 visible card -> full width (12 on xl, 2 on md)
  const oneCard = toggleOverviewInsightCard(twoCompact, "flows");
  const oneCardSpans = computeOverviewInsightGridSpans(oneCard);
  assert.equal(parseXlSpan(oneCardSpans.globe), 12);
  assert.equal(parseMdSpan(oneCardSpans.globe), 2);
});
