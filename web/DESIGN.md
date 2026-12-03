# dae Web design rules

These rules keep the panel visually consistent. [Kumo](https://kumo-ui.com), the
design system behind Cloudflare's dashboard, owns the tokens: palette, type scale,
radii, shadows and component appearance. These rules decide how Kumo's pieces are
combined. Shared class recipes live in `src/ui.ts`; use them rather than writing
new borders, fills or shadows, and do not override Kumo tokens or add colors.

## Principles

- **One frame per level.** Spacing, hairline dividers and type establish hierarchy
  before frames do. Never frame a block inside another frame.
- **The same job looks the same.** Every single-choice trigger looks like Kumo's
  `Select`; every section name uses the same text role; every list uses the same
  rows.
- **Content grows with the page.** Expanding a section lengthens the page. Inner
  scrolling is limited to the node menu and long Status node lists.
- **Align to the content edge.** Inside a card, titles, disclosure triggers, list
  frames and code blocks share one left edge.

## Surfaces

| Surface | Use | Recipe |
| --- | --- | --- |
| Canvas | Page background | Kumo canvas |
| Card | Each top-level section | Kumo `LayerCard`: title strip, body `p-4 md:p-5` |
| Frame | A self-contained block in a card: selector tile, login prompt, browser verification, Explain outcome | `framed` |
| Framed list | Comparable entries, such as outbound groups | `framedList`, rows `px-4` |
| Nested details | Details of the row above: routing effects, rule details | `nested` |
| Code | Fingerprints, expressions, raw values | `codeBlock` |
| Floating | Node menu, chart tooltip | `floating` |

- A list is one framed list with hairline-divided rows, never a stack of
  separately framed boxes.
- Frames are outlined, not filled: Kumo's subtle text reaches 4.5:1 contrast only
  on the base surface. Code blocks use the recessed fill and default-color text.
- A frame's state changes only its outline color (amber for incomplete, red for
  blocked) plus an icon beside the heading; the surface stays base.
- Floating layers follow Kumo's menus: control surface, `shadow-lg` and an
  outline. Dark mode barely shows shadows, so its control surface is one step
  lighter than cards.

## Lines

- Outlines (`ring-kumo-line`) draw frames and controls. Like Kumo, they are
  `ring` box-shadows painted just outside the element. Anything that clips its
  overflow must leave room for them and for focus rings; `Disclosure` panels keep
  a 4px gutter for this.
- Hairlines (`border-kumo-hairline`) separate sections and rows inside a card or
  frame.

## Spacing and alignment

Spacing follows Tailwind's 4px scale.

| Relation | Space |
| --- | --- |
| Card body padding | 16px; 20px from 768px |
| Between dashboard cards | 12px |
| Subsections in a card | Hairline with 20px above and below (`mt-5 border-t pt-5`) |
| Group label to its content | 12px (`mb-3`) |
| Group label to its inline description | 6px, forming one heading unit |
| Controls in a row | 8px (`gap-2`) |
| Stacked fields | 16px (`gap-4`) |
| List rows | 10px vertical padding (`py-2.5`); 16px horizontal inside a frame |
| Nested details | 2px rule, 16px indent |

- Spacing is measured between visible edges. Rows with 44px touch targets already
  carry space around their text, so the margin after them shrinks to keep the
  visible gap.
- Disclosures open flush with their heading; only nested details indent. A
  disclosure that ends its card is marked `last`, so the card's padding alone
  follows its content.
- The global header and Live workspace share a 12px page gutter (20px from
  768px). Page links stay together. Observe adds its two view links beside
  them. On wide desktops, navigation follows the title and session tools align
  to the right. On phones the view links read **Live** and **Map**, and Refresh sits
  beside the device identity and update time.
- Overview places traffic scope and history above Status and Live Insights.
  The history window scopes transfer history, map totals and traffic rankings.
  The live feed follows the selected device scope, and its links carry the history
  window into Observe.

## Observability workspace (`#observe/*`)

The administrator **Observe** section has two views, **Live** (`#observe/topology`)
and **Traffic & Map** (`#observe/traffic`). The `#observe/flows` and
`#observe/inspect` links select log presets in Live. **Explain** has its own page at `#explain`.

- A visible administrator tab subscribes to flow, DNS and L7 metadata in
  Overview, Live and Traffic & Map. Other pages and hidden tabs release the
  subscription. Returning starts a new stream. A tab can keep
  bounded flow, DNS and L7 summaries and aggregate snapshots tied to its
  authorized session. Switching identity or losing access clears that history.
  Preserve gaps between connected periods when rendering local observations.
- Capture controls make the administrator's target scope and recording state
  visible. Opening Live leaves HTTP interception, body capture and TLS key
  logging under their explicit controls. The Inspector follows the selected
  exchange. Its body and header details stay outside the tab history. The TLS
  panel follows recording status and exposes secret material through explicit export.
- **Wide workspace**: `#observe-page` uses the full width
  within the page gutter so split-pane topology + flow tables, world maps, and
  two-pane L7 inspectors use desktop screen width effectively.
- On phones, Live opens with the traffic log. The log and topology share one
  pane, with a switch above it. Secondary controls are grouped under **Tools**.
  On touch tablets with limited width, search and quick filters share the first
  row. Device selection, capture and pause stay accessible on the second row.
  **View** opens the layout and history controls.
  A narrow log pane uses a mode picker to leave room for sorting and refresh.
  In split view, each pane has a keyboard-focusable jump to the other.
  Stacked panes reserve room for the canvas, log controls and table.
  Long tables and payloads scroll inside their panes.
- **Data-driven motion only**: Live traffic pulses on topology edges and world-map
  arcs communicate active throughput and pause automatically when the tab is
  hidden, when the user clicks **Pause**, or when `prefers-reduced-motion: reduce`
  is active.
- Each endpoint's canonical identity determines its light and dark accent colors.
  Tracked endpoints, sampled destinations and high-traffic cards can display that
  accent. Ranking and selection affect emphasis while the hue stays stable.
  Different endpoints can share a hue. Names and icons identify each endpoint.
  The route remains visible on card borders and connector lines.
- In the unfiltered Live graph, quiet connections stay on the map while open.
  LAN devices with no active flows or throughput appear under **Idle LAN devices**.
  Expanding the list shows their names and addresses from the router's device directory.
  When a source group hides active connections, the list reads **Other LAN devices**
  because individual activity is unknown. An active path brings its source card back.
- Stationary arrows mark each active direction along a link. Upload arrows
  are purple and download arrows are blue. Dots travel along the center of the
  same link in both directions, with a thin outline and solid endpoint color, falling back to the route
  color when the endpoint has no assigned color. A shared destination trunk samples
  up to two destinations per direction by current rate and names them in its tooltip. When a moving marker
  reaches an identifiable receiver, that card briefly lights up at the incoming
  edge. Pausing leaves the selected path and its rates visible.
- Fit uses the occupied bounds of cards, frames and routes and reserves space for
  the canvas controls. A focused path holds its position during live updates.
  Re-layout animates the camera and moves cards with a clear path. Cards that
  exchange slots fade in at their destinations.
- The globe rotates by default. Hovering a map feature holds the camera until
  the pointer leaves it. After a mouse drag, the camera holds until the pointer
  leaves the sphere. Lifting a finger releases the camera on touchscreens.
  **Space** on the focused globe and the rotation button toggle the tab’s
  rotation preference. Zooming, resetting or using the arrow keys pauses it.
- Maps suspend drawing outside the viewport. The focused canvas accepts **+**
  and **−** to zoom and **R** to reset. Arrow keys rotate the globe or pan a
  zoomed 2D map.
- A Traffic Log preview follows the flow under a moving pointer. Stream updates
  and scrolling under a stationary pointer keep the same topology spotlight.
  A click pins the preview. Double-click or Enter opens the Inspector. Checkboxes,
  Ctrl/Cmd-click and Shift-click select flows in bulk. With the Inspector open,
  clicking another flow updates its detail while preserving checked rows.
  A row preview shows its own path even while other rows are checked. Changing
  the checked rows returns the spotlight to the batch. At shared routing hops,
  retained flows link their specific sources and destinations across branches.
  The desktop log initially takes 56% of the split. Drag the divider or use its arrow keys to resize the panes. Double-click it to restore the default.
  On phones, tapping a flow opens its drawer directly.
- **Strict CSP**: All visualizations render via SVG attributes, Canvas 2D, or
  pure-React Tailwind spans (`zero` inline `<style>` tags, `zero`
  `dangerouslySetInnerHTML`, `zero` external CDNs).

## Typography

| Role | Style | Use |
| --- | --- | --- |
| Page title | 18px semibold | "Network Panel" |
| Outcome | 20px semibold | Explain conclusion |
| Metric | 24px semibold, tabular | Status rates and counts |
| Card title | `cardTitle`: 16px semibold | Card strips, Explain Result |
| Group label | `groupLabel`: 13px medium, subtle | Subsection names above their controls |
| Body | 14px | Content and field labels |
| Hint | 13px, subtle | Counts, hints and notes, on the base surface only |
| Code | 12px monospace | Code blocks |

- Section and subsection names use Title Case (Outbound Nodes, Routing Rules);
  prose, field labels and actions use sentence case.
- A field label never repeats its group label more strongly; when the group label
  names the only control, the control takes an accessible name instead.
- Warning text keeps the default color and the amber icon carries the tone, since
  Kumo's warning text is below 4.5:1 in light mode.
- Numbers use tabular figures.

## Controls

- Kumo components: `Button` and `LinkButton` for actions, `Input`, `InputArea`
  and `InputGroup` for text, `Select` for choices, `Switch` for memberships, underline
  `Tabs` for scopes, `Popover` for menus, `Badge`
  for short states, `Banner` for
  unavailable sections and errors, `Empty` for unconfigured sections, `Collapsible`
  for disclosures and `Toast` for action feedback. Primary page links use Kumo's
  segmented styling with native link semantics and `aria-current="page"`.
- The node picker is a `Popover` with search, but its trigger matches `Select`:
  control surface and an up-down caret.
- On/off settings are switch rows: the name on the left, an On/Off label beside
  the switch, switches aligned in one column. Routing rows reserve a column for
  the details button only when it is available.
- A setting that can follow a router default is one `Select` among **Router
  default (current value)**, **On** and **Off**. Choosing the default clears the
  override, so there is no separate reset button. When the default cannot be
  known, the choice reads **Router default** and a note says what it depends on.
- Several formats of one download share one **Download** menu that names each
  format and where it is used, rather than a row of download buttons.
- Device setting warnings use the same amber banner between the group label and
  its controls, with 12px on either side vertically. The routing interruption
  warning needs only a title; the HTTPS prerequisite also explains the consequence.
  Verified CA trust shrinks to a green line under the label, and a verification
  failure while modules are on turns the banner red in place, with a retry action.
- Notices, banners, notifications and outcome headings center their icon on
  their text block, one line or several, the same way a banner centers its
  action; text wraps beside the icon. `notice.tsx` supplies the icons and colors,
  so do not offset icons by hand.
- Notifications use Kumo's default toast surface with a 1px outline; the icon
  carries the tone. Kumo's toned variants draw a 0.3px ring that renders unevenly
  and color warning text below 4.5:1. The close button is centered on the message
  like the icon, and the message keeps clear of it.
- One primary button per form; other actions are secondary.
- Targets are at least 36px; membership switches extend to 48 by 44px.
- In Live, size touch controls for a 44px fingertip target and keep search input
  text at least 16px. The topology pane's available width determines whether the
  legend sits beside the view controls or opens from its own button.
- Every focusable element shows a focus ring. Where Kumo marks focus only with a
  tint, as on sidebar items, add `focus-visible:ring-2 focus-visible:ring-kumo-brand`.
- Badges: green for available or enabled, blue for running tests, amber for
  warnings, red for failures and neutral otherwise.

## Motion

Use only Kumo's built-in transitions: disclosure height, tab indicator, popups
and toasts. Do not add decorative motion.

## Checking

`SCREENSHOT_DIR=/tmp/shots make test` saves light and dark screenshots from 320px
to 2560px wide. Review new or changed UI in both modes and at a narrow width, and
zoom in on frames to check that their outlines are complete.
