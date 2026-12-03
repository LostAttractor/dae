import type { ObserveSection, Page, Route } from "./types.ts";
import { ChartLineUpIcon, GraphIcon, PathIcon } from "@phosphor-icons/react";
import { byId } from "./dom.ts";
import { createView } from "./react-view.ts";
import { formatHashLocation, isValidRoute, parseHashLocation, subscribeHashReplace } from "./shell-url.ts";

interface RouteMeta {
  page: Page;
  title: string;
  observeSection?: ObserveSection;
}

const routes: Record<Route, RouteMeta> = {
  overview: { page: "overview", title: "Overview" },
  "observe/topology": { page: "observe", observeSection: "topology", title: "Observe · Topology" },
  "observe/flows": { page: "observe", observeSection: "flows", title: "Observe · Flows" },
  "observe/traffic": { page: "observe", observeSection: "traffic", title: "Observe · Traffic & Map" },
  "observe/inspect": { page: "observe", observeSection: "inspect", title: "Observe · L7 Inspect" },
  explain: { page: "explain", title: "Explain" },
};

export function createNavigation(
  onChange: (
    page: Page,
    observeSection?: ObserveSection,
    params?: URLSearchParams,
    fromHistory?: boolean,
  ) => void,
  getObserveParams: (section: ObserveSection) => URLSearchParams | undefined,
) {
  const container = byId("page-navigation");
  const render = createView(container);
  let current: Route | undefined;
  let observeRoute: Route = "observe/topology";
  let admin = false;
  let moonAvailable: boolean | undefined;
  const savedPageQuery = new Map<Page, string>();

  function renderNav(page: Page) {
    if (!admin && page === "overview") {
      container.hidden = true;
      render(null);
      return;
    }
    container.hidden = false;
    const items = [
      ["overview", "Overview", "overview", ChartLineUpIcon],
      ["observe", "Observe", observeRoute, GraphIcon],
      ["explain", "Explain", "explain", PathIcon],
    ] as const;
    // Ordinary navigation links use Kumo's segmented surface, not tab-panel semantics.
    render(
      <ul className="page-nav flex h-9 rounded-lg bg-kumo-recessed p-0.5 font-medium ring ring-kumo-hairline/70">
        {items.filter(([key]) => key === "observe" ? moonAvailable : key === "overview" || admin).map(([key, label, target, Icon]) => (
          <li key={key} className="flex">
            <a
              href={`#${target}`}
              aria-current={page === key ? "page" : undefined}
              className={`flex items-center gap-1.5 rounded-md px-2 text-sm no-underline outline-none sm:px-2.5 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand ${
                page === key ? "bg-kumo-control text-kumo-default shadow-xs ring ring-kumo-line" : "text-kumo-badge-neutral-subtle hover:text-kumo-default"
              }`}
            >
              <Icon size={14} aria-hidden className="hidden shrink-0 xl:block" />
              {label}
            </a>
          </li>
        ))}
      </ul>,
    );
  }

  let lastHash = typeof location !== "undefined" ? location.hash : "";
  subscribeHashReplace(nextHash => {
    lastHash = nextHash;
    if (current) {
      const parsed = parseHashLocation(nextHash);
      if (routes[parsed.route].page === routes[current].page) {
        savedPageQuery.set(routes[current].page, parsed.params.toString());
      }
    }
  });

  function rememberCurrentQuery() {
    if (!current || !lastHash) return;
    const prevParsed = parseHashLocation(lastHash);
    if (routes[prevParsed.route].page === routes[current].page) {
      savedPageQuery.set(routes[current].page, prevParsed.params.toString());
    }
  }

  function activate(route: Route, focus: boolean, params: URLSearchParams, fromHistory: boolean) {
    const { page, observeSection, title } = routes[route];
    const prevPage = current ? routes[current].page : undefined;
    const changed = current !== route;
    const pageChanged = prevPage !== undefined && prevPage !== page;
    if (fromHistory && pageChanged) rememberCurrentQuery();
    current = route;
    lastHash = typeof location !== "undefined" ? location.hash : formatHashLocation(route, params);
    if (page === "observe") observeRoute = route;
    savedPageQuery.set(page, params.toString());
    byId("app").querySelector<HTMLElement>(".shell")!.dataset.view = page;
    for (const panel of document.querySelectorAll<HTMLElement>("[data-page]")) {
      const active = panel.dataset.page === page;
      panel.hidden = !active;
      if (active && pageChanged) {
        panel.classList.remove("ui-page-enter");
        void panel.offsetWidth;
        panel.classList.add("ui-page-enter");
      } else if (!active) {
        panel.classList.remove("ui-page-enter");
      }
    }
    renderNav(page);
    document.title = `Network Panel · ${title}`;
    onChange(page, observeSection, params, fromHistory);
    if (changed && focus) {
      window.scrollTo(0, 0);
      byId("page-title").focus({ preventScroll: true });
    }
  }

  function fromLocation(focus: boolean, fromHistory = false) {
    const parsed = parseHashLocation(location.hash);
    if (routes[parsed.route].page === "observe" && moonAvailable === false) {
      const params = new URLSearchParams(savedPageQuery.get("overview") ?? "");
      history.replaceState(null, "", formatHashLocation("overview", params));
      activate("overview", focus, params, true);
      return;
    }
    if (parsed.canonicalize) {
      history.replaceState(null, "", formatHashLocation(parsed.route, parsed.params));
    }
    activate(parsed.route, focus, parsed.params, fromHistory);
  }

  function show(route: Route, focus = true, explicitParams?: URLSearchParams) {
    if (!isValidRoute(route)) return;
    const { page: targetPage, observeSection: targetObserveSection } = routes[route];
    if (targetPage === "observe" && !moonAvailable) return;
    if (current) {
      const currentParsed = parseHashLocation(location.hash);
      savedPageQuery.set(routes[current].page, currentParsed.params.toString());
    }
    const params = explicitParams ??
      (targetObserveSection && getObserveParams(targetObserveSection)) ??
      new URLSearchParams(savedPageQuery.get(targetPage) ?? "");
    const nextHash = formatHashLocation(route, params);
    const sameInitialOverview =
      route === "overview" && nextHash === "#overview" && (location.hash === "" || location.hash === "#");
    if (current === route && (location.hash === nextHash || sameInitialOverview)) return;
    history.pushState(null, "", nextHash);
    activate(route, focus, params, false);
  }

  function setAccess(nextAdmin: boolean, nextMoonAvailable: boolean | undefined) {
    if (admin === nextAdmin && moonAvailable === nextMoonAvailable) return;
    admin = nextAdmin;
    moonAvailable = nextMoonAvailable;
    const page = current ? routes[current].page : "overview";
    if (page === "observe" && moonAvailable === false) fromLocation(true);
    else renderNav(page);
  }

  container.addEventListener("click", event => {
    const link = event.target instanceof Element ? event.target.closest("a") : null;
    if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const parsed = parseHashLocation(link.hash);
    if (!parsed.invalid) show(parsed.route);
  });
  window.addEventListener("hashchange", () => fromLocation(true, true));
  window.addEventListener("popstate", () => fromLocation(true, true));
  fromLocation(false, false);
  return { show, setAccess };
}
