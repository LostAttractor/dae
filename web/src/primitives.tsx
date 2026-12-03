import { Button } from "@cloudflare/kumo/components/button";
import { SkeletonLine } from "@cloudflare/kumo/components/loader";
import { Tooltip } from "@cloudflare/kumo/components/tooltip";
import { Toggle } from "@cloudflare/kumo/primitives/toggle";
import { ToggleGroup } from "@cloudflare/kumo/primitives/toggle-group";
import {
  CommandIcon,
  MagnifyingGlassIcon,
  MonitorIcon,
  MoonIcon,
  SunIcon,
} from "@phosphor-icons/react";
import { useSyncExternalStore, type ReactNode } from "react";
import {
  cycleColorMode,
  getColorModePreference,
  getResolvedColorMode,
  subscribeColorMode,
  type ColorModePreference,
} from "./color-mode.ts";

export interface SegmentedOption<T extends string> {
  value: T;
  label: ReactNode;
  id?: string;
  title?: string;
  ariaLabel?: string;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  value: T;
  options: readonly SegmentedOption<T>[];
  onChange: (next: T) => void;
  ariaLabel: string;
  size?: "xs" | "sm";
  className?: string;
  buttonClassName?: string;
}

const segmentedSizes = {
  xs: { group: "h-6 p-0.5", button: "h-5 px-1.5 text-[11px]" },
  sm: { group: "h-7 p-0.5", button: "h-6 px-2 text-xs" },
} as const;

/** Unified Kumo ToggleGroup-backed segmented control used across Overview, Live, and Traffic & Map. */
export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  size = "sm",
  className = "",
  buttonClassName = "",
}: SegmentedControlProps<T>) {
  const styles = segmentedSizes[size];
  return (
    <ToggleGroup
      value={[value]}
      onValueChange={next => {
        const picked = next[0];
        if (typeof picked === "string") onChange(picked as T);
      }}
      aria-label={ariaLabel}
      className={`inline-flex shrink-0 items-center rounded-md bg-kumo-recessed ring-1 ring-inset ring-kumo-hairline ${styles.group} ${className}`}
    >
      {options.map(option => {
        const active = option.value === value;
        return (
          <Toggle
            key={option.value}
            value={option.value}
            id={option.id}
            disabled={option.disabled}
            aria-label={option.ariaLabel}
            title={option.title}
            className={`inline-flex cursor-pointer items-center justify-center gap-1 rounded-sm font-medium transition-colors duration-150 outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand disabled:cursor-not-allowed disabled:opacity-45 ${styles.button} ${
              active
                ? "bg-kumo-control text-kumo-default shadow-xs ring-1 ring-inset ring-kumo-line"
                : "text-kumo-badge-neutral-subtle hover:text-kumo-default"
            } ${buttonClassName}`}
          >
            {option.label}
          </Toggle>
        );
      })}
    </ToggleGroup>
  );
}

/** Tactile keyboard shortcut hint badge. */
export function Kbd({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <kbd
      className={`inline-flex min-w-5 items-center justify-center rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[11px] font-medium leading-none text-kumo-subtle ring-1 ring-inset ring-kumo-line ${className}`}
    >
      {children}
    </kbd>
  );
}

/** Kumo SkeletonLine wrapper respecting prefers-reduced-motion. */
export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return (
    <SkeletonLine
      aria-hidden="true"
      className={`block rounded-md ${className}`}
    />
  );
}

export function SkeletonRows({ rows = 5, compact = false }: { rows?: number; compact?: boolean }) {
  return (
    <div className={`grid ${compact ? "gap-2" : "gap-3"} py-1`} role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="grid gap-1.5">
          <div className="flex items-center justify-between gap-3">
            <Skeleton className={`h-3.5 ${i % 2 === 0 ? "w-3/5" : "w-1/2"}`} />
            <Skeleton className="h-3.5 w-16" />
          </div>
          {!compact && <Skeleton className="h-1.5 w-full rounded-full" />}
        </div>
      ))}
    </div>
  );
}

export function SkeletonChart({ className = "h-44" }: { className?: string }) {
  return (
    <div
      className={`flex w-full flex-col justify-between rounded-md bg-kumo-recessed/40 p-3 ring-1 ring-inset ring-kumo-hairline ${className}`}
      role="status"
      aria-label="Loading chart"
    >
      <div className="flex items-center justify-between gap-2">
        <Skeleton className="h-3 w-24" />
        <Skeleton className="h-3 w-16" />
      </div>
      <div className="flex flex-1 items-end gap-1.5 pt-3">
        {[38, 62, 48, 76, 54, 88, 70, 44, 66, 82, 58, 72].map((h, i) => (
          <span key={i} aria-hidden="true" className="block flex-1" style={{ height: `${h}%` }}>
            <SkeletonLine className="h-full w-full rounded-t-sm" />
          </span>
        ))}
      </div>
    </div>
  );
}

const MODE_LABELS: Record<ColorModePreference, string> = {
  system: "Theme: System (click to switch to Light)",
  light: "Theme: Light (click to switch to Dark)",
  dark: "Theme: Dark (click to switch to System)",
};

export function useColorMode() {
  const preference = useSyncExternalStore(subscribeColorMode, getColorModePreference, () => "system" as const);
  const resolved = useSyncExternalStore(subscribeColorMode, getResolvedColorMode, () => "light" as const);
  return { preference, resolved };
}

/** Compact borderless Light / Dark / System theme cycle button for the global header. */
export function ThemeToggle({ className = "" }: { className?: string }) {
  const { preference } = useColorMode();
  const Icon = preference === "light" ? SunIcon : preference === "dark" ? MoonIcon : MonitorIcon;
  const popupLayer = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;
  return (
    <Tooltip
      content={MODE_LABELS[preference]}
      side="bottom"
      container={popupLayer}
      render={
        <Button
          id="theme-toggle"
          type="button"
          variant="ghost"
          shape="square"
          aria-label={MODE_LABELS[preference]}
          onClick={() => cycleColorMode()}
          className={`hidden size-8 shrink-0 cursor-pointer rounded-lg text-kumo-subtle hover:text-kumo-default max-sm:min-[360px]:inline-flex min-[1280px]:inline-flex ${className}`}
        />
      }
    >
      <Icon size={16} aria-hidden />
    </Tooltip>
  );
}

const isApplePlatform = () =>
  typeof navigator !== "undefined" && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);

/** Subtle recessed Command Search pill for the global header (Cmd/Ctrl+K). */
export function CommandPaletteTrigger({
  onOpenPalette,
  onOpenShortcuts: _onOpenShortcuts,
  className = "",
}: {
  onOpenPalette: () => void;
  onOpenShortcuts: () => void;
  className?: string;
}) {
  const apple = isApplePlatform();
  const shortcutText = apple ? "⌘K" : "Ctrl+K";
  const popupLayer = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;
  return (
    <div className={`header-quick-tools hidden items-center max-sm:min-[360px]:inline-flex min-[1280px]:inline-flex ${className}`}>
      <Tooltip
        content={`Open Command Palette (${shortcutText}) · Press ? for shortcuts`}
        side="bottom"
        container={popupLayer}
        render={
          <button
            id="command-palette-trigger"
            type="button"
            onClick={onOpenPalette}
            aria-label={`Search… (Command Palette, ${shortcutText})`}
            aria-keyshortcuts="Meta+K Control+K"
            className="inline-flex h-8 cursor-pointer items-center gap-2 rounded-lg bg-kumo-recessed/80 px-2.5 text-xs font-medium text-kumo-subtle ring-1 ring-inset ring-kumo-hairline/70 transition-colors outline-none hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand max-sm:size-8 max-sm:justify-center max-sm:px-0"
          />
        }
      >
        <CommandIcon size={15} className="shrink-0 sm:hidden" aria-hidden />
        <MagnifyingGlassIcon size={14} className="hidden shrink-0 sm:block" aria-hidden />
        <span className="hidden xl:inline text-kumo-subtle">Search…</span>
        <span className="hidden font-mono text-[11px] tracking-tight text-kumo-subtle sm:inline" aria-hidden="true">
          {shortcutText}
        </span>
      </Tooltip>
    </div>
  );
}
