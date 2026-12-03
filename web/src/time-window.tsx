import { Toggle } from "@cloudflare/kumo/primitives/toggle";
import { ToggleGroup } from "@cloudflare/kumo/primitives/toggle-group";
import type { TimeWindowValue, TrafficWindow } from "./types.ts";

export type { TimeWindowValue, TrafficWindow };

export const TRAFFIC_WINDOWS: readonly TrafficWindow[] = ["1m", "15m", "1h", "24h"];
export const ALL_TIME_WINDOWS: readonly TimeWindowValue[] = ["1m", "15m", "1h", "24h", "all"];

export interface TimeWindowPickerProps<T extends TimeWindowValue = TrafficWindow> {
  value: T;
  onChange: (next: T) => void;
  includeAll?: boolean;
  ariaLabel?: string;
  ariaDescription?: string;
  idPrefix?: string;
  size?: "xs" | "sm" | "md";
  className?: string;
}

const sizeClasses = {
  xs: { group: "h-6 p-0.5", button: "h-5 px-1.5 text-[11px]" },
  sm: { group: "h-7 p-0.5", button: "h-6 px-1.5 text-xs" },
  md: { group: "h-8 p-0.5", button: "h-7 px-2.5 text-xs" },
} as const;

/** Canonical segmented time-window selector backed by Kumo ToggleGroup across Overview, Observe Live, and Traffic & Map. */
export function TimeWindowPicker<T extends TimeWindowValue = TrafficWindow>({
  value,
  onChange,
  includeAll = false,
  ariaLabel = "Time window",
  ariaDescription,
  idPrefix,
  size = "sm",
  className = "",
}: TimeWindowPickerProps<T>) {
  const options = (includeAll ? ALL_TIME_WINDOWS : TRAFFIC_WINDOWS) as readonly T[];
  const styles = sizeClasses[size];

  return (
    <ToggleGroup
      value={[value]}
      onValueChange={next => {
        const picked = next[0];
        if (typeof picked === "string") onChange(picked as T);
      }}
      aria-label={ariaLabel}
      aria-description={ariaDescription}
      className={`inline-flex shrink-0 items-center rounded-md bg-kumo-recessed ring-1 ring-inset ring-kumo-hairline max-sm:h-auto pointer-coarse:h-auto ${styles.group} ${className}`}
    >
      {options.map(option => {
        const active = value === option;
        return (
          <Toggle
            key={option}
            value={option}
            id={idPrefix ? `${idPrefix}-${option}` : undefined}
            className={`cursor-pointer rounded-sm font-medium tabular-nums outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand max-sm:min-h-11 max-sm:min-w-11 pointer-coarse:min-h-11 pointer-coarse:min-w-11 ${styles.button} ${
              active
                ? "bg-kumo-control text-kumo-default shadow-xs ring-1 ring-inset ring-kumo-line"
                : "text-kumo-subtle hover:text-kumo-default"
            }`}
          >
            {option === "all" ? "All" : option}
          </Toggle>
        );
      })}
    </ToggleGroup>
  );
}
