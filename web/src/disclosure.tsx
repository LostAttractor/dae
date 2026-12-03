import { useRef, type ReactNode } from "react";
import { Collapsible } from "@cloudflare/kumo/components/collapsible";
import { CaretDownIcon } from "@phosphor-icons/react";

// The panel height animation follows Kumo's default panel.
const animated = "h-(--collapsible-panel-height) overflow-hidden transition-[height,opacity] duration-100 ease-out data-ending-style:h-0 data-ending-style:opacity-0 data-starting-style:h-0 data-starting-style:opacity-0 [&[hidden]:not([hidden='until-found'])]:hidden";

export function hasSelectedText(container: Node | null): boolean {
  const selection = window.getSelection();
  if (!selection || selection.isCollapsed || !selection.toString().trim()) return false;
  return Boolean(container && (
    (selection.anchorNode && container.contains(selection.anchorNode)) ||
    (selection.focusNode && container.contains(selection.focusNode))
  ));
}

// A label followed by a caret. Sections open flush with their heading and grow with
// their content; nested details use Kumo's indented panel. Collapsed content stays in
// the document, hidden; render costly content only while open.
// The height animation clips the panel, and outlines and focus rings are drawn just
// outside their element, so the flush panel keeps a 4px gutter beyond its content.
// A `last` section ends its card, whose padding then follows the content directly.
export function Disclosure({ title, meta, className = "", name, nested = false, last = false, children, isOpen, defaultOpen = false, onOpenChange }: { title: ReactNode; meta?: ReactNode; className?: string; name?: string; nested?: boolean; last?: boolean; children: ReactNode; isOpen?: boolean; defaultOpen?: boolean; onOpenChange?: (open: boolean) => void }) {
  const triggerRef = useRef<HTMLDivElement>(null);
  return <Collapsible.Root className={`disclosure min-w-0 ${className}`} data-name={name} open={isOpen} defaultOpen={defaultOpen} onOpenChange={(next, details) => {
    if (details.event instanceof MouseEvent && hasSelectedText(triggerRef.current)) {
      details.cancel();
      return;
    }
    onOpenChange?.(next);
  }}>
    {nested
      ? <Collapsible.Trigger nativeButton={false} render={<div ref={triggerRef} />} className="disclosure-trigger flex min-h-10 w-full cursor-pointer items-center gap-1 rounded-md py-2 text-left text-base font-medium text-kumo-default select-text outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand">
        <span className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <span className="disclosure-title">{title}</span>{meta != null && <span className="count text-sm font-normal text-kumo-subtle tabular-nums">{meta}</span>}
        </span>
        <span className="inline-grid w-4 shrink-0 place-items-center">
          <CaretDownIcon aria-hidden size={12} weight="bold" className="block size-3 origin-center transition-transform duration-100 ease-out [[data-panel-open]_&]:rotate-180" />
        </span>
      </Collapsible.Trigger>
      : <Collapsible.Trigger nativeButton={false} render={<div ref={triggerRef} />} className="disclosure-trigger flex min-h-10 w-full cursor-pointer items-center justify-between gap-2 rounded-md py-2 text-left text-base font-medium text-kumo-default select-text outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand">
        <span className="disclosure-title shrink-0 break-normal">{title}</span>
        <span className="flex min-w-0 items-center justify-end gap-2 text-kumo-subtle">
          {meta != null && <span className="count truncate text-right text-sm font-normal tabular-nums">{meta}</span>}
          <CaretDownIcon aria-hidden size={14} weight="bold" className="block shrink-0 transition-transform duration-100 ease-out [[data-panel-open]_&]:rotate-180" />
        </span>
      </Collapsible.Trigger>}
    {nested
      ? <Collapsible.DefaultPanel className="min-w-0" keepMounted>{children}</Collapsible.DefaultPanel>
      : <Collapsible.Panel className={`-mx-1 min-w-0 px-1 ${last ? "-mb-1" : ""} ${animated}`} keepMounted><div className={`grid gap-4 pt-1 ${last ? "pb-1" : "pb-4"}`}>{children}</div></Collapsible.Panel>}
  </Collapsible.Root>;
}
