import {
  useId, useLayoutEffect, useRef, useState, type InputHTMLAttributes, type RefObject,
} from "react";
import { floating } from "../ui.ts";
import { filterCompletions, type Completion } from "./expression-completions.ts";

export function useFilterCompletion(
  value: string,
  onChange: (next: string, composing?: boolean) => void,
  inputRef: RefObject<HTMLInputElement | null>,
) {
  const listId = useId();
  const [selection, setSelection] = useState<[number, number] | null>(null);
  const [index, setIndex] = useState(0);
  const [dismissed, setDismissed] = useState(false);
  const composing = useRef(false);
  const pending = useRef<Completion | null>(null);
  const listRef = useRef<HTMLUListElement>(null);

  const choices = selection ? filterCompletions(value, ...selection) : [];
  const open = choices.length > 0 && !dismissed;
  const active = Math.min(index, choices.length - 1);
  function sync(input: HTMLInputElement) {
    setSelection([input.selectionStart ?? 0, input.selectionEnd ?? 0]);
    setIndex(0);
    setDismissed(false);
  }
  function accept(item: Completion) {
    pending.current = item;
    onChange(item.value);
    setSelection([item.caret, item.caret]);
    setIndex(0);
    // A second Tab can leave immediately. Typing or an arrow opens the next suggestions.
    setDismissed(true);
  }

  useLayoutEffect(() => {
    const item = pending.current;
    if (item?.value === value) inputRef.current?.setSelectionRange(item.caret, item.caret);
    pending.current = null;
  }, [value, inputRef]);
  useLayoutEffect(() => {
    const list = listRef.current;
    const option = list?.children[active] as HTMLElement | undefined;
    if (!open || !list || !option) return;
    if (option.offsetTop < list.scrollTop) list.scrollTop = option.offsetTop;
    else if (option.offsetTop + option.offsetHeight > list.scrollTop + list.clientHeight) {
      list.scrollTop = option.offsetTop + option.offsetHeight - list.clientHeight;
    }
  }, [open, active]);

  const inputProps = {
    role: "combobox", autoComplete: "off", "aria-autocomplete": "list", "aria-expanded": open,
    "aria-controls": open ? listId : undefined,
    "aria-activedescendant": open ? `${listId}-${active}` : undefined,
    onFocus: e => sync(e.currentTarget),
    onBlur: () => setSelection(null),
    onChange: e => {
      const isComposing = composing.current || Boolean((e.nativeEvent as InputEvent).isComposing);
      if (isComposing) setSelection(null);
      else sync(e.currentTarget);
      onChange(e.currentTarget.value, isComposing);
    },
    onSelect: e => {
      const input = e.currentTarget;
      if (!composing.current && (input.selectionStart !== selection?.[0] || input.selectionEnd !== selection?.[1])) sync(input);
    },
    onCompositionStart: e => {
      composing.current = true;
      setSelection(null);
      onChange(e.currentTarget.value, true);
    },
    onCompositionEnd: e => {
      composing.current = false;
      sync(e.currentTarget);
      onChange(e.currentTarget.value, false);
    },
    onKeyDown: e => {
      if (e.nativeEvent.isComposing || composing.current || e.nativeEvent.keyCode === 229 || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
      if (e.key === "Tab" && open) {
        e.preventDefault();
        accept(choices[active]!);
      } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && choices.length) {
        e.preventDefault();
        setDismissed(false);
        setIndex(open ? (active + (e.key === "ArrowDown" ? 1 : -1) + choices.length) % choices.length
          : e.key === "ArrowDown" ? 0 : choices.length - 1);
      } else if (e.key === "Escape" && open) {
        e.preventDefault();
        e.stopPropagation();
        setDismissed(true);
      }
    },
  } satisfies InputHTMLAttributes<HTMLInputElement>;

  const listbox = open && (
    <ul id={listId} ref={listRef} role="listbox" aria-label="Expression completions"
      className={`absolute inset-x-0 top-full z-50 mt-1 max-h-48 overflow-y-auto p-1 text-xs ${floating}`}>
      {choices.map((item, i) => (
        <li key={item.label} id={`${listId}-${i}`} role="option" aria-selected={i === active}
          className="flex cursor-pointer items-center justify-between rounded px-2 py-1.5 hover:bg-kumo-tint aria-selected:bg-kumo-tint"
          onPointerDown={e => e.preventDefault()} onClick={() => accept(item)}>
          <code>{item.label}</code>
          {i === active && <kbd aria-hidden className="text-kumo-subtle">Tab</kbd>}
        </li>
      ))}
    </ul>
  );
  return { inputProps, listbox };
}
