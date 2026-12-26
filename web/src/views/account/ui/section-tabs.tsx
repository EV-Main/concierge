import { TabsList, TabsTrigger } from "@evinvest/uikit";
import { useLayoutEffect, useRef, type KeyboardEvent } from "react";

import type { AccountSection } from "../../../shared/config/origin";

/** Where an arrow, Home or End takes the focus among `count` tabs; null for any other key. */
function target(key: string, from: number, count: number): number | null {
  if (key === "ArrowRight") return (from + 1) % count;
  if (key === "ArrowLeft") return (from - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return null;
}

/** Centres `tab` in the bar, as far as it scrolls. Not `scrollIntoView`: it would also scroll the host's page. */
function reveal(bar: HTMLElement, tab: Element | null | undefined) {
  if (!tab) return;
  const view = bar.getBoundingClientRect();
  const box = tab.getBoundingClientRect();
  bar.scrollLeft += box.left - view.left - (view.width - box.width) / 2;
}

/** The account page's tab bar. Wider than the screen, it scrolls by itself and the page does not. */
export function SectionTabs({ sections, active, labels, title }: { sections: readonly AccountSection[]; active: AccountSection; labels: Record<AccountSection, string>; title: string }) {
  const bar = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (bar.current) reveal(bar.current, bar.current.querySelector('[aria-selected="true"]'));
  }, [active]);

  // The kit's list moves only `tabindex` on an arrow, never the focus, so a tab out of view
  // could not be reached. Caught on the way down, before the kit's own handler.
  function moveFocus(event: KeyboardEvent<HTMLDivElement>) {
    const tabs = [...event.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')];
    const from = tabs.findIndex((tab) => tab === event.target);
    const next = from === -1 ? null : target(event.key, from, tabs.length);
    if (next === null) return;
    event.preventDefault();
    event.stopPropagation();
    tabs[next]?.focus();
    // The browser leaves a tab that is partly in view where it is.
    reveal(event.currentTarget, tabs[next]);
  }

  return (
    // No width of its own, then all there is: a host's grid or flex column is not stretched by the labels.
    <div ref={bar} onKeyDownCapture={moveFocus} className="w-0 min-w-full overflow-x-auto">
      <TabsList aria-label={title}>
        {sections.map((section) => (
          <TabsTrigger key={section} value={section} tabIndex={section === active ? 0 : -1}>
            {labels[section]}
          </TabsTrigger>
        ))}
      </TabsList>
    </div>
  );
}
