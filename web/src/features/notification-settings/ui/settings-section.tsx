import { useId, type ReactNode } from "react";

/** One owner's settings on the Notifications tab: the platform's or a product's. */
export function SettingsSection({ title, children }: { title: string; children: ReactNode }) {
  const titleId = useId();
  return (
    <section aria-labelledby={titleId} className="flex min-w-0 flex-col gap-3">
      <h2 id={titleId} className="m-0 text-base font-semibold text-ink">
        {title}
      </h2>
      {children}
    </section>
  );
}
