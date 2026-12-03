import { useT } from "@evinvest/i18n/react";
import type { MenuGroup } from "@evinvest/mfe";
import { cn } from "@evinvest/uikit";
import { Check, ChevronDown } from "lucide-react";
import { Fragment, useId, useState, type KeyboardEvent, type MouseEvent, type Ref } from "react";

import { platformAccountUrl } from "../../../shared/config/origin";
import { offerLinkToHost } from "../../../shared/element/offer-link";
import { useElement } from "../../../shared/element/element-context";
import { CHIP_FOCUS, CHIP_PRESS, type ChipAccount, type MenuIdentity } from "../lib/chip-parts";
import type { DisclosurePhase } from "./use-disclosure";

// Spelled out to the reset: the host page's base styles are not this bundle's to rely on.
// 44 px rows are the touch-target floor; `flex` rather than `block` so the row can hold it,
// and `box-border` because a host without preflight would add the padding on top of it.
const ENTRY = cn(
  "box-border flex min-h-11 items-center gap-2 rounded-md! border-0! px-2! py-1.5! text-left text-sm! text-ink! no-underline!",
  CHIP_PRESS,
  CHIP_FOCUS,
);
const RULE = "my-1! border-0! border-t! border-solid! border-border!";
const ACCOUNT = "box-border flex min-h-14 items-center gap-3 px-2! py-1.5! text-left text-sm";

/** Avatar, name and address, as X's switcher lists an account. */
function AccountRow({ identity }: { identity: MenuIdentity }) {
  return (
    <>
      <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-primary-ink/15 text-sm font-semibold text-primary-ink" aria-hidden>
        {identity.initials}
      </span>
      <span className="flex min-w-0 flex-1 flex-col">
        <span className="truncate font-semibold text-ink">{identity.label}</span>
        {identity.email && <span className="truncate text-ink-soft">{identity.email}</span>}
      </span>
    </>
  );
}

// Open is the default look and closed the variant, never the reverse: a host whose own
// `utilities` layer has the zero-opacity or 97 % scale utility would outrank an open-state variant of
// ours and leave an open panel invisible but clickable (see chip-parts.ts). Under reduced
// motion only opacity moves; the panel still fades so the state change is not a cut.
const PANEL = cn(
  "absolute right-0 top-full z-50 mt-2! w-64 max-w-[calc(100vw-1rem)] origin-top-right flex-col rounded-lg border! border-border! bg-popover p-1! shadow-md",
  "transition-[opacity,translate,scale] duration-(--ev-dur-fast) ease-(--ev-ease-out) motion-reduce:transition-opacity",
  "data-[state=closed]:opacity-0 motion-safe:data-[state=closed]:-translate-y-1 motion-safe:data-[state=closed]:scale-97",
);

export type MenuPanelProps = {
  id: string;
  panelRef: Ref<HTMLDivElement>;
  phase: DisclosurePhase;
  identity: MenuIdentity;
  /** The host's own account route; absent, the platform's account page. */
  profileHref: string | null;
  /** Where an account is added: a sign-in that keeps this one. */
  switchAccount: string | null;
  /** Adds the account in place rather than following `switchAccount`; it may fall back to the link. */
  onAddAccount?: (e: MouseEvent<HTMLAnchorElement>) => void;
  /** The browser's other signed-in accounts. */
  accounts: readonly ChipAccount[];
  groups: readonly MenuGroup[];
  onKeyDown: (e: KeyboardEvent<HTMLDivElement>) => void;
  /** Any entry activated: the panel closes behind the navigation or the action. */
  onPick: () => void;
  /** Log out of the current account alone. */
  onSignOutAccount: () => void;
  /** Sign out of every account. */
  onSignOut: () => void;
};

export function MenuPanel({ id, panelRef, phase, identity, profileHref, switchAccount, onAddAccount, accounts, groups, onKeyDown, onPick, onSignOutAccount, onSignOut }: MenuPanelProps) {
  const t = useT();
  const { api, host } = useElement();
  const accountsId = useId();
  const [unfolded, setUnfolded] = useState(false);
  if (phase === "closed" && unfolded) setUnfolded(false); // each opening starts on the card
  const shown = phase === "open";
  return (
    <div
      ref={panelRef}
      id={id}
      data-state={shown ? "open" : "closed"}
      hidden={phase === "closed"}
      inert={!shown}
      onKeyDown={onKeyDown}
      // After each entry's own onClick has closed the menu; Sign out is a button and never matches.
      onClick={(e) => offerLinkToHost(e, host)}
      // A class, not an inline `display: none`: every utility of this sheet is important
      // (scripts/scope-css.mjs) and would beat the inline style, so `flex` is simply absent
      // while closed. A host's own `.flex` no longer reaches the panel: ours are scoped.
      className={cn(PANEL, phase === "closed" ? "hidden" : "flex")}
    >
      {/* The identity opens its settings; the chevron beside it unfolds the accounts in place, as X's switcher. */}
      <div className="flex items-stretch gap-1">
        <a href={profileHref ?? platformAccountUrl(api.origin)} onClick={onPick} className={cn(ENTRY, "min-w-0 flex-1 flex-col items-start! justify-center gap-0")}>
          <span className="w-full truncate font-semibold">{identity.label}</span>
          {identity.email && <span className="w-full truncate text-ink-soft">{identity.email}</span>}
        </a>
        {switchAccount && (
          <button
            type="button"
            onClick={() => setUnfolded(!unfolded)}
            aria-expanded={unfolded}
            aria-controls={accountsId}
            aria-label={t("auth.switchAccount", "Switch account")}
            title={t("auth.switchAccount", "Switch account")}
            className={cn(ENTRY, "group w-11 shrink-0 justify-center px-0! text-ink-soft!")}
          >
            <ChevronDown
              className="size-4 group-aria-expanded:rotate-180 motion-safe:transition-transform motion-safe:duration-(--ev-dur-fast) motion-safe:ease-(--ev-ease-out)"
              aria-hidden
            />
          </button>
        )}
      </div>
      {switchAccount && unfolded && (
        <div id={accountsId} role="group" aria-label={t("auth.accounts", "Accounts")} className="flex flex-col">
          <hr role="separator" className={RULE} />
          <div aria-current="true" className={ACCOUNT}>
            <AccountRow identity={identity} />
            <Check className="size-4 shrink-0 text-primary-ink" aria-hidden />
            <span className="sr-only">{t("auth.currentAccount", "Signed in")}</span>
          </div>
          {accounts.map(({ userId, identity: other, switchTo }) =>
            typeof switchTo === "string" ? (
              <a key={userId} href={switchTo} onClick={onPick} className={cn(ENTRY, ACCOUNT)}>
                <AccountRow identity={other} />
              </a>
            ) : (
              <button
                key={userId}
                type="button"
                onClick={() => {
                  onPick();
                  switchTo();
                }}
                className={cn(ENTRY, ACCOUNT)}
              >
                <AccountRow identity={other} />
              </button>
            ),
          )}
          <hr role="separator" className={RULE} />
          <a
            href={switchAccount}
            onClick={(e) => {
              onPick();
              onAddAccount?.(e);
            }}
            className={ENTRY}
          >
            {t("auth.addAccount", "Add an existing account")}
          </a>
          <button
            type="button"
            onClick={() => {
              onPick();
              onSignOutAccount();
            }}
            className={cn(ENTRY, "min-w-0")}
          >
            <span className="truncate">{t("auth.signOutOf", "Log out {who}", { who: identity.label })}</span>
          </button>
        </div>
      )}
      {groups.map((group, i) => {
        const labelId = `${id}-group-${i}`;
        return (
          <Fragment key={group.id}>
            <hr role="separator" className={RULE} />
            <div role={group.label ? "group" : undefined} aria-labelledby={group.label ? labelId : undefined} className="flex flex-col">
              {group.label && (
                <p id={labelId} className="m-0! px-2! py-1! text-xs text-ink-soft">
                  {group.label}
                </p>
              )}
              {group.items.map((item) => (
                <a
                  key={item.id}
                  href={item.href}
                  aria-current={item.current ? "page" : undefined}
                  target={item.external ? "_blank" : undefined}
                  rel={item.external ? "noopener noreferrer" : undefined}
                  onClick={onPick}
                  className={cn(ENTRY, "aria-[current=page]:bg-ink/5! aria-[current=page]:font-semibold")}
                >
                  {item.label}
                </a>
              ))}
            </div>
          </Fragment>
        );
      })}
      <hr role="separator" className={RULE} />
      <button
        type="button"
        onClick={() => {
          onPick();
          onSignOut();
        }}
        className={ENTRY}
      >
        {t("auth.signOut", "Sign out")}
      </button>
    </div>
  );
}
