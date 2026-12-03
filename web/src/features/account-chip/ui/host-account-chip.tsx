import { useT } from "@evinvest/i18n/react";
import type { HostProps } from "@evinvest/mfe";

import { useElement } from "../../../shared/element/element-context";
import { useSession } from "../../../shared/model/use-session";
import { type ChipAccount, type MenuIdentity, menuIdentity } from "../lib/chip-parts";
import { AccountMenu } from "./account-menu";

export type HostAccountChipProps = HostProps & {
  /** The element turns this into its `signout` event; the host owns the session. `account`: the platform user id of the one account to sign out, else every one. */
  onSignOut: (account?: string) => void;
};

/**
 * The chip on a host with its own session (`data-mode="host"`): who is signed in and the
 * host's own entries come from the element's attributes. No logout request — the host holds
 * its session. Neither name nor email yet is the host still loading: the skeleton, in the
 * final box.
 *
 * The browser's other platform accounts are read from `/api/auth/session` (the one read a
 * scope host may make). Choosing one goes to the host's login with `login_hint`, which
 * authorize answers for that account without a new sign-in (concierge docs/SESSIONS.md).
 */
export function HostAccountChip({ name, email, profileHref, switchHref, groups, onSignOut }: HostAccountChipProps) {
  const t = useT();
  const { api } = useElement();
  const { session } = useSession(api);
  const identity: MenuIdentity | null = name || email ? menuIdentity(name, email, t) : null;
  const platform = session.kind === "signedIn" ? [session.user, ...session.accounts] : [];
  const mine = platform.find((a) => a.email === email)?.userId;
  const accounts: ChipAccount[] = switchHref
    ? platform
        .filter((a) => a.email !== email)
        .map((a) => ({ userId: a.userId, identity: menuIdentity(a.username, a.email, t), switchTo: withLoginHint(switchHref, a.userId) }))
    : [];
  return (
    <AccountMenu
      identity={identity}
      profileHref={profileHref}
      switchAccount={switchHref}
      accounts={accounts}
      groups={groups}
      onSignOutAccount={() => onSignOut(mine)}
      onSignOut={() => onSignOut()}
    />
  );
}

/** The host's switch route asking for `userId` rather than the chooser. */
function withLoginHint(switchHref: string, userId: string): string {
  const url = new URL(switchHref, location.href);
  url.searchParams.delete("prompt");
  url.searchParams.set("login_hint", userId);
  return url.origin === location.origin ? url.pathname + url.search + url.hash : url.href;
}
