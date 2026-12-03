import { useT } from "@evinvest/i18n/react";
import type { MenuGroup } from "@evinvest/mfe";
import { type MouseEvent, useState } from "react";

import { anyBody } from "../../../shared/api/auth-api";
import type { SessionAccount, SessionUser } from "../../../shared/api/session";
import { BUILD } from "../../../shared/config/build";
import { platformAccountUrl } from "../../../shared/config/origin";
import { useElement } from "../../../shared/element/element-context";
import { useSession } from "../../../shared/model/use-session";
import { type ChipAccount, menuIdentity } from "../lib/chip-parts";
import { openSignIn } from "../lib/open-sign-in";
import { signOut } from "../model/sign-out";
import { AccountMenu } from "./account-menu";
import { SignInCta } from "./sign-in-cta";

// The chip in default mode — on the platform's own pages, where it reads the platform
// session itself (`GET /api/auth/session`, allowed cross-origin too). States:
//   • session loading                 → AccountMenu skeleton (final box)
//   • signed out, or the plane down   → the sign-in CTA
//   • signed in                       → the chip; username, else a name from the email
// It never redirects on a dropped session: an anonymous visitor must not be bounced.
export function AccountChip({ intent, returnTo, profileHref }: { intent: string | null; returnTo: string | null; profileHref: string | null }) {
  const { api } = useElement();
  const { session, refresh } = useSession(api);
  if (session.kind === "loading")
    return <AccountMenu identity={null} profileHref={null} switchAccount={null} accounts={[]} groups={[]} onSignOutAccount={() => undefined} onSignOut={() => undefined} />;
  if (session.kind !== "signedIn") return <SignInCta intent={intent} returnTo={returnTo} onSignedIn={() => void refresh()} />;
  return <SignedInChip user={session.user} others={session.accounts} profileHref={profileHref} />;
}

function SignedInChip({ user, others, profileHref }: { user: SessionUser; others: SessionAccount[]; profileHref: string | null }) {
  const t = useT();
  const { api, platform } = useElement();
  const [failed, setFailed] = useState<string | null>(null);
  const couldNot = t("auth.err.signOut", "We couldn't sign you out. Please try again.");

  // Off the platform an open session cannot be acted on from here (§3.9 F): its account page can.
  const act = async (path: string, body: unknown, error: string) => {
    setFailed(null);
    if (!platform) return location.assign(platformAccountUrl(api.origin, "security"));
    if ((await api.send("POST", path, body, anyBody, true)).ok) location.reload();
    else setFailed(error);
  };
  const onSignOut = async () => {
    setFailed(null);
    if (!platform) return location.assign(platformAccountUrl(api.origin, "security"));
    if (await signOut(api)) location.reload();
    else setFailed(couldNot);
  };
  const addAccount = `${api.origin}/api/auth/login?returnTo=${encodeURIComponent(location.pathname + location.search)}`;
  // The sign-in dialog over the page, as the signed-out CTA opens it; the link when it cannot load.
  const onAddAccount = (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    void openSignIn({ intent: null, returnTo: null, onSignedIn: () => location.reload() }).then((opened) => {
      if (!opened) location.assign(addAccount);
    });
  };
  const accounts: ChipAccount[] = platform
    ? others.map((a) => ({
        userId: a.userId,
        identity: menuIdentity(a.username, a.email, t),
        switchTo: () => void act("/accounts/switch", { userId: a.userId }, t("auth.err.switch", "We couldn't switch accounts. Please try again.")),
      }))
    : [];

  return (
    <AccountMenu
      identity={menuIdentity(user.username, user.email, t)}
      profileHref={profileHref}
      // A sign-in adds an account beside this one (concierge docs/SESSIONS.md). A platform
      // route; a scope host adds accounts through its own RP login instead.
      switchAccount={platform ? addAccount : null}
      onAddAccount={onAddAccount}
      accounts={accounts}
      groups={serviceGroups(t("ui.services", "Services"))}
      error={failed}
      onSignOutAccount={() => void act("/accounts/sign-out", {}, couldNot)}
      onSignOut={() => void onSignOut()}
    />
  );
}

/** The Services group; Service-Arb is `current` when this page is the panel's own origin. */
function serviceGroups(label: string): MenuGroup[] {
  const url = BUILD.saPanelUrl;
  if (!url) return [];
  let current = false;
  try {
    current = location.origin === new URL(url).origin;
  } catch {
    // A malformed build-time URL only loses the highlight.
  }
  return [{ id: "services", label, items: [{ id: "service-arb", href: url, label: "Service-Arb", external: false, current }] }];
}
