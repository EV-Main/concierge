import { useT } from "@evinvest/i18n/react";
import { SIGNED_IN_EVENT } from "@evinvest/mfe";
import { Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from "@evinvest/uikit";
import { useEffect } from "react";

import { ProfileCard } from "../../../features/account-profile";
import type { AccountSection } from "../../../shared/config/origin";
import { useElement } from "../../../shared/element/element-context";
import { offerLinkToHost } from "../../../shared/element/offer-link";
import { useSession } from "../../../shared/model/use-session";
import { ConnectionsTab } from "./connections-tab";
import { NotificationsTab } from "./notifications-tab";
import { SecurityTab } from "./security-tab";

const SECTIONS: readonly AccountSection[] = ["profile", "security", "connections", "notifications"];

export function sectionOf(raw: string | null): AccountSection {
  return SECTIONS.find((s) => s === raw) ?? "profile";
}

/** The scope whose section the host fills: a scope id, or null for a host that fills none. */
export function productScopeOf(raw: string | null): string | null {
  return raw !== null && /^[a-z][a-z0-9_]{0,31}$/.test(raw) ? raw : null;
}

export interface AccountViewProps {
  section: AccountSection;
  onSection: (next: AccountSection) => void;
  productScope: string | null;
}

/**
 * The account page a host mounts on its own `/account`: profile, security, connections, notifications.
 * It never redirects: signed out, it says so and leaves sign-in to the host.
 */
export function AccountView({ section, onSection, productScope }: AccountViewProps) {
  const t = useT();
  const { api, host } = useElement();
  const { session, refresh } = useSession(api);

  useEffect(() => {
    const reread = () => void refresh();
    document.addEventListener(SIGNED_IN_EVENT, reread);
    return () => document.removeEventListener(SIGNED_IN_EVENT, reread);
  }, [refresh]);

  if (session.kind === "loading") return <Skeleton className="h-64 w-full rounded-xl" />;
  if (session.kind !== "signedIn") {
    const text = session.kind === "anonymous" ? t("account.signedOut", "Sign in to see your account.") : t("account.unavailable", "This could not be loaded. Try again in a moment.");
    return <p className="m-0 text-sm text-ink-soft">{text}</p>;
  }

  const labels: Record<AccountSection, string> = { profile: t("ui.profile", "Profile"), security: t("ui.security", "Security"), connections: t("ui.connections", "Connections"), notifications: t("ui.notifications", "Notifications") };
  return (
    <div className="flex w-full min-w-0 flex-col gap-4" onClick={(e) => offerLinkToHost(e, host)}>
      <Tabs value={section} onValueChange={(v) => onSection(sectionOf(v))}>
        <TabsList>
          {SECTIONS.map((s) => (
            <TabsTrigger key={s} value={s}>
              {labels[s]}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="profile">
          <ProfileCard user={session.user} />
        </TabsContent>
        <TabsContent value="security">
          <SecurityTab onChanged={() => void refresh()} />
        </TabsContent>
        <TabsContent value="connections">
          <ConnectionsTab title={labels.connections} />
        </TabsContent>
        <TabsContent value="notifications">
          <NotificationsTab title={labels.notifications} productScope={productScope} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
