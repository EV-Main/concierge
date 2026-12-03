import type { Translate } from "@evinvest/i18n";
import { useT } from "@evinvest/i18n/react";
import { Badge, Button, ListRow } from "@evinvest/uikit";
import { useState } from "react";

import type { AuthError } from "../../../shared/api/auth-api";
import { useElement } from "../../../shared/element/element-context";
import { connectGithub, removeGithub, withdrawConsent, type ConsentSummary, type SignInMethods } from "../api/methods-api";
import { passkeysSupported } from "../../../shared/lib/webauthn";
import { reauthMethods } from "../model/reauth";
import { useReauthGate } from "../model/use-reauth-gate";
import { ReauthMethods } from "./reauth-methods";
import { ReauthStep } from "./reauth-step";
import { refusal } from "./refusal";

const SETTINGS = "https://github.com/settings/apps/authorizations";

// Read once: the callback lands the browser here with `auth_error` on failure.
const returned = new URLSearchParams(location.search).get("auth_error");

function returnedMessage(t: Translate, code: string): string {
  switch (code) {
    case "identity_taken":
      return t("auth.github.err.identityTaken", "That GitHub account belongs to another account here.");
    case "provider_taken":
      return t("auth.github.err.providerTaken", "This account already has a different GitHub account connected. Remove it first.");
    default:
      return t("auth.github.err.failed", "Connecting GitHub failed. Try again.");
  }
}

export function GithubConnection({ methods, onChanged }: { methods: SignInMethods; onChanged: () => void }) {
  const t = useT();
  const { api } = useElement();
  const gate = useReauthGate(onChanged);
  const [removing, setRemoving] = useState(false);
  const [withdrawing, setWithdrawing] = useState(false);
  const [withdrawError, setWithdrawError] = useState<AuthError | null>(null);
  const consents = methods.consents.filter((c) => c.provider === "github");
  const withdraw = async (consent: ConsentSummary) => {
    setWithdrawing(true);
    setWithdrawError(null);
    const answer = await withdrawConsent(api, consent);
    setWithdrawing(false);
    if (answer.ok) onChanged();
    else setWithdrawError(answer.error);
  };
  const locked = gate.busy || gate.stage !== "idle";
  const connection = methods.github;

  const connect = () =>
    void gate.start({
      run: async () => {
        const answer = await connectGithub(api);
        if (!answer.ok) return answer;
        window.location.assign(answer.body);
        return { ok: true, body: true };
      },
      gesture: false,
    });
  const confirmWith = reauthMethods({ emailVerified: methods.emailVerified, password: methods.password, passkeys: methods.passkeys.length }, passkeysSupported());

  const states = { active: t("auth.github.active", "Connected"), linked: t("auth.github.linked", "Sign-in only"), broken: t("auth.github.broken", "Broken: reconnect") };
  const reasons = { revoked: t("auth.github.revoked", "access revoked"), expired: t("auth.github.expired", "access expired") };
  const who = [connection?.login && `@${connection.login}`, connection?.displayName].filter(Boolean).join(" · ");
  const description = connection
    ? [who, connection.state === "broken" && connection.brokenReason && reasons[connection.brokenReason], connection.usedBy.length > 0 && t("auth.github.usedBy", "Used by: {apps}", { apps: connection.usedBy.join(", ") })].filter(Boolean).join(" · ")
    : t("auth.github.none", "Let platform apps use your GitHub account");

  return (
    <>
      <ListRow label="GitHub" description={description} className="border-b-0!">
        {connection && <Badge variant="outline">{states[connection.state]}</Badge>}
      </ListRow>
      <li className="flex list-none flex-wrap gap-2 pb-3">
        <Button variant="outline" size="sm" disabled={locked} onClick={connect}>
          {connection ? t("auth.github.reconnect", "Reconnect") : t("auth.github.connect", "Connect")}
        </Button>
        {connection && methods.githubInstallUrl && (
          <Button asChild variant="outline" size="sm" className="text-ink no-underline">
            <a href={methods.githubInstallUrl} target="_blank" rel="noreferrer">
              {t("auth.github.repos", "Choose repositories on GitHub")}
            </a>
          </Button>
        )}
        <Button asChild variant="outline" size="sm" className="text-ink no-underline">
          <a href={SETTINGS} target="_blank" rel="noreferrer">
            {t("auth.github.settings", "GitHub settings")}
          </a>
        </Button>
        {connection && (
          <Button variant="outline" size="sm" disabled={locked} onClick={() => setRemoving(true)}>
            {t("auth.github.remove", "Remove")}
          </Button>
        )}
      </li>
      {consents.map((consent) => (
        <ListRow key={consent.clientId} label={consent.name} description={t("auth.github.consented", "You let this app use your GitHub account")}>
          <Button variant="outline" size="sm" disabled={withdrawing} onClick={() => void withdraw(consent)}>
            {t("auth.github.withdraw", "Withdraw")}
          </Button>
        </ListRow>
      ))}
      {removing && (
        <li className="flex list-none flex-col gap-3 pb-3">
          <p className="m-0 text-xs text-ink-soft">{t("auth.github.removeSub", "Remove GitHub from this account? Apps using it lose access.")}</p>
          <div className="flex gap-2">
            <Button
              size="sm"
              disabled={locked}
              onClick={() => {
                setRemoving(false);
                void gate.start({ run: () => removeGithub(api), gesture: false });
              }}
            >
              {t("auth.github.removeConfirm", "Remove GitHub")}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setRemoving(false)}>
              {t("auth.reauth.cancel", "Cancel")}
            </Button>
          </div>
        </li>
      )}
      {gate.stage === "confirm" && (
        <ReauthStep sub={t("auth.reauth.subConnection", "You signed in a while ago. Confirm again to change your connections.")} onCancel={gate.cancel}>
          <ReauthMethods methods={confirmWith} onConfirmed={gate.confirmed} />
        </ReauthStep>
      )}
      {(gate.error || withdrawError || returned) && (
        <li role="alert" className="list-none py-3 text-xs text-accent-error">
          {gate.error ? refusal(t, gate.error) : withdrawError ? refusal(t, withdrawError) : returned && returnedMessage(t, returned)}
        </li>
      )}
    </>
  );
}
