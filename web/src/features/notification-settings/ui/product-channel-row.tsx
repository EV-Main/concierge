import { useT } from "@evinvest/i18n/react";
import { ListRow, Switch } from "@evinvest/uikit";
import { useId } from "react";

import type { ProductChannel } from "../api/product-settings-api";

export interface Mailbox {
  email: string;
  emailVerified: boolean;
}

/** Whether a notice can go out on this channel: the product's switch, the account's, a proven address. */
export function isLive(channel: ProductChannel, { emailVerified }: Mailbox): boolean {
  return channel.enabled && channel.accountEnabled && (channel.channel !== "email" || emailVerified);
}

export function ProductChannelRow({ channel, product, mailbox, onSwitch }: { channel: ProductChannel; product: string; mailbox: Mailbox; onSwitch: (enabled: boolean) => void }) {
  const t = useT();
  const noteId = useId();
  const { email, emailVerified } = mailbox;
  const unproven = channel.channel === "email" && !emailVerified;

  // The two channels this plane delivers have translated copy; a declared one brings its own.
  let label = channel.label;
  let note = channel.description;
  if (channel.channel === "in_app") {
    label = t("notif.inApp", "In the app");
    note = t("notif.product.inAppSub", "Shown in your list of notifications.");
  } else if (channel.channel === "email") {
    label = t("ui.email", "Email");
    note = unproven ? t("notif.emailUnverified", "{email} · unverified, so email is not sent", { email }) : t("notif.emailVerified", "Sent to {email} · verified", { email });
  }
  if (!channel.accountEnabled) note = t("notif.product.offForAccount", "Off for your whole account. Turn it on under Platform to use it here.");

  return (
    <ListRow label={label} description={<span id={noteId}>{note}</span>}>
      <Switch
        checked={isLive(channel, mailbox)}
        disabled={!channel.accountEnabled || unproven}
        onCheckedChange={onSwitch}
        aria-label={t("notif.a11y.productChannel", "{product}: {channel}", { product, channel: label })}
        aria-describedby={noteId}
      />
    </ListRow>
  );
}
