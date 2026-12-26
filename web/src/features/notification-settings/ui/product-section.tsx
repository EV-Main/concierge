import { useT } from "@evinvest/i18n/react";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, ListRows } from "@evinvest/uikit";

import type { ProductNotifications } from "../api/product-settings-api";
import type { ProductSettingsModel } from "../model/use-product-settings";
import { isLive, ProductChannelRow, type Mailbox } from "./product-channel-row";
import { SettingsSection } from "./settings-section";
import { TopicList } from "./topic-list";

export function ProductSection({ product, mailbox, model }: { product: ProductNotifications; mailbox: Mailbox; model: ProductSettingsModel }) {
  const t = useT();
  const { scope, channels, topics, settingsUrl } = product;
  const name = product.displayName || scope;
  return (
    <SettingsSection title={name}>
      <Card>
        <CardHeader>
          <CardTitle>{t("notif.delivery", "Delivery")}</CardTitle>
          <CardDescription>{t("notif.product.deliverySub", "Where notifications from {product} reach you.", { product: name })}</CardDescription>
        </CardHeader>
        <CardContent>
          <ListRows>
            {channels.map((channel) => (
              <ProductChannelRow key={channel.channel} channel={channel} product={name} mailbox={mailbox} onSwitch={(on) => model.switchChannel(scope, channel.channel, on)} />
            ))}
          </ListRows>
        </CardContent>
      </Card>
      {topics.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>{t("notif.whatYouFollow", "What you follow")}</CardTitle>
            <CardDescription>{t("notif.topicsSub", "Email a copy for these. Unsubscribing is one click — no confirmation step.")}</CardDescription>
          </CardHeader>
          <CardContent>
            <TopicList topics={topics} emailLive={channels.some((c) => c.channel === "email" && isLive(c, mailbox))} onChange={(...change) => model.changeTopic(scope, ...change)} />
          </CardContent>
        </Card>
      )}
      {model.failedScope === scope && (
        <p role="alert" className="m-0 text-sm text-accent-error">
          {t("notif.saveFailed", "That change was not saved. Try again.")}
        </p>
      )}
      {settingsUrl && (
        // Colour and decoration are set for a host with no preflight, as in ManageOnPlatform.
        <Button asChild variant="outline" className="self-start text-ink no-underline">
          <a href={settingsUrl} rel="noopener">
            {t("notif.product.moreSettings", "More settings in {product}", { product: name })}
          </a>
        </Button>
      )}
    </SettingsSection>
  );
}
