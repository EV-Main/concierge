import { useT } from "@evinvest/i18n/react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@evinvest/uikit";

import type { AuthAnswer } from "../../../shared/api/auth-api";
import { useElement } from "../../../shared/element/element-context";
import { setTopic, type NotificationSettings } from "../api/notification-settings-api";
import { TopicList } from "./topic-list";

export function TopicRows({ settings, busy, write }: { settings: NotificationSettings; busy: boolean; write: (request: () => Promise<AuthAnswer<NotificationSettings>>) => Promise<void> }) {
  const t = useT();
  const { api } = useElement();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("notif.whatYouFollow", "What you follow")}</CardTitle>
        <CardDescription>{t("notif.topicsSub", "Email a copy for these. Unsubscribing is one click — no confirmation step.")}</CardDescription>
      </CardHeader>
      <CardContent>
        <TopicList topics={settings.topics} emailLive={settings.emailEnabled} disabled={busy} onChange={(topic, subscribed, emailEnabled) => void write(() => setTopic(api, topic, subscribed, emailEnabled))} />
      </CardContent>
    </Card>
  );
}
