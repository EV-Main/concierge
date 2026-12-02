import { useT } from "@evinvest/i18n/react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, ListRows } from "@evinvest/uikit";

import { ConnectionRows } from "../../../features/sign-in-methods";
import { useElement } from "../../../shared/element/element-context";
import { ManageOnPlatform } from "../../../shared/ui/manage-on-platform";

export function ConnectionsTab({ title }: { title: string }) {
  const t = useT();
  const { platform } = useElement();
  if (!platform) return <ManageOnPlatform section="connections" title={title} />;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>{t("settings.connectionsSub", "Accounts elsewhere that platform apps act through on your behalf")}</CardDescription>
      </CardHeader>
      <CardContent>
        <ListRows>
          <ConnectionRows />
        </ListRows>
      </CardContent>
    </Card>
  );
}
