import { useT } from "@evinvest/i18n/react";

import { NotificationSettingsCard, ProductSections, SettingsSection, useProductSettings } from "../../../features/notification-settings";
import { useElement } from "../../../shared/element/element-context";
import { ManageOnPlatform } from "../../../shared/ui/manage-on-platform";

/** The platform's settings, then one section per product. */
export function NotificationsTab({ title }: { title: string }) {
  const { platform } = useElement();
  return (
    <div className={platform ? "flex flex-col gap-8 pt-2" : undefined}>
      {platform ? <PlatformSections /> : <ManageOnPlatform section="notifications" title={title} />}
    </div>
  );
}

function PlatformSections() {
  const t = useT();
  const { api } = useElement();
  const products = useProductSettings(api);
  return (
    <>
      <SettingsSection title={t("notif.platform", "Platform")}>
        {/* An account-wide switch wins over every product's, so the products are read again. */}
        <NotificationSettingsCard onSaved={products.refresh} />
      </SettingsSection>
      <ProductSections model={products} except={null} />
    </>
  );
}
