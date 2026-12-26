import { useT } from "@evinvest/i18n/react";

import { NotificationSettingsCard, ProductSections, SettingsSection, useProductSettings } from "../../../features/notification-settings";
import { useElement } from "../../../shared/element/element-context";
import { ManageOnPlatform } from "../../../shared/ui/manage-on-platform";
import { HostProductSection } from "./host-product-section";

/** The host's own product first when it fills one, then the platform and the other products. */
export function NotificationsTab({ title, productScope }: { title: string; productScope: string | null }) {
  const { platform } = useElement();
  return (
    <div className={platform || productScope ? "flex flex-col gap-8 pt-2" : undefined}>
      {productScope && <HostProductSection key={productScope} scope={productScope} />}
      {platform ? <PlatformSections productScope={productScope} /> : <OnPlatform title={title} besideHost={productScope !== null} />}
    </div>
  );
}

/** Under the host's own section the card says whose settings it leads to; alone, it speaks for all of them. */
function OnPlatform({ title, besideHost }: { title: string; besideHost: boolean }) {
  const t = useT();
  if (!besideHost) return <ManageOnPlatform section="notifications" title={title} />;
  return (
    <ManageOnPlatform
      section="notifications"
      title={t("notif.platformOnly", "Platform notifications")}
      description={t("notif.platformOnlySub", "The switches for your whole account and the notifications of the platform itself are managed on evinvest.ltd.")}
    />
  );
}

function PlatformSections({ productScope }: { productScope: string | null }) {
  const t = useT();
  const { api } = useElement();
  const products = useProductSettings(api);
  return (
    <>
      <SettingsSection title={t("notif.platform", "Platform")}>
        {/* An account-wide switch wins over every product's, so the products are read again. */}
        <NotificationSettingsCard onSaved={products.refresh} />
      </SettingsSection>
      <ProductSections model={products} except={productScope} />
    </>
  );
}
