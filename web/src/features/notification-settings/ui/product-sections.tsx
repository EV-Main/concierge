import { useT } from "@evinvest/i18n/react";
import { Button, Skeleton } from "@evinvest/uikit";

import type { ProductSettingsModel } from "../model/use-product-settings";
import { ProductSection } from "./product-section";

/** One section per product of the reader, but for `except`, whose section the host fills. Platform pages only. */
export function ProductSections({ model, except }: { model: ProductSettingsModel; except: string | null }) {
  const t = useT();
  const { read } = model;
  if (read.kind === "loading") {
    return (
      <div role="status">
        <span className="sr-only">{t("notif.product.loading", "Loading the settings of your products")}</span>
        <Skeleton className="h-40 w-full rounded-xl" />
      </div>
    );
  }
  if (read.kind === "failed") {
    return (
      <div role="alert" className="flex flex-wrap items-center gap-3">
        <p className="m-0 text-sm text-ink-soft">{t("notif.product.loadFailed", "The settings of your products could not be loaded.")}</p>
        <Button type="button" variant="outline" size="sm" onClick={model.retry}>
          {t("notif.product.retry", "Try again")}
        </Button>
      </div>
    );
  }
  const { products, ...mailbox } = read.settings;
  // A host that fills a section shows its product: "no product" under it would contradict it.
  if (products.length === 0 && except !== null) return null;
  if (products.length === 0) return <p className="m-0 text-sm text-ink-soft">{t("notif.product.none", "You have not joined a product yet. Its notification settings will appear here.")}</p>;
  return products.filter((product) => product.scope !== except).map((product) => <ProductSection key={product.scope} product={product} mailbox={mailbox} model={model} />);
}
