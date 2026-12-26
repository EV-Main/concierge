import { useCallback, useEffect, useRef, useState } from "react";

import type { AuthAnswer, AuthApi, AuthError } from "../../../shared/api/auth-api";
import { readProducts, setProductChannel, setProductTopic, type ProductNotifications, type ProductSettings } from "../api/product-settings-api";

type Read = { kind: "loading" } | { kind: "failed" } | { kind: "ready"; settings: ProductSettings };

interface Pending {
  id: symbol;
  scope: string;
  apply: (product: ProductNotifications) => ProductNotifications;
}

/** Refusals that say the snapshot on screen is out of date, not that the write went wrong. */
const STALE: readonly AuthError[] = ["unknown_scope", "unknown_channel", "unknown_topic", "required_topic"];

const withChange = (settings: ProductSettings, { scope, apply }: Pending): ProductSettings => ({
  ...settings,
  products: settings.products.map((product) => (product.scope === scope ? apply(product) : product)),
});

export interface ProductSettingsModel {
  read: Read;
  /** The product whose last change was refused. */
  failedScope: string | null;
  retry: () => void;
  /** Re-reads behind the screen, after an account-wide switch moved. */
  refresh: () => void;
  switchChannel: (scope: string, channel: string, enabled: boolean) => void;
  changeTopic: (scope: string, topic: string, subscribed: boolean, emailEnabled: boolean) => void;
}

/**
 * The products' settings with optimistic writes. The screen is the last snapshot of the
 * plane plus the changes still on their way, so a refusal rolls back its own change only.
 * Requests go one at a time: each answers a whole snapshot, and two out of order would put
 * the older one on the screen.
 */
export function useProductSettings(api: AuthApi): ProductSettingsModel {
  const [read, setRead] = useState<Read>({ kind: "loading" });
  const [pending, setPending] = useState<readonly Pending[]>([]);
  const [failedScope, setFailedScope] = useState<string | null>(null);
  const queue = useRef<Promise<void>>(Promise.resolve());

  const enqueue = useCallback((job: () => Promise<void>) => {
    queue.current = queue.current.then(job);
  }, []);

  const refresh = useCallback(() => {
    enqueue(async () => {
      const answer = await readProducts(api);
      // A failed re-read keeps the snapshot already on the screen.
      setRead((shown) => (answer.ok ? { kind: "ready", settings: answer.body } : shown.kind === "ready" ? shown : { kind: "failed" }));
    });
  }, [api, enqueue]);

  useEffect(() => refresh(), [refresh]);

  function change(scope: string, apply: Pending["apply"], request: () => Promise<AuthAnswer<ProductSettings>>) {
    const id = Symbol(scope);
    setFailedScope(null);
    setPending((all) => [...all, { id, scope, apply }]);
    enqueue(async () => {
      const answer = await request();
      if (answer.ok) setRead({ kind: "ready", settings: answer.body });
      else setFailedScope(scope);
      setPending((all) => all.filter((one) => one.id !== id));
      if (!answer.ok && STALE.includes(answer.error)) refresh();
    });
  }

  return {
    read: read.kind === "ready" ? { kind: "ready", settings: pending.reduce(withChange, read.settings) } : read,
    failedScope,
    retry: () => {
      setRead({ kind: "loading" });
      refresh();
    },
    refresh,
    switchChannel: (scope, channel, enabled) =>
      change(
        scope,
        (product) => ({ ...product, channels: product.channels.map((c) => (c.channel === channel ? { ...c, enabled } : c)) }),
        () => setProductChannel(api, scope, channel, enabled),
      ),
    changeTopic: (scope, topic, subscribed, emailEnabled) =>
      change(
        scope,
        (product) => ({ ...product, topics: product.topics.map((one) => (one.topic === topic ? { ...one, subscribed, emailEnabled } : one)) }),
        () => setProductTopic(api, scope, topic, subscribed, emailEnabled),
      ),
  };
}
