// The identity plane as the account element sees it: the JSON of `/api/auth/*`, in the shapes
// concierge answers (copied from a run against a local plane). Writes move the state, as the
// plane's do, and `refuse` answers one of them with an error instead.

export interface Topic {
  topic: string;
  label: string;
  description: string;
  subscribed: boolean;
  email_enabled: boolean;
  required: boolean;
  required_reason: string;
}

export interface Channel {
  channel: string;
  label: string;
  description: string;
  enabled: boolean;
  account_enabled: boolean;
}

export interface Product {
  scope: string;
  display_name: string;
  channels: Channel[];
  topics: Topic[];
  settings_url: string;
}

const topic = (key: string, label: string, over: Partial<Topic> = {}): Topic => ({
  topic: key,
  label,
  description: `${label} description`,
  subscribed: false,
  email_enabled: true,
  required: false,
  required_reason: "",
  ...over,
});

const channel = (key: string, label: string, enabled: boolean): Channel => ({ channel: key, label, description: `${label} description`, enabled, account_enabled: true });

export const serviceArb = (): Product => ({
  scope: "sa",
  display_name: "Service-Arb",
  channels: [channel("in_app", "In the app", true), channel("email", "Email", true), channel("telegram", "Telegram", false)],
  topics: [topic("sa:alerts", "SA alerts"), topic("sa:terms", "SA terms", { subscribed: true, required: true, required_reason: "Members must be told" })],
  settings_url: "https://sa.evinvest.test/cabinet/settings/notifications",
});

export const invest = (): Product => ({
  scope: "invest",
  display_name: "EV Invest",
  channels: [channel("in_app", "In the app", true), channel("email", "Email", true)],
  topics: [topic("invest:news", "Invest news", { subscribed: true })],
  settings_url: "",
});

export interface Plane {
  products: Product[];
  /** The account-wide email switch. */
  emailEnabled: boolean;
  /** Refuses the next write with this status and code. */
  refuse: { status: number; error: string } | null;
  /** Every write, as `[path, body]`. */
  writes: [string, unknown][];
  /** While set, writes are answered only once it resolves. */
  hold: Promise<void> | null;
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
}

const EMAIL = "reader@example.com";

export function plane(products: Product[] = [serviceArb(), invest()]): Plane {
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const account = () => ({ email: EMAIL, email_verified: true, email_enabled: self.emailEnabled, in_app_enabled: true });
  const settings = () => ({ ...account(), topics: [topic("platform:announcements", "Platform news")] });
  const snapshot = () => ({
    ...account(),
    products: self.products.map((product) => ({
      ...product,
      channels: product.channels.map((c) => (c.channel === "email" ? { ...c, account_enabled: self.emailEnabled } : c)),
    })),
  });

  const self: Plane = {
    products,
    emailEnabled: true,
    refuse: null,
    writes: [],
    hold: null,
    async fetch(input, init) {
      const path = new URL(input).pathname.replace("/api/auth", "");
      if (init?.method !== "POST") {
        if (path === "/session")
          return json({ authenticated: true, user: { userId: "00000000-0000-4000-8000-000000000001", email: EMAIL, emailVerified: true, username: "reader", role: "investor" } });
        if (path === "/notifications/settings") return json(settings());
        if (path === "/notifications/products") return json(snapshot());
        return json({ error: "unavailable" }, 404);
      }
      const body: unknown = JSON.parse(String(init.body));
      self.writes.push([path, body]);
      if (self.hold) await self.hold;
      if (self.refuse) {
        const { status, error } = self.refuse;
        self.refuse = null;
        return json({ error }, status);
      }
      if (path === "/notifications/settings/channel") {
        const write = body as { channel: string; enabled: boolean };
        if (write.channel === "email") self.emailEnabled = write.enabled;
        return json(settings());
      }
      const write = body as { scope: string; channel?: string; enabled?: boolean; topic?: string; subscribed?: boolean; email_enabled?: boolean };
      const product = self.products.find((p) => p.scope === write.scope);
      for (const c of product?.channels ?? []) if (c.channel === write.channel) c.enabled = write.enabled === true;
      for (const t of product?.topics ?? []) if (t.topic === write.topic) Object.assign(t, { subscribed: write.subscribed, email_enabled: write.email_enabled });
      return json(snapshot());
    },
  };
  return self;
}
