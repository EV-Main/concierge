// Settings per product (docs/SCOPES-AND-APPROVALS.md §6.1): every scope the reader is an
// active member of, with its topics and its own channel switches. Platform origin only, the
// writes CSRF-checked. Every write answers with the whole new snapshot.

import type { AuthApi } from "../../../shared/api/auth-api";
import { bool, isRecord, listOf, str } from "../../../shared/lib/guard";
import { parseTopic, type TopicSubscription } from "./topic";

export interface ProductChannel {
  /** `in_app`, `email`, or a key the product's catalog declares. */
  channel: string;
  /** Server-owned copy, as the description. */
  label: string;
  description: string;
  enabled: boolean;
  /** The account-wide switch; off, it wins over `enabled`. Always true for a declared channel. */
  accountEnabled: boolean;
}

export interface ProductNotifications {
  scope: string;
  /** The registry's name for the product; may be empty. */
  displayName: string;
  channels: ProductChannel[];
  topics: TopicSubscription[];
  /** The product's own settings screen, built and checked by the plane; empty when it has none. */
  settingsUrl: string;
}

export interface ProductSettings {
  email: string;
  emailVerified: boolean;
  products: ProductNotifications[];
}

function parseChannel(raw: unknown): ProductChannel | null {
  if (!isRecord(raw)) return null;
  const channel = str(raw, "channel");
  const label = str(raw, "label");
  const description = str(raw, "description");
  const enabled = bool(raw, "enabled");
  const accountEnabled = bool(raw, "account_enabled");
  if (channel === null || label === null || description === null || enabled === null || accountEnabled === null) return null;
  return { channel, label, description, enabled, accountEnabled };
}

function parseProduct(raw: unknown): ProductNotifications | null {
  if (!isRecord(raw)) return null;
  const scope = str(raw, "scope");
  const displayName = str(raw, "display_name");
  const channels = listOf(raw["channels"], parseChannel);
  const topics = listOf(raw["topics"], parseTopic);
  const settingsUrl = str(raw, "settings_url");
  if (scope === null || displayName === null || !channels || !topics || settingsUrl === null) return null;
  return { scope, displayName, channels, topics, settingsUrl };
}

function parseProducts(raw: unknown): ProductSettings | null {
  if (!isRecord(raw)) return null;
  const email = str(raw, "email");
  const emailVerified = bool(raw, "email_verified");
  const products = listOf(raw["products"], parseProduct);
  if (email === null || emailVerified === null || !products) return null;
  return { email, emailVerified, products };
}

export const readProducts = (api: AuthApi) => api.get("/notifications/products", parseProducts);

export const setProductChannel = (api: AuthApi, scope: string, channel: string, enabled: boolean) =>
  api.send("POST", "/notifications/products/channel", { scope, channel, enabled }, parseProducts, true);

export const setProductTopic = (api: AuthApi, scope: string, topic: string, subscribed: boolean, emailEnabled: boolean) =>
  api.send("POST", "/notifications/products/topic", { scope, topic, subscribed, email_enabled: emailEnabled }, parseProducts, true);
