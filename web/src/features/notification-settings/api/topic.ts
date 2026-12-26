import { bool, isRecord, optionalStr, str } from "../../../shared/lib/guard";

export interface TopicSubscription {
  topic: string;
  /** Server-owned copy, rendered verbatim. */
  label: string;
  description: string;
  subscribed: boolean;
  emailEnabled: boolean;
  /** The publisher's reason why nobody can leave this topic; null for an ordinary one. */
  requiredReason: string | null;
}

export function parseTopic(raw: unknown): TopicSubscription | null {
  if (!isRecord(raw)) return null;
  const topic = str(raw, "topic");
  const label = str(raw, "label");
  const description = str(raw, "description");
  const subscribed = bool(raw, "subscribed");
  const emailEnabled = bool(raw, "email_enabled");
  const reason = optionalStr(raw, "required_reason");
  if (topic === null || label === null || description === null || subscribed === null || emailEnabled === null || reason === undefined) return null;
  return { topic, label, description, subscribed, emailEnabled, requiredReason: raw["required"] === true ? (reason ?? "") : null };
}
