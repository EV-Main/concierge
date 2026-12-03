// `GET /api/auth/session` — who holds the platform session. The one read a scope host may
// make cross-origin (ORG-RESTRUCTURE-PLAN §3.9 F), so every element can show who is
// signed in wherever it is mounted. Shape: concierge's `SessionInfo` (runner/src/web/routes.rs).

import { bool, isRecord, listOf, optionalStr, str } from "../lib/guard";
import type { AuthApi } from "./auth-api";

export interface SessionUser {
  userId: string;
  email: string;
  emailVerified: boolean;
  username: string | null;
  role: string;
}

/** Another account this browser is signed in to (concierge docs/SESSIONS.md). */
export interface SessionAccount {
  userId: string;
  email: string;
  username: string | null;
}

export type SessionState =
  | { kind: "loading" }
  /** The plane could not be asked — a blip, not a verdict: nothing signed-out is shown off it. */
  | { kind: "unavailable" }
  | { kind: "anonymous" }
  | { kind: "signedIn"; user: SessionUser; accounts: SessionAccount[] };

function parseUser(raw: unknown): SessionUser | null {
  if (!isRecord(raw)) return null;
  const userId = str(raw, "userId");
  const email = str(raw, "email");
  const emailVerified = bool(raw, "emailVerified");
  const username = optionalStr(raw, "username");
  const role = str(raw, "role");
  if (userId === null || email === null || emailVerified === null || username === undefined || role === null) return null;
  return { userId, email, emailVerified, username, role };
}

function parseAccount(raw: unknown): SessionAccount | null {
  if (!isRecord(raw)) return null;
  const userId = str(raw, "userId");
  const email = str(raw, "email");
  const username = optionalStr(raw, "username");
  if (userId === null || email === null || username === undefined) return null;
  return { userId, email, username };
}

function parseSession(raw: unknown): SessionState | null {
  if (!isRecord(raw)) return null;
  const authenticated = bool(raw, "authenticated");
  if (authenticated === false) return { kind: "anonymous" };
  if (authenticated !== true) return null;
  const user = parseUser(raw["user"]);
  // Absent when the browser holds no other account.
  const accounts = raw["accounts"] === undefined ? [] : listOf(raw["accounts"], parseAccount);
  return user && accounts ? { kind: "signedIn", user, accounts } : null;
}

export async function readSession(api: AuthApi): Promise<SessionState> {
  const answer = await api.get("/session", parseSession);
  return answer.ok ? answer.body : { kind: "unavailable" };
}
