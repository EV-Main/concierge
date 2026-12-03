# Agent Instructions

> **Self-update rule:** If anything here becomes stale — stack, layout, tooling, conventions — update this file as part of the same change.

> **No duplication:** This file holds only cross-cutting rules. Bring-up and the `nix run` apps are documented in `flake.nix`; per-area patterns move into per-crate READMEs/`PATTERNS.md` as the project grows — link to them, don't restate them here.

Org-wide conventions & context: [`.github`](../.github) — for large tasks requiring org-level context (architecture, team conventions, resources), read that repo first.

---

## The two planes

`concierge` is the **USER/IDENTITY + PLATFORM** plane of the EV Investment
platform: user-session auth, the user directory/profile, notifications, and
logs. Its sibling `banking` is the **MONEY** plane (TigerBeetle ledger,
money-operation authorization). The two run **independent auth flows** and share
no database.

They are coupled by seams **initiated by `banking`** — `concierge` never calls
`banking`. The **cross-plane bridge**: `concierge` emits user-lifecycle events
(`events.proto` — `UserLifecycleEvent`) to its `user_outbox`, and `banking` **pulls**
them over `UserEvents.PullUserLifecycle` (`bridge` module) to gate/freeze money ops. The
scope seams (approvals, the scope stream, catalog and inbox) are
`docs/SCOPES-AND-APPROVALS.md` §1.

The bridge is authenticated by the shared bridge service token
(`BRIDGE_SERVICE_TOKEN`), compared in constant time and mounted OUTSIDE the user auth
layer; graduate to mTLS/SPIFFE at platform scale.

**Ownership** (`Role::Owner`) is governed, not administered: it is granted only by
an executed admission consilium (`concierge:owner_admission` in `approvals`, unanimity of the
other owners) and taken only by an executed removal or a resignation, so
`UserDirectory.SetRole` refuses both directions (`approvals` module; the policy is
`banking`'s `docs/CONSILIUM.md`).

**So is `Role::Admin`, and so is a permanent suspension** — see the Hard rule below.
`SetRole` refuses to GRANT `admin` (never to take it away), and `DisableUser` is
retired in favour of `HoldUser` plus `ApprovalService.ProposeUserSuspension` (the owners' decision).

---

## Where things are documented

| Topic | Source |
| ----- | ------ |
| Bring-up · `nix run` apps (`concierge` — applies DB migrations on boot, `db`) · migrations applied on boot, authored with sqlx-cli · dev shell | [`flake.nix`](./flake.nix) |
| Workspace, crate graph | [`Cargo.toml`](./Cargo.toml) |
| `runner` — the modular monolith: ONE binary (composition root) mounting the internal modules **auth**, **directory**, **bridge** (cross-plane producer), **platform** (platform/cabinet config: maintenance mode · announcement banner · feature flags), **notification**, **approvals** (the consilium generalised to every scope, the decisions about people included), **log**. `directory` + `bridge` + `platform` + `notification` + `approvals` are live; `log` is a DEFERRED stub | [`runner/`](./runner) |
| `evconcierge_auth` — the real `AuthService` issuance surface (Ed25519 signer · JWKS · Redis-backed refresh rotation with reuse detection · `Refresh`/`Logout`/`ListSessions`/`RevokeSession`/`Jwks`, plus the relying-party `ExchangeCode`/`RefreshClientToken` over the runner's `ClientGrants` port, plus `open_session` for the web surface's sign-ins) reading accounts from the directory over an in-process `Provisioner` channel, the closed `oauth::OAuthProvider` set (Google, GitHub — code + PKCE; GitHub as a GitHub App's user-to-server flow whose expiring grant, `github::Delegation`, it hands the runner to keep, plus its `refresh` and `revoke_grant`), **plus** the stateless token-verification flow imported by downstream service repos by git. No-op-until-configured: with no signing key it runs inert | [`auth/`](./auth) |
| gRPC contracts — `proto/concierge/v1/` (source of truth) → Rust stubs via `tonic-prost-build` (protoc from `PROTOC`, else the vendored one). `evconcierge_auth` depends on `contracts`; not vice-versa | [`contracts/`](./contracts) |
| Scopes, approvals (the consilium generalised to every scope), scope catalogs and the relying-party event streams; also which consumer-built messages and services must never grow. Implemented so far: the registry (`tenants`, migration 0031; `ScopeRegistry`, `scopes` module), sign-in from a scope's hosts (`web::origins`, `web::cors`, the live allowlist `web::allowlist`), the MFE bundles under `/auth/mfe/*` (`web::mfe`, `WEB_MFE_DIR`), the sign-up ticket that confirms an address from a scope's host (`web::signup`, migration 0032), the relying-party streams (`ScopeEvents`, `UserEvents` by client credential; `scope_events`, `service_caller`, migration 0034) the stored scope catalog (`ScopeCatalogService`, `scope_catalog`) each direction's own inbox (`notification::InboxView`; `ScopeInboxService`, `scope_inbox`, §6) and approvals of the published kinds (`ApprovalService`, `ApprovalExecutionService`; `approvals`, migrations 0036–0039, §5.7; the approval mail, §5.5) | [`docs/SCOPES-AND-APPROVALS.md`](./docs/SCOPES-AND-APPROVALS.md) |
| Shared identity types · DDD building blocks (`ev::architecture`) | [`domain/src/`](./domain/src) |
| `web/` — the plane's microfrontends (`mfe-concierge-sign-in`, `-account`, `-account-chip`, `-reauth`, `-stepup`): React + `@evinvest/uikit` custom elements built to `web/dist/` with `registry.json`, served under `/auth/mfe/*`; which actions work on a scope host and which link to the platform | [`web/README.md`](./web/README.md) |
| `concierge_iam` (+ `_derive`) — permission scopes: `#[derive(Permission)]` enums, `alias!`, the concrete `PermissionSet` a service asks `may` of, `Pattern` containment, the `Catalog` a tenant publishes. I/O-free, wasm-safe, published to crates.io so consumers need no protoc | [`iam/`](./iam) |
| `evconcierge_client` — a relying party's calls into this plane: code + PKCE (authorize URL, `ExchangeCode`, `RefreshClientToken`), `GetMe`, `PublishCatalog` / `PublishScopeCatalog` under the client credential, the direction's inbox (`ScopeInboxService`: reads by `user_id`, writes with the user's token in `x-ev-user-token`), a user's connections (`ConnectionService`: `connections`, `connection_token` → `ConnectionToken` or a `ConnectionUnusable` answer — `NotConsented { consent_url }` among them —, `pull_connection_events`); errors as values. `evconcierge_projection` — the pull engine a direction keeps its users with: `ScopeEvents` + `UserEvents` by client credential (cursor = `next_position`, explicit `limit`), dedupe, per-key ordering, parking and replay; the bookkeeping store on Postgres (feature `pg`) or SQLite (`sqlite`). Clients of this service live here (D22), not in `lib`. Published to crates.io in order `evconcierge_contracts` → `evconcierge_client`, `evconcierge_projection` (they depend on contracts by `version` + `path`), so consumers need no protoc and no git dependency. A proto change that reaches these crates is a minor bump of all three on 0.x: an added prost field breaks consumers' struct literals; the projection's README is the integration guide | [`client/`](./client) · [`projection/`](./projection) |
| Account connections: a provider identity (GitHub) IS the connection and carries the grant to act as the person, sealed under `CONNECTION_SEAL_KEY_FILE` (`seal`); `ConnectionService` brokers access tokens by client credential to a staff seat (`rp_clients.staff_connection_providers`) or an account that consented to the client (`consent_connection_providers`, `connection_consents`, the consent page `/auth/connections/consent`, migration 0053), and `connection_events` (written by trigger, migrations 0052–0053) streams the changes; the account page connects, removes and withdraws consents (`/auth/connections/*`); revocation and staleness; the GitHub App ops checklist | [`docs/CONNECTIONS.md`](./docs/CONNECTIONS.md) |
| `@evinvest/concierge` — the npm package hosts mount the concierge MFEs with (`SignInDialog`, `AccountChip`, `AccountPage`, `useSignInRequired`, `StepupDialog`/`useStepup`, the session reader, platform sign-out; peer `@evinvest/mfe`). Lives here, not in `EV-Main/lib`, because lib carries no service's logic: a change to the elements' contract and to their host wrappers lands in one PR. Published by `.github/workflows/npm-publish.yml` (hand-written, not flake-generated; OIDC trusted publishing) on a tag `@evinvest/concierge-v<version>` matching `sdk/package.json`; that tag does not trip the container release (`v*`). Release steps in the package README | [`sdk/`](./sdk) |
| **Design** — operator (admin) surface over this plane | [§ Design](#design) |

---

## Design

The operator-facing design surface over this plane is **admin** — the operator
console over the hub + microservices, covering the identity/platform slice:
users (KYC · roles · `token_version` revoke), sessions & devices, feature flags.
Its frontend lives in the `banking` clients repo, not here; the design is part of
the shared EV Figma file (`e0V2P1cQpEFRuXTeNtEMh6`) — a dark-navy **Inter** system
with every value bound to `ev/*` variables, shipped to clients as the published
`@evinvest/uikit`.

| Surface | What | Figma |
| ------- | ---- | ----- |
| **admin** | Operator console — users · KYC · roles · `token_version` revoke · sessions · feature flags (the identity/platform slice) | [node 346-27](https://www.figma.com/design/e0V2P1cQpEFRuXTeNtEMh6/Main?node-id=346-27) |

**Observability** (surfaced in admin): **Sentry** (errors + tracing across the
plane) · **PostHog** (product analytics, feature flags). Wired only through the
`ev` crate features (`error_monitoring`, `analytics`) — a no-op until `SENTRY_DSN`
/ `POSTHOG_KEY` are set, so unconfigured local/CI runs are unaffected.

---

## Principles

- Simple > complex. Delete before adding.
- No friction for users (no popups, forced clicks).
- Every change must impact user trust, safety, or platform reach.
- GitHub is source of truth.

---

## Commits

```
type(scope): description   # ≤72 chars, imperative, no period
```

Types: `feat` `fix` `perf` `refactor` `revert` `docs` `style` `test` `build` `ci` `chore`

- No AI co-author trailers: never append `Co-Authored-By: Claude …` (or any
  AI/agent co-author) to commit messages or PR bodies.
- Commit when you're confident in the change — don't leave work uncommitted.
  Split it into small, focused commits (one logical change each); never land a
  single commit of thousands of lines.

---

## Hard rules

- The **auth** and **directory** modules are the real identity plane (Postgres
  control plane, migrations on boot): auth issues/verifies tokens, the directory is
  a Postgres-backed user repository (provision/profile/admin) that emits cross-plane
  lifecycle events to `user_outbox` in the write tx. The **bridge** module serves
  those rows to banking over `UserEvents.PullUserLifecycle` (read-only; shared bridge
  token; mounted outside the user auth layer). The **platform** module is the
  operator console's platform/cabinet config surface (maintenance mode, announcement
  banner, feature flags) behind the shared RBAC gate (`authz`). `log` stays a
  DEFERRED stub (`tonic::Status::unimplemented`); its application layer is a
  placeholder to grow into. Health returns `"ok"`.
- **Every sign-in method lands in ONE rule, and a proven mailbox is the link.** The web
  surface signs in by Google or GitHub (`/auth/login?provider=`, `/callback/auth/{provider}`),
  by an emailed code (`/auth/code/{request,verify}`) or by a password
  (`/auth/password/{signup,signin}`); there is no sign-in RPC (`Exchange` is gone). Every
  method but the password produces a `ProvenIdentity` and `UserDirectoryRepository::resolve`
  turns it into an account under advisory locks on the subject and the mailbox: a linked
  provider subject (`user_identities`) opens its account; else a PROVEN mailbox opens the
  account it is verified on; else it TAKES OVER the account that registered it unverified
  with a password — sessions revoked; password and passkeys dropped; handle, profile and
  notification settings reset; audited `taken_over_by_mailbox` with the passkeys counted —
  because that registration may be a squat waiting for the owner (pre-hijack); else a new
  account, verified iff the mailbox was proven. A provider address never moves onto a
  mailbox another account proved. This is why `users_verified_email_idx` makes a VERIFIED
  address unique (0029 reversed 0001's "email is NOT unique" for verified rows only;
  unverified duplicates stay legal). `users.auth_subject` is now the account's opaque,
  immutable cross-plane subject — a Google `sub` on accounts made before 0029, the account
  id on later ones — and is never parsed; banking keys on it unchanged. The previous binary
  provisions by `auth_subject`, so 0029's `users_mirror_google_subject` trigger mirrors its
  inserts into `user_identities` and refuses one whose sub this binary already linked; it is
  dropped once no older binary runs. The credential POSTs carry no session to double-submit
  against, so they check `Origin` against `PUBLIC_ORIGIN` or an origin of a scope that still
  signs people in (login CSRF; `web::allowlist`, `docs/SCOPES-AND-APPROVALS.md` §3.1), and the ones that
  cost a mail or test a password check a Cloudflare Turnstile token server-side
  (`TURNSTILE_SECRET`, required in every environment — development runs Cloudflare's
  always-pass test secret, production refuses to boot with any of Cloudflare's test
  secrets, and there is no arm that skips the check), including the session-bound
  `/auth/email/verify/request`; a verdict counts only for a challenge solved on
  `PUBLIC_ORIGIN`'s host or a signing-in scope's. The client address behind `remoteip`, the
  session's device record and the per-address limits is `Cf-Connecting-IP`, else the TCP
  peer — never a client-written `X-Forwarded-For` hop (`web::routes::ClientIp`). Codes are six digits,
  SHA-256 bound to their row at rest, ten minutes, attempts counted before the
  constant-time compare and burned on the fifth wrong guess, superseded by a newer one,
  and capped at five sends per address AND purpose per 15 minutes counted IN THE TABLE
  (replicas share it), so verification codes never spend the sign-in budget; one account
  is sent at most ten verification codes and may present at most twenty wrong ones a day,
  past which no code is issued or accepted (`attempts_exceeded`); the plaintext rides only
  the `email_code` delivery's payload. Asking for a code
  answers alike for every address: whether an account exists is decided once the code
  proves the mailbox. A password (argon2id) signs up an UNVERIFIED account that works at
  once ("verify my email now" mails a code; `/auth/email/verify/{request,confirm}` later).
  That mail comes with a SIGN-UP TICKET (`signup_tickets`, 0032: 256 bits, a digest at rest,
  spent once, alive a day while its code lives ten minutes — `/auth/password/signup/resend`
  mails a new one under it — and dead once `token_version` or the password moves), and
  `/auth/password/signup/confirm {ticket, code}` verifies the address WITHOUT the CSRF
  token — the one confirmation a scope's host can make — and keeps the password: a ticket
  is what tells the person who just signed up from a squatter's mailbox owner, so the
  takeover above applies to every path but this one;
  sign-up refuses an address that backs a password or is verified somewhere, which tells
  the caller an account exists and is accepted. Sign-in answers one `invalid_credentials`
  for a wrong password and a missing account alike (a decoy hash keeps the timing equal);
  ten failures lock the PASSWORD for 15 minutes and never the code path, so nobody locks an
  owner out of their account by guessing at it. Setting a password spends a verification
  code, so a stolen session cannot plant a credential that outlives its revocation; "forgot
  password" is a code sign-in. Every signed-in route, mutation and read alike, is gated as
  `authz::caller_gate` is (`web::sign_in::gate`): a disabled account or a session minted
  under an older `token_version` (a takeover, a revoke-all) is refused — 403 `disabled`,
  401 `unauthenticated` — and its session ended, cookies cleared; `/auth/session` answers
  such a session `authenticated: false` instead of refusing, and ends it the same way. The
  ones that plant a credential or buy a vendor session (password set, passkey
  registration, `/kyc/start`) also check the refresh family first-hand, as
  `/auth/authorize` does. An account handle is an email OR a username, through one
  resolver (`infrastructure::users::account_named`): an email names the accounts it is
  verified on or backs a password of, and only when it names none is the handle read as a
  username — a chosen username matches `[a-z0-9_.-]{3,32}` and never contains `@`, a
  default one is the local part, else the whole address, else none. Nothing ever requires
  the username. A PASSKEY (WebAuthn, `web::passkey`, `passkey_credentials`) is registered by a
  signed-in account with a VERIFIED address (else `email_unverified`) and signs in without an
  account named first; starting that sign-in is budgeted per client address. It must be discoverable
  (`residentKey: required`), its user handle is the account id, the relying party is
  `PUBLIC_ORIGIN`'s host, and the origins accepted are that one plus the registered scope
  origins under it — exact origins, never any subdomain. A credential this plane
  checks itself, like the password — not a provider subject and not a `user_identities`
  row. Its ceremony state lives in process between the two requests, as the OAuth
  transaction's does. A GitHub identity is also a CONNECTION (`docs/CONNECTIONS.md`): every
  GitHub sign-in records the grant GitHub gave on the row `resolve` opened (a failed write
  fails the sign-in; the row stays linked), an account holds one GitHub identity
  (`provider_taken`), and linking one from the account page (`/auth/connections/connect`)
  needs a VERIFIED address and an `auth_time` within 300 s, lands on the session's own
  account whatever GitHub's address, and never moves an identity off another account
  (`identity_taken`).
- **Re-authentication moves `auth_time` and nothing else** (#166, `web::reauth`). A signed-in
  account proves itself again — a passkey assertion, a mailed code, its password (there is no
  TOTP in this plane) — at `/auth/reauth/{code/request,code/verify,password,passkey/options,
  passkey/verify}`, and the session's `auth_time` jumps to now WITHOUT a new session:
  `RefreshStore::touch_auth_time` (one Redis script, keyed by the CURRENT refresh secret,
  never backwards, no rotation) and `AuthService::reauthenticate`, which then mints a new
  access token and the route re-sets `ev_access`. The proof must be of the SESSION's
  account — a code (its own `reauth` purpose, never a sign-in or verification code, with the
  daily budgets of `verify`) is redeemed against that account's own VERIFIED address, a password is
  looked up by that address and held to the session's user, a passkey ceremony is bound to
  the account that began it and only counts if older than the session — and the routes are `PUBLIC_ORIGIN`-only (never in the CORS
  list; a foreign `Origin` is refused), CSRF-checked and `signed_in_live`. Adding or removing a
  passkey needs an `auth_time` within 300 s (`403 reauth_required`), so a stolen session cannot
  plant a factor and then re-authenticate with it. One budget per account
  (`REAUTH_ATTEMPTS_PER_WINDOW` per five minutes) across all five. `auth_time` is carried by
  the user's access token, and by a relying party's ONLY when its code ended a confirmation
  trip that client began (`max_age`, below; stored on `rp_codes` and `rp_sessions`, 0047;
  a refresh never moves it): an `auth_time` the client did not ask for — a sign-in, a
  re-authentication for banking — never reaches its tokens, so it cannot be spent as a
  client's proof. Service tokens never carry it, and
  neither `GetMe` nor `UserSummary` reports it — a consumer reads it from the token it verifies.
- **A trusted host's page can ask the account to confirm ONE operation by a second factor, and gets a proof for exactly that operation that names no factor** (`web::stepup`, `/auth/stepup/{options,verify}`, publicly under `/api/auth/stepup/*`; the page mounts `mfe-concierge-stepup`; `docs/STEPUP-PROOF.md`). Reauth stays `PUBLIC_ORIGIN`-only and moves `auth_time`; this moves nothing: a ceremony kept in process binds the account, the bank's `intent_hash`, the asking `Origin` and the factors it offered (≤ 120 s, spent by its one answer), and an answer of one of the account's second factors that gives at least the page's `min_aal` (counted by the account's guard, `second_factor`) yields a `typ=stepup`, `aud=banking-bff` JWT of ≤ 120 s carrying `aal` — the level the factor GIVES, numeric and ordered — and no kind, no factor id (the claim set is pinned); no access verifier parses it (`evconcierge_auth::stepup` 0.3; `Claims` is untouched). A step-up ceremony and the account's own factor verification (`/auth/second-factor/verify`) are separate stores: neither mints or opens what the other does. A password is never accepted. `STEPUP_PROOF_ORIGINS` (exact origins; empty = not mounted, 404; production: https, no path, no pattern, `PUBLIC_ORIGIN` or under it, else the boot is refused) is the whole allowlist, with `Sec-Fetch-Site` `same-origin|same-site`, JSON-only bodies and its own preflight (`Max-Age` 60); there is no CSRF token because the `__Host-` cookie is unreadable from another host. The bank spends the `jti` (shared store) — this plane cannot, and ceremonies are in process, so one replica or a sticky route.
- **A second factor is one model, and a kind is one variant of it** (`second_factor`, `web::second_factor`, `/auth/second-factor/*`, migration 0048). `FactorKind` names the kinds (today `totp`, RFC 6238: SHA-1, six digits, 30 s, one step of skew, a code accepted once and never one older than the last); everything a kind keeps, offers at enrolment, challenges with and accepts is an associated type of its `Factor` impl, and nothing outside the module names it — the routes, the store and every consumer see the kind's name and opaque JSON, so a new kind is a variant, an impl and a CHECK value. Material is SEALED, not hashed, because a TOTP secret has to be read back: AES-256-GCM (`ring`) under `SECOND_FACTOR_SEAL_KEY_FILE` (32 random bytes, base64; unset = not mounted, 404; one that does not read refuses the boot), each blob bound to its row's id, account and kind as associated data, so a blob moved to another row does not open — and a row that does not open is an error, never a wrong answer. Wrong answers are counted per ACCOUNT across every factor and recovery code in Postgres (`second_factor_guard`, shared by replicas): five in 15 min lock every answer for 15 min, twenty in a day lock it until the day's window ends. The routes are `PUBLIC_ORIGIN`-only, CSRF-checked, `signed_in_live`, never CORS-listed; enrolling needs a VERIFIED address. The FIRST factor wants a fresh `auth_time` (as a passkey does); once one exists, adding, removing or replacing codes wants the SESSION to have proved a factor within 300 s (`/auth/second-factor/verify` marks it, `403 second_factor_required` otherwise), because a stolen session plus a mailbox can always produce a fresh `auth_time`. The first factor comes with ten recovery codes (80 bits each, SHA-256 digests at rest, looked up by digest as sign-up tickets are, shown once); the last one removed takes them with it. A recovery code is for LOSING the factors, never for using them: it removes every factor and code and bumps `token_version`, ending every session (`SESSIONS_REVOKED`, so the money plane starts its new-address cool-off), and the person enrols anew. A person who lost the codes too is reset by the OWNERS, never by one operator (`ApprovalService.ProposeSecondFactorReset`, `concierge:second_factor_reset`, the user consilia's majority; executed with the recovery's effect): a reset re-arms the money plane on the sign-in alone, which is a judgement about who the person is. Every change mails the account (`security_notice`, no unsubscribe) in the transaction that makes it.
- **KYC has exactly one writer**: the `User` aggregate's `set_kyc_level` and the
  `user_outbox` drain beside it in one transaction (→ `KYC_CHANGED` → outbox →
  banking's mirror). Two ENTRY POINTS reach it, and they differ in what they
  are allowed to decide and over whom. `users.set_kyc_level` is unconditional in
  DIRECTION and belongs to the human path (`Kyc::Manage`), because a human is
  precisely who may move a level DOWN. It is NOT unconditional in TARGET: nobody sets
  their own level, the same rule `HoldUser` carries below, and for the same reason —
  `KycManage` is held by `Admin` as well as `Owner`, and tier 1 is the floor for
  withdrawals on the MONEY plane, where an operator holds no permissions at all (#47).
  The refusal is `PERMISSION_DENIED`, not the hold's `FAILED_PRECONDITION`: this one is
  not a state that could change, and banking's cabinet BFF relays the message under a
  403. It is checked BEFORE the range, so "level 4 on myself" is denied rather than
  called out of range — an operator must not learn which rule they tripped by picking a
  legal number. The verification front door stops at `PROVIDER_MAX_TIER`, so an
  operator's own account reaches tier 1 by itself and no further; tiers 2-3 and every
  downgrade of it need a second seated holder. It is NOT unconditional in RANGE: the aggregate refuses anything above
  `domain::users::MAX_KYC_LEVEL` (3), and the `users_kyc_level_range` CHECK refuses it
  again at the column — the range belongs to the record, not to the one handler that
  happened to check it. A level above 0 needs a VERIFIED email the same way — the aggregate
  refuses (`FAILED_PRECONDITION`) and `users_kyc_needs_verified_email` refuses it again —
  because a tier is granted to a person and an unproven address hands it to whoever holds
  the mailbox. `user_outbox.kyc_level` carries the same CHECK, `NOT VALID` on
  purpose: it is the copy banking mirrors, so future appends are bounded while the log
  keeps reporting what it reported. `users.raise_kyc_level_to` is the vendor path: it is MONOTONIC, and the
  "is this actually a raise?" comparison is taken inside the write transaction from
  the target row held `FOR UPDATE`. That must not become a read on one connection and
  a write on another — an operator committing in the gap would have their decision
  silently overwritten by a vendor's stale conclusion, which is the one thing this
  surface promises cannot happen. The verification vendor sits behind the
  `KycProvider` port and its webhook (`web/kyc.rs`, `POST /kyc/callback/didit` —
  public, HMAC over the raw body, 300s replay window) lands in that same aggregate
  call, so banking never learns a vendor exists. A provider may only RAISE a level and
  never past `PROVIDER_MAX_TIER`; every tier above it and every downgrade are human
  decisions under `Kyc::Manage` — somebody else's, when the account is the
  operator's own. The identity a callback acts on comes from the
  stored `kyc_cases` row, NEVER from the request body; the body's echoed `vendor_data` is
  a CROSS-CHECK against that row and is decided inside the recording transaction, because
  a refusal reached after the commit is not a refusal — it used to answer 400 over a row
  it had already moved (#54). Absent `DIDIT_*` config, those two routes answer 503 —
  there is no arm that skips the signature.
- **`GET /kyc/status` is the cabinet's only alternative to guessing, and it does not
  need the vendor.** Until it existed the screen had one signal, `kyc_level === 0`, and
  could not tell "never started" from "waiting on Didit" — so it offered Start to a user
  already mid-flow and bought a second BILLED session for the attempt they were in
  (#190). The route answers `{"level": <u32>, "case": null | {"status", "requested_tier",
  "created_at", "resumable"}}` — `status` is the PERSISTED vocabulary (`pending`,
  `in_progress`, `in_review`, `resubmitted`), `created_at` is unix seconds, and a DECIDED
  case is history and leaves the answer. Refusals are JSON too
  (`{"error":"unauthenticated"|"disabled"|"internal"}`); the names are pinned field for field by an
  integration test, because a rename here surfaces as a user charged for a duplicate case
  rather than as a red test. Unlike `/kyc/start` it stays 200 with `DIDIT_*` unset: the
  level a user holds and the case they opened are facts of THIS plane, and a screen that
  could not read them on the day verification is already broken would fall straight back
  to the inference above. `resumable` is the one field the vendor does reach — it means
  "Continue will work", so it is `false` when no vendor is configured just as it is for a
  row predating `kyc_cases.redirect_url`, since `/kyc/start` refuses 503 before it ever
  hands a stored URL back. The route takes no CSRF token (a double-submit check on a GET
  can only ever be wrong) but it is NOT side-effect free: reading the session rotates its
  tokens, so it answers with the refreshed access cookie exactly as `/auth/session` does,
  under `Cache-Control: no-store` and `Vary: Cookie` — it is the first authenticated GET
  here that browsers POLL, and it reaches them through the shell's `/api/kyc/:path*`
  rewrite and a CDN.
- **The vendor ceiling is what the vendor actually CHECKS, and it is 1.** There is one
  Didit workflow (`DIDIT_WORKFLOW_ID`) and it verifies a document and a selfie — tier-1
  evidence. Tier 2 means "plus proof of address and source of funds" (`banking`'s
  `users.proto`), and no workflow we run asks for either, so an approval is evidence for
  tier 1 and nothing more. `/kyc/start` used to take the tier from the REQUEST BODY, and
  `start_session` then dropped it — so `{"tier":2}` bought level 2 for a tier-1 check,
  chosen by the applicant. The body no longer carries a tier at all and cases open at
  `ENTRY_TIER`. `PROVIDER_MAX_TIER` is the second half of that fix and not a duplicate of
  it: rows asking for 2 are already in the table, and clamping where the VERDICT is
  applied is the only thing that reaches a case opened before the entry point changed.
  Raising the ceiling is not a constant edit — it is a second workflow id selected by tier
  inside `start_session`, and the constant must not move ahead of it. The
  `kyc_cases_requested_tier` CHECK still reads `BETWEEN 1 AND 2` and is NOT a stale second
  copy of this constant: it bounds the tier a provider may be ASKED for, which follows the
  platform's tier model (3 and every downgrade are human), while `PROVIDER_MAX_TIER` bounds
  what an approval may GRANT and follows the configured workflow. Rows outlive that
  configuration, so the ceiling cannot live in a column constraint —
  `0014_kyc_requested_tier_intent.sql` carries the argument, including why the
  `requested_tier = 2` rows are left standing and why `NOT VALID`, which is 0013's shape
  for `user_outbox`, would break this table instead of bounding it.
- **Nothing reaches the vendor before the per-user gate.** Opening a Didit session is
  BILLED against a balance every user shares, and past that balance `/kyc/start` degrades
  fail-closed: 503 for everyone, arriving as silence, because a polite "try later" is not
  something anyone reports. So `/kyc/start` reads `KycCaseRepository::start_gate` FIRST. A
  caller with a still-running case is handed that case back — `kyc_cases.redirect_url` is
  stored for exactly this and a second session would only buy them a duplicate row that
  later reads as an abandoned attempt — and a caller past `START_MAX_PER_WINDOW` in
  `START_WINDOW_SECS` is refused 429. Both answers happen without a vendor call; that
  ordering is the entire point, not an optimisation. The gate is a read and not a lock,
  so the handler single-flights starts PER USER across replicas (`web::single_flight`, the
  same lease in Redis the session refresh takes, with `REDIS_URL` set), from the gate read
  to the row write: a second simultaneous start waits for the first and is then handed its
  case, exactly as a sequential second call is (#56). A lease and not a row lock, because
  what it spans is the vendor round trip.
- **An unfinished case has a DEADLINE, and the read paths are what enforce it.** A
  `pending` row is what `/kyc/start` writes and what stays there when the applicant
  closes the tab at the vendor: Didit sends no event for a session nobody began, so
  nothing in this plane would ever move it. Three such rows sat in production for days,
  and since the cabinet offers Start only on `level === 0 && (case === null ||
  case.resumable)`, a tier-0 user in that state had the button disabled for good with no
  way out but support (#91). So a case whose next move is the USER's — `pending`,
  `in_progress`, `resubmitted`, i.e. `KycStatus::is_abandonable` — stops counting as
  running `KYC_CASE_TTL_SECS` (default 24h, config and not a constant, never
  `required_in`, refused at boot if non-positive) after it LAST MOVED —
  `GREATEST(created_at, updated_at)`, the identical predicate in `live_case` and in
  `open_case`'s retirement: `live_case` ignores it, so `/kyc/status` answers `case: null`
  and `start_gate` lets a new start through. Measured from `created_at` instead, the two
  vendor-written statuses would be born stale — a `resubmitted` a reviewer returns on day
  two is a live case somebody is working, and retiring it sells the applicant a second
  BILLED session while the reviewer waits. `in_review` is exempt at any TTL — a human at
  the vendor is holding that case, their queue is not the applicant's fault, and retiring
  it would buy a second BILLED session for an attempt about to be answered. The READS
  decide nothing: the status is rewritten exactly once, to `abandoned` with its
  `decision_at` and a `payload.retired_by_ttl` mark, in the same transaction as the
  INSERT that opens the next case (`open_case`) — opening a new attempt is the user's own
  statement that the old one is over, and a polled `GET` must not be what decides a case.
  The row is kept, never deleted; the window cap (`START_MAX_PER_WINDOW`) is untouched
  and still bounds the spend. A verdict that arrives LATE for a retired case is answered
  200-and-ignored (`CaseDecision::Ignored`, `info!`) rather than 404-ed — the session
  exists as far as the vendor is concerned, and a 404 would be a retry loop — and it
  raises no level: that would grant a tier off an attempt the user walked away from,
  contradicting the case they are now in. `SetKycLevel` is the path if it turns out to
  have been right. **That arm is keyed on `payload.retired_by_ttl`, never on the word
  `abandoned`**: Didit writes `abandoned` itself for an applicant who left a session it
  still holds open, and one who comes back by the same link and finishes is approved on
  that same case — so a vendor `abandoned` keeps the ordinary decided → decided path and
  still raises the level. An ignored delivery that carries an APPROVAL is logged at
  `error!`, not `info!`: there is no `apply` on that path, so no owner alert and no
  applicant mail, and Sentry is the only thing left that tells anyone the vendor
  considers this person verified while we do not.
- **A verdict is not handled until the level moved.** Recording the decision and
  writing the level are two transactions, so `kyc_cases` saying `approved` beside an
  account still at tier 0 is a reachable state. The webhook answers 5xx when the level
  write fails and re-applies on REDELIVERY rather than short-circuiting it — the
  vendor's retry is the only thing that ever revisits a decided case, and answering
  200 to it makes that split state permanent. Re-applying is free: the monotonic
  writer compares under the row lock and emits nothing when the level is already held.
- **A terminal verdict reaches the person it is about, and a CONTRADICTING one reaches
  a human who can act.** Not moving the level was always right — a downgrade is a human
  act under `KycManage` and a vendor must never take a level away — but telling nobody
  was not: a declined or lapsed verification existed only as a row in a table nobody
  watches, so "a human decides" meant "nobody decides" (#49). The user is told over
  `account:verification`, which they may switch off; the owners' copy is operational and
  goes through the governance queue, which has no unsubscribe target, no link and no
  code — nobody lowers a level from a mailbox.
  **What counts as a contradiction is narrow on purpose**, because a mail that cries wolf
  costs exactly the signal it exists to carry. Only `declined` and `kyc_expired` qualify
  (an abandoned session says a tab was closed, not that an identity is in doubt);
  `held_duplicate` does not qualify and could not be made to by listing it — the twin is a
  SECOND account, so the level the hold refused to grant was never held and the comparison
  below returns, and `kyc_verdict_alert`'s copy offers to lower a level there is none of.
  Its operator is reached instead by `record_decision`'s `error!` → Sentry, at the instant
  the hold is written; mailing the owners about one is a separate kind with its own copy
  and its own `notification_deliveries.kind` migration. The
  comparison is against what the case would GRANT — `KycStatus::grants_tier`, capped at
  `PROVIDER_MAX_TIER` — and never against `requested_tier`, or the legacy rows asking for
  2 that `0014` deliberately leaves standing could never contradict anything; and a level
  another still-`approved` case covers is not a contradiction at all, because verified
  twice and then told the first session lapsed is routine. The page (`error!` → Sentry)
  is raised only on the FIRST delivery: the mail is deduplicated per case, per verdict
  and per owner, and Didit retries at roughly one and four minutes, so paging on every
  delivery would turn one contradiction into three incidents.
- **Verdicts are ordered by the SIGNED timestamp, never by arrival.** Didit retries at
  ~1 min and ~4 min, so a superseded `in_review` landing after the `approved` that
  replaced it is routine. `kyc_cases.event_at` holds the signed instant of the stored
  verdict; a delivery strictly older than it, or one that would move a decided case
  back to a running state, is answered 200-and-ignored. The body's `timestamp` is
  REQUIRED for this reason and its absence is a rejection: `X-Timestamp` is not
  covered by either signature, so ordering taken from the header could be rewritten by
  anyone holding one captured delivery.
- **Either webhook signature authenticates a delivery**: `X-Signature-V2` (over the
  canonicalised body) is tried first, `X-Signature` (over the raw bytes) second. The
  delivery crosses a Cloudflare tunnel, Traefik and a Next.js rewrite before reaching us,
  and any hop re-packing the JSON would break the raw form for EVERY delivery at once —
  silently, since from a user's seat it just looks like verification stopped working.
  Accepting both makes the two failure modes cancel out. The webhook's 404 on an unknown
  session is a RECOVERY path, not a loss: Didit retries 404 and 5xx twice (~1 min, ~4
  min), which is what resolves the webhook-overtakes-the-insert race. Do not "fix" it to
  200. The handler must answer inside 5s, so nothing on that path may wait on a network
  hop.
- **One document, one account -- detected, never refused.** Nothing linked two accounts
  verified by the same physical person, and by construction nothing could (#51): the
  `kyc_cases.payload` allowlist stores document type, issuing country and check outcomes,
  and identifying fields reach the database in no form at all. The scenario needs no
  forgery -- one person registers N accounts through Google OAuth and honestly verifies
  each with their own real passport, so liveness and face-match pass and every account
  reaches level >= 1. `kyc_cases.identity_digest` is the one cross-account handle this
  plane holds: `HMAC-SHA256(KYC_IDENTITY_PEPPER, issuing_state || ':' || document_number)`,
  computed in `didit::identity_digest_of` beside `metadata_of` -- the one scope a document
  number is ever visible in -- and dropped with the payload at the end of it. HMAC and not
  a bare hash because a document number is low-entropy and enumerable; the issuing state
  is part of the message because "AB123456" is not the same person in two countries. The
  discipline 0010 states is unchanged, and the test asserting `document_number` never
  appears in `payload` still holds -- this is a COLUMN precisely so it does not become one
  more key in a blob whose rule is "copy nothing unless named". `record_decision` asks,
  inside the transaction holding the case and BEFORE the status that would grant a level
  is written, whether that digest has already bought a DIFFERENT user a level. Two facts
  OR-ed, and both are load-bearing: a recorded `approved` case, because the level itself is
  written by a LATER transaction (`apply` -> `raise_kyc_level_to`) and a level-only question
  would miss the twin for exactly as long as that gap lasts -- a gap that is permanent
  whenever `apply` fails between the two writes; and `kyc_level >= 1`, because `approved` ->
  `kyc_expired` and `approved` -> `declined` are routine vendor events that leave the level
  standing. The lookup is serialised per digest with `pg_advisory_xact_lock`: the case row
  lock covers one case, and two verdicts on the same document would otherwise not see each
  other. A unique index would be the shorter answer and is not available -- the same person
  re-verifying their own account legitimately produces a second approved row with the same
  digest, and no index predicate can tell that from a second account. On a hit the verdict
  is recorded as `held_duplicate`, no level moves, and an `error!` (-> Sentry) puts it in
  front of an operator. NOT a refusal: the honest
  explanations are real -- a lost account remade, a shared device, a family -- and an
  automatic rejection would lock those people out with no recourse and no human involved.
  The hold is a DECIDED status on purpose: this plane has no RPC that closes a case, so a
  running one would pin `/kyc/start` to the spent vendor session for ever. Decided, the
  user may start a fresh attempt, and the operator's move is `SetKycLevel` once they have
  looked. `KYC_IDENTITY_PEPPER` is OPTIONAL and never `required_in("production")`: absent
  it no digest is computed and the check is skipped, which is where this plane stood before
  the column existed, and a detection whose absence refuses to boot would take sign-in down
  for everybody to close a hole that was already open. Because nothing else can notice that
  state -- it is in no preflight -- the boot logs it once at `error!` when a vendor is
  configured and the pepper is missing or too short to be a key (under 32 characters is
  refused, not used). The secret still has to be provisioned in `rpi5.nix` (`scopes.nix`
  platform tier, the concierge env map, `secrets/platform.json`) or the detection is off in
  production. Rotating the pepper invalidates every stored digest, and cases decided before
  the pepper was set keep a NULL one for ever -- there is no backfill, because the document
  number they would be computed from was never stored.
- **Vendor status words are copied, never retyped.** The match is case-sensitive, so a
  near-miss does not fail loudly — the arm just never fires. `"Kyc Expired"` spent a
  while here as `"KYC Expired"`, silently unclassifiable. An unknown word is answered
  200-and-ignored (a growing vocabulary must not break the endpoint) with an `error!` so
  a human adds the arm.
- **Every `/kyc/start` refusal is JSON with one `error` code, and the redirect is
  checked here.** The route used to answer FOUR body formats — JSON for 503, bare plain
  text for 401, 403 and 429 — so the cabinet classified refusals by status code and by
  probing for an ABSENT body (`403` with no code meant "stale token, reload"; `403` with
  one meant "failed"), which is a client reading tea leaves about which half of a refusal
  it is in (banking#193). One format now, one key, one closed vocabulary:
  `unauthenticated` · `csrf` · `disabled` · `throttled` · `internal` · `email_unverified`
  (403, checked before the gate: a level above 0 needs a verified email), plus the pre-existing
  `kyc_unavailable`, which keeps its second `contact` field and is the only one that has
  one. `unauthenticated` has to stay REACHABLE: the CSRF check still runs before any
  session state is touched, but it answers "nobody is signed in" for an absent or lapsed
  session and keeps `csrf` for a signed-in caller whose token does not match — collapsing
  the two made `csrf` the only refusal a signed-out caller could get and left the code
  the cabinet keys "sign in again" off unreachable. ⚠️ THIS IS A WIRE BREAK: the deployed
  cabinet renders an unknown code verbatim and keys "reload the page" off a bodyless 403,
  so the banking half (its zod schema in `features/kyc` plus `throttled`/`internal` in
  `shared/lib/api-client.ts`) ships FIRST. Deploy order is a condition of correctness
  here, not a detail.
  **The redirect is decided on this side.** The cabinet can only check
  `protocol === "https:"` — it is browser code, the allowlist would be shipped to the
  attacker — and any `https:` URL sends a user off the cabinet on a click this plane
  vouched for. `/kyc/start` refuses a `redirect_url` whose ORIGIN is not one the mounted
  adapter declares (`KycProvider::session_origins`), and answers it as the same 503 a
  vendor outage produces. Origins and not hosts, so a port and a `user@host` prefix are
  settled by the same comparison. The adapter is asked rather than the configuration read
  beside it, because the two are one fact and Didit is why: `DIDIT_BASE_URL` is the API
  host (`verification.didit.me`) while session pages are served from `verify.didit.me`,
  so the obvious derivation refuses every real start and takes verification down for
  everyone, arriving as silence. An adapter that declares NOTHING refuses everything and
  the boot refuses to mount it — the shape this must never take is degrading to "any
  `https:` will do", which is indistinguishable from working. The check runs on the
  stored URL too, in the live-case reuse branch: rows outlive the check, a rolling deploy
  writes them from the old binary by design (`0012`), and a case lives until a verdict.
  `GET /kyc/status` computes `resumable` with the same predicate so the cabinet never
  offers Continue for a link `/kyc/start` will not hand over.
- **A user never meets a vendor failure.** `/kyc/start` collapses "no vendor configured"
  and "vendor would not open a session" (balance, quota, outage, timeout, nonsense) into
  one 503 with one stable body — `{"error":"kyc_unavailable","contact":"<SUPPORT_EMAIL>"}`
  — so the cabinet needs one screen and the vendor's own words never reach a browser.
  Vendor codes are deliberately NOT enumerated: we do not know which one means "out of
  balance" and guessing would be brittle exactly where it costs most. The detail goes to
  `tracing::error!` (→ Sentry), because from the user's side this failure is SILENT — it
  looks like a polite "try later" that nobody reports.
- **Every comparison against a presented secret is constant time**, with an explicit
  length guard in front of `subtle::ConstantTimeEq` (which short-circuits on a length
  mismatch, so without the guard a wrong-length candidate is distinguishable from a
  wrong one of the right length). That is the bridge service token
  (`support::authenticate_service`), the Didit webhook HMAC (`infrastructure::kyc::didit`),
  the refresh-token secret
  (`evconcierge_auth::management`), a relying party's client secret and refresh secret
  (`relying_party` and, for the service seams, `service_caller`; compared as fixed-width digests), an emailed sign-in or verification
  code (`infrastructure::credentials`), a CLI's code and session (compared as digests), an authenticator code (`second_factor::totp`) and the `x-ev-csrf` token (`web::routes::verify_csrf`).
  Whether any one of them is a practical timing oracle is not the test — a plane that
  states this discipline and then has one check quietly doing `!=` (#52) is a plane whose
  next reader takes the exception for the rule. The CSRF check is also the STRICTER of the
  two planes' and must stay so: the header is matched against the readable cookie AND the
  server-side copy in the session locker, and the whole check runs BEFORE the session is
  read, so a request that fails it never touches session state.
- **Stopping an account is TWO verbs, and the split is the emergency budget.** A freeze
  is the only control that stops money ALREADY queued — banking re-reads the frozen flag
  in `require_dispatchable` at dispatch, so a freeze catches a withdrawal inside the
  dispatcher's sweep. Moving that wholesale to a quorum by mail would trade a ~30s brake
  for one that takes hours, and a broadcast made in those hours is irreversible; so
  `DisableUser` is retired (it refuses, naming both replacements) and splits into
  `HoldUser` — one operator, `Users::Suspend`, `users.suspended_by =
  'admin_hold'` with `hold_expires_at = now + HOLD_TTL_SECS` (24h) — and
  `ApprovalService.ProposeUserSuspension`, the owners' decision (`concierge:user_suspension`), which writes
  `suspended_by = 'governance'` and carries no deadline. One actor may stop money
  temporarily and never permanently — and "temporarily" is enforced, not assumed: a
  hold is refused while one is live and for `HOLD_COOLDOWN_SECS` (7 days, longer than
  a proposal lives) after one ends (`users.hold_ended_at`), unless a suspension
  proposal about the account is OPEN, in which case the owners are deciding and the
  hold extends until they have. Re-holding used to restart the clock, which let one
  admin hold an investor indefinitely with no owner asked. An account holding the
  `admin` or `owner` seat is held only by an owner (persisted role, decided under the
  target's row lock) — an admin who could hold the owners could hold them out of the
  votes that stop the hold — and nobody holds their own account. `ReinstateUser`
  reads `suspended_by` and is the mirror rule: one act for a hold, refused for a
  verdict (naming `ApprovalService.ProposeUserReinstatement`), or the consilium would be advisory. A disabled row with `suspended_by IS NULL` predates
  the column and deliberately keeps the OLD semantics — one-act, never lapsing — because
  that is the rule those accounts were suspended under; there is no backfill.
- **The hold sweep is load-bearing.** Consilium expiry is
  lazy on purpose (a write path expires a due proposal before acting, read paths project
  it as expired), so nothing has to be running for a stale proposal to be unusable. A
  hold cannot work that way: its whole purpose is the frozen flag the money plane
  MIRRORS, and the money plane learns of a change only from a `user_outbox` row — a
  lapse that were merely projected would release the account here and leave it frozen
  there, forever. `dispatch::run_hold_sweep` (every `HOLD_SWEEP_INTERVAL_SECS`) is
  therefore load-bearing: if it stops, one operator's 24h brake quietly becomes
  indefinite.
- **`Role::Admin` is granted by proposal and revoked by one act.** `SetRole` refuses to
  GRANT it (naming `ApprovalService.ProposeAdminAdmission`) for a relative of the reason
  it refuses `owner`: an operator who can appoint operators can appoint accomplices, and
  the seat carries every identity mutation except role granting. Taking it away stays a
  single act deliberately — containing a rogue operator must never be the slower path.
  The refusal is decided INSIDE the write transaction from the row held `FOR UPDATE`,
  the same TOCTOU argument as the `owner` refusal beside it.
- **Every check asks for a permission; seats are governed, tenants' grants are not.** A
  permission is `<namespace>:<resource…>:<action>` (`concierge_iam`), an alias a named set
  of them. What a SEAT means is code (`domain::authz`, `SEAT_*` over `concierge:*`, `iam:*`,
  `bank:*`) and who holds one is still only governance's to say; nothing compares seats by
  rank. A TENANT (`tenants`, migration 0026) owns one namespace (seen as a direction it is a
  SCOPE — migration 0031, `docs/SCOPES-AND-APPROVALS.md` §3), and its relying party
  publishes the catalog over it (`AuthService.PublishCatalog`, client secret, everything
  inside the namespace, at most 1024 permissions and 128 aliases of at most 128 characters —
  every `GetMe` loads it). `version` is the unix seconds of the client's build COMMIT, never
  older than the stored one and never more than a day ahead of this plane's clock: a version
  nothing can supersede would leave the tenant unable even to narrow a compromised alias.
  Every catalog ever published is kept (`catalogs`, one row per version, `published_by`),
  so which one was in force when is a query. `GrantPermission` stores a target inside a
  tenant namespace — alias, permission or `*` pattern — as named, so a republished alias
  reaches every holder and a target the catalog dropped stays as an orphaned row granting
  nothing. A catalog's `<namespace>:everyone` alias is held by every MEMBER of the scope
  (`scope_members`) with no grant row — in `GetMe` (a session sees it only for scopes it is a
  member of) and on GRANTS_CHANGED alike, so dropping a permission from it is one
  republication that re-states every member's set; it neither delegates nor is delegated,
  since holding by everyone must never confer granting. A permission its client derives
  `bound` speaks of its subject's own sign-in: `everyone` holds it and no other alias
  (`Catalog::collect` refuses otherwise), and `PermissionSet::lent`, what acting in another's
  account carries, never does. Nothing grants anything in `iam`/`concierge`/`bank`/`seat`, so no grant can reach a
  seat's permissions, and NOBODY grants to their own account (`grants_not_to_self`, the rule
  `HoldUser` and `SetKycLevel` carry) — a grant made to oneself would outlive the seat that
  made it. Every seat is an account first and holds its own record (`concierge:self:*`,
  `bank:self:*`, one per cabinet section), so "needs an account" is a permission and not a
  special case: a GUEST is a principal too — `SEAT_GUEST`, never persisted and not a `Role`
  (that word crosses the bridge) — and holds what that alias lists. `/auth/session` answers
  `permissions` for both, the guest's when nobody is signed in. A guest carries no token: it
  owns nothing server-side, and a zone backend keeps refusing it 401 exactly as before, which
  is what keeps a guest from ever being handed a money token. Seats holding `iam:tenants:grant` grant any target; a tenant decides whether such a
  seat also HOLDS every permission of its namespace without a row
  (`tenants.granting_seats_hold_all`: `sa` says yes, keeping "the global admin is the panel's
  admin"; a tenant with PII to protect says no and its admins are granted like anyone). The
  write re-decides from the actor's row under `FOR UPDATE` and audits
  `permission_granted`/`permission_revoked` in the same transaction. `GetMe.permissions` is
  CONCRETE (no alias, no wildcard): to a relying party its own tenant's namespace only, to a
  session the seat plus every tenant.
- **A seat's `bank:*` set crosses on every outbox row, and the DATABASE writes it.** During
  a rollout or a rollback binaries of different ages write side by side, so the writing
  binary never supplies `user_outbox.permissions`: a BEFORE INSERT trigger (0028) stamps it
  from `seat_meanings` and refuses a seat that has no row there. `seat_meanings` is ordered
  by `domain::authz::SEAT_GENERATION` — an update that does not raise the generation is
  skipped, so an older binary cannot overwrite a newer meaning and does not crash-loop
  trying. Changing any seat's `bank:*` set means bumping that generation (a unit test pins
  both; a same-generation mismatch refuses the boot). The boot states the meanings inside
  `db::migrate`, before anything writes, then announces PERMISSIONS_CHANGED to every user
  whose LAST row disagrees with the newest meaning, which also repairs the NULL rows older
  binaries wrote. Every boot-time and outbox write has to stay correct while an older
  binary runs beside it. On the wire `seat_permissions` absent means "not stated" (a
  pre-0027 row) and present-but-empty means "this seat holds no `bank:*`"; field 12
  `permissions` could not tell the two apart and is retired: reserved in `events.proto`
  (#111), no longer filled.
- **A tenant may let an alias delegate, and a delegate is a narrow, blind granter.** A
  catalog's `delegations` names, per alias, the aliases its holders may grant and revoke
  (`sa:admin` → `sa:operator`), and an alias that is delegated may delegate nothing itself:
  a holder can never mint a peer, nor someone who could. Delegated grants are access to one
  tenant's surface and never money — rights over an allocation's MONEY are banking's own.
  A delegate names the subject only by ACCOUNT HANDLE (an email or a username, resolved by
  `account_named`), never by user id: ids are visible to them (`granted_by`), and granting a
  bare id then reading the roster would make them a lookup service for anyone's address.
  Revoking takes either form — the answer depends only on a grant they can list — and the
  roster they see (`ListGrants`) carries email, username and grant only: no `legal_name`,
  no `preferred_name`. A handle naming several accounts names nobody, and a disabled or held account is not granted. A seat hears which (`NOT_FOUND`
  for no account, `FAILED_PRECONDITION` with the reason otherwise); a delegate hears ONE
  `FAILED_PRECONDITION("this address cannot be granted access")` for all three, and a
  revoke answers one `NOT_FOUND` for everything — otherwise a grant is an oracle for
  whether an address has an account and in what standing (banking#447). The adapter
  collapses them (`GrantOutcome::Ungrantable`, cause kept for the log only), and a target
  outside the delegation is refused before the address is looked up, so PERMISSION_DENIED
  is not a second door. A delegate has a per-actor budget of `GRANT_WRITE_RATE_LIMIT` (20)
  grant+revoke calls per `GRANT_WRITE_RATE_WINDOW_SECS` (hour), refusals included, else
  `RESOURCE_EXHAUSTED`; granting seats are not counted — they can read every account
  through `ListUsers` anyway. The limiter is the in-process `notification::RateLimiter`,
  so the budget is per replica and resets on restart. The write re-decides everything
  inside its transaction: the `users` rows of subject and actor are locked `FOR UPDATE` in
  one statement ordered by id (no deadlock between two actors), the actor's seat and status
  are RE-READ from that row — the RPC gate's copy only feeds a lock-free precheck that can
  refuse early — emergency access travels as an explicit flag because no row records it,
  and the delegate's own grants are held `FOR SHARE`. A caller with no authority is denied
  before learning whether the subject exists; a refusal is logged at `warn!` (ids and
  target, and for an ungrantable address its category — never the address).
- **A relying party reads this plane's streams with its client secret, and sees only whom its
  scopes can see.** `ScopeEvents.PullScopeEvents` and `UserEvents.PullUserLifecycle` take
  either the bridge token (everything, unredacted — banking's page is unchanged) or
  `x-ev-client-id` + `Bearer <client_secret>` (`service_caller`: an unknown, disabled or
  secretless client and a wrong secret are one `UNAUTHENTICATED`). A client reads its own
  scope and every scope whose `observers` name it. A user becomes VISIBLE to a scope
  (`scope_members`, only ever inserted) on their first relying-party session with one of its
  clients or their first grant in its namespace, and MEMBER_JOINED carries the identity
  snapshot as of the user's `row_version`, taken under the `users` row `FOR SHARE` so no
  lifecycle row can commit between the two. The lifecycle stream then serves a client only
  rows past that snapshot, with `seat_permissions` absent;
  `kyc_level` is carried (D5). GRANTS_CHANGED re-states the concrete set `GetMe` would
  answer that tenant's client (persisted seat, never break-glass), written in the SAME
  transaction as the grant, the revocation, the catalog publication or the ROLE_CHANGED
  that moved it; SCOPE_CHANGED is written by a trigger on `tenants`, because the registry
  has no writer in this binary. Every `scope_outbox` append goes through
  `scope_outbox_append`, which takes the stream's advisory lock, so position order is
  commit order — the same argument as `user_outbox`. Locks are always taken users →
  tenants (`FOR SHARE`) → `scope_members` → the stream lock. A filtered reader's
  `next_position` is the maximum position scanned (`support::filtered_page`). The boot
  (`db::migrate` → `scope_events::reconcile`) backfills members and re-states sets an
  older binary changed beside this one; between boots such a change is not on the stream.
  `ScopeCatalogService` stores approval kinds and notification topics per namespace (the
  bridge token publishes `bank`), versioned like `PublishCatalog`, and executes nothing;
  a scope's topics are offered only in that scope's inbox and emitted only by their own
  namespace, through `ScopeInboxService.EmitScopeNotification` under the same credential
  (`NotificationService.Emit`'s `typ=service` token names no namespace and refuses them).
- **An approval is decided by a roster frozen at open and executed only by the namespace
  that proposed it** (`approvals`, `docs/SCOPES-AND-APPROVALS.md` §5). A kind's namespace
  alone proposes, pulls and reports on it, a relying party in its own scope only (the
  bridge in any); another namespace's proposal answers exactly as an unknown id, and a
  service never reads the deciders' emails or subjects. The level, the escalations and the
  roster are decided in the opening transaction, opens are serialised per proposer
  namespace by an advisory lock (the rolling 24h limit sums LIVE proposals and executions
  of the last day; a namespace holds at most 200 live per scope), and every instant is the
  database's `clock_timestamp()` read after the act's locks, never a replica's. Nobody is
  excluded from a service's roster (`requested_by` is what a service says, not a proof);
  the opener of this plane's own `concierge:*` proposal, proven by the session, is (D23),
  and so is a money decision's initiator whose own access token the proposer presents —
  this plane's from the bridge, the one issued to the calling client from a relying party
  (the client verifier, `aud` = that client, a live client session; this plane's token or
  another client's is refused) —
  minted within 120 s, with an `auth_time` within 120 s (a re-authentication, #171; else
  `FAILED_PRECONDITION` `reauth_required: …`; neither claim more than 30 s ahead) and spent
  once, per token and per re-authentication, so it proves the person
  proved themselves just now and the service held that token, nothing more — from a PLATFORM roster, with two other ACTIVE owners still
  required and the initiator told in their inbox (D24(1)). Any change of the
  owner roster — a seat granted or taken, an owner suspended by the consilium's verdict or
  reinstated from one, never a temporary hold — voids every live platform decision in its
  own transaction (a trigger on `users`; a second one on `approvals` refuses a platform row
  inside the pause, whatever binary writes it) and pauses new ones for the platform policy's cool-down (D24(2)).
  What keeps one person from acting alone is the threshold over the whole roster,
  `sole_admin` escalation, the two-owner floor — and that `<ns>:admin`, the scope roster,
  is granted ONLY by an executed `concierge:scope_admin_grant` (`GrantPermission` refuses
  it to everyone), never delegated, and only to an account with a verified address. A vote
  counts only while its voter holds the seat (a suspended owner holds none); a proposal is
  rejected only by seated AGAINSTs beyond what the roster can spare — one that can no longer
  pass for want of seats waits out its lifetime; a scope's policy only tightens a kind's
  thresholds, and binds by test and field, not by name;
  any owner vetoes any proposal inside its delay; a scope's delay is never under an hour.
  The known money kinds are held to one table in `domain::floors` (platform level, or caps
  on their scope escalations) at publication AND at every proposal, whatever the catalog
  says; it is an allow-list for `bank` and `invest` — a kind it does not name is the owners'.
  Expiry, executability and the 72 h lapse to `void` are time predicates and nothing sweeps
  to WRITE them; every transition writes its `approval_events` row in the same transaction.
  Only the outcome MAIL sweeps (§5.5): it reads the effective state and writes nothing but
  `approvals.mailed_state` and the queued mail.
- **Two loops act on their own: the hold sweep and the approval executor.** Everything
  else in this plane is lazy (a write path settles a due proposal before acting, read
  paths project it). The hold sweep exists because a lapse the money plane must MIRROR has
  to be a written `user_outbox` row; the executor (`approvals::run_executor`, D23) exists
  because this plane is the proposer of its own `concierge:*` kinds and nobody else will
  pull them — it carries each passed decision out with its outcome in one transaction. Each
  executor pass also queues the approval outcome mail (`mail_outcomes`), which needs no
  cadence of its own. A third loop needs the same kind of reason; "it would be convenient"
  is not one.
- **Each direction has its own inbox, and the server picks it (D21).** The notification
  routes (`/auth/notifications/settings*`) resolve `notification::InboxView` from the
  `Origin`: `PUBLIC_ORIGIN` or none → the platform inbox (built-in topics and `bank:*`), a
  signing-in scope's origin → that scope's catalog topics for its MEMBERS only
  (`scope_members`; anyone else reads an empty inbox), any other origin → 403. gRPC
  `NotificationService` with a user's token reads the platform inbox. The summary of every
  namespace (`?all=1` / metadata `x-ev-inbox-view: all`) is `PUBLIC_ORIGIN` only and needs
  `concierge:notifications:read_all` (seats `admin`, `owner`). A topic outside the inbox is
  refused as unknown; the master channel switches are set only from the platform inbox.
  A direction's frontend reaches its inbox through its OWN backend, which calls
  `ScopeInboxService` (outside the user auth layer, `BIND` and the TLS listener) with its
  client credential and the user's concierge id: the client's own scope's namespace only
  (never an observed scope's), active members only — anyone else reads empty and writes
  `FAILED_PRECONDITION`. A WRITE also needs the user's access token issued to that client
  (`x-ev-user-token`, `aud` = its audience, live session) and takes the user from it:
  following a topic turns on mail, and a client secret alone must not do that to anyone.
  An emit on a scope's topic reaches its active members only, and a topic published with
  `default_subscribed` follows every account that never touched it — which is why switching
  a topic off is a row of its own (`notification_topic_optouts`), not a missing one. A topic
  published `required` (at most 3 per catalog, each with a `required_reason`) cannot be
  switched off — the switch-off is refused `required_topic`, an older opt-out is ignored but
  kept — and an emit reaches every active member in-app and by mail to a verified address
  whatever the master switches say (§6). The
  old `fund:quy-nhon` / `account:money-movement` keys are no longer aliases of their
  `invest:` / `bank:` successors (dropped at the contract step); `account:money-movement`
  stays this plane's trace topic.
  So the client credential opens `ScopeEvents`, `UserEvents`, `ScopeCatalogService`,
  `ScopeInboxService` and `ConnectionService` (`docs/CONNECTIONS.md`), while a client's USER token is admitted by the auth layer on `GetMe`
  alone and is otherwise only that second proof on a scope-inbox write. The gRPC summary
  reads the persisted seat; break-glass does not open it. `docs/SCOPES-AND-APPROVALS.md` §6.
- **This plane is the identity provider of first-party clients on OTHER origins, and a
  client's token opens exactly one RPC.** A relying party (`relying_party`, registry
  `rp_clients` from `0025`; the Service-Arb panel `sa` (0025) and the invest cabinet `invest` (0031) are seeded) runs authorization code +
  PKCE S256: `GET /auth/authorize` (publicly `/api/auth/authorize`, under the conductor's
  existing `/api/auth/*` rewrite) → `AuthService.ExchangeCode` / `RefreshClientToken`,
  called by the client's backend with its secret. `/auth/authorize` settles the client and
  the redirect_uri FIRST, byte for byte against the registry (no prefix, no wildcard), and
  answers anything else with a page on this origin — never a redirect; only then do errors
  travel back as `error=…&state=…`. With no session it sends the browser to the platform's
  sign-in page `/api/auth/mfe/sign-in.html?return_to=<this request>` (every ordinary
  sign-in method; `return_to` is rebuilt from the parsed request, never copied), so the
  Google client never learns a client exists. A session minted under an older
  `token_version` is ended and sent there too, never to a dead-end page. `prompt` is
  `select_account` — the same trip for a browser already signed in, to switch accounts —
  or the request is refused, and never together with `max_age`. A request back with
  `auth_error` (any value: the login callback's `denied`, …, the page's `cancelled`) answers
  `access_denied` BEFORE the session is read: a cancelled account switch leaves the old
  session, and a code for it would sign the client in as the account being left. `max_age=N` (OIDC; `0` is met by no session) sends a session whose `auth_time`
  is older than N seconds (or absent) to the confirmation page
  `/api/auth/mfe/reauth.html?return_to=<this request>` — the ordinary re-authentication on
  `PUBLIC_ORIGIN`, never a new sign-in, which would end the client sessions and which a
  provider can complete with no act of the person — after storing a trip
  (`rpconfirm:<session>:<client>:<PKCE challenge>` = the session's re-authentication count
  `rpreauths:<session>`, read in the same script; 600 s). The way back takes the trip once:
  a code carrying `auth_time` when the count moved during the trip — counted, not timed,
  since a passkey confirms within the trip's own second — and `auth_time` is ≤ 30 s ahead,
  else `access_denied`, so a dismissed confirmation never loops; no query flag counts. `GET /auth/clients/{client_id}` gives that page the app's registered
  `display_name` (`docs/SCOPES-AND-APPROVALS.md` §3.2). A new sign-in closes the
  browser's previous session and revokes its family, so its client sessions end with it
  (single logout below). A code is 256 random bits stored as a digest, lives
  `CODE_TTL_SECS` (60), is bound to client, redirect_uri, PKCE challenge, user and
  `token_version`, and is BURNED on its first presentation, matching or not; a second
  presentation marks it replayed and revokes every session it opened. Every client signs
  in any ACTIVE account — unless its scope is CLOSED: such a client is refused like a
  disabled one, `GetMe` stops honouring its tokens at once and its sessions end at the
  next refresh (`scope_closed`) — part of a client's surface is open to everyone, and what a user
  may do there is `GetMe.permissions`, which the client gates on. The account is re-read at
  authorize, at the exchange and on EVERY refresh, and a refusal on refresh revokes the
  session. Every client is a tenant (`rp_clients.tenant_id`). Client refresh families live in
  Postgres (`rp_sessions`), not Redis, because a replayed code has to find what it bought.
  The access token is `typ=access`, `aud=<client audience>` (the CHECK keeps any
  `concierge*`/`banking*` audience out of the registry), at most 15 min, and its `jti` is
  `<session>:<uuid>`. It is admitted by a SECOND verifier mounted on the auth layer as
  `with_restricted(…, ["/concierge.v1.UserDirectory/GetMe"])` — by exact method path,
  after the plane's verifier has refused it — and that path re-checks the session is live,
  so revocation is immediate there. The layer marks such a caller (`RestrictedCaller`) and
  `GetMe` answers it from an ALLOWLIST — id, email (+verified), status, preferred name,
  role (+break-glass flag), its tenant's permissions — never legal name, phone, birth date, nationality, tax
  residence, address or KYC level. An outage of that second verifier stays UNAVAILABLE.
  The plane's own verifier never learns a client
  audience: widening it would open every RPC. Secrets are env, not migration:
  `RP_CLIENT_SECRET_<CLIENT_ID>` (≥32 chars) is written to `rp_clients.secret_hash` as a
  SHA-256 at boot when set; a boot WITHOUT it keeps the stored digest (one replica's
  config slip must not sign the client out everywhere — switch a client off with
  `disabled_at`), and a client that never had a secret obtains nothing.
  **Single logout**: `/auth/authorize` checks the browser's refresh family first-hand
  (`AuthService::live_family`) — the web session's cached access token outlives a
  sign-out elsewhere — and stamps it on the code and the session it opens
  (`upstream_family`). `Logout`, `RevokeSession` (only a family the caller owns) and every
  revoke-all path (`revoke_all`, refresh reuse, a suspension, a `token_version` bump)
  call `ClientGrants::upstream_revoked`, which expires the codes and revokes the sessions
  (`upstream_revoked`) in one transaction, codes first. Best-effort: a failure there is
  reported to Sentry, not returned. A scope's host signs the browser out of THIS origin by
  sending it to `GET /auth/logout/confirm?return_to=<absolute returnTo>` (`web::logout`): a
  page with one button whose form posts back the session's CSRF token, rendered from the
  session and never from the query; the POST closes the session as `/auth/logout` does and
  answers 303 to `return_to`. A plain GET never signs anybody out. A wrong refresh secret presented by the right client
  for a live session revokes it (`refresh_reuse`), not only a rotated-out one.
  `RP_DEV_REDIRECT_URIS` (`client=http://localhost:<port>/…`, loopback only) adds dev
  redirect targets and refuses to boot in production.
  `SCOPE_DEV_ORIGINS` (`scope=http://localhost:<port>`, loopback only) likewise admits a dev
  origin for a registered scope's sign-in and refuses to boot in production. Sign-ins are recorded by
  `rp_codes`/`rp_sessions` and `tracing`, not `admin_action` (nobody acted on anyone); a
  replay or a reused refresh token is `error!` → Sentry.
- **A command-line tool signs in through the browser and passes `/auth/gate`, nothing else**
  (`web::cli`, RFC 8252; no client is registered for it). `GET /auth/cli` (publicly
  `/api/auth/cli`) takes `redirect_uri` (the literal `http://127.0.0.1:<port>/…` or
  `http://[::1]:<port>/…`, compared as text, never `localhost`), `state`, `code_challenge`,
  `code_challenge_method=S256`; with no session it goes to the zone sign-in and back, and
  otherwise shows a page with one button, built as `/auth/logout/confirm`'s is: a GET mints
  nothing. The POST (the session's CSRF token; the refresh family checked first-hand) answers
  303 to `redirect_uri?code&state`. Only an account the gate passes gets that far; an investor
  is refused 403 on both. `POST /auth/cli/token {code, code_verifier}` (no cookie, no CSRF)
  answers `{session}`, or 400 `invalid_grant` for everything wrong. A code lives
  `CODE_TTL_SECS`, is BURNED on its first presentation, matching or not, and a second one
  ends the session it opened (`error!` → Sentry). Both live in the refresh store as ONE family
  whose credential is of its own kind (`management::Credential::Cli`: digests at rest, and in
  Redis no `current` field at all), so no RPC takes a CLI session as a refresh token — nor does
  an older binary — and the gate takes no refresh token; it names no web session, so it is no
  cookie either. It slides by `AUTH_REFRESH_TTL_SECS` on every use up to
  `AUTH_MAX_SESSION_SECS` (the idle timeout is a browser's), outlives the browser's sign-out,
  is listed (`Session.cli`) and revoked like any session, and ends with every revoke-all. The
  account is re-read at the exchange and on EVERY use: disabled, a moved `token_version` or no
  staff seat ends the family there, so getting the seat back does not bring it back. At the gate
  it rides `Authorization: Bearer`; a request with that header is judged by it alone (cookies
  unread), and anything but a live session is 401 with
  `WWW-Authenticate: Bearer authorization_uri="<PUBLIC_ORIGIN>/api/auth/cli"` — where the tool
  discovers both URLs — never a redirect. A ForwardAuth middleware that names `Authorization` in its
  `authResponseHeaders` strips it from what the page's service is sent: the gate answers
  without one. `GET /auth/gate/open` is the ForwardAuth target of a page open to everyone:
  204 to every request, naming (`X-Auth-User`) only a live session of an active account of
  any seat, read as the staff gate reads it minus the seat; a bearer is judged as the staff
  gate judges it; a session that cannot be judged is a 500, never a pass as nobody.
- **The decisions about USERS pass on a MAJORITY, the ones about OWNER seats on unanimity**,
  and the asymmetry is set in `domain::approvals::platform_quorum_bps`. Unanimity guards the owner
  roster because a minority able to add owners by majority grows itself into a majority;
  neither an `admin` seat (which cannot vote and cannot be granted `owner`) nor a
  suspension (defensive, reversible by the same body) can amplify itself that way.
  Against that, unanimity here would COST safety: ratifying a hold races a 24h clock, and
  under unanimity one unreachable owner does not delay the verdict — they decide it, by
  releasing a compromised account at the deadline. What is preserved is the property that
  matters: the initiator is excluded from the voter set and the threshold is at least
  one, so no single actor ever acts alone.
- **Two audit logs, answering two questions.** `approval_events` is "what happened to
  this PROPOSAL" — one row per transition, keyed by the approval. `admin_action` is "what has been done TO this person, by whom" —
  keyed by the subject, and the home of the rows suspension, reinstatement, `SetRole`,
  `SetKycLevel` and `RevokeTokens` never wrote at all. Every one of them is appended in
  the SAME transaction as the change it describes: a log that can be missing the entry
  for a change that happened is a source of false confidence, so a rolled-back command
  takes its audit row with it. `actor_user_id` is NULL only where no HUMAN acted — never
  as a stand-in for an actor we failed to resolve. Two writers leave it NULL: the hold
  sweep, where nobody acted at all, and the vendor's verdict (`raise_kyc_level_to`),
  where something did act but is not a row in `users`. The second one is not anonymous:
  its provenance is in `detail` (`source`, `case_id`), because inventing a user id for a
  vendor would be the one kind of audit row worse than none (#48). The applied migration
  `0015_user_governance.sql` still comments that the sweep is the only such writer; it is
  history and stays as written. `kyc_level_set` rows carry `from` and `to` — where an
  account ENDED UP is also what the account itself says, and only the delta tells a raise
  apart from a downgrade, which is the direction no vendor may take. `kyc_level` is kept
  beside `to` and is the same number: rows written before this carried only that key.
- Keep `cargo check` independent of a live database at BUILD time: use runtime
  queries (`sqlx::query*`), never the compile-time `sqlx::query!` macros. Tests
  hit a REAL Postgres (no DB mocks); the binary applies migrations on boot, and refuses
  its configuration BEFORE it connects to the database (`runner/tests/boot_config.rs`).
- A DB-backed test takes a database of its own from `common::Db` (created on the
  server `DATABASE_URL` names, dropped with the value), never `DATABASE_URL`
  itself: the owner roster, the outbox order and the mail queue are global to a
  database, so tests sharing one fail each other. The role needs `CREATEDB`.
  Without `DATABASE_URL` a test skips and still reports "N passed" — libtest
  prints nothing for a passing test — so the count alone never says whether
  anything ran. `common::Db` panics when `CI` is set, and prints a SKIPPED line a
  local `cargo test -- --nocapture` shows. Quote per-suite counts AND wall time
  when a PR offers a run as evidence.
- **A migration's `lock_timeout` is `SET LOCAL`, never `SET`.** sqlx runs each migration
  inside its own transaction on a connection borrowed from the service's pool and hands
  that connection back afterwards, so a plain `SET` outlives the migration: the next
  request served on that connection inherits a 3s ceiling on every row lock it waits
  for. `0011`–`0021` predate this rule and stay as they are — sqlx checksums an applied
  migration at every boot, so editing one turns the next deploy into a refusal to start.
- No extra deps, abstraction layers, or unasked-for features.
- No comments explaining _what_; only _why_ if non-obvious.
- No `.env*`, secrets, or large binaries committed.
- Run `cargo clippy` before pushing; the `treefmt` pre-commit hook formats Rust,
  Nix, and proto.
- `domain` is the shared source of truth for identity types; the `runner`, the
  downstream service repos, and other repos depend on it, never on each other.
  The I/O-free DDD tactical building blocks (generic traits) live in the
  `architecture` feature of the external `ev` crate
  ([`EV-invest/lib`](https://github.com/EV-invest/lib)); `domain` depends on it,
  re-exports it as `domain::architecture`, and stays wasm-safe — so the
  wasm-unsafe `evconcierge_auth` must never be a dependency of `domain`.
- `evconcierge_contracts` (vendoring `proto/`) is the single dependency other
  service repos import by git or from crates.io (it vendors protoc, so a consumer needs none) — it gives them the gRPC stubs and, via
  `evconcierge_auth`, the standard token-verification flow.
- This is the **identity/platform** plane — no TigerBeetle, no money ledger, no
  money-operation authorization. Those belong to the `banking` repo.
- Cross-cutting **observability** goes through the shared libraries, never a
  vendor SDK wired by hand: on the Rust side the `ev` crate features
  (`error_monitoring`, `analytics`). Each is a no-op until its env is set
  (`SENTRY_DSN`, `POSTHOG_KEY`), so unconfigured local/CI runs are unaffected.

---

## PR / Issue flow

- Branch: `<user>/<short-slug>`
- One PR per logical change; link the closing issue.
- All discussion on GitHub, not Discord.
