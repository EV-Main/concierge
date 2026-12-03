# Account connections — contract

A concierge account carries its connections to outside platforms, and every platform app
may use them: a person connects GitHub once and every app knows their GitHub account,
acts on GitHub as them and reaches exactly what their GitHub access reaches. GitHub is
the first and only provider. The first consumer is `tedi` (Team tasks), open to everyone
behind `/auth/gate/open`.

Wire: `contracts/proto/concierge/v1/connections.proto`. Code: `runner/src/connections.rs`
(custody and `ConnectionService`), `runner/src/web/connections.rs` (the account page's
routes and the consent page), `evconcierge_auth::github` (the GitHub App flow), migrations
0052 and 0053.

```
 sign-in (/auth/login?provider=github) ──┐
 connect (POST /auth/connections/connect) ┼─► GitHub App authorize (code + PKCE)
                                          │        │ code
                  /callback/auth/github ◄─┘────────┘
                         │ exchange → id + login/name + ghu_ (8 h) + ghr_ (6 months)
                         ▼
   user_identities row (provider, subject) = THE connection
     login · display_name · state linked|active|broken · tokens sealed (CONNECTION_SEAL_KEY_FILE)
                         │ trigger (what a consumer reads moved)
                         ▼
                 connection_events (position = commit order)
                         │
 app backend ── client credential ──► ConnectionService
                                       ├ ListConnections(user_id)      → login, name, state; no token
                                       ├ GetConnectionToken(user_id, provider, force_refresh)
                                       │                               → access token (refreshed under a single-flight lease)
                                       └ PullConnectionEvents(after, limit) → CONNECTION_CHANGED snapshots
 served iff account active ∧ ( provider ∈ rp_clients.staff_connection_providers ∧ persisted seat is staff
                            ∨ provider ∈ rp_clients.consent_connection_providers ∧ consent (account, client, provider) )
```

## 1. A connection is the identity row

"Link to sign in" and "connect" are one act and one row: `user_identities (provider,
subject)`, with `login`, `display_name`, `state` and the grant — the access token, the
refresh token and their expiries, each token sealed (AES-256-GCM, `crate::seal`) and bound
to provider, subject, account and slot, so a blob copied anywhere else does not open.

| `state` | Meaning | Tokens |
| ------- | ------- | ------ |
| `linked` | signs in; grants nothing (an identity from before connections) | none |
| `active` | grants apps the person's GitHub access | both |
| `broken` | `broken_reason` `revoked` (GitHub refused the refresh) or `expired` (the refresh token lapsed) | both, unusable |

An account holds at most one GitHub identity (`user_identities_one_github`).

**Every GitHub sign-in records the grant** on the identity `resolve` opened, investors
included: a seat can change later, and splitting "sign in" from "connect" again is what
this removes. A failed write fails the sign-in (`auth_error=session`); the identity stays
linked and the next sign-in records it. A sign-in whose verified mailbox opens an account
already connected to another GitHub account answers `auth_error=provider_taken`.

**Identities from before** are not backfilled. They read `linked`; GitHub's user id is
the same under the OAuth app and the GitHub App, so the person's next GitHub sign-in (or
"connect") makes the same row `active` — no relink, no new account.

## 2. The account page

`GET /auth/methods` adds `connections: [{provider, login, displayName, state,
brokenReason, lapsesAt, usedBy}]` (`usedBy`: the display names of the scopes whose clients
may use it by the staff rule — empty for an account outside a staff seat), `consents:
[{provider, clientId, name}]` (§4) and `githubInstallUrl`
(`https://github.com/apps/<GITHUB_APP_SLUG>/installations/new`, or null).

`POST /auth/connections/connect {provider}` answers `{url}` and the browser goes there.
`POST /auth/connections/remove {provider}` drops the connection. Both are `PUBLIC_ORIGIN`
only, CSRF-checked, check the refresh family first-hand and want an `auth_time` within
300 s (`403 reauth_required`); connect also wants a VERIFIED address (`email_unverified`),
because a new GitHub identity is a new way to sign in. Unconfigured GitHub answers `503
provider_unavailable`.

- **Connect** carries the account and the session's refresh family in the OAuth
  transaction. On the callback the browser's session must still be that account's, live
  and gated (else `auth_error=session`); a GitHub identity of another account is
  `identity_taken` (identities never move), another GitHub identity on this account is
  `provider_taken`. It lands on `/account?section=connections`. The account's address is
  never touched on this path.
- **Remove** is refused `409 last_method` when nothing else signs the account in (no
  verified address, no password, no passkey, no other identity), and `404 not_connected`
  when there is nothing to remove. It deletes the row (the stream says `removed`), then
  asks GitHub to take the grant back; a refusal there is logged, not answered — the person
  asked us to let go, and a grant whose tokens we no longer hold opens nothing for us.
  The page also links GitHub's own "Authorized GitHub Apps".

Linking or removing sends no security mail, as passkeys send none.

`POST /auth/connections/consent/withdraw {clientId, provider}` (`PUBLIC_ORIGIN` only, CSRF,
the refresh family first-hand; no fresh `auth_time`: it only narrows access) takes a consent
back; `404 not_consented` when there is none. The client loses the connection at once.

## 3. The broker: `ConnectionService`

Mounted like `ScopeInboxService`: outside the user auth layer, on `BIND` and the TLS
listener, authenticated by the client credential (`docs/SCOPES-AND-APPROVALS.md` §2).
The bridge token, and a client whose row lists no provider, are `PERMISSION_DENIED`; a
client of a closed scope `FAILED_PRECONDITION`.

- **Whom**: an active account, for a staff provider when its PERSISTED seat is operator,
  admin or owner (emergency access seats nobody), for a consent provider when it consented
  to the client (§4). Both are read on every call: a held account, a lost seat or a
  withdrawn consent stops brokering at once. Anyone else reads empty and is refused alike
  (`not_consented` through a client with consent providers, `not_connected` otherwise), so a
  client learns nothing about other accounts.
- **`GetConnectionToken`**: `FAILED_PRECONDITION not_consented: <PUBLIC_ORIGIN>/api/auth/connections/consent?client_id=<client>&provider=<provider>`
  (send the person there with `&return_to=<absolute URL>` appended) · `NOT_FOUND not_connected` · `FAILED_PRECONDITION
  not_authorized` (linked) · `FAILED_PRECONDITION connection_broken: <reason>` ·
  `UNAVAILABLE` (GitHub unreachable; nothing changed) · else the access token, refreshed
  first when it has 10 minutes or less left or `force_refresh` is set. A refresh runs under
  the Redis lease `flight:connection:<provider>:<subject>` (`web::single_flight`, the
  `/kyc/start` precedent: a lease and not a row lock, because it spans a vendor round
  trip) and re-reads the row after the lease, so a rotated refresh token is never spent
  twice. Login and name seen on a refresh are written with the new tokens. The refresh
  token never leaves this plane.
- **`PullConnectionEvents`**: the pull contract of the other streams — exclusive
  `after_position`, `limit` 0 ⇒ 100, clamped to 500, at most 5 000 rows scanned per call,
  `next_position` the maximum position scanned. Filtered by provider, the account's seat
  and its consent AT READ TIME. Each event is a full snapshot; `position` orders one (account,
  provider)'s snapshots: upsert the newer one, delete on `REMOVED`. It is its own stream,
  not a `ScopeEvent` kind: banking halts on an unknown kind, and a connection is about an
  account × client, not a scope.

The stream is written by a trigger on `user_identities`, so every writer is caught; one on
`connection_consents` adds rows for one client (`connection_events.client_id`): a consent
given delivers the connection as it stands, a consent withdrawn delivers `REMOVED` — the
consumer's "delete on `REMOVED`" covers both. A client that serves the account by the staff
rule never sees those rows. An
update emits only when `login`, `display_name`, `state`, `broken_reason` or the account
moved: a token rotation emits nothing. A first GitHub sign-in emits two snapshots,
`linked` (`resolve`'s link) then `active` (the grant).

## 4. Consent

Two records, both required, by either of two rules. The registry half is written only by a
reviewed migration, as every registry write is.

| Rule | Registry | The account |
| ---- | -------- | ----------- |
| staff | `rp_clients.staff_connection_providers` — the platform consenting for a first-party staff tool | its persisted staff seat: a staff tool is part of the seat's work, and a click would be the friction the platform rules out |
| consent | `rp_clients.consent_connection_providers` — the client may ask | a `connection_consents` row (account × client × provider, migration 0053) |

The consent page: `GET /auth/connections/consent?client_id=&provider=&return_to=` (publicly
`/api/auth/connections/consent`). `return_to` is held to the rules of an absolute `returnTo`
(as `/auth/logout/confirm`'s). With no session it goes to the zone sign-in and back; with
one, a page naming the scope, the GitHub login and the account, and one button whose form
posts the session's CSRF token; a GET records nothing. The POST checks the refresh family
first-hand, records the consent and answers 303 to `return_to`. Already given ⇒ straight
back. A client that is unknown, disabled, of a closed scope or not listing the provider, or a
foreign `return_to`, is a 400 page.

A consent stands apart from the connection: it may be given before connecting, and removing
the connection leaves it (it brokers nothing then; the account page lists it and Withdraw
takes it back). The person's own say over both rules is the account page: which apps use
each connection, Withdraw per consent, and Remove ending every use at once.

## 5. Revocation and staleness

Nothing listens to GitHub: the GitHub App's one webhook URL is the app's owner's (tedi).

- A refresh GitHub answers `bad_refresh_token` writes `broken/revoked`; the event follows
  and the call answers `connection_broken: revoked`.
- `force_refresh` is how a consumer that got a 401 from GitHub on a brokered token makes
  this plane find out now. tedi sends it when its webhook sees `github_app_authorization`.
- A refresh token past `refresh_expires_at` reads `broken/expired` on every read; the next
  broker call writes it, which emits the event.
- `verified_at` (the provider last confirmed the grant) and `lapses_at` travel with every
  listing and event, so how old an `active` claim is is on the wire.
- No sweep, no background task: an idle grant lapses after six months and the person
  reconnects.

## 6. Configuration

| Variable | |
| -------- | - |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | the GitHub App's client (not an OAuth app's) |
| `CONNECTION_SEAL_KEY_FILE` | 32 random bytes, base64 (`head -c32 /dev/urandom \| base64`). Required whenever GitHub is configured: the boot is refused without it. Losing or rotating it breaks every connection; each person reconnects |
| `GITHUB_APP_SLUG` | for the "choose repositories" link; unset ⇒ no link |
| `RP_CLIENT_SECRET_TEDI` | the `tedi` client's secret, as every client's |

The previous binary fed the new GitHub App credentials keeps working (it drops the
tokens). The new binary fed the old OAuth app's credentials refuses every GitHub sign-in
(`ProviderUnavailable`: no expiring user token), so the credentials switch BEFORE the
deploy.

## 7. Ops checklist (outside this repo)

One platform GitHub App, owned by the EV-invest org — tedi's current app, transferred, or
a new one tedi moves onto. A user-to-server token reaches the installations of THAT app ∩
the person's own permissions, so one app means one install per org covers tedi's bot and
the people's reach, and one permission set to review. concierge holds only the client id
and secret: no private key, no webhook secret; tedi keeps those and the webhook.

1. GitHub App settings:
   - "Expire user authorization tokens": ON.
   - Callback URL `https://evinvest.ltd/api/callback/auth/github`, plus the dev loopback.
   - Account permission "Email addresses: read" (sign-in reads `/user/emails`).
   - "Request user authorization (OAuth) during installation": OFF — this plane's
     transaction owns the authorize trip.
   - Repository permissions: what tedi needs.
   - Generate a client secret.
2. `rpi5.nix`: `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` to the App's, `GITHUB_APP_SLUG`,
   `CONNECTION_SEAL_KEY_FILE` (a new Secret key, mounted as a file), `RP_CLIENT_SECRET_TEDI`.
3. Deploy concierge (migration 0052 is expand-only).
4. tedi adopts `evconcierge_client` 0.11 (`connection_token` with
   `ConnectionUnusable::NotConsented`, `connections`, `pull_connection_events`).
5. Retire the old OAuth app.
