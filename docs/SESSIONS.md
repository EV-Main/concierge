# Sessions: several accounts per browser

A browser can be signed in to up to five accounts at once (`MAX_ACCOUNTS`). One is active.
Switching between them needs no new sign-in. Implemented in `runner/src/web/accounts.rs` and
`routes.rs`; the behaviour is pinned by `runner/tests/it/accounts.rs`.

One account's session is `ev_lib::accounts_server::Sessions`'s: an opaque id in a cookie, what it
holds kept in the central Redis (`accounts:session:<id>`) until its refresh window ends, its CSRF
double-submit (`Csrf::DoubleSubmit`, header `x-ev-csrf`) and its renewal, one at a time and
written ahead of the call so a lost answer is replayed rather than read as theft upstream.
What it holds is this plane's (`web::session::Tokens`: the token pair and the account's
summary); the access-token refresh, the live directory read, re-authentication and the
browser's several accounts are this plane's, on top.

## Cookies

| Cookie | Holds |
| --- | --- |
| `__Host-ev_session` | the ACTIVE account's session id |
| `__Host-ev_csrf` | the active session's CSRF token |
| `__Host-ev_oauth_tx` | a provider sign-in in flight (`ev_lib::accounts_server::SignIn`) |
| `__Host-ev_access` | the active account's access JWT, what zones verify |
| `__Host-ev_accounts` | the other accounts' session ids, most recently active first, `.`-joined |

Each account keeps its own server-side session, refresh family and CSRF token. Nothing
else changes about a session: every route that acts reads `ev_session` alone, so it acts
for the active account and nobody else.

## Transitions

- **Sign-in** (any method) opens a new session and makes it active. The session that was
  active joins `ev_accounts`. A session of the SAME account already in the browser is closed
  first, so an account appears once. A sixth account is refused `accounts_full` before
  anything is issued.
- **Switch** (`POST /auth/accounts/switch {userId}`, CSRF of the active session):
  the chosen session becomes active, the old active one joins `ev_accounts`. The session,
  CSRF and access cookies are re-issued for the chosen account.
- **Log out one account** (`POST /auth/accounts/sign-out`, CSRF): the active session is
  closed, and the most recently active remaining account becomes active.
- **Sign out** (`POST /auth/logout`, CSRF) closes every account of the browser. The scope
  hosts' sign-out page (`/auth/logout/confirm`) does the same, or with `account=<user id>`
  closes that account alone.
- **The active session ends elsewhere** (revoked, expired, account suspended):
  `GET /auth/session` ends it and makes the next live account active.

## Relying parties and zones

- **Zones on `evinvest.ltd`** (cabinet, admin) verify `ev_access` on every request. They
  see a switch on their next request.
- **Clients on other origins** (sa, invest) hold their own session for the account they
  were authorized for. A switch on `evinvest.ltd` does not move them. They switch by
  running authorize again with `login_hint=<user id>`. When the browser holds a session of
  that account, authorize makes it active and issues the code for it. Otherwise it sends
  the browser to the sign-in page. A client's login route must pass `login_hint` on to
  authorize. `prompt=select_account` still goes to the sign-in page, which now adds an
  account.

## Decisions

1. **Single logout is per account.** Closing an account's session revokes that refresh
   family, and with it every client session and code issued on its authority
   (`upstream_family`). Sign out does this for every account in the browser.
2. **`ev_access` always belongs to the active account.** A switch re-issues it.
3. **A cancelled switch changes nothing.** No session is closed until a sign-in
   completes. A sign-in that fails or is cancelled leaves the active account and the
   others as they were.
4. **Shared machines.** The account list is shown only where the chip already shows the
   active account: in the open panel of a session the server confirmed. A cached identity
   painted before that confirmation (`locked`) opens nothing, so it shows no list either.
   Anyone at the browser can switch to any of its accounts without a new sign-in. That
   is the trade of the feature. On a shared machine, Sign out ends every account.

## Threats

- **CSRF.** Switch and the one-account sign-out are CSRF-checked against the active
  session. They are not CORS-listed, so a script on a scope host cannot switch or sign
  out. A forged `authorize?login_hint=` can only switch between the victim's own accounts,
  and only by a user id it cannot guess.
- **Session fixation.** Every sign-in mints a new session id. `ev_accounts` only lists ids
  the server set, under the same `__Host-` HttpOnly rules as `ev_session`. An id that
  names no live session is dropped when the cookie is next written.
- **Cookie tampering.** A planted id either names no session or names a session the
  attacker already holds. It is only ever a key into the session store.
