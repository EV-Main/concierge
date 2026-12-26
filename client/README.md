# evconcierge_client — a relying party's calls into concierge

What a direction's backend (invest, admin, the Service-Arb panel) calls on concierge,
the EV identity plane. Server-side only: the client secret never reaches a browser.

- **Sign-in** is concierge's code flow with PKCE: `ev_lib::accounts_server`'s `Verifier` and
  `random` (the `state`) + `Authorize::url` send the browser to `/api/auth/authorize`; the callback redeems the
  code with `ConciergeClient::exchange_code`; `refresh_client_token` rotates the pair.
- **`get_me`** — the one RPC a relying party's access token opens, and where the party
  re-reads `permissions`, the only thing it may gate on.
- **`publish_catalog`** (permissions and aliases) and **`publish_scope_catalog`**
  (approval kinds and notification topics), under the client credential. A topic is a
  `proto::NotificationTopicSpec`: `topic`, `label`, `description`, `default_subscribed`,
  and `required` with its `required_reason` — a notice members cannot switch off, at most
  3 per catalog (concierge `docs/SCOPES-AND-APPROVALS.md` §6). A catalog may also declare up
  to 8 `notification_channels` that the party delivers itself, such as Telegram, and name its own settings
  screen by a path in its cabinet, `notification_settings_path` (§6.1).
- **The direction's inbox** (`ScopeInboxService`): `list_scope_notifications` (an
  `InboxQuery`, 20 per page unless told otherwise), `scope_unread_count` and
  `scope_notification_settings` by concierge's `user_id`; `mark_scope_notifications_read`
  and `set_scope_topic_subscription` with the access token this client holds for the
  user, sent as `x-ev-user-token` beside the client credential.
- **The user's channel switches in this product** (`ScopeChannelService`): `scope_channels` by
  concierge's `user_id`, and `set_scope_channel` with the user's access token. Read them before
  you send over a channel that you declared: send only when `enabled` and `account_enabled`
  are both true. Concierge applies `in_app` and `email` itself.
- **A user's connections** (`ConnectionService`, concierge `docs/CONNECTIONS.md`), for a
  client whose registry row lists the provider — a staff user's by their seat, anyone's once
  they consented to the client: `connection_token(user_id, provider,
  force_refresh)` answers `Ok(ConnectionToken)` — an access token to act on GitHub as the
  user, its expiry and their login — or `Err(ConnectionUnusable)`: `NotConsented {
  consent_url }` means "send the person to `consent_url` + `&return_to=<absolute URL>`";
  `NotConnected`, `NotAuthorized`, `Broken { reason }` each mean "send the person to their
  concierge account page". When GitHub refuses a brokered token, ask once more with
  `force_refresh = true`: that is how concierge learns of a revocation now.
  `connections(user_id)` names the user on GitHub; `pull_connection_events(after, limit)`
  keeps those names fresh — full snapshots, upsert the newer `position`, delete on
  `REMOVED` (also what a withdrawn consent delivers).

```rust
use ev_lib::accounts_server::{Verifier, random};
use evconcierge_client::{Authorize, ClientConfig, ConciergeClient};

let concierge = ConciergeClient::connect_lazy(ClientConfig::new(grpc_addr, "sa", secret))?;
let verifier = Verifier::new();
let state = random(32);
let location = Authorize { concierge_origin, client_id: "sa", redirect_uri, state: &state, verifier: &verifier, prompt: None }.url();
// … the browser comes back with `code` …
let tokens = concierge.exchange_code(&code, redirect_uri, &verifier).await?;
let me = concierge.get_me(&tokens.access_token).await?;
```

**A fresh confirmation** (D24(1); `docs/SCOPES-AND-APPROVALS.md` §3.2, §5.2). An
access token carries `auth_time` only when its code ended a confirmation that this
authorization asked for; an ordinary sign-in gives a token without it, and a refresh
keeps whatever the session had. To show that the person confirmed just now — the proof `ApprovalExecutionService.Propose` takes in
`x-ev-user-token` to keep the requester off a `PLATFORM` roster — send the browser to
`Authorize::url()` with `&max_age=0` appended (with `prompt: None`: the two together are
`invalid_request`). concierge then has the person confirm on
`evinvest.ltd` (email code, password or passkey) and comes back to the same `redirect_uri`
with a code, or with `error=access_denied` when they dismissed it. Exchange the code and
present that access token, with `requested_by` set to the person's `auth_subject`, within
120 s; one confirmation proves one proposal. A refusal whose message starts with
`reauth_required: ` asks for another round.

Errors are values (`ConciergeError`), one arm per reaction: `Refused` ends the session,
`Unavailable` is worth a retry (`is_transient`), `Rejected` carries concierge's own
reason. Every call has a timeout (`ClientConfig::timeout`, 5 s by default).

The wire types are concierge's own `evconcierge_contracts` of the same release,
re-exported as `evconcierge_client::proto`. Building needs no `protoc` on `PATH`.

Keeping a copy of concierge's users (suspensions, grants, MEMBER_JOINED) is a different
job: the `evconcierge_projection` crate.
