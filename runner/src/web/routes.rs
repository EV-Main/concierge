//! The session and OAuth route handlers. `/auth/session` (`SessionInfo`, camelCase user)
//! and `/auth/sessions` (snake_case entries) follow the cabinet BFF's former
//! `/api/auth/*` shapes, which the zone frontends still read.

use std::net::{IpAddr, SocketAddr};

use axum::{
	Json,
	extract::{ConnectInfo, FromRequestParts, Path, Query, State},
	http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
	response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
use domain::{
	auth::{ProvenIdentity, Provider},
	authz::{Role, SEAT_GUEST},
	error::DomainError,
	users::{Email, User, UserId},
};
use ev::accounts_server::{Callback, CsrfOutcome, Failed, Finished, Kept, Profile, Proven, cli::discovery, landing};
use evconcierge_auth::AuthError;
use evconcierge_contracts::concierge::v1::{self as cc, auth_service_server::AuthService as AuthRpc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
	ports::{ConnectionRepository, LinkOutcome},
	web::{
		WebState, accounts, cli, connections, now_secs,
		session::Fresh,
		sign_in::{Answered, Denied, Refusal, Signed, end_session, gate, internal, signed_in_read},
	},
};

#[derive(Deserialize)]
pub struct LoginQuery {
	#[serde(rename = "returnTo")]
	return_to: Option<String>,
	provider: Option<String>,
}

#[derive(Serialize)]
pub struct SessionInfo {
	authenticated: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	user: Option<SessionUser>,
	/// The browser's other signed-in accounts (docs/SESSIONS.md).
	#[serde(skip_serializing_if = "Vec::is_empty")]
	accounts: Vec<accounts::OtherAccount>,
	/// What the caller's seat holds, concrete — a guest's when nobody is signed in. What a
	/// zone shows or walls off is decided from this; its backend still decides what runs.
	permissions: &'static [&'static str],
}
impl SessionInfo {
	fn authenticated(user: cc::UserSummary, accounts: Vec<accounts::OtherAccount>) -> Self {
		let is_admin = !user.role.is_empty() && user.role != "investor";
		let seat = Role::parse(&user.role).expect("the directory reports only Role strings");
		Self {
			permissions: seat.permissions(),
			authenticated: true,
			accounts,
			user: Some(SessionUser {
				user_id: user.user_id,
				email: user.email,
				email_verified: user.email_verified,
				username: Some(user.username).filter(|u| !u.is_empty()),
				status: user.status,
				role: user.role,
				is_admin,
				role_is_break_glass: user.role_is_break_glass,
			}),
		}
	}

	fn anonymous() -> Self {
		Self {
			authenticated: false,
			user: None,
			accounts: Vec::new(),
			permissions: SEAT_GUEST.members,
		}
	}
}

/// `GET /auth/login?provider=&returnTo=` — mint PKCE/state/nonce, stash the
/// transaction server-side, and redirect the browser to the provider's consent screen.
///
/// `returnTo` is a path on this origin; an absolute `http(s)` URL on this origin, which
/// counts as its path; or — for a sign-in started on a scope's host — that host's origin
/// plus one of its scope's `return_paths`, byte for byte. Any other absolute `http(s)`
/// target is refused first, before even the provider is looked up, rather than quietly
/// rewritten: a host that sent it has a registry entry to fix. Everything else — empty,
/// relative, or with some other scheme (`javascript:`, an app's `section:wallet`) — keeps
/// its old answer and lands on `/`, so no link that worked before starts failing.
pub async fn login(State(st): State<WebState>, jar: CookieJar, Query(q): Query<LoginQuery>) -> Result<(CookieJar, Redirect), (StatusCode, &'static str)> {
	let st = &st.inner;
	let return_to = match q.return_to.as_deref() {
		Some(raw) if is_web_url(raw) => match same_origin_path(raw, &st.public_origin) {
			Some(path) => home_or(Some(path)),
			None if st.allowlist.current().origins.is_return_target(raw) => raw.to_owned(),
			None => return Err((StatusCode::BAD_REQUEST, "returnTo is not a registered landing")),
		},
		other => home_or(other),
	};
	let unconfigured = (StatusCode::SERVICE_UNAVAILABLE, "sign-in method not configured");
	// A link that names no provider predates the choice, and meant Google.
	let provider = q.provider.as_deref().unwrap_or("google").parse().map_err(|_| unconfigured)?;
	match st.sign_in.begin(jar, st.sessions.cookies(), provider, return_to, None::<connections::Link>).await {
		Ok(Some((jar, url))) => Ok((jar, Redirect::to(&url))),
		Ok(None) => Err(unconfigured),
		Err(e) => Err(store_err(e)),
	}
}
/// `GET /callback/auth/{provider}` — validate the state against the stored transaction,
/// redeem the code with the provider, resolve the account it opens, open a session, and
/// redirect back to where the user came from.
pub async fn callback(State(st): State<WebState>, Path(name): Path<String>, jar: CookieJar, headers: HeaderMap, ip: ClientIp, Query(q): Query<Callback>) -> (CookieJar, Redirect) {
	let st = &st.inner;
	let (jar, finished) = match st.sign_in.finish::<Option<connections::Link>>(jar.clone(), st.sessions.cookies(), &name, q).await {
		Ok(finished) => finished,
		Err(e) => {
			tracing::error!(error = ?e, "auth callback: the sign-in in flight was not read");
			return fail(st, jar, "/", "session");
		}
	};
	let (proven, tx) = match finished {
		Finished::Proven(proven, tx) => (proven, tx),
		Finished::Failed(failed, tx) => {
			if let Failed::Exchange(e) = &failed {
				// The callback is outside the reporting interceptor: an incident is reported here or never.
				evconcierge_auth::telemetry::report_unexpected(&AuthError::Provider(e.clone()));
				tracing::warn!(provider = name, error = %e, "auth callback: provider exchange failed");
			}
			return fail(st, jar, tx.as_ref().map_or("/", |tx| &tx.landing), failed.reason());
		}
	};
	if let Some(link) = tx.extra {
		return linked(st, jar, link, proven).await;
	}
	let identity = proven.identity();
	let Some((Ok(email), email_proven)) = identity.email.as_ref().map(|m| (Email::parse(&m.address), m.verified)) else {
		tracing::warn!(provider = name, "auth callback: provider answered no usable email");
		return fail(st, jar, &tx.landing, "exchange");
	};
	let provider: Provider = identity.provider.as_str().parse().expect("every accounts provider is a domain Provider");
	let resolved = ProvenIdentity {
		provider: Some((provider, identity.subject.clone())),
		email,
		email_proven,
	};
	let user = match st.users.resolve(resolved, now_secs()).await {
		Ok(user) => user,
		// The mailbox opens an account already connected to another identity of this provider.
		Err(DomainError::Conflict(_)) => return fail(st, jar, &tx.landing, "provider_taken"),
		Err(e) => {
			tracing::error!(error = %e, "auth callback: account resolution failed");
			return fail(st, jar, &tx.landing, "session");
		}
	};
	// The identity stays linked when this fails, and the next sign-in records the grant again.
	if let Proven::GitHub { identity, grant } = &proven {
		let custody = &st.connections.as_ref().expect("GitHub is offered only with custody (main)").custody;
		if let Err(e) = custody.keep(&user.id(), identity, grant).await {
			tracing::error!(error = %e, "auth callback: the provider's grant was not recorded");
			return fail(st, jar, &tx.landing, "session");
		}
	}
	match open_session(st, jar, &headers, &ip, user.id()).await {
		Ok(jar) => (jar, Redirect::to(&st.landing(&tx.landing))),
		Err((jar, reason)) => fail(st, jar, &tx.landing, reason),
	}
}

/// `GET /auth/session` — who-am-I for the browser, refreshing the access token (and
/// its zone-shared cookie) transparently. Never returns a token in the body.
///
/// The `user` block (role, `isAdmin`, status) is read LIVE from the directory on every
/// call, not served from the login-time copy in the session: a role granted from the
/// console is visible on the next page load, with no wait for the refresh rotation
/// and no re-login. Only when the directory is down does the stored copy answer.
///
/// The session is gated as every signed-in route's is ([`gate`]), but a who-am-I every
/// zone asks must not answer a refusal: a blocked account or a session minted before the
/// account's `token_version` moved reads as nobody signed in, and the session is ended
/// as a sign-out ends it (#132).
///
/// An active session found over gives way to the browser's next account (docs/SESSIONS.md).
pub async fn session(State(st): State<WebState>, jar: CookieJar) -> Result<(CookieJar, Json<SessionInfo>), (StatusCode, &'static str)> {
	let st = &st.inner;
	let mut jar = jar;
	loop {
		let fresh = match accounts::active(st, &jar) {
			// A store failure means the session's fate is UNKNOWN — 500 and keep the
			// cookies, never sign the user out over a Redis blip.
			Some(id) => st.sessions.fresh(&id, &st.auth).await.map_err(store_err)?,
			None => None,
		};
		let live = match fresh.as_ref().and_then(Caller::of) {
			Some(caller) => match gate(st, &caller).await {
				Ok(_) => true,
				Err(Denied::SessionOver(_)) => false,
				// The directory could not be read: the stored copy answers, as it does when
				// `fresh` cannot reach it. Every route that acts still refuses.
				Err(Denied::Other(refusal)) => refusal.is_internal(),
			},
			None => false,
		};
		match fresh {
			Some(fresh) if live => {
				let (jar, others) = accounts::listed(st, jar).await.map_err(store_err)?;
				let jar = jar.add(st.sessions.access(fresh.access_token, fresh.remaining_secs));
				return Ok((jar, Json(SessionInfo::authenticated(fresh.user, others))));
			}
			Some(_) => jar = end_session(st, jar).await,
			// The session is gone but the browser may still hold the cookies — clear them
			// so zone middlewares stop treating requests as signed-in.
			None => jar = clear_session(st, jar),
		}
		jar = match accounts::promote(st, jar).await.map_err(store_err)? {
			Ok(promoted) => promoted,
			Err(jar) => return Ok((jar, Json(SessionInfo::anonymous()))),
		};
	}
}
/// `GET /auth/gate` — Traefik's ForwardAuth target for a staff-only page on this origin: 204
/// with `X-Auth-User` (the account id) for an Operator, Admin or Owner, 403 for an investor,
/// else a sign-in that comes back to `X-Forwarded-Uri`. A request with an `Authorization`
/// header is a tool's: its CLI session (`web::cli`) alone is read, and anything but a live
/// one of a staff account is 401 naming where to sign in, never a redirect.
pub async fn staff_gate(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Response {
	let st = &st.inner;
	if let Some(authorization) = headers.get(header::AUTHORIZATION) {
		return tool_gate(st, authorization).await;
	}
	match staff(st, jar).await {
		Ok((jar, user)) => (jar, pass(user.id().to_string())).into_response(),
		Err(NotStaff::SignedOut(jar)) => (jar, to_sign_in(st, &headers)).into_response(),
		Err(NotStaff::Investor(jar)) => (StatusCode::FORBIDDEN, jar).into_response(),
		Err(NotStaff::Unknown(refusal)) => refusal.into_response(),
	}
}

/// `GET /auth/gate/open` — Traefik's ForwardAuth target for a page open to everyone: 204 to
/// every request, with `X-Auth-User` only for a live session of an active account of any seat.
/// A tool's `Authorization` is judged as at [`staff_gate`]; a session that cannot be judged is a
/// 500, never a pass as nobody.
pub async fn open_gate(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Response {
	let st = &st.inner;
	if let Some(authorization) = headers.get(header::AUTHORIZATION) {
		return tool_gate(st, authorization).await;
	}
	match signed_in_browser(st, jar).await {
		Ok((jar, user)) => (jar, pass(user.id().to_string())).into_response(),
		Err(NotStaff::SignedOut(jar)) => (jar, StatusCode::NO_CONTENT).into_response(),
		Err(NotStaff::Investor(_)) => unreachable!("signed_in_browser judges no seat"),
		Err(NotStaff::Unknown(refusal)) => refusal.into_response(),
	}
}

/// `POST /auth/logout` — CSRF-checked: drop every account's session of the browser, revoke
/// their refresh families upstream (best-effort), and clear the cookies. Without a session
/// it only clears the active one's cookies and answers 200; a session with a bad token is
/// still refused.
pub async fn logout(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Result<(CookieJar, Json<Value>), (StatusCode, &'static str)> {
	let st = &st.inner;
	match st.sessions.sessions.csrf(&jar, &headers).await.map_err(store_err)? {
		CsrfOutcome::Ok => {
			for id in accounts::active(st, &jar).into_iter().chain(accounts::others(st, &jar)) {
				close(st, &id).await.map_err(store_err)?;
			}
			let cookies = st.sessions.cookies();
			let jar = jar.add(cookies.removal(cookies.name("accounts"), true));
			return Ok((clear_session(st, jar), Json(json!({ "ok": true }))));
		}
		// Nothing to end and nothing for a forged request to protect; a retried or
		// second-tab sign-out must succeed so the client can drop its stale cookies.
		CsrfOutcome::NoSession => {}
		CsrfOutcome::Mismatch => return Err((StatusCode::FORBIDDEN, "csrf check failed")),
	}
	Ok((clear_session(st, jar), Json(json!({ "ok": true }))))
}
/// `GET /auth/sessions` — the caller's active sessions (refresh-token families),
/// proven by the server-side refresh token (never exposed to the browser). Gated as
/// every signed-in read is (`sign_in::signed_in_read`); refusals are JSON as there.
pub async fn list_sessions(State(st): State<WebState>, jar: CookieJar) -> Answered {
	let st = &st.inner;
	let Signed { caller, .. } = signed_in_read(st, &jar).await?;
	let jar = caller.refreshed(st, jar);
	let answer = async {
		// Read after the gate: reading the session may have rotated the refresh token.
		let refresh = refresh_of(st, &jar)
			.await
			.map_err(|_| internal("session listing: store failed", "unavailable"))?
			.ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
		let response = AuthRpc::list_sessions(&st.auth, tonic::Request::new(cc::ListSessionsRequest { refresh_token: refresh }))
			.await
			.map_err(|e| internal("session listing failed", e.message().to_owned()))?
			.into_inner();
		let sessions: Vec<SessionEntry> = response
			.sessions
			.into_iter()
			.map(|s| SessionEntry {
				id: s.id,
				user_agent: s.user_agent,
				ip: s.ip,
				created_at: s.created_at.to_string(),
				last_seen: s.last_seen.to_string(),
				current: s.current,
				cli: s.cli,
			})
			.collect();
		Ok(Json(json!({ "sessions": sessions })))
	}
	.await;
	Ok((jar, answer))
}

/// `DELETE /auth/sessions` — CSRF-checked: revoke one session by id (must belong to
/// the caller; revoking the current one acts like a sign-out of this device).
pub async fn revoke_session(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, body: Option<Json<Value>>) -> Result<Json<Value>, (StatusCode, &'static str)> {
	let st = &st.inner;
	if st.sessions.sessions.csrf(&jar, &headers).await.map_err(store_err)? != CsrfOutcome::Ok {
		return Err((StatusCode::FORBIDDEN, "csrf check failed"));
	}
	let refresh = refresh_of(st, &jar).await?.ok_or((StatusCode::UNAUTHORIZED, "unauthenticated"))?;
	let session_id = body.as_ref().and_then(|Json(v)| v.get("session_id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
	if session_id.is_empty() {
		return Err((StatusCode::BAD_REQUEST, "session_id required"));
	}
	AuthRpc::revoke_session(&st.auth, tonic::Request::new(cc::RevokeSessionRequest { refresh_token: refresh, session_id }))
		.await
		.map_err(|_| (StatusCode::BAD_GATEWAY, "session revoke failed"))?;
	Ok(Json(json!({ "ok": true })))
}
/// The address a request came from — one reading for Turnstile's `remoteip`, the device
/// record on the refresh family and the per-address limits, so the three never disagree
/// about who asked.
///
/// Cloudflare's `Cf-Connecting-IP` when present, else the TCP peer. Never the first hop of
/// `X-Forwarded-For` nor `X-Real-IP`: the client writes those itself, and a limit keyed on
/// them is a limit the caller picks a fresh key for on every request. Cloudflare sets
/// `Cf-Connecting-IP` at its edge, overwriting whatever the client sent. Empty when neither
/// is known (a test driving the router without a socket).
pub struct ClientIp(pub String);
fn pass(user_id: String) -> impl IntoResponse {
	(StatusCode::NO_CONTENT, [("x-auth-user", user_id)])
}

/// A tool's request: its CLI session (`web::cli`) alone is read, and anything but a live one of
/// a staff account is 401 naming where to sign in, never a redirect.
async fn tool_gate(st: &super::Inner, authorization: &HeaderValue) -> Response {
	let session = authorization
		.to_str()
		.ok()
		.and_then(|v| v.split_once(' '))
		.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
	let principal = match session {
		Some((_, session)) => match st.auth.cli_principal(session, |user| is_staff(&user.role)).await {
			Ok(principal) => principal,
			Err(e) => return internal("gate: CLI session not read", e).into_response(),
		},
		None => None,
	};
	match principal {
		Some(user) => pass(user.user_id).into_response(),
		None => discovery(&format!("{}{}", st.public_origin, cli::PUBLIC_PATH)),
	}
}

/// The end of a connect trip (`web::connections`): the session that began it must still be
/// this browser's, live and gated, and the identity is recorded on THAT account — never on
/// whoever the provider's address would resolve to.
async fn linked(st: &super::Inner, jar: CookieJar, link: connections::Link, proven: Proven) -> (CookieJar, Redirect) {
	let landing = connections::LANDING;
	let Proven::GitHub { identity, grant } = proven else {
		unreachable!("a connect trip goes to GitHub alone (web::connections), and its callback is checked to be GitHub's")
	};
	let Ok(Some(caller)) = session_user(st, &jar).await else {
		return fail(st, jar, landing, "session");
	};
	let session = jar.get(&st.sessions.cookies().session).map(|c| c.value().to_owned()).expect("session_user read this session");
	let same = caller.id == link.user && gate(st, &caller).await.is_ok() && matches!(live_family_of(st, &session).await, Ok(Some(family)) if family == link.family);
	let jar = caller.refreshed(st, jar);
	if !same {
		return fail(st, jar, landing, "session");
	}
	let custody = &st.connections.as_ref().expect("a connect trip begins only with custody").custody;
	let kept = Kept {
		grant: custody.sealed(&link.user, &identity.subject, &grant),
		profile: identity.login.clone().map(|login| Profile { login, name: identity.name.clone() }),
		subject: identity.subject,
	};
	match custody.grants().link(link.user, kept, now_secs()).await {
		Ok(LinkOutcome::Linked) => (jar, Redirect::to(&st.landing(landing))),
		Ok(LinkOutcome::IdentityTaken) => fail(st, jar, landing, "identity_taken"),
		Ok(LinkOutcome::ProviderTaken) => fail(st, jar, landing, "provider_taken"),
		Err(e) => {
			tracing::error!(error = %e, "connect callback: the connection was not recorded");
			fail(st, jar, landing, "session")
		}
	}
}

/// Sign the browser in as `user`: open a new session, make it the active account and set
/// the session, CSRF and zone-shared access cookies. The account that was active joins the
/// browser's others; a session of `user` the browser already held is closed
/// (docs/SESSIONS.md). The one place every sign-in method ends. Errs with the jar untouched
/// and a machine-readable reason.
pub(super) async fn open_session(st: &super::Inner, jar: CookieJar, headers: &HeaderMap, ip: &ClientIp, user: UserId) -> Result<CookieJar, (CookieJar, &'static str)> {
	let mut kept = Vec::new();
	let mut replaced = Vec::new();
	for id in accounts::active(st, &jar).into_iter().chain(accounts::others(st, &jar)) {
		match st.sessions.holder(&id).await {
			Ok(Some(held)) if held.user_id == user.to_string() => replaced.push(id),
			Ok(Some(_)) => kept.push(id),
			Ok(None) => {}
			Err(e) => {
				tracing::error!(error = ?e, "sign-in: the browser's accounts unreadable");
				return Err((jar, "session"));
			}
		}
	}
	if kept.len() >= accounts::MAX_ACCOUNTS {
		return Err((jar, "accounts_full"));
	}
	let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
	let tokens = match st.auth.open_session(&user.to_string(), user_agent, ip.0.clone()).await {
		Ok(tokens) => tokens,
		Err(e) if e.code() == tonic::Code::PermissionDenied => return Err((jar, "disabled")),
		Err(e) => {
			tracing::error!(code = ?e.code(), detail = %e.message(), "sign-in: session issuance failed");
			return Err((jar, "session"));
		}
	};
	for id in replaced {
		if let Err(e) = close(st, &id).await {
			tracing::error!(error = ?e, "sign-in: the account's previous session not closed");
			return Err((jar, "session"));
		}
	}
	let access_token = tokens.access_token.clone();
	let opened = match st.sessions.put(tokens).await {
		Ok(Some(opened)) => opened,
		Ok(None) => return Err((jar, "session")),
		Err(e) => {
			tracing::error!(error = ?e, "sign-in: session store put failed");
			return Err((jar, "session"));
		}
	};
	let max_age = (opened.expires_at - now_secs()).max(0);
	let jar = st
		.sessions
		.sessions
		.issue(jar, &opened)
		// The zone-shared credential: every same-origin request carries it, and a zone
		// backend verifies it locally against this plane's JWKS. The JWT inside expires
		// on its own short TTL; `/auth/session` re-sets it.
		.add(st.sessions.access(access_token, max_age));
	accounts::keep(st, jar.clone(), kept).await.map_err(|e| {
		tracing::error!(error = ?e, "sign-in: the browser's accounts not kept");
		(jar, "session")
	})
}

/// Why a browser is not a staff member's, with the cookies it is left holding.
pub(super) enum NotStaff {
	SignedOut(CookieJar),
	Investor(CookieJar),
	/// Something on our side failed: no verdict was reached.
	Unknown(Refusal),
}

/// The staff account this browser is signed in as.
pub(super) async fn staff(st: &super::Inner, jar: CookieJar) -> Result<(CookieJar, User), NotStaff> {
	let (jar, user) = signed_in_browser(st, jar).await?;
	match user.role() {
		Role::Investor => Err(NotStaff::Investor(jar)),
		_ => Ok((jar, user)),
	}
}

/// The account this browser is signed in as, whatever its seat; never [`NotStaff::Investor`].
/// The session is read as `/auth/session` reads it, except that an unreadable directory
/// refuses: a stored copy may describe an account that has since been closed.
pub(super) async fn signed_in_browser(st: &super::Inner, jar: CookieJar) -> Result<(CookieJar, User), NotStaff> {
	let fresh = match jar.get(&st.sessions.cookies().session).map(|c| c.value().to_string()) {
		Some(id) => st
			.sessions
			.fresh(&id, &st.auth)
			.await
			.map_err(|e| NotStaff::Unknown(internal("staff: web session store failed", e)))?,
		None => None,
	};
	let Some(fresh) = fresh else {
		return Err(NotStaff::SignedOut(clear_session(st, jar)));
	};
	let Some(caller) = Caller::of(&fresh) else {
		return Err(NotStaff::SignedOut(end_session(st, jar).await));
	};
	let user = match gate(st, &caller).await {
		Ok(user) => user,
		Err(Denied::Other(refusal)) if refusal.is_internal() => return Err(NotStaff::Unknown(refusal)),
		Err(_) => return Err(NotStaff::SignedOut(end_session(st, jar).await)),
	};
	Ok((caller.refreshed(st, jar), user))
}

pub(super) fn is_staff(role: &str) -> bool {
	Role::parse(role).expect("the directory reports only Role strings") != Role::Investor
}

/// The zone sign-in, coming back to the path `back`.
pub(super) fn sign_in_at(st: &super::Inner, back: &str) -> Redirect {
	let query = form_urlencoded::Serializer::new(String::new()).append_pair("returnTo", &home_or(Some(back))).finish();
	Redirect::to(&format!("{}/api/auth/login?{query}", st.public_origin))
}

/// The zone sign-in (`/api/auth/login`), back to the page Traefik was asked for. A request
/// that is not a navigation, or that comes back from a failed sign-in, is answered 401
/// instead: sending it round again would loop.
fn to_sign_in(st: &super::Inner, headers: &HeaderMap) -> Response {
	let forwarded = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
	let Some(uri) = forwarded("x-forwarded-uri") else {
		return (StatusCode::BAD_REQUEST, "not a forward-auth request").into_response();
	};
	let navigation = matches!(forwarded("x-forwarded-method"), Some("GET" | "HEAD"));
	let failed = uri.split_once('?').is_some_and(|(_, q)| form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k == "auth_error"));
	if !navigation || failed {
		return StatusCode::UNAUTHORIZED.into_response();
	}
	sign_in_at(st, uri).into_response()
}

/// The refresh family behind the session, checked first-hand, or `None` — the locker
/// entry dropped with it — when the family is dead.
///
/// `WebSessions::fresh` alone is not enough: it asks upstream only when the stored access
/// token is about to lapse, so a session signed out from another device or revoked from
/// the console still reads as live for up to the access TTL. A route that hands out or
/// plants a credential on the session's strength asks this AFTER `fresh`, which may have
/// rotated the refresh token.
pub(super) async fn live_family_of(st: &super::Inner, session_id: &str) -> color_eyre::Result<Option<String>> {
	let Some(refresh_token) = st.sessions.refresh_token(session_id).await? else {
		return Ok(None);
	};
	match st
		.auth
		.live_family(&refresh_token)
		.await
		.map_err(|err| color_eyre::eyre::eyre!("refresh family unreadable: {err}"))?
	{
		Some(family) => Ok(Some(family)),
		None => {
			st.sessions.forget(session_id, &st.auth).await?;
			Ok(None)
		}
	}
}

/// Drop a session and revoke its refresh family upstream.
pub(super) async fn close(st: &super::Inner, id: &str) -> color_eyre::Result<()> {
	if let Some(refresh) = st.sessions.forget(id, &st.auth).await? {
		// The session is already gone locally; an upstream blip must not keep it signed in here.
		let _ = AuthRpc::logout(
			&st.auth,
			tonic::Request::new(cc::LogoutRequest {
				refresh_token: refresh,
				revoke_all: false,
			}),
		)
		.await;
	}
	Ok(())
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionUser {
	user_id: String,
	email: String,
	email_verified: bool,
	username: Option<String>,
	status: String,
	role: String,
	is_admin: bool,
	/// `role` came from the `OWNER_SUBJECTS` emergency allowlist, not from `users.role`.
	/// A zone showing an admin surface on that authority must say so — it is temporary
	/// by construction and it seats nobody.
	role_is_break_glass: bool,
}

#[derive(Serialize)]
struct SessionEntry {
	id: String,
	user_agent: String,
	ip: String,
	created_at: String,
	last_seen: String,
	current: bool,
	cli: bool,
}

impl super::Inner {
	/// Where a finished (or failed) OAuth trip sends the browser. Re-checked although
	/// `login` admitted it: the transaction is in-process state, and the redirect is the
	/// one place an unchecked value would become an open redirect.
	fn landing(&self, return_to: &str) -> String {
		match self.allowlist.current().origins.is_return_target(return_to) {
			true => return_to.to_owned(),
			false => home_or(Some(return_to)),
		}
	}
}

/// A session-store failure is a 500, never an auth verdict: the session may well
/// still exist, so neither cookies nor upstream state may be touched off it.
pub(super) fn store_err(e: impl Into<color_eyre::Report>) -> (StatusCode, &'static str) {
	tracing::error!(error = ?e.into(), "web session store failed");
	(StatusCode::INTERNAL_SERVER_ERROR, "session store unavailable")
}

pub(super) async fn refresh_of(st: &super::Inner, jar: &CookieJar) -> Result<Option<String>, (StatusCode, &'static str)> {
	let Some(id) = jar.get(&st.sessions.cookies().session).map(|c| c.value().to_string()) else {
		return Ok(None);
	};
	st.sessions.refresh_token(&id).await.map_err(store_err)
}

/// The session locker could not be read. The ONE failure [`session_user`] has that is
/// not "nobody is signed in" — kept as its own type so each route renders it in its own
/// body shape without either of them having to guess what an absent session means.
pub(super) struct SessionStoreDown;

/// The signed-in caller, plus the access token their browser must be left holding.
///
/// The token half is not incidental. Reading a session ROTATES it (see
/// [`session_user`]), so a handler that takes the caller and drops the rest signs the
/// browser out from under itself.
pub(super) struct Caller {
	pub(super) id: UserId,
	/// The seat as the directory resolves it NOW, break-glass included — the same
	/// reading `/auth/session` reports.
	pub(super) role: String,
	pub(super) role_is_break_glass: bool,
	/// The `token_version` the session's access token was minted under — the half of
	/// `authz::caller_gate`'s check the live summary cannot supply.
	pub(super) minted_token_version: Option<u64>,
	/// The session's last interactive authentication (unix seconds) as the access token
	/// carries it; `None` for a family that predates the claim. See `sign_in::require_fresh`.
	pub(super) auth_time: Option<u64>,
	access_token: String,
	remaining_secs: i64,
}

impl Caller {
	/// A cookie whose stored pair no longer carries a parsable user is the same answer as
	/// no cookie at all: there is nobody to act for.
	pub(super) fn of(fresh: &Fresh) -> Option<Self> {
		let id = Uuid::parse_str(&fresh.user.user_id).map(UserId::from_raw).ok()?;
		Some(Self {
			id,
			role: fresh.user.role.clone(),
			role_is_break_glass: fresh.user.role_is_break_glass,
			minted_token_version: minted_token_version(&fresh.access_token),
			auth_time: minted_auth_time(&fresh.access_token),
			access_token: fresh.access_token.clone(),
			remaining_secs: fresh.remaining_secs,
		})
	}

	/// Put the refreshed access token back in the browser, the way `/auth/session` does.
	pub(super) fn refreshed(self, st: &super::Inner, jar: CookieJar) -> CookieJar {
		jar.add(st.sessions.access(self.access_token, self.remaining_secs))
	}
}

/// The signed-in caller behind the session cookie, or `None` when there is no live
/// session to read one from.
///
/// One reader for every route that acts for the signed-in caller: a second copy of "take
/// the cookie, refresh the session, parse the id" is a second place to stop agreeing
/// about who is asking.
///
/// This READ WRITES. `WebSessions::fresh` renews an access token inside
/// `ACCESS_SKEW_SECS` of expiry: it calls `AuthRpc::refresh`, rotates the refresh token
/// and saves the new pair, and past the refresh deadline it deletes the session
/// outright. So the returned [`Caller`] carries the new access token, and every caller
/// of this function owes the browser a `Set-Cookie` — otherwise the server holds the
/// rotated pair and the browser holds a JWT that expires within the half-minute. On a
/// polled route that is not a corner case; it is most polls that land in the window.
pub(super) async fn session_user(st: &super::Inner, jar: &CookieJar) -> Result<Option<Caller>, SessionStoreDown> {
	let Some(session_id) = jar.get(&st.sessions.cookies().session).map(|c| c.value().to_string()) else {
		return Ok(None);
	};
	let fresh = st.sessions.fresh(&session_id, &st.auth).await.map_err(|e| {
		tracing::error!(error = ?e, "web session store failed");
		SessionStoreDown
	})?;
	Ok(fresh.as_ref().and_then(Caller::of))
}

/// Read as the gRPC verifier reads it — into [`evconcierge_auth::Claims`], an absent claim
/// being 0 — but without a signature check, which is sound only because of where the
/// token comes from: the server-side session store, never the browser. `None` for a
/// token that does not parse, which the caller refuses.
pub(super) fn minted_token_version(token: &str) -> Option<u64> {
	minted_claims(token).map(|claims| claims.token_version)
}

/// The session's last interactive authentication, read as [`minted_token_version`] is and
/// sound for the same reason. A session store holds at most an older token than the
/// family's (a re-authentication writes its token back), so this never runs ahead of it.
pub(super) fn minted_auth_time(token: &str) -> Option<u64> {
	minted_claims(token).and_then(|claims| claims.auth_time)
}

fn minted_claims(token: &str) -> Option<evconcierge_auth::Claims> {
	use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
	let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
	serde_json::from_slice(&payload).ok()
}

/// An absolute `http:`/`https:` URL. Only these name a page a browser would be sent to;
/// any other scheme was never honoured and is not refused now either.
pub(super) fn is_web_url(raw: &str) -> bool {
	raw.split_once("://")
		.is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
}

/// The path of `raw` when it is exactly this plane's origin followed by nothing or a path:
/// `https://evinvest.ltd.evil.example` and `https://evinvest.ltd@evil.example` are not.
pub(super) fn same_origin_path<'a>(raw: &'a str, public_origin: &str) -> Option<&'a str> {
	match raw.strip_prefix(public_origin)? {
		"" => Some("/"),
		path if path.starts_with('/') => Some(path),
		_ => None,
	}
}

/// Clear the session + csrf + access cookies (sign-out / dead session).
pub(super) fn clear_session(st: &super::Inner, jar: CookieJar) -> CookieJar {
	st.sessions.sessions.clear(jar).add(st.sessions.access(String::new(), 0))
}

/// A path this origin keeps for a landing, or its home.
pub(super) fn home_or(raw: Option<&str>) -> String {
	raw.and_then(landing).unwrap_or("/").to_owned()
}

/// Abort the callback: land the user back where they came from, signed out, with a
/// machine-readable reason.
fn fail(st: &super::Inner, jar: CookieJar, return_to: &str, reason: &str) -> (CookieJar, Redirect) {
	let base = st.landing(return_to);
	let sep = if base.contains('?') { '&' } else { '?' };
	(jar, Redirect::to(&format!("{base}{sep}auth_error={reason}")))
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
	type Rejection = std::convert::Infallible;

	async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
		let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(addr)| addr.ip());
		Ok(Self(client_ip(&parts.headers, peer)))
	}
}

fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> String {
	headers
		.get("cf-connecting-ip")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.trim().parse::<IpAddr>().ok())
		.or(peer)
		.map(|ip| ip.to_string())
		.unwrap_or_default()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn an_absolute_return_to_on_this_origin_is_held_to_the_path_rules() {
		let origin = "https://evinvest.ltd";
		for raw in ["https://evinvest.ltd/\t/evil", "https://evinvest.ltd/\n/evil", "https://evinvest.ltd//evil"] {
			let path = same_origin_path(raw, origin).expect("this origin followed by a path");
			assert_eq!(home_or(Some(path)), "/", "{raw:?}");
		}
		assert_eq!(home_or(same_origin_path("https://evinvest.ltd/cabinet", origin)), "/cabinet");
		assert_eq!(same_origin_path("https://evinvest.ltd\t/evil", origin), None);
	}
}
