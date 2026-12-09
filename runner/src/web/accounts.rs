//! The browser's signed-in accounts (docs/SESSIONS.md): `ev_session` is the active one,
//! `ev_accounts` the others' session ids, most recently active first.

use axum::{
	Json,
	extract::State,
	http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use ev::accounts_server::CsrfOutcome;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::web::{
	WebState,
	routes::{Caller, clear_session, close},
	sign_in::{Body, Denied, Refusal, gate, internal},
};

/// How many accounts one browser holds at once, the active one included.
pub const MAX_ACCOUNTS: usize = 5;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchBody {
	user_id: String,
}

/// `POST /auth/accounts/switch {userId}` — make another account of this browser the active one.
pub async fn switch(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, Body(body): Body<SwitchBody>) -> Result<(CookieJar, Json<Value>), Refusal> {
	let st = &st.inner;
	signed_in(st, &jar, &headers).await?;
	match switch_to(st, jar, &body.user_id).await {
		Ok(Some(jar)) => Ok((jar, Json(json!({ "ok": true })))),
		Ok(None) => Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_account")),
		Err(e) => Err(internal("account switch: session store failed", e)),
	}
}

/// `POST /auth/accounts/sign-out` — close the active account's session alone; the most
/// recently active of the others takes its place. `signedIn` says whether one did.
pub async fn sign_out(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap) -> Result<(CookieJar, Json<Value>), Refusal> {
	let st = &st.inner;
	signed_in(st, &jar, &headers).await?;
	let id = active(st, &jar).expect("the CSRF check found this session");
	close(st, &id).await.map_err(|e| internal("account sign-out: session not closed", e))?;
	match promote(st, clear_session(st, jar)).await {
		Ok(Ok(jar)) => Ok((jar, Json(json!({ "ok": true, "signedIn": true })))),
		Ok(Err(jar)) => Ok((jar, Json(json!({ "ok": true, "signedIn": false })))),
		Err(e) => Err(internal("account sign-out: session store failed", e)),
	}
}

/// Another account of the browser, as `/auth/session` lists it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OtherAccount {
	user_id: String,
	email: String,
	username: Option<String>,
}

pub(super) fn active(st: &super::Inner, jar: &CookieJar) -> Option<String> {
	jar.get(&st.sessions.cookies().session).map(|c| c.value()).filter(|v| !v.is_empty()).map(str::to_owned)
}

pub(super) fn others(st: &super::Inner, jar: &CookieJar) -> Vec<String> {
	jar.get(&st.sessions.cookies().name("accounts"))
		.map(|c| c.value().split('.').filter(|id| !id.is_empty()).take(MAX_ACCOUNTS - 1).map(str::to_owned).collect())
		.unwrap_or_default()
}

/// `ids` written as the accounts cookie, without the ones whose session is gone, living as
/// long as the longest-lived of them.
pub(super) async fn keep(st: &super::Inner, jar: CookieJar, ids: Vec<String>) -> color_eyre::Result<CookieJar> {
	let mut live = Vec::new();
	let mut longest = 0;
	for id in ids {
		if let Some(held) = st.sessions.holder(&id).await? {
			longest = longest.max(held.remaining_secs);
			live.push(id);
		}
	}
	Ok(match live.is_empty() {
		true => jar.add(st.sessions.cookies().removal(st.sessions.cookies().name("accounts"), true)),
		false => jar.add(st.sessions.cookies().server(st.sessions.cookies().name("accounts"), live.join("."), longest)),
	})
}

/// Session `id` as the browser's active one: its session, CSRF and access cookies. `None`
/// when the session is gone.
async fn activate(st: &super::Inner, jar: CookieJar, id: &str) -> color_eyre::Result<Option<CookieJar>> {
	let Some(fresh) = st.sessions.fresh(id, &st.auth).await? else { return Ok(None) };
	let Some(csrf) = st.sessions.csrf(id).await? else { return Ok(None) };
	let ttl = fresh.remaining_secs;
	Ok(Some(
		jar.add(st.sessions.cookies().server(st.sessions.cookies().session.clone(), id.to_owned(), ttl))
			.add(st.sessions.cookies().readable(st.sessions.cookies().csrf.clone(), csrf, ttl))
			.add(st.sessions.access(fresh.access_token, ttl)),
	))
}

/// The most recently active of the other accounts made active, the rest kept. `Err` carries
/// the jar when none is left.
pub(super) async fn promote(st: &super::Inner, jar: CookieJar) -> color_eyre::Result<Result<CookieJar, CookieJar>> {
	let mut rest = others(st, &jar);
	while !rest.is_empty() {
		let id = rest.remove(0);
		if let Some(promoted) = activate(st, jar.clone(), &id).await? {
			return Ok(Ok(keep(st, promoted, rest).await?));
		}
	}
	Ok(Err(keep(st, jar, rest).await?))
}

/// The browser's session of `user_id` made active, the active one joining the others.
/// `None` when the browser holds no live session of that account.
pub(super) async fn switch_to(st: &super::Inner, jar: CookieJar, user_id: &str) -> color_eyre::Result<Option<CookieJar>> {
	let mut rest = others(st, &jar);
	let mut found = None;
	for (i, id) in rest.iter().enumerate() {
		if st.sessions.holder(id).await?.is_some_and(|held| held.user_id == user_id) {
			found = Some(i);
			break;
		}
	}
	let Some(i) = found else { return Ok(None) };
	let chosen = rest.remove(i);
	let previous = active(st, &jar);
	let Some(switched) = activate(st, jar, &chosen).await? else { return Ok(None) };
	Ok(Some(keep(st, switched, previous.into_iter().chain(rest).collect()).await?))
}

/// The other accounts `/auth/session` lists: live and admitted as the active one is. One the
/// gate finds over is closed and leaves the cookie.
pub(super) async fn listed(st: &super::Inner, jar: CookieJar) -> color_eyre::Result<(CookieJar, Vec<OtherAccount>)> {
	let mut kept = Vec::new();
	let mut listed = Vec::new();
	for id in others(st, &jar) {
		let Some(fresh) = st.sessions.fresh(&id, &st.auth).await? else { continue };
		let admitted = match Caller::of(&fresh) {
			Some(caller) => match gate(st, &caller).await {
				Ok(_) => true,
				Err(Denied::SessionOver(_)) => false,
				// The directory could not be read: listed off the stored copy, as the active one is.
				Err(Denied::Other(refusal)) => refusal.is_internal(),
			},
			None => false,
		};
		if !admitted {
			close(st, &id).await?;
			continue;
		}
		listed.push(OtherAccount {
			user_id: fresh.user.user_id,
			email: fresh.user.email,
			username: Some(fresh.user.username).filter(|u| !u.is_empty()),
		});
		kept.push(id);
	}
	Ok((keep(st, jar, kept).await?, listed))
}

async fn signed_in(st: &super::Inner, jar: &CookieJar, headers: &HeaderMap) -> Result<(), Refusal> {
	match st.sessions.sessions.csrf(jar, headers).await {
		Ok(CsrfOutcome::Ok) => Ok(()),
		Ok(CsrfOutcome::NoSession) => Err(Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated")),
		Ok(CsrfOutcome::Mismatch) => Err(Refusal::new(StatusCode::FORBIDDEN, "csrf")),
		Err(e) => Err(internal("web session store failed", e)),
	}
}
