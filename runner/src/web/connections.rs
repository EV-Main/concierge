//! The account's connections (`docs/CONNECTIONS.md`): `POST /auth/connections/connect`
//! sends the browser to the provider to grant this plane its access, and the callback
//! (`routes::callback`, a transaction carrying [`Link`]) records it on THIS account;
//! `POST /auth/connections/remove` drops it and gives the grant back.
//!
//! Guarded as a passkey is: `PUBLIC_ORIGIN` only, CSRF, the refresh family checked
//! first-hand, a VERIFIED address and an `auth_time` within `REAUTH_FRESH_SECS` — a new
//! provider identity is a new way to sign in, and removing one ends what apps do with it.

use std::sync::Arc;

use axum::{
	Json,
	extract::State,
	http::{HeaderMap, StatusCode},
};
use axum_extra::extract::cookie::CookieJar;
use domain::{auth::Provider, users::UserId};
use serde::Deserialize;
use serde_json::json;

use crate::{
	connections::Custody,
	ports::Removal,
	web::{
		WebState,
		oauth::{Challenge, OAUTH_TX_TTL},
		reauth::{signed, verified_address},
		routes::live_family_of,
		sign_in::{Answered, Body, Refusal, Signed, internal, require_fresh},
	},
};

/// Where a connect trip lands, failed or not.
pub(super) const LANDING: &str = "/account?section=connections";

/// What `connections` the web surface is given: absent ⇒ GitHub is not configured.
pub struct ConnectionDeps {
	pub custody: Arc<Custody>,
	/// The platform GitHub App's slug, for the "choose repositories" link.
	pub github_app_slug: Option<String>,
}

/// A connect trip's binding: the account and the session that began it.
#[derive(Clone)]
pub struct Link {
	pub user: UserId,
	pub family: String,
}

#[derive(Deserialize)]
pub struct ProviderBody {
	provider: String,
}

/// `POST /auth/connections/connect {provider}` — answers `{url}`, the provider's consent page.
pub async fn connect(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, Body(body): Body<ProviderBody>) -> Answered {
	let st = &st.inner;
	let Signed { caller, user } = signed(st, &jar, &headers).await?;
	let id = caller.id;
	let fresh = require_fresh(&caller);
	let jar = caller.refreshed(st, jar);
	let session = jar.get(&st.cookies.session).map(|c| c.value().to_owned()).expect("signed_in_live read this session");
	let answer = async {
		fresh?;
		verified_address(&user)?;
		let provider = connectable(st, &body.provider)?;
		let oauth = st.provider(provider.as_str()).ok_or_else(unavailable)?;
		let family = live_family_of(st, &session)
			.await
			.map_err(|e| internal("connect: session family not read", e))?
			.ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
		let ch = Challenge::new();
		let link = Link { user: id, family };
		let tx = st
			.oauth
			.put(oauth.name(), ch.state.clone(), ch.nonce.clone(), ch.code_verifier.clone(), LANDING.to_owned(), Some(link))
			.await;
		let url = oauth.authorize_url(&st.redirect_uri(oauth.name()), &ch.state, &ch.nonce, &ch.code_challenge);
		Ok((tx, Json(json!({ "url": url }))))
	}
	.await;
	Ok(match answer {
		Ok((tx, body)) => (jar.add(st.cookies.server_cookie(st.cookies.oauth_tx.clone(), tx, OAUTH_TX_TTL)), Ok(body)),
		Err(refusal) => (jar, Err(refusal)),
	})
}

/// `POST /auth/connections/remove {provider}`.
pub async fn remove(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, Body(body): Body<ProviderBody>) -> Answered {
	let st = &st.inner;
	let Signed { caller, .. } = signed(st, &jar, &headers).await?;
	let id = caller.id;
	let fresh = require_fresh(&caller);
	let jar = caller.refreshed(st, jar);
	let answer = async {
		fresh?;
		let provider = connectable(st, &body.provider)?;
		let custody = &st.connections.as_ref().expect("connectable checked it").custody;
		match custody.remove(provider, id).await.map_err(|e| internal("connection not removed", e))? {
			Removal::Removed(_) => Ok(Json(json!({ "ok": true }))),
			Removal::NotConnected => Err(Refusal::new(StatusCode::NOT_FOUND, "not_connected")),
			Removal::LastMethod => Err(Refusal::new(StatusCode::CONFLICT, "last_method")),
		}
	}
	.await;
	Ok((jar, answer))
}

fn unavailable() -> Refusal {
	Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "provider_unavailable")
}

/// The provider a connection may be made with: one that delegates and is configured.
fn connectable(st: &super::Inner, name: &str) -> Result<Provider, Refusal> {
	match (name, &st.connections) {
		("github", Some(_)) => Ok(Provider::Github),
		_ => Err(unavailable()),
	}
}
