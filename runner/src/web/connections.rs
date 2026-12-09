//! The account's connections (`docs/CONNECTIONS.md`): `POST /auth/connections/connect`
//! sends the browser to the provider to grant this plane its access, and the callback
//! (`routes::callback`, a transaction carrying [`Link`]) records it on THIS account;
//! `POST /auth/connections/remove` drops it and gives the grant back.
//!
//! Guarded as a passkey is: `PUBLIC_ORIGIN` only, CSRF, the refresh family checked
//! first-hand, a VERIFIED address and an `auth_time` within `REAUTH_FRESH_SECS` — a new
//! provider identity is a new way to sign in, and removing one ends what apps do with it.
//!
//! `/auth/connections/consent` is where a client sends a person whose connection it may use
//! only with their consent: a page with one button, built as `/auth/logout/confirm`'s is (a GET
//! consents to nothing), whose POST records it and goes back to `return_to`.
//! `POST /auth/connections/consent/withdraw` takes it back from the account page.

use std::sync::Arc;

use axum::{
	Form, Json,
	extract::{
		Query, State,
		rejection::{FormRejection, QueryRejection},
	},
	http::{HeaderMap, HeaderValue, StatusCode, header},
	response::{Html, IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use domain::{auth::Provider, users::UserId};
use ev::accounts_server::{CsrfOutcome, Error};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
	connections::Custody,
	ports::{ConnectionRepository, Removal},
	web::{
		WebState,
		logout::{STYLE, escape, guarded, origin_of, return_target},
		reauth::{signed, verified_address},
		routes::{NotStaff, live_family_of, sign_in_at, signed_in_browser},
		sign_in::{Answered, Body, Refusal, Signed, internal, require_fresh},
	},
};

/// Where a connect trip lands, failed or not.
pub(super) const LANDING: &str = "/account?section=connections";

/// Where a consent trip is sent from, through the conductor's `/api/auth/*` rewrite.
const CONSENT_PATH: &str = "/api/auth/connections/consent";

/// What `connections` the web surface is given: absent ⇒ GitHub is not configured.
pub struct ConnectionDeps {
	pub custody: Arc<Custody>,
	/// The platform GitHub App's slug, for the "choose repositories" link.
	pub github_app_slug: Option<String>,
}

/// A connect trip's binding: the account and the session that began it.
#[derive(Deserialize, Serialize)]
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
	let session = jar.get(&st.sessions.cookies().session).map(|c| c.value().to_owned()).expect("signed_in_live read this session");
	let answer = async {
		fresh?;
		verified_address(&user)?;
		connectable(st, &body.provider)?;
		let family = live_family_of(st, &session)
			.await
			.map_err(|e| internal("connect: session family not read", e))?
			.ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated"))?;
		let link = Some(Link { user: id, family });
		st.sign_in
			.begin(jar.clone(), st.sessions.cookies(), ev::accounts_server::Provider::GitHub, LANDING.to_owned(), link)
			.await
			.map_err(|e| internal("connect: the sign-in in flight was not kept", e))?
			.ok_or_else(unavailable)
	}
	.await;
	Ok(match answer {
		Ok((jar, url)) => (jar, Ok(Json(json!({ "url": url })))),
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
		connectable(st, &body.provider)?;
		let custody = &st.connections.as_ref().expect("connectable checked it").custody;
		match custody.grants().remove(id).await.map_err(|e| internal("connection not removed", e))? {
			// The row goes first: the person asked us to let go, and a grant whose tokens we no
			// longer hold opens nothing for us, so GitHub out of reach is logged, not answered.
			Removal::Removed(held) => match custody.give_back(&id, &held).await {
				Ok(()) => Ok(Json(json!({ "ok": true }))),
				Err(Error::Provider(e)) => {
					tracing::warn!(user = %id, error = %e, "connections: removed, but the provider did not take the grant back");
					Ok(Json(json!({ "ok": true })))
				}
				Err(e) => Err(internal("connection removed, its grant not opened", e)),
			},
			Removal::NotConnected => Err(Refusal::new(StatusCode::NOT_FOUND, "not_connected")),
			Removal::LastMethod => Err(Refusal::new(StatusCode::CONFLICT, "last_method")),
		}
	}
	.await;
	Ok((jar, answer))
}

/// What a client asks the person to consent to, and where they go after.
#[derive(Deserialize)]
pub struct ConsentAsk {
	client_id: String,
	provider: String,
	return_to: String,
}
impl ConsentAsk {
	async fn check(&self, st: &super::Inner) -> Result<Checked, Box<Response>> {
		let invalid = || Box::new(refused(StatusCode::BAD_REQUEST, "This link is not valid. Please start again from the app that sent you here."));
		let provider = match (self.provider.as_str(), &st.connections) {
			("github", Some(_)) => Provider::Github,
			_ => return Err(invalid()),
		};
		let target = return_target(st, &self.return_to).ok_or_else(invalid)?;
		let store = st.connections.as_ref().expect("matched above").custody.grants();
		match store.consentable(&self.client_id, provider).await {
			Ok(Some(name)) => Ok(Checked { provider, target, name }),
			Ok(None) => Err(invalid()),
			Err(e) => {
				tracing::error!(error = %e, "consent: the registry was not read");
				Err(Box::new(unavailable_page()))
			}
		}
	}

	/// The path back to this ask, rebuilt so that nothing else rides along.
	fn path(&self) -> String {
		let query = form_urlencoded::Serializer::new(String::new())
			.append_pair("client_id", &self.client_id)
			.append_pair("provider", &self.provider)
			.append_pair("return_to", &self.return_to)
			.finish();
		format!("{CONSENT_PATH}?{query}")
	}
}

#[derive(Deserialize)]
pub struct ConsentQuery {
	#[serde(flatten)]
	ask: ConsentAsk,
	/// Set by a sign-in that failed or was given up. Its value is not read.
	auth_error: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsentForm {
	#[serde(flatten)]
	ask: ConsentAsk,
	csrf: String,
}

/// `GET /auth/connections/consent?client_id&provider&return_to` — the button, or straight back
/// when the consent is already given.
pub async fn consent_page(State(st): State<WebState>, jar: CookieJar, query: Result<Query<ConsentQuery>, QueryRejection>) -> Response {
	let st = &st.inner;
	let Ok(Query(q)) = query else {
		return refused(StatusCode::BAD_REQUEST, "This link is not valid. Please start again from the app that sent you here.");
	};
	let checked = match q.ask.check(st).await {
		Ok(checked) => checked,
		Err(page) => return *page,
	};
	// Before the session is read: back to the app, not round the sign-in again.
	if q.auth_error.is_some() {
		return see_other(&checked.target);
	}
	let (jar, user) = match signed_in_browser(st, jar).await {
		Ok(signed) => signed,
		Err(NotStaff::SignedOut(jar)) => return (jar, sign_in_at(st, &q.ask.path())).into_response(),
		Err(NotStaff::Investor(_)) => unreachable!("signed_in_browser judges no seat"),
		Err(NotStaff::Unknown(refusal)) => return refusal.into_response(),
	};
	let store = st.connections.as_ref().expect("checked").custody.grants();
	let given = match store.consents(user.id()).await {
		Ok(consents) => consents.iter().any(|c| c.client_id == q.ask.client_id && c.provider == checked.provider.as_str()),
		Err(e) => return internal("consent: consents not read", e).into_response(),
	};
	if given {
		return (jar, see_other(&checked.target)).into_response();
	}
	let login = match store.connection(user.id()).await {
		Ok(row) => row.and_then(|row| row.login),
		Err(e) => return internal("consent: connection not read", e).into_response(),
	};
	let id = jar.get(&st.sessions.cookies().session).expect("signed_in_browser read the session it names").value();
	let csrf = match st.sessions.csrf(id).await {
		Ok(Some(csrf)) => csrf,
		Ok(None) => return sign_in_at(st, &q.ask.path()).into_response(),
		Err(e) => return internal("consent: web session store failed", e).into_response(),
	};
	let account = match login {
		Some(login) => format!("your GitHub account <b>@{}</b>", escape(&login)),
		None => "the GitHub account you connect on your account page".to_owned(),
	};
	let name = escape(&checked.name);
	let body = format!(
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
		 <meta name=\"color-scheme\" content=\"dark light\"><title>Allow {name} to use GitHub</title><style>{STYLE}</style></head>\n\
		 <body><main><p class=\"brand\">EV Investment</p><h1>Allow {name} to use GitHub</h1>\n\
		 <p><b>{name}</b> will act on GitHub as {account} and see what it reaches, for <b>{email}</b>. You can withdraw this on your account page at any time.</p>\n\
		 <form method=\"post\" action=\"{CONSENT_PATH}\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
		 <input type=\"hidden\" name=\"client_id\" value=\"{client_id}\"><input type=\"hidden\" name=\"provider\" value=\"{provider}\">\
		 <input type=\"hidden\" name=\"return_to\" value=\"{target}\">\n\
		 <button type=\"submit\">Allow</button></form>\n\
		 <a href=\"{target}\">Cancel</a></main></body></html>",
		email = escape(user.email().as_str()),
		csrf = escape(&csrf),
		client_id = escape(&q.ask.client_id),
		provider = checked.provider.as_str(),
		target = escape(&checked.target),
	);
	(jar, guarded(origin_of(&checked.target)), Html(body)).into_response()
}

/// `POST /auth/connections/consent` — the person pressed it.
pub async fn consent(State(st): State<WebState>, jar: CookieJar, form: Result<Form<ConsentForm>, FormRejection>) -> Response {
	let st = &st.inner;
	let Ok(Form(ConsentForm { ask, csrf })) = form else {
		return refused(StatusCode::BAD_REQUEST, "This link is not valid. Please start again from the app that sent you here.");
	};
	let checked = match ask.check(st).await {
		Ok(checked) => checked,
		Err(page) => return *page,
	};
	match st.sessions.sessions.csrf_of(&jar, Some(&csrf)).await {
		Ok(CsrfOutcome::Ok) => {}
		Ok(CsrfOutcome::NoSession) => return sign_in_at(st, &ask.path()).into_response(),
		Ok(CsrfOutcome::Mismatch) => return refused(StatusCode::FORBIDDEN, "This request could not be verified. Please start again from the app that sent you here."),
		Err(e) => {
			tracing::error!(error = ?e, "consent: web session store failed");
			return unavailable_page();
		}
	}
	let (jar, user) = match signed_in_browser(st, jar).await {
		Ok(signed) => signed,
		Err(NotStaff::SignedOut(jar)) => return (jar, sign_in_at(st, &ask.path())).into_response(),
		Err(NotStaff::Investor(_)) => unreachable!("signed_in_browser judges no seat"),
		Err(NotStaff::Unknown(refusal)) => return refusal.into_response(),
	};
	let id = jar.get(&st.sessions.cookies().session).expect("signed_in_browser read the session it names").value();
	match live_family_of(st, id).await {
		Ok(Some(_)) => {}
		Ok(None) => return sign_in_at(st, &ask.path()).into_response(),
		Err(e) => return internal("consent: refresh family unreadable", e).into_response(),
	}
	let store = st.connections.as_ref().expect("checked").custody.grants();
	if let Err(e) = store.consent(user.id(), &ask.client_id, checked.provider, now_secs()).await {
		return internal("consent: not recorded", e).into_response();
	}
	tracing::info!(user_id = %user.id(), client_id = %ask.client_id, "connections: consent given");
	(jar, see_other(&checked.target)).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawBody {
	client_id: String,
	provider: String,
}

/// `POST /auth/connections/consent/withdraw {clientId, provider}` — the client loses the
/// connection at once.
pub async fn withdraw(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, Body(body): Body<WithdrawBody>) -> Answered {
	let st = &st.inner;
	let Signed { caller, user } = signed(st, &jar, &headers).await?;
	let jar = caller.refreshed(st, jar);
	let answer = async {
		let provider = connectable(st, &body.provider)?;
		let store = st.connections.as_ref().expect("connectable checked it").custody.grants();
		match store.withdraw(user.id(), &body.client_id, provider).await.map_err(|e| internal("consent not withdrawn", e))? {
			true => Ok(Json(json!({ "ok": true }))),
			false => Err(Refusal::new(StatusCode::NOT_FOUND, "not_consented")),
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

/// An ask that holds: a provider, a landing `return_target` keeps, and a client the registry
/// lets ask for it, with its scope's name.
struct Checked {
	provider: Provider,
	target: String,
	name: String,
}

fn now_secs() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is past 1970").as_secs() as i64
}

fn see_other(target: &str) -> Response {
	let location = HeaderValue::from_str(target).expect("return_target keeps printable ASCII only");
	(
		StatusCode::SEE_OTHER,
		[(header::LOCATION, location), (header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
	)
		.into_response()
}

fn unavailable_page() -> Response {
	refused(StatusCode::SERVICE_UNAVAILABLE, "This is not available right now. Please try again.")
}

/// A refusal page. The text is fixed: nothing from the request is echoed.
fn refused(status: StatusCode, message: &'static str) -> Response {
	let body = format!(
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
		 <meta name=\"color-scheme\" content=\"dark light\"><title>Connections</title><style>{STYLE}</style></head>\
		 <body><main><p class=\"brand\">EV Investment</p><h1>This could not continue</h1><p>{message}</p><a href=\"/\">Go to evinvest.ltd</a></main></body></html>"
	);
	(status, guarded("'self'"), Html(body)).into_response()
}
