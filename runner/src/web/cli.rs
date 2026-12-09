//! `/auth/cli` — a command-line tool on the person's own computer signs in through their
//! browser (publicly `evinvest.ltd/api/auth/cli`; `ev::accounts_server::cli`), and what it gets
//! opens `/auth/gate` alone:
//!
//! ```text
//! browser → GET /api/auth/cli?redirect_uri=http://127.0.0.1:<port>/…&state&code_challenge&code_challenge_method=S256
//!         → [no session] the zone sign-in and back → a page with one button
//!         → POST → 303 redirect_uri?code&state
//! tool    → POST /api/auth/cli/token {code, code_verifier} → {session}
//!         → a staff page, `Authorization: Bearer <session>` → `/auth/gate`
//! ```
//!
//! Only a staff account's: the tool is no registered client. The session is a family of the
//! account's own (`evconcierge_auth`), not a child of the browser's: signing that browser out
//! leaves it.

use axum::{
	Form, Json,
	extract::{
		Query, State,
		rejection::{FormRejection, JsonRejection, QueryRejection},
	},
	http::{HeaderMap, HeaderValue, StatusCode, header},
	response::{Html, IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::CookieJar;
use ev::accounts_server::{
	CsrfOutcome, Error,
	cli::{Ask, Asked, Opened, Opens, Redeemed},
};
use evconcierge_auth::AuthService;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::web::{
	WebState, authorize,
	logout::{STYLE, escape, guarded},
	routes::{ClientIp, NotStaff, clear_session, is_staff, live_family_of, sign_in_at, staff},
	sign_in::{Refusal, internal},
};

pub const PUBLIC_PATH: &str = "/api/auth/cli";

#[derive(Deserialize)]
pub struct PageQuery {
	#[serde(flatten)]
	asked: Asked,
	/// Set by a sign-in that failed or was given up. Its value is not read.
	auth_error: Option<String>,
}

#[derive(Deserialize)]
pub struct ConfirmForm {
	#[serde(flatten)]
	ask: Ask,
	csrf: String,
}

#[derive(Deserialize)]
pub struct TokenRequest {
	code: String,
	code_verifier: String,
}

/// Whom a code opens a session for: the account, and the `token_version` it was issued under.
#[derive(Deserialize, Serialize)]
pub struct Holder {
	user_id: String,
	token_version: u64,
}

/// `GET /auth/cli` — the button.
pub async fn page(State(st): State<WebState>, jar: CookieJar, query: Result<Query<PageQuery>, QueryRejection>) -> Response {
	let st = &st.inner;
	let Ok(Query(q)) = query else { return malformed() };
	let Some(ask) = q.asked.valid() else { return malformed() };
	// Before the session is read, as at `/auth/authorize`: told to the tool, not sent round again.
	if q.auth_error.is_some() {
		return authorize::redirect(&ask.back("error", "access_denied"));
	}
	let (jar, user) = match staff(st, jar).await {
		Ok(staff) => staff,
		Err(not_staff) => return turned_away(st, &ask, not_staff),
	};
	let id = jar.get(&st.sessions.cookies().session).expect("staff() read the session it names").value();
	let csrf = match st.sessions.csrf(id).await {
		Ok(Some(csrf)) => csrf,
		Ok(None) => return turned_away(st, &ask, NotStaff::SignedOut(clear_session(st, jar))),
		Err(e) => return internal("CLI sign-in: web session store failed", e).into_response(),
	};
	let body = format!(
		"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
		 <meta name=\"color-scheme\" content=\"dark light\"><title>Sign in a command-line tool</title><style>{STYLE}</style></head>\n\
		 <body><main><p class=\"brand\">EV Investment</p><h1>Sign in a command-line tool</h1>\n\
		 <p>A command-line tool on this computer asks to open staff pages as <b>{email}</b>. Continue only if you have just started it yourself.</p>\n\
		 <form method=\"post\" action=\"{PUBLIC_PATH}\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
		 <input type=\"hidden\" name=\"redirect_uri\" value=\"{redirect_uri}\"><input type=\"hidden\" name=\"state\" value=\"{state}\">\
		 <input type=\"hidden\" name=\"code_challenge\" value=\"{code_challenge}\">\n\
		 <button type=\"submit\">Sign in</button></form>\n\
		 <a href=\"{cancel}\">Cancel</a></main></body></html>",
		email = escape(user.email().as_str()),
		csrf = escape(&csrf),
		redirect_uri = escape(&ask.redirect_uri),
		state = escape(&ask.state),
		code_challenge = ask.code_challenge,
		cancel = escape(&ask.back("error", "access_denied")),
	);
	// The whole scheme and not the one origin: CSP has no source for an IPv6 literal.
	(jar, guarded("http:"), Html(body)).into_response()
}

/// `POST /auth/cli` — the person pressed it: a one-time code for the tool.
pub async fn confirm(State(st): State<WebState>, jar: CookieJar, form: Result<Form<ConfirmForm>, FormRejection>) -> Response {
	let st = &st.inner;
	let Some(Form(ConfirmForm { ask, csrf })) = form.ok().filter(|Form(form)| form.ask.is_valid()) else {
		return malformed();
	};
	match st.sessions.sessions.csrf_of(&jar, Some(&csrf)).await {
		Ok(CsrfOutcome::Ok) => {}
		Ok(CsrfOutcome::NoSession) => return turned_away(st, &ask, NotStaff::SignedOut(clear_session(st, jar))),
		Ok(CsrfOutcome::Mismatch) => return authorize::page(StatusCode::FORBIDDEN, "This request could not be verified. Please start again from the command-line tool."),
		Err(e) => return internal("CLI sign-in: web session store failed", e).into_response(),
	}
	let (jar, user) = match staff(st, jar).await {
		Ok(staff) => staff,
		Err(not_staff) => return turned_away(st, &ask, not_staff),
	};
	let id = jar.get(&st.sessions.cookies().session).expect("staff() read the session it names").value();
	match live_family_of(st, id).await {
		Ok(Some(_)) => {}
		Ok(None) => return turned_away(st, &ask, NotStaff::SignedOut(clear_session(st, jar))),
		Err(e) => return internal("CLI sign-in: refresh family unreadable", e).into_response(),
	}
	let holder = Holder {
		user_id: user.id().to_string(),
		token_version: user.token_version(),
	};
	match st.codes.issue(&ask, &holder).await {
		Ok(code) => {
			tracing::info!(user_id = %user.id(), "CLI sign-in: code issued");
			let headers = [(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")];
			(jar, headers, Redirect::to(&ask.back("code", &code))).into_response()
		}
		Err(e) => internal("CLI sign-in: code not issued", e).into_response(),
	}
}

/// `POST /auth/cli/token` — the tool's exchange. One answer for everything wrong with what it
/// sent, an account the gate would refuse by now included.
pub async fn token(State(st): State<WebState>, ClientIp(ip): ClientIp, headers: HeaderMap, body: Result<Json<TokenRequest>, JsonRejection>) -> Result<Response, Refusal> {
	let st = &st.inner;
	let invalid = || Refusal::new(StatusCode::BAD_REQUEST, "invalid_grant");
	let Json(TokenRequest { code, code_verifier }) = body.map_err(|_| invalid())?;
	let family = Family {
		auth: &st.auth,
		user_agent: headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned(),
		ip,
	};
	let session = match st.codes.redeem(&code, &code_verifier, &family).await.map_err(|e| internal("CLI sign-in: code not redeemed", e))? {
		Redeemed::Opened(session) => session,
		Redeemed::Replayed => {
			tracing::error!("CLI sign-in: code presented twice — the session it opened is ended");
			return Err(invalid());
		}
		Redeemed::Refused => return Err(invalid()),
	};
	let user = st
		.auth
		.cli_principal(&session, |user| is_staff(&user.role))
		.await
		.map_err(|e| internal("CLI sign-in: account not read", e))?
		.ok_or_else(invalid)?;
	tracing::info!(user_id = %user.user_id, "CLI sign-in: signed in");
	let no_store = [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))];
	Ok((no_store, Json(json!({ "session": session }))).into_response())
}

/// A code's session is a CLI family, opened for the tool that redeemed it.
struct Family<'a> {
	auth: &'a AuthService,
	user_agent: String,
	ip: String,
}

impl Opens for Family<'_> {
	type Payload = Holder;

	async fn open(&self, holder: Holder) -> Result<Opened, Error> {
		let (session, expires_at) = self
			.auth
			.open_cli(&holder.user_id, holder.token_version, self.user_agent.clone(), self.ip.clone())
			.await
			.map_err(|e| Error::Corrupt(format!("CLI family not opened: {e}")))?;
		Ok(Opened {
			session,
			expires_at: expires_at.try_into().expect("an expiry is a unix time"),
		})
	}

	async fn revoke(&self, session: &str) -> Result<(), Error> {
		self.auth.close_cli(session).await.map_err(|e| Error::Corrupt(format!("CLI family not closed: {e}")))
	}
}

fn turned_away(st: &super::Inner, ask: &Ask, not_staff: NotStaff) -> Response {
	match not_staff {
		NotStaff::SignedOut(jar) => (jar, sign_in_at(st, &ask.path(PUBLIC_PATH))).into_response(),
		NotStaff::Investor(jar) => (jar, authorize::page(StatusCode::FORBIDDEN, "A command-line tool signs in for a staff account only.")).into_response(),
		NotStaff::Unknown(refusal) => refusal.into_response(),
	}
}

fn malformed() -> Response {
	authorize::page(StatusCode::BAD_REQUEST, "This sign-in link is not valid. Please start again from the command-line tool.")
}
