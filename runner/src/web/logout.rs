//! `/auth/logout/confirm` — the sign-out a scope's host hands the browser to (publicly
//! `evinvest.ltd/api/auth/logout/confirm`), so that "sign out" on invest or sa ends the
//! `evinvest.ltd` session too and not only the scope's own.
//!
//! A page with one button rather than a link that signs out: the page is reachable from
//! any origin by a plain navigation, and a GET that ended the session would let any page
//! sign a visitor out. The button posts a form back here carrying the session's CSRF
//! token, rendered into the page from the server-side session — never taken from the
//! query, which whoever built the link controls. `return_to` is held to the rules of an
//! absolute `returnTo` (a scope origin plus one of that scope's return paths, or a path on
//! this origin) before anything is rendered or redirected to.

use axum::{
	Form,
	extract::{Query, State},
	http::{HeaderMap, HeaderValue, StatusCode, header},
	response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use ev::accounts_server::{Act, CsrfOutcome, Page, Span};
use serde::Deserialize;

use crate::web::{
	WebState, accounts,
	routes::{clear_session, close, home_or, is_web_url, same_origin_path},
};

/// Where the form posts: the public path, through the conductor's `/api/auth/*` rewrite.
const PUBLIC_PATH: &str = "/api/auth/logout/confirm";

/// English first: it is the fallback for any language not listed.
const WORDS: [Words; 5] = [
	Words {
		lang: "en",
		title: "Sign out of EV Investment",
		note: "You will be signed out on every EV Investment site in this browser.",
		note_one: "This account will be signed out on every EV Investment site in this browser. Your other accounts stay signed in.",
		button: "Sign out",
		cancel: "Cancel",
	},
	Words {
		lang: "ru",
		title: "Выход из EV Investment",
		note: "Вы выйдете на всех сайтах EV Investment в этом браузере.",
		note_one: "Этот аккаунт выйдет на всех сайтах EV Investment в этом браузере. Остальные аккаунты останутся в системе.",
		button: "Выйти",
		cancel: "Отмена",
	},
	Words {
		lang: "de",
		title: "Von EV Investment abmelden",
		note: "Sie werden auf allen EV-Investment-Seiten in diesem Browser abgemeldet.",
		note_one: "Dieses Konto wird auf allen EV-Investment-Seiten in diesem Browser abgemeldet. Ihre anderen Konten bleiben angemeldet.",
		button: "Abmelden",
		cancel: "Abbrechen",
	},
	Words {
		lang: "fr",
		title: "Se déconnecter d'EV Investment",
		note: "Vous serez déconnecté de tous les sites EV Investment dans ce navigateur.",
		note_one: "Ce compte sera déconnecté de tous les sites EV Investment dans ce navigateur. Vos autres comptes restent connectés.",
		button: "Se déconnecter",
		cancel: "Annuler",
	},
	Words {
		lang: "vi",
		title: "Đăng xuất khỏi EV Investment",
		note: "Bạn sẽ được đăng xuất khỏi mọi trang EV Investment trong trình duyệt này.",
		note_one: "Tài khoản này sẽ được đăng xuất khỏi mọi trang EV Investment trong trình duyệt này. Các tài khoản khác của bạn vẫn đăng nhập.",
		button: "Đăng xuất",
		cancel: "Hủy",
	},
];

#[derive(Deserialize)]
pub struct PageQuery {
	return_to: Option<String>,
	/// The user id of the one account to sign out; absent, every account of the browser.
	account: Option<String>,
}

#[derive(Deserialize)]
pub struct ConfirmForm {
	csrf: String,
	return_to: String,
	account: Option<String>,
}

/// `GET /auth/logout/confirm?return_to=` — the button, or straight back when there is no
/// session to end.
pub async fn page(State(st): State<WebState>, jar: CookieJar, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
	let st = &st.inner;
	let Some(target) = q.return_to.as_deref().and_then(|raw| return_target(st, raw)) else {
		return refused(StatusCode::BAD_REQUEST, "This sign-out link is not valid.");
	};
	let Some(id) = jar.get(&st.sessions.cookies().session).map(|c| c.value().to_owned()) else {
		return see_other(&target);
	};
	let csrf = match st.sessions.csrf(&id).await {
		Ok(Some(csrf)) => csrf,
		// The cookie names a session the locker no longer holds: already signed out.
		Ok(None) => return (clear_session(st, jar), see_other(&target)).into_response(),
		Err(e) => {
			tracing::error!(error = ?e, "sign-out page: session store failed");
			return refused(StatusCode::SERVICE_UNAVAILABLE, "Signing out is not available right now. Please try again.");
		}
	};
	let w = Words::negotiate(&headers);
	let mut fields = vec![("csrf", csrf.as_str()), ("return_to", target.as_str())];
	fields.extend(q.account.as_deref().map(|account| ("account", account)));
	let page = Page {
		lang: w.lang,
		brand: super::BRAND,
		title: w.title,
		lead: &[Span::Text(if q.account.is_some() { w.note_one } else { w.note })],
		act: Act::Confirm {
			action: PUBLIC_PATH,
			fields: &fields,
			button: w.button,
			cancel: (&target, w.cancel),
			lands: origin_of(&target),
		},
	};
	([(header::VARY, HeaderValue::from_static("accept-language"))], page.render(StatusCode::OK)).into_response()
}

/// `POST /auth/logout/confirm` — end the session as `/auth/logout` does, then 303 to the
/// re-checked `return_to`.
pub async fn confirm(State(st): State<WebState>, jar: CookieJar, Form(form): Form<ConfirmForm>) -> Response {
	let st = &st.inner;
	let Some(target) = return_target(st, &form.return_to) else {
		return refused(StatusCode::BAD_REQUEST, "This sign-out link is not valid.");
	};
	match st.sessions.sessions.csrf_of(&jar, Some(&form.csrf)).await {
		Ok(CsrfOutcome::Ok) => {}
		Ok(CsrfOutcome::NoSession) => return (clear_session(st, jar), see_other(&target)).into_response(),
		Ok(CsrfOutcome::Mismatch) =>
			return refused(
				StatusCode::FORBIDDEN,
				"This sign-out request could not be verified. Please try again from the site you came from.",
			),
		Err(e) => {
			tracing::error!(error = ?e, "logout confirm: web session store failed");
			return refused(StatusCode::SERVICE_UNAVAILABLE, "Signing out is not available right now. Please try again.");
		}
	}
	// Unlike a gate that found the session over, the person asked to sign out and would be
	// told they had while a session lived on: say it did not happen.
	let unavailable = |e: color_eyre::Report| {
		tracing::error!(error = ?e, "sign-out page: session not closed");
		refused(StatusCode::SERVICE_UNAVAILABLE, "Signing out is not available right now. Please try again.")
	};
	let Some(account) = form.account else {
		for id in accounts::active(st, &jar).into_iter().chain(accounts::others(st, &jar)) {
			if let Err(e) = close(st, &id).await {
				return unavailable(e);
			}
		}
		let jar = jar.add(st.sessions.cookies().removal(st.sessions.cookies().name("accounts"), true));
		return (clear_session(st, jar), see_other(&target)).into_response();
	};
	// One account: the active one gives way to the next, another one only leaves the list.
	let jar = match accounts::switch_to(st, jar.clone(), &account).await {
		Ok(Some(switched)) => switched,
		Ok(None) => jar,
		Err(e) => return unavailable(e),
	};
	let active = accounts::active(st, &jar).expect("the CSRF check found the active session");
	match st.sessions.holder(&active).await {
		Ok(Some(held)) if held.user_id == account => {}
		Ok(_) => return see_other(&target).into_response(),
		Err(e) => return unavailable(e),
	}
	if let Err(e) = close(st, &active).await {
		return unavailable(e);
	}
	match accounts::promote(st, clear_session(st, jar)).await {
		Ok(Ok(jar) | Err(jar)) => (jar, see_other(&target)).into_response(),
		Err(e) => unavailable(e),
	}
}

/// The words of the confirmation page in one language.
struct Words {
	lang: &'static str,
	title: &'static str,
	note: &'static str,
	/// [`Self::note`] when one account is signed out and the others stay.
	note_one: &'static str,
	button: &'static str,
	cancel: &'static str,
}
impl Words {
	/// The first language in `Accept-Language` we have words for (q-values are not
	/// weighed: browsers list by preference), else English.
	fn negotiate(headers: &HeaderMap) -> &'static Words {
		let listed = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).unwrap_or_default();
		listed
			.split(',')
			.filter_map(|tag| tag.split(';').next()?.trim().split('-').next())
			.find_map(|primary| WORDS.iter().find(|w| w.lang.eq_ignore_ascii_case(primary)))
			.unwrap_or(&WORDS[0])
	}
}

/// `raw` as an absolute landing: a scope origin followed by one of that scope's return
/// paths, byte for byte, or this origin followed by a path `landing` keeps.
pub(super) fn return_target(st: &super::Inner, raw: &str) -> Option<String> {
	if !is_web_url(raw) {
		return None;
	}
	if let Some(path) = same_origin_path(raw, &st.public_origin) {
		return Some(format!("{}{}", st.public_origin, home_or(Some(path))));
	}
	st.allowlist.current().origins.is_return_target(raw).then(|| raw.to_owned())
}

/// The origin of a target [`return_target`] produced.
pub(super) fn origin_of(target: &str) -> &str {
	let after_scheme = target.find("://").map_or(0, |i| i + 3);
	target[after_scheme..].find('/').map_or(target, |i| &target[..after_scheme + i])
}

fn see_other(target: &str) -> Response {
	match HeaderValue::from_str(target) {
		Ok(location) => (
			StatusCode::SEE_OTHER,
			[(header::LOCATION, location), (header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
		)
			.into_response(),
		Err(_) => refused(StatusCode::BAD_REQUEST, "This sign-out link is not valid."),
	}
}

/// A refusal page. The text is fixed: nothing from the request is echoed.
fn refused(status: StatusCode, message: &'static str) -> Response {
	super::notice(status, "Sign-out could not continue", message)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_origin_of_a_landing_is_its_scheme_and_authority() {
		assert_eq!(origin_of("https://invest.evinvest.ltd/cabinet"), "https://invest.evinvest.ltd");
		assert_eq!(origin_of("http://localhost:58843/"), "http://localhost:58843");
		assert_eq!(origin_of("https://evinvest.ltd"), "https://evinvest.ltd");
	}

	fn asked(lang: &str) -> HeaderMap {
		HeaderMap::from_iter([(header::ACCEPT_LANGUAGE, HeaderValue::from_str(lang).unwrap())])
	}

	#[test]
	fn the_page_speaks_the_first_listed_language_it_knows() {
		assert_eq!(Words::negotiate(&asked("de-CH,de;q=0.9,en;q=0.5")).lang, "de");
		assert_eq!(Words::negotiate(&asked("ja, VI;q=0.8, en")).lang, "vi");
		assert_eq!(Words::negotiate(&asked("ja,zh;q=0.9")).lang, "en");
		assert_eq!(Words::negotiate(&HeaderMap::new()).lang, "en");
	}
}
