//! Several accounts in one browser (docs/SESSIONS.md): a sign-in adds an account, a switch
//! re-issues the active one's cookies, signing one account out leaves the others, and Sign out
//! ends them all.

use axum::{
	body::Body,
	http::{Method, Request, StatusCode, header},
};
use concierge::web::MAX_ACCOUNTS;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::common::web::{Browser, ORIGIN, Surface, address, surface};

macro_rules! fixture {
	() => {
		match surface().await {
			Some(s) => s,
			None => return,
		}
	};
}

async fn session(s: &Surface, browser: &mut Browser) -> Value {
	let answer = s.get("/auth/session", browser).await;
	assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
	answer.body
}

fn active(session: &Value) -> Option<&str> {
	session["user"]["email"].as_str()
}

fn others(session: &Value) -> Vec<&str> {
	session["accounts"]
		.as_array()
		.map_or_else(Vec::new, |listed| listed.iter().map(|a| a["email"].as_str().unwrap()).collect())
}

fn id_of<'a>(session: &'a Value, email: &str) -> &'a str {
	session["accounts"].as_array().unwrap().iter().find(|a| a["email"] == email).expect("listed")["userId"]
		.as_str()
		.unwrap()
}

async fn sign_in(s: &Surface, email: &str, browser: &mut Browser) {
	let signed = s.sign_in_with_code(email, browser).await;
	assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.body);
}

async fn switch(s: &Surface, user_id: &str, browser: &mut Browser) -> StatusCode {
	s.post("/auth/accounts/switch", ORIGIN, json!({ "userId": user_id }), browser).await.status
}

#[tokio::test]
async fn a_second_sign_in_adds_an_account_and_makes_it_active() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	let first = browser.get("ev_session").unwrap().to_owned();
	sign_in(&s, &b, &mut browser).await;

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(b.as_str()));
	assert_eq!(others(&now), [a.as_str()]);
	assert_ne!(browser.get("ev_session"), Some(first.as_str()), "a sign-in mints a new session id");
}

#[tokio::test]
async fn a_switch_needs_no_sign_in_and_reissues_the_active_cookies() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	let before = session(&s, &mut browser).await;
	let access_b = browser.get("ev_access").unwrap().to_owned();
	let csrf_b = browser.get("ev_csrf").unwrap().to_owned();

	assert_eq!(switch(&s, id_of(&before, &a), &mut browser).await, StatusCode::OK);
	let after = session(&s, &mut browser).await;
	assert_eq!(active(&after), Some(a.as_str()));
	assert_eq!(others(&after), [b.as_str()]);
	assert_ne!(browser.get("ev_access"), Some(access_b.as_str()), "the access cookie is the active account's");
	assert_ne!(browser.get("ev_csrf"), Some(csrf_b.as_str()), "the CSRF token is the active session's");

	// And back, by the id the list gives.
	assert_eq!(switch(&s, id_of(&after, &b), &mut browser).await, StatusCode::OK);
	assert_eq!(active(&session(&s, &mut browser).await), Some(b.as_str()));
}

#[tokio::test]
async fn a_switch_takes_the_csrf_token_and_only_an_account_of_this_browser() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	let listed = session(&s, &mut browser).await;
	let target = id_of(&listed, &a).to_owned();

	let forged = s
		.send(Method::POST, "/auth/accounts/switch", ORIGIN, Some(json!({ "userId": target })), &mut browser, false)
		.await;
	assert_eq!(forged.status, StatusCode::FORBIDDEN);

	// Signed in elsewhere: not this browser's to switch to.
	let (_, stranger) = (Browser::default(), address("stranger"));
	let mut theirs = Browser::default();
	sign_in(&s, &stranger, &mut theirs).await;
	let stranger_id = session(&s, &mut theirs).await["user"]["userId"].as_str().unwrap().to_owned();
	assert_eq!(switch(&s, &stranger_id, &mut browser).await, StatusCode::NOT_FOUND);

	assert_eq!(active(&session(&s, &mut browser).await), Some(b.as_str()), "nothing moved");
}

#[tokio::test]
async fn the_same_account_signing_in_again_replaces_its_own_session() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	sign_in(&s, &a, &mut browser).await;

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(a.as_str()));
	assert_eq!(others(&now), [b.as_str()]);
}

#[tokio::test]
async fn one_account_more_than_the_cap_is_refused_and_the_others_stay() {
	let s = fixture!();
	let mut browser = Browser::default();
	let emails: Vec<String> = (0..MAX_ACCOUNTS).map(|i| address(&format!("n{i}"))).collect();
	for email in &emails {
		sign_in(&s, email, &mut browser).await;
	}
	let extra = address("extra");
	let refused = s.sign_in_with_code(&extra, &mut browser).await;
	assert_eq!(refused.status, StatusCode::CONFLICT);
	assert_eq!(refused.body["error"], "accounts_full");

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(emails.last().unwrap().as_str()));
	assert_eq!(others(&now).len(), MAX_ACCOUNTS - 1);
}

#[tokio::test]
async fn a_failed_sign_in_leaves_the_active_account_as_it_was() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	let asked = s
		.post("/auth/code/request", ORIGIN, json!({ "email": b, "turnstileToken": "human" }), &mut Browser::default())
		.await;
	assert_eq!(asked.status, StatusCode::OK);
	let wrong = s.post("/auth/code/verify", ORIGIN, json!({ "email": b, "code": "000000" }), &mut browser).await;
	assert_ne!(wrong.status, StatusCode::OK);

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(a.as_str()));
	assert!(others(&now).is_empty());
}

#[tokio::test]
async fn logging_one_account_out_leaves_the_others_and_activates_the_next() {
	let s = fixture!();
	let (a, b, c) = (address("first"), address("second"), address("third"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	sign_in(&s, &c, &mut browser).await;
	let c_session = browser.clone();

	let out = s.post("/auth/accounts/sign-out", ORIGIN, json!({}), &mut browser).await;
	assert_eq!(out.status, StatusCode::OK, "{:?}", out.body);
	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(b.as_str()), "the most recently active of the rest");
	assert_eq!(others(&now), [a.as_str()]);

	let mut stale = Browser {
		cookies: c_session.cookies.into_iter().filter(|(k, _)| k == "ev_session").collect(),
	};
	assert_eq!(session(&s, &mut stale).await["authenticated"], false, "the account logged out is closed, not set aside");
}

#[tokio::test]
async fn sign_out_ends_every_account_of_the_browser() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	let before = browser.clone();

	let out = s.post("/auth/logout", ORIGIN, json!({}), &mut browser).await;
	assert_eq!(out.status, StatusCode::OK);
	assert!(browser.get("ev_accounts").is_none());
	let now = session(&s, &mut browser).await;
	assert_eq!(now["authenticated"], false);
	assert!(others(&now).is_empty());

	let mut replayed = before;
	assert_eq!(session(&s, &mut replayed).await["authenticated"], false, "every session is closed server-side");
}

#[tokio::test]
async fn when_the_active_session_ends_elsewhere_the_next_account_takes_over() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;

	// The active session alone, signed out from a copy that holds no other account.
	let mut copy = Browser {
		cookies: browser.cookies.iter().filter(|(k, _)| k != "ev_accounts").cloned().collect(),
	};
	assert_eq!(s.post("/auth/logout", ORIGIN, json!({}), &mut copy).await.status, StatusCode::OK);

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(a.as_str()));
	assert!(others(&now).is_empty());
}

#[tokio::test]
async fn the_scope_sign_out_page_can_end_one_account() {
	let s = fixture!();
	let (a, b) = (address("first"), address("second"));
	let mut browser = Browser::default();
	sign_in(&s, &a, &mut browser).await;
	sign_in(&s, &b, &mut browser).await;
	let b_id = session(&s, &mut browser).await["user"]["userId"].as_str().unwrap().to_owned();
	let csrf = browser.get("ev_csrf").unwrap().to_owned();

	let page = s
		.get(&format!("/auth/logout/confirm?return_to=https%3A%2F%2Fevinvest.test%2F&account={b_id}"), &mut browser)
		.await;
	assert_eq!(page.status, StatusCode::OK);
	let form = format!("csrf={csrf}&return_to=https%3A%2F%2Fevinvest.test%2F&account={b_id}");
	let request = Request::builder()
		.method(Method::POST)
		.uri("/auth/logout/confirm")
		.header(header::ORIGIN, ORIGIN)
		.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
		.header(header::COOKIE, browser.header());
	let confirmed = s.router.clone().oneshot(request.body(Body::from(form)).unwrap()).await.unwrap();
	assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
	browser.absorb(confirmed.headers());

	let now = session(&s, &mut browser).await;
	assert_eq!(active(&now), Some(a.as_str()));
	assert!(others(&now).is_empty());
}
