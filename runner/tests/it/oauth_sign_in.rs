//! A whole provider sign-in through the web router — redirect out, callback in — against a
//! stand-in GitHub, so the arm's own rules (numeric id as subject, the PRIMARY email and
//! GitHub's word on whether it is verified) and the account resolution behind them are
//! exercised end to end.

use std::{collections::HashMap, sync::Arc};

use axum::{
	Router,
	body::Body,
	http::{Request, StatusCode, header},
};
use concierge::{
	infrastructure::{governance::PgGovernance, kyc::cases::PgKycCases, notifications::PgNotifications, scopes::PgScopes, users::PgUsers},
	ports::UserDirectoryRepository,
	web::{self, ConnectionDeps, KycDeps, allowlist::SignInAllowlist},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
	common,
	common::github::{Github, Person},
};

const ORIGIN: &str = "https://evinvest.test";

struct Fx {
	router: Router,
	db: common::Db,
	users: Arc<PgUsers>,
	github: Github,
}
impl Fx {
	/// GitHub will answer `code` with this numeric id and these `/user/emails`.
	fn will_answer(&self, code: &str, id: u64, emails: Value) {
		self.github.will_answer(
			code,
			Person {
				id,
				login: "octo".into(),
				name: None,
				emails,
			},
		);
	}

	/// Run the redirect out and the callback in. Returns where the browser lands and the
	/// cookies it holds afterwards.
	async fn sign_in(&self, code: &str) -> (String, HashMap<String, String>) {
		self.sign_in_returning(code, "/cabinet").await
	}

	async fn login(&self, return_to: &str) -> axum::response::Response {
		let query = form_urlencoded::Serializer::new(String::new())
			.append_pair("provider", "github")
			.append_pair("returnTo", return_to)
			.finish();
		self.router
			.clone()
			.oneshot(Request::get(format!("/auth/login?{query}")).body(Body::empty()).unwrap())
			.await
			.unwrap()
	}

	async fn sign_in_returning(&self, code: &str, return_to: &str) -> (String, HashMap<String, String>) {
		let out = self.login(return_to).await;
		assert_eq!(out.status(), StatusCode::SEE_OTHER);
		let location = out.headers()[header::LOCATION].to_str().unwrap().to_owned();
		assert!(location.contains("/login/oauth/authorize?"), "{location}");
		assert!(location.contains("code_challenge_method=S256"));
		let state = url_param(&location, "state");
		let tx = cookies(out.headers())["ev_oauth_tx"].clone();

		let back = self
			.router
			.clone()
			.oneshot(
				Request::get(format!("/callback/auth/github?code={code}&state={state}"))
					.header(header::COOKIE, format!("ev_oauth_tx={tx}"))
					.body(Body::empty())
					.unwrap(),
			)
			.await
			.unwrap();
		(back.headers()[header::LOCATION].to_str().unwrap().to_owned(), cookies(back.headers()))
	}

	async fn github_account(&self, id: u64) -> Option<Uuid> {
		sqlx::query_scalar("SELECT user_id FROM user_identities WHERE provider = 'github' AND subject = $1")
			.bind(id.to_string())
			.fetch_optional(&self.db.pool)
			.await
			.unwrap()
	}
}

async fn setup() -> Option<Fx> {
	let db = common::Db::migrated().await?;
	let pool = db.pool.clone();
	let users = Arc::new(PgUsers::new(pool.clone()));

	let github = Github::start().await;
	let mut sign_in = common::inert_sign_in(&pool);
	sign_in.providers.github = Some(github.provider());
	sign_in.connections = Some(ConnectionDeps {
		custody: github.custody(&pool),
		github_app_slug: None,
	});
	// The seeded registry: `invest` lands on `/cabinet`, `sa` on `/` and `/auth/login`.
	sign_in.allowlist = Arc::new(SignInAllowlist::live(Arc::new(PgScopes::new(pool.clone())), ORIGIN).await.expect("read the scope registry"));
	let state = web::WebState::try_new(
		common::signing_auth(users.clone()).await,
		ORIGIN.to_string(),
		false,
		sign_in,
		KycDeps {
			users: users.clone(),
			cases: Arc::new(PgKycCases::new(pool.clone())),
			notifications: Arc::new(PgNotifications::new(pool.clone())),
			announcer: common::announcer(&pool),
			notice_links: common::notice_links(),
			governance: Arc::new(PgGovernance::new(pool.clone())),
			provider: None,
			support_email: "support@evinvest.test".into(),
			case_ttl_secs: 86_400,
		},
		None,
	)
	.await
	.expect("build the web state");
	Some(Fx {
		router: web::router(state),
		db,
		users,
		github,
	})
}

macro_rules! fixture {
	() => {
		match setup().await {
			Some(fx) => fx,
			None => return,
		}
	};
}

fn cookies(headers: &axum::http::HeaderMap) -> HashMap<String, String> {
	headers
		.get_all(header::SET_COOKIE)
		.iter()
		.filter_map(|raw| raw.to_str().unwrap().split(';').next().unwrap().split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
		.filter(|(_, v)| !v.is_empty())
		.collect()
}

fn url_param(url: &str, name: &str) -> String {
	let query = url.split_once('?').unwrap().1;
	form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == name).unwrap().1.into_owned()
}

fn github_id() -> u64 {
	u64::from(Uuid::new_v4().as_fields().0)
}

fn address(tag: &str) -> String {
	format!("{tag}-{}@example.com", Uuid::new_v4().simple())
}

#[tokio::test]
async fn github_signs_in_by_its_numeric_id_and_primary_address() {
	let fx = fixture!();
	let (id, email) = (github_id(), address("gh"));
	let code = format!("code-{}", Uuid::new_v4().simple());
	fx.will_answer(
		&code,
		id,
		json!([
			{ "email": address("secondary"), "primary": false, "verified": true },
			{ "email": email, "primary": true, "verified": true },
		]),
	);
	let (landed, jar) = fx.sign_in(&code).await;
	assert_eq!(landed, "/cabinet");
	assert!(jar.contains_key("ev_session"));
	assert!(jar.contains_key("ev_access"));

	let account = fx.github_account(id).await.expect("the id is linked");
	let user = fx.users.find_by_id(domain::users::UserId::from_raw(account)).await.unwrap().unwrap();
	assert_eq!(user.email().as_str(), email, "the primary address, not the first one listed");
	assert!(user.email_verified(), "GitHub verified it");
}

#[tokio::test]
async fn github_joins_the_account_its_verified_address_already_opens() {
	let fx = fixture!();
	let existing = fx.users.resolve(common::google("before-github", true), 0).await.unwrap();
	let id = github_id();
	let code = format!("code-{}", Uuid::new_v4().simple());
	fx.will_answer(&code, id, json!([{ "email": existing.email().as_str(), "primary": true, "verified": true }]));
	fx.sign_in(&code).await;
	assert_eq!(fx.github_account(id).await, Some(existing.id().raw()));
}

#[tokio::test]
async fn an_unverified_github_address_opens_a_separate_account() {
	let fx = fixture!();
	let existing = fx.users.resolve(common::google("unverified-github", true), 0).await.unwrap();
	let id = github_id();
	let code = format!("code-{}", Uuid::new_v4().simple());
	fx.will_answer(&code, id, json!([{ "email": existing.email().as_str(), "primary": true, "verified": false }]));
	fx.sign_in(&code).await;
	let account = fx.github_account(id).await.expect("linked to something");
	assert_ne!(account, existing.id().raw(), "an address GitHub did not verify proves nothing");
}

#[tokio::test]
async fn a_refused_code_lands_back_signed_out() {
	let fx = fixture!();
	let (landed, jar) = fx.sign_in("never-issued").await;
	assert_eq!(landed, "/cabinet?auth_error=exchange");
	assert!(!jar.contains_key("ev_session"));
}

#[tokio::test]
async fn a_sign_in_started_on_a_scope_host_lands_back_on_it() {
	let fx = fixture!();
	let code = format!("code-{}", Uuid::new_v4().simple());
	fx.will_answer(&code, github_id(), json!([{ "email": address("scope"), "primary": true, "verified": true }]));

	let (landing, cookies) = fx.sign_in_returning(&code, "https://invest.evinvest.ltd/cabinet").await;

	assert_eq!(landing, "https://invest.evinvest.ltd/cabinet");
	assert!(cookies.contains_key("ev_session"), "the session is opened on this origin whatever the landing");
}

#[tokio::test]
async fn a_failed_trip_lands_back_on_the_scope_host_with_the_reason() {
	let fx = fixture!();
	let out = fx.login("https://sa.evinvest.ltd/").await;
	assert_eq!(out.status(), StatusCode::SEE_OTHER);
	let state = url_param(out.headers()[header::LOCATION].to_str().unwrap(), "state");
	let tx = cookies(out.headers())["ev_oauth_tx"].clone();

	let back = fx
		.router
		.clone()
		.oneshot(
			Request::get(format!("/callback/auth/github?error=access_denied&state={state}"))
				.header(header::COOKIE, format!("ev_oauth_tx={tx}"))
				.body(Body::empty())
				.unwrap(),
		)
		.await
		.unwrap();

	assert_eq!(back.headers()[header::LOCATION], "https://sa.evinvest.ltd/?auth_error=denied");
}

/// Anything absolute (with a scheme) that is not a scope origin plus one of THAT scope's
/// return paths is refused before the provider is involved — `returnTo` must never be an
/// open redirect.
#[tokio::test]
async fn an_absolute_return_to_outside_the_registry_is_refused() {
	let fx = fixture!();
	for target in [
		"https://evil.example/",
		"https://invest.evinvest.ltd",
		"https://invest.evinvest.ltd/elsewhere",
		"https://invest.evinvest.ltd/cabinet/",
		"https://invest.evinvest.ltd/cabinet?next=https://evil.example",
		"https://invest.evinvest.ltd/cabinet#x",
		"https://invest.evinvest.ltd.evil.example/cabinet",
		"https://sa.evinvest.ltd/cabinet",
		"https://evinvest.ltd/cabinet",
		"http://invest.evinvest.ltd/cabinet",
		"https://evinvest.test.evil.example/cabinet",
		"https://evinvest.test@evil.example/cabinet",
		"https://evinvest.test:8443/cabinet",
		"HTTPS://evil.example/",
	] {
		let out = fx.login(target).await;
		assert_eq!(out.status(), StatusCode::BAD_REQUEST, "{target}");
		assert!(!out.headers().contains_key(header::SET_COOKIE), "{target}: no transaction is opened for a refused target");
	}
}

/// What worked before the registry keeps working: a value that is not an `http(s)` URL —
/// empty, relative, or another scheme — lands on `/` silently, as it always did, instead
/// of failing the sign-in.
#[tokio::test]
async fn a_relative_or_empty_return_to_still_lands_on_the_root() {
	let fx = fixture!();
	for target in ["", "cabinet", "//evil.example/cabinet", "/\\evil.example", "javascript:alert(1)", "foo:bar", "section:wallet"] {
		let code = format!("code-{}", Uuid::new_v4().simple());
		fx.will_answer(&code, github_id(), json!([{ "email": address("relative"), "primary": true, "verified": true }]));
		let (landing, _) = fx.sign_in_returning(&code, target).await;
		assert_eq!(landing, "/", "{target:?}");
	}
}

/// An absolute URL on this plane's own origin is a same-origin path, and lands there.
#[tokio::test]
async fn an_absolute_return_to_on_the_public_origin_lands_on_its_path() {
	let fx = fixture!();
	for (target, landing) in [
		(format!("{ORIGIN}/cabinet?tab=wallet"), "/cabinet?tab=wallet"),
		(ORIGIN.to_owned(), "/"),
		(format!("{ORIGIN}//evil.example"), "/"),
	] {
		let code = format!("code-{}", Uuid::new_v4().simple());
		fx.will_answer(&code, github_id(), json!([{ "email": address("public"), "primary": true, "verified": true }]));
		assert_eq!(fx.sign_in_returning(&code, &target).await.0, landing, "{target}");
	}
}
