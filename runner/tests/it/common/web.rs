//! A browser against the auth web surface: the router over a real Postgres and Redis, a
//! Turnstile that passes the token `human`, the live scope allowlist, and a cookie jar.

use std::sync::{Arc, OnceLock};

use axum::{
	Router,
	body::Body,
	http::{HeaderMap, Method, Request, StatusCode, header},
};
use concierge::{
	infrastructure::{governance::PgGovernance, kyc::cases::PgKycCases, notifications::PgNotifications, scopes::PgScopes, users::PgUsers},
	web::{self, KycDeps, allowlist::SignInAllowlist},
};
use serde_json::Value;
use tower::ServiceExt;

pub const ORIGIN: &str = super::WEBAUTHN_ORIGIN;
/// Seeded by migration 0031.
pub const INVEST: &str = "https://invest.evinvest.ltd";

pub struct Surface {
	pub router: Router,
	pub db: Arc<super::Db>,
	second_factor: bool,
}
impl Surface {
	/// Another replica over the same database: its own ceremonies and limiters, no step-up.
	pub async fn replica(&self) -> Surface {
		build(self.db.clone(), None, self.second_factor, |_| {}).await
	}

	/// A request as `browser` sends it from `origin`: its cookies, and the CSRF header
	/// whenever it can read the CSRF cookie (`with_csrf`).
	pub async fn send(&self, method: Method, path: &str, origin: &str, body: Option<Value>, browser: &mut Browser, with_csrf: bool) -> Answer {
		let mut request = Request::builder().method(method).uri(path).header(header::ORIGIN, origin);
		if !browser.cookies.is_empty() {
			request = request.header(header::COOKIE, browser.header());
		}
		if with_csrf && let Some(csrf) = browser.get("ev_csrf") {
			request = request.header("x-ev-csrf", csrf.to_owned());
		}
		if body.is_some() {
			request = request.header(header::CONTENT_TYPE, "application/json");
		}
		let response = self
			.router
			.clone()
			.oneshot(request.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap())
			.await
			.unwrap();
		browser.absorb(response.headers());
		let (status, headers) = (response.status(), response.headers().clone());
		let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
		Answer {
			status,
			headers,
			body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
		}
	}

	pub async fn post(&self, path: &str, origin: &str, body: Value, browser: &mut Browser) -> Answer {
		self.send(Method::POST, path, origin, Some(body), browser, true).await
	}

	/// A JSON `fetch` a page on `origin` makes with the browser's cookies: marked
	/// `Sec-Fetch-Site: same-site` by the browser, and carrying no CSRF header, which a page
	/// off `PUBLIC_ORIGIN` cannot read.
	pub async fn page_post(&self, path: &str, origin: &str, body: Value, browser: &mut Browser) -> Answer {
		let mut request = Request::builder()
			.method(Method::POST)
			.uri(path)
			.header(header::ORIGIN, origin)
			.header("sec-fetch-site", "same-site")
			.header(header::CONTENT_TYPE, "application/json");
		if !browser.cookies.is_empty() {
			request = request.header(header::COOKIE, browser.header());
		}
		let response = self.router.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
		browser.absorb(response.headers());
		let (status, headers) = (response.status(), response.headers().clone());
		let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
		Answer {
			status,
			headers,
			body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
		}
	}

	pub async fn get(&self, path: &str, browser: &mut Browser) -> Answer {
		self.send(Method::GET, path, ORIGIN, None, browser, false).await
	}

	/// The plaintext of the newest code of `purpose` (`login`, `verify`) queued for `email`.
	pub async fn mailed_code(&self, email: &str, purpose: &str) -> String {
		sqlx::query_scalar("SELECT payload->>'code' FROM notification_deliveries WHERE kind = 'email_code' AND recipient = $1 AND payload->>'purpose' = $2 ORDER BY id DESC LIMIT 1")
			.bind(email)
			.bind(purpose)
			.fetch_one(&self.db.pool)
			.await
			.expect("a code was queued")
	}

	/// Sign in with an emailed code from this plane's origin.
	pub async fn sign_in_with_code(&self, email: &str, browser: &mut Browser) -> Answer {
		let asked = self
			.post(
				"/auth/code/request",
				ORIGIN,
				serde_json::json!({ "email": email, "turnstileToken": "human" }),
				&mut Browser::default(),
			)
			.await;
		assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.body);
		let code = self.mailed_code(email, "login").await;
		self.post("/auth/code/verify", ORIGIN, serde_json::json!({ "email": email, "code": code }), browser).await
	}
}

pub async fn surface() -> Option<Surface> {
	Some(surface_on(Arc::new(super::Db::migrated().await?)).await)
}

/// [`surface`] over a database the test has already written to: the allowlist reads the
/// scope registry once, at construction.
pub async fn surface_on(db: Arc<super::Db>) -> Surface {
	build(db, None, false, |_| {}).await
}

/// [`surface`] with `/auth/second-factor/*` mounted under the suite's throwaway seal key,
/// which every surface of the suite shares, as replicas do.
pub async fn surface_with_second_factor(stepup: Option<web::stepup::StepupDeps>) -> Option<Surface> {
	Some(build(Arc::new(super::Db::migrated().await?), stepup, true, |_| {}).await)
}

/// [`surface_on`] with the sign-in dependencies `configure` adds: a provider, connections.
pub async fn surface_with(db: Arc<super::Db>, configure: impl FnOnce(&mut web::SignInDeps)) -> Surface {
	build(db, None, false, configure).await
}

/// A key read as the boot reads a seal key's file: the suite's one throwaway key.
pub fn seal() -> ev::accounts_server::Seal {
	let file = v_fixtures::Fixture::parse_with_default_path(seal_key(), "/seal.key").write_to_tempdir();
	ev::accounts_server::Seal::from_file(&file.path("seal.key")).expect("a fresh key file reads")
}

#[derive(Clone, Default)]
pub struct Browser {
	pub cookies: Vec<(String, String)>,
}
impl Browser {
	pub fn get(&self, name: &str) -> Option<&str> {
		self.cookies.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
	}

	pub fn header(&self) -> String {
		self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
	}

	pub fn absorb(&mut self, headers: &HeaderMap) {
		for raw in headers.get_all(header::SET_COOKIE) {
			let pair = raw.to_str().unwrap().split(';').next().unwrap();
			let (name, value) = pair.split_once('=').unwrap();
			self.cookies.retain(|(k, _)| k != name);
			if !value.is_empty() {
				self.cookies.push((name.to_owned(), value.to_owned()));
			}
		}
	}
}

pub struct Answer {
	pub status: StatusCode,
	pub headers: HeaderMap,
	pub body: Value,
}

pub fn address(tag: &str) -> String {
	format!("{tag}-{}@example.com", uuid::Uuid::new_v4().simple())
}

/// Age the session's sign-in by `secs` as if it were that old: the family's `auth_time`
/// in Redis, and the stored access token expired so the next read mints one carrying it.
/// `false` (the test returns) when no Redis is configured.
pub async fn age_session(browser: &Browser, secs: i64) -> bool {
	let Some(url) = std::env::var("REDIS_URL").ok().filter(|u| !u.is_empty()) else {
		return false;
	};
	let mut conn = redis::Client::open(url).unwrap().get_multiplexed_async_connection().await.unwrap();
	let key = format!("accounts:session:{}", browser.get("ev_session").unwrap());
	let stored: String = redis::cmd("GET").arg(&key).query_async(&mut conn).await.unwrap();
	let mut stored: Value = serde_json::from_str(&stored).unwrap();
	let family = stored["payload"]["refresh_token"].as_str().unwrap().split('.').next().unwrap().to_owned();
	let old = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 - secs;
	let _: () = redis::cmd("HSET")
		.arg(format!("refresh:fam:{family}"))
		.arg("auth_time")
		.arg(old)
		.query_async(&mut conn)
		.await
		.unwrap();
	stored["payload"]["access_expires_at"] = 0.into();
	let _: () = redis::cmd("SET").arg(&key).arg(stored.to_string()).arg("KEEPTTL").query_async(&mut conn).await.unwrap();
	true
}

/// 32 random bytes, as `SECOND_FACTOR_SEAL_KEY_FILE` holds them base64'd: one per process.
fn seal_key() -> &'static str {
	static KEY: OnceLock<String> = OnceLock::new();
	KEY.get_or_init(|| {
		use base64::{Engine, engine::general_purpose::STANDARD};
		let mut key = [0u8; 32];
		getrandom::fill(&mut key).unwrap();
		STANDARD.encode(key)
	})
}

async fn build(db: Arc<super::Db>, stepup: Option<web::stepup::StepupDeps>, second_factor: bool, configure: impl FnOnce(&mut web::SignInDeps)) -> Surface {
	let pool = db.pool.clone();
	let users = Arc::new(PgUsers::new(pool.clone()));
	let mut sign_in = super::sign_in_with_turnstile(&pool, &super::stub_turnstile().await);
	sign_in.stepup = stepup;
	sign_in.second_factor = second_factor.then(|| web::second_factor::SecondFactorDeps {
		seal: seal(),
		store: Arc::new(concierge::infrastructure::second_factors::PgSecondFactors::new(pool.clone())),
	});
	sign_in.allowlist = Arc::new(SignInAllowlist::live(Arc::new(PgScopes::new(pool.clone())), ORIGIN).await.expect("read the scope registry"));
	configure(&mut sign_in);
	let state = web::WebState::try_new(
		super::signing_auth(users.clone()).await,
		ORIGIN.to_string(),
		false,
		sign_in,
		KycDeps {
			users,
			cases: Arc::new(PgKycCases::new(pool.clone())),
			notifications: Arc::new(PgNotifications::new(pool.clone())),
			announcer: super::announcer(&pool),
			notice_links: super::notice_links(),
			governance: Arc::new(PgGovernance::new(pool.clone())),
			provider: None,
			support_email: "support@evinvest.test".into(),
			case_ttl_secs: 86_400,
		},
		None,
	)
	.await
	.expect("build the web state");
	Surface {
		router: web::router(state),
		db,
		second_factor,
	}
}
