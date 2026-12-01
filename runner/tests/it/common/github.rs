//! A stand-in GitHub App: the authorization-code and refresh grants of the token endpoint,
//! `/user`, `/user/emails` and the grant revocation, with the knobs the suites turn —
//! who a code signs in, how long an access token lives, a revoked grant, a renamed login.

use std::{
	collections::HashMap,
	sync::{Arc, Mutex},
};

use axum::{
	Form, Json, Router,
	extract::{Path, State},
	http::{HeaderMap, StatusCode, header},
	routing::{delete, get, post},
};
use concierge::{connections::Custody, infrastructure::connections::PgConnections};
use evconcierge_auth::{OAuthClientConfig, github::GithubOauth, oauth::OAuthProvider};
use serde_json::{Value, json};

pub const CLIENT_ID: &str = "gh-client";

#[derive(Clone)]
pub struct Person {
	pub id: u64,
	pub login: String,
	pub name: Option<String>,
	pub emails: Value,
}

#[derive(Clone)]
pub struct Github {
	world: Arc<Mutex<World>>,
	pub base: String,
}
impl Github {
	pub async fn start() -> Self {
		let world = Arc::new(Mutex::new(World {
			access_ttl: 28_800,
			..World::default()
		}));
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let base = format!("http://{}", listener.local_addr().unwrap());
		let app = Router::new()
			.route("/login/oauth/access_token", post(token))
			.route("/user", get(user))
			.route("/user/emails", get(emails))
			.route("/applications/{client}/grant", delete(revoke))
			.with_state(world.clone());
		tokio::spawn(async move { axum::serve(listener, app).await });
		Self { world, base }
	}

	fn config() -> OAuthClientConfig {
		OAuthClientConfig {
			client_id: CLIENT_ID.into(),
			client_secret: "gh-secret".into(),
		}
	}

	pub fn provider(&self) -> OAuthProvider {
		OAuthProvider::github_at(&Self::config(), &format!("{}/login/oauth/access_token", self.base), &self.base)
	}

	/// The custody of the suites' connections, under a throwaway seal key.
	pub async fn custody(&self, pool: &sqlx::PgPool) -> Arc<Custody> {
		let oauth = GithubOauth::at(&Self::config(), &format!("{}/login/oauth/access_token", self.base), &self.base);
		Arc::new(
			Custody::try_new(super::web::seal("CONNECTION_SEAL_KEY_FILE"), Arc::new(PgConnections::new(pool.clone())), oauth)
				.await
				.unwrap(),
		)
	}

	/// `code` will sign `person` in.
	pub fn will_answer(&self, code: &str, person: Person) {
		let mut world = self.world.lock().unwrap();
		world.codes.insert(code.to_owned(), person.id);
		world.people.insert(person.id, person);
	}

	/// How long access tokens minted from now on live.
	pub fn access_ttl(&self, secs: i64) {
		self.world.lock().unwrap().access_ttl = secs;
	}

	/// The person took the app's authorization back on GitHub: every token of theirs is dead.
	pub fn revoke(&self, id: u64) {
		let mut world = self.world.lock().unwrap();
		world.refresh.retain(|_, who| *who != id);
		world.access.retain(|_, who| *who != id);
	}

	pub fn rename(&self, id: u64, login: &str) {
		self.world.lock().unwrap().people.get_mut(&id).unwrap().login = login.to_owned();
	}

	pub fn refreshes(&self) -> u32 {
		self.world.lock().unwrap().refreshes
	}

	pub fn revoked_grants(&self) -> Vec<String> {
		self.world.lock().unwrap().revoked_grants.clone()
	}

	/// Whether `token` is an access token GitHub would honour.
	pub fn honours(&self, token: &str) -> bool {
		self.world.lock().unwrap().access.contains_key(token)
	}
}

#[derive(Default)]
struct World {
	/// Authorization code → who it signs in.
	codes: HashMap<String, u64>,
	people: HashMap<u64, Person>,
	/// Live access token → person.
	access: HashMap<String, u64>,
	/// Live refresh token → person. A spent or revoked one is gone.
	refresh: HashMap<String, u64>,
	access_ttl: i64,
	refreshes: u32,
	revoked_grants: Vec<String>,
	minted: u64,
}

fn mint(world: &mut World, who: u64) -> Value {
	world.minted += 1;
	let (access, refresh) = (format!("ghu_{}_{who}", world.minted), format!("ghr_{}_{who}", world.minted));
	world.access.insert(access.clone(), who);
	world.refresh.insert(refresh.clone(), who);
	json!({
		"access_token": access,
		"expires_in": world.access_ttl,
		"refresh_token": refresh,
		"refresh_token_expires_in": 15_897_600,
		"token_type": "bearer",
	})
}

async fn token(State(world): State<Arc<Mutex<World>>>, Form(form): Form<HashMap<String, String>>) -> Json<Value> {
	let mut world = world.lock().unwrap();
	if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
		world.refreshes += 1;
		return Json(match world.refresh.remove(form.get("refresh_token").map_or("", String::as_str)) {
			Some(who) => mint(&mut world, who),
			None => json!({ "error": "bad_refresh_token" }),
		});
	}
	let verifier = form.get("code_verifier").is_some_and(|v| !v.is_empty());
	match world.codes.remove(form.get("code").map_or("", String::as_str)) {
		Some(who) if verifier => Json(mint(&mut world, who)),
		_ => Json(json!({ "error": "bad_verification_code" })),
	}
}

fn bearer(headers: &HeaderMap) -> String {
	headers.get(header::AUTHORIZATION).unwrap().to_str().unwrap().trim_start_matches("Bearer ").to_owned()
}

async fn user(State(world): State<Arc<Mutex<World>>>, headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
	let world = world.lock().unwrap();
	let who = world.access.get(&bearer(&headers)).ok_or(StatusCode::UNAUTHORIZED)?;
	let person = &world.people[who];
	Ok(Json(json!({ "id": person.id, "login": person.login, "name": person.name })))
}

async fn emails(State(world): State<Arc<Mutex<World>>>, headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
	let world = world.lock().unwrap();
	let who = world.access.get(&bearer(&headers)).ok_or(StatusCode::UNAUTHORIZED)?;
	Ok(Json(world.people[who].emails.clone()))
}

async fn revoke(State(world): State<Arc<Mutex<World>>>, Path(client): Path<String>, Json(body): Json<Value>) -> StatusCode {
	assert_eq!(client, CLIENT_ID);
	let mut world = world.lock().unwrap();
	let token = body["access_token"].as_str().unwrap().to_owned();
	if let Some(who) = world.access.get(&token).copied() {
		world.refresh.retain(|_, w| *w != who);
		world.access.retain(|_, w| *w != who);
	}
	world.revoked_grants.push(token);
	StatusCode::NO_CONTENT
}
