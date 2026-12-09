//! Account connections (`docs/CONNECTIONS.md`) end to end against a stand-in GitHub App: a
//! GitHub sign-in and the account page's "connect" record a grant on the identity, the
//! `ConnectionService` brokers it to a staff tool's backend, and the stream says what moved.

use std::sync::Arc;

use axum::{
	body::Body,
	http::{Method, Request, StatusCode, header},
};
use concierge::{
	connections::Connections,
	infrastructure::{connections::PgConnections, relying_parties::PgRelyingParties, users::PgUsers},
	ports::UserDirectoryRepository,
	service_caller::ServiceCallers,
	web::ConnectionDeps,
};
use domain::{
	auth::{ProvenIdentity, Provider},
	authz::Role,
	users::{Email, UserId},
};
use evconcierge_contracts::concierge::v1::{
	Connection, ConnectionProvider, ConnectionState, ConnectionToken, GetConnectionTokenRequest, ListConnectionsRequest, PullConnectionEventsRequest, PullConnectionEventsResponse,
	connection_service_server::ConnectionService,
};
use serde_json::{Value, json};
use tonic::{Code, Status};
use tower::ServiceExt;
use uuid::Uuid;

use crate::common::{
	self,
	github::{Github, Person},
	web::{Browser, ORIGIN, Surface, address, age_session},
};

const TEDI_SECRET: &str = "tedi-secret-0123456789-0123456789-0123";
const SA_SECRET: &str = "sa-secret-0123456789-0123456789-012345";
const BRIDGE: &str = "connections-bridge-token";

const CONSENT: &str = "/auth/connections/consent";

#[derive(Clone, Copy)]
enum As {
	Tedi,
	Sa,
	Bridge,
	WrongSecret,
}

fn request<T>(message: T, caller: As) -> tonic::Request<T> {
	let mut request = tonic::Request::new(message);
	let (client, secret) = match caller {
		As::Tedi => (Some("tedi"), TEDI_SECRET),
		As::Sa => (Some("sa"), SA_SECRET),
		As::Bridge => (None, BRIDGE),
		As::WrongSecret => (Some("tedi"), "not-the-secret"),
	};
	let metadata = request.metadata_mut();
	if let Some(client) = client {
		metadata.insert("x-ev-client-id", client.parse().unwrap());
	}
	metadata.insert("authorization", format!("Bearer {secret}").parse().unwrap());
	request
}

struct Fx {
	surface: Surface,
	github: Github,
	service: Connections,
	users: Arc<PgUsers>,
}
impl Fx {
	fn pool(&self) -> &sqlx::PgPool {
		&self.surface.db.pool
	}

	/// The callback of a trip whose consent page is `authorize`, answered as `person`.
	/// Returns where the browser lands.
	async fn come_back(&self, authorize: &str, person: &Person, browser: &mut Browser) -> String {
		let code = format!("code-{}", Uuid::new_v4().simple());
		self.github.will_answer(&code, person.clone());
		let back = self.surface.get(&format!("/callback/auth/github?code={code}&state={}", param(authorize, "state")), browser).await;
		assert_eq!(back.status, StatusCode::SEE_OTHER);
		back.headers[header::LOCATION].to_str().unwrap().to_owned()
	}

	async fn github_sign_in(&self, person: &Person, browser: &mut Browser) -> String {
		let out = self.surface.get("/auth/login?provider=github&returnTo=%2Fcabinet", browser).await;
		assert_eq!(out.status, StatusCode::SEE_OTHER);
		let authorize = out.headers[header::LOCATION].to_str().unwrap().to_owned();
		assert!(!authorize.contains("scope="), "a GitHub App asks for no scope: {authorize}");
		self.come_back(&authorize, person, browser).await
	}

	/// A signed-in staff account whose GitHub grant is recorded.
	async fn staff_connected(&self, tag: &str) -> (UserId, Person) {
		let person = person(tag, true);
		assert_eq!(self.github_sign_in(&person, &mut Browser::default()).await, "/cabinet");
		let user = self.account_of(&person).await.expect("signed in");
		self.users.set_role(user, Role::Operator).await.unwrap();
		(user, person)
	}

	async fn account_of(&self, person: &Person) -> Option<UserId> {
		sqlx::query_scalar::<_, Uuid>("SELECT user_id FROM user_identities WHERE provider = 'github' AND subject = $1")
			.bind(person.id.to_string())
			.fetch_optional(self.pool())
			.await
			.unwrap()
			.map(UserId::from_raw)
	}

	async fn token(&self, user: UserId, force_refresh: bool, caller: As) -> Result<ConnectionToken, Status> {
		let message = GetConnectionTokenRequest {
			user_id: user.to_string(),
			provider: ConnectionProvider::Github.into(),
			force_refresh,
		};
		self.service.get_connection_token(request(message, caller)).await.map(tonic::Response::into_inner)
	}

	async fn list(&self, user: UserId, caller: As) -> Result<Vec<Connection>, Status> {
		let message = ListConnectionsRequest { user_id: user.to_string() };
		Ok(self.service.list_connections(request(message, caller)).await?.into_inner().connections)
	}

	async fn pull(&self, after_position: i64, limit: u32, caller: As) -> Result<PullConnectionEventsResponse, Status> {
		let message = PullConnectionEventsRequest { after_position, limit };
		Ok(self.service.pull_connection_events(request(message, caller)).await?.into_inner())
	}

	/// `(state, login)` of every stream row about `person`, oldest first.
	async fn events_of(&self, person: &Person) -> Vec<(String, Option<String>)> {
		sqlx::query_as("SELECT state, login FROM connection_events WHERE provider = 'github' AND subject = $1 ORDER BY position")
			.bind(person.id.to_string())
			.fetch_all(self.pool())
			.await
			.unwrap()
	}

	async fn methods(&self, browser: &mut Browser) -> Value {
		let answer = self.surface.get("/auth/methods", browser).await;
		assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
		answer.body
	}

	async fn connect(&self, browser: &mut Browser) -> common::web::Answer {
		self.surface.post("/auth/connections/connect", ORIGIN, json!({ "provider": "github" }), browser).await
	}
}

async fn setup() -> Option<Fx> {
	let db = Arc::new(common::Db::migrated().await?);
	let pool = db.pool.clone();
	let github = Github::start().await;
	let custody = github.custody(&pool);
	let provider = github.provider();
	let surface = common::web::surface_with(db.clone(), |sign_in| {
		sign_in.providers.github = Some(provider);
		sign_in.connections = Some(ConnectionDeps {
			custody: custody.clone(),
			github_app_slug: Some("ev-team".into()),
		});
	})
	.await;
	// A client brokered GitHub by both rules, as a reviewed migration registers one.
	sqlx::raw_sql(
		"INSERT INTO tenants (id, namespace, granting_seats_hold_all, created_at, display_name) VALUES ('team', 'team', FALSE, 0, 'Team tasks');
		 INSERT INTO rp_clients (client_id, audience, redirect_uris, tenant_id, created_at, staff_connection_providers, consent_connection_providers)
		 VALUES ('tedi', 'tedi', '{}', 'team', 0, ARRAY['github'], ARRAY['github']);",
	)
	.execute(&pool)
	.await
	.unwrap();
	for (client, secret) in [("tedi", TEDI_SECRET), ("sa", SA_SECRET)] {
		sqlx::query("UPDATE rp_clients SET secret_hash = sha256(convert_to($2, 'UTF8')), secret_set_at = 0 WHERE client_id = $1")
			.bind(client)
			.bind(secret)
			.execute(&pool)
			.await
			.unwrap();
	}
	let callers = ServiceCallers::new(Some(BRIDGE.into()), Arc::new(PgRelyingParties::new(pool.clone())));
	Some(Fx {
		surface,
		github,
		service: Connections::new(callers, Arc::new(PgConnections::new(pool.clone())), Some(custody), ORIGIN.to_owned()),
		users: Arc::new(PgUsers::new(pool)),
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

fn person(tag: &str, verified: bool) -> Person {
	let id = u64::from(Uuid::new_v4().as_fields().0);
	Person {
		id,
		login: format!("{tag}-{id}"),
		name: Some(format!("{tag} person")),
		emails: json!([{ "email": address(tag), "primary": true, "verified": verified }]),
	}
}

fn primary(person: &Person) -> String {
	person.emails[0]["email"].as_str().unwrap().to_owned()
}

fn param(url: &str, name: &str) -> String {
	let query = url.split_once('?').unwrap().1;
	form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == name).unwrap().1.into_owned()
}

fn state(connection: &Connection) -> ConnectionState {
	ConnectionState::try_from(connection.state).unwrap()
}

#[tokio::test]
async fn a_github_sign_in_records_the_connection_sealed() {
	let fx = fixture!();
	let person = person("record", true);
	assert_eq!(fx.github_sign_in(&person, &mut Browser::default()).await, "/cabinet");

	let (state, login, name, access, refresh): (String, Option<String>, Option<String>, Vec<u8>, Vec<u8>) =
		sqlx::query_as("SELECT state, login, display_name, access_sealed, refresh_sealed FROM user_identities WHERE provider = 'github' AND subject = $1")
			.bind(person.id.to_string())
			.fetch_one(fx.pool())
			.await
			.unwrap();
	assert_eq!(
		(state.as_str(), login.as_deref(), name.as_deref()),
		("active", Some(person.login.as_str()), person.name.as_deref())
	);
	for sealed in [&access, &refresh] {
		assert!(!sealed.windows(4).any(|w| w == b"ghu_" || w == b"ghr_"), "a token is never stored in the clear");
	}
	assert_eq!(
		fx.events_of(&person).await,
		[("linked".to_owned(), None), ("active".to_owned(), Some(person.login.clone()))],
		"the link, then the grant on the same row: two snapshots of one connection"
	);
}

#[tokio::test]
async fn an_identity_linked_before_connections_signs_in_and_is_granted_on_its_next_sign_in() {
	let fx = fixture!();
	let person = person("before", true);
	let account = fx
		.users
		.resolve(
			ProvenIdentity {
				provider: Some((Provider::Github, person.id.to_string())),
				email: Email::parse(&primary(&person)).unwrap(),
				email_proven: true,
			},
			0,
		)
		.await
		.unwrap()
		.id();
	fx.users.set_role(account, Role::Operator).await.unwrap();

	let listed = fx.list(account, As::Tedi).await.unwrap();
	assert_eq!(listed.len(), 1);
	assert_eq!((state(&listed[0]), listed[0].verified_at, listed[0].lapses_at), (ConnectionState::Linked, 0, 0));
	let refused = fx.token(account, false, As::Tedi).await.unwrap_err();
	assert_eq!((refused.code(), refused.message()), (Code::FailedPrecondition, "not_authorized"));

	fx.github_sign_in(&person, &mut Browser::default()).await;
	assert_eq!(fx.account_of(&person).await, Some(account), "the same row, no new account");
	let token = fx.token(account, false, As::Tedi).await.expect("granted now");
	assert!(fx.github.honours(&token.access_token));
	let connection = token.connection.unwrap();
	assert_eq!((state(&connection), connection.login.as_str()), (ConnectionState::Active, person.login.as_str()));
}

#[tokio::test]
async fn the_broker_serves_staff_through_a_client_listing_the_provider_only() {
	let fx = fixture!();
	let (staff, _) = fx.staff_connected("staff").await;
	let investor = person("investor", true);
	fx.github_sign_in(&investor, &mut Browser::default()).await;
	let investor = fx.account_of(&investor).await.unwrap();

	let token = fx.token(staff, false, As::Tedi).await.expect("a staff account through tedi");
	assert!(fx.github.honours(&token.access_token));

	assert_eq!(fx.token(investor, false, As::Tedi).await.unwrap_err().message(), not_consented(), "an investor has not consented");
	assert!(fx.list(investor, As::Tedi).await.unwrap().is_empty(), "an investor reads as nobody");
	for (caller, code) in [(As::Sa, Code::PermissionDenied), (As::Bridge, Code::PermissionDenied), (As::WrongSecret, Code::Unauthenticated)] {
		assert_eq!(fx.token(staff, false, caller).await.unwrap_err().code(), code);
		assert_eq!(fx.list(staff, caller).await.unwrap_err().code(), code);
		assert_eq!(fx.pull(0, 10, caller).await.unwrap_err().code(), code);
	}

	sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
		.bind(staff.raw())
		.execute(fx.pool())
		.await
		.unwrap();
	assert_eq!(
		fx.token(staff, false, As::Tedi).await.unwrap_err().message(),
		not_consented(),
		"a held account loses brokered access at once"
	);
	assert!(fx.list(staff, As::Tedi).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_token_near_its_end_is_refreshed_once_however_many_ask() {
	let fx = fixture!();
	fx.github.access_ttl(300);
	let (staff, _) = fx.staff_connected("refresh").await;
	fx.github.access_ttl(28_800);
	let before = fx.github.refreshes();

	let (a, b) = tokio::join!(fx.token(staff, false, As::Tedi), fx.token(staff, false, As::Tedi));
	let (a, b) = (a.unwrap(), b.unwrap());
	assert_eq!(fx.github.refreshes(), before + 1, "the second caller waited for the first and took its token");
	assert_eq!(a.access_token, b.access_token);
	assert!(fx.github.honours(&a.access_token));

	let again = fx.token(staff, false, As::Tedi).await.unwrap();
	assert_eq!(
		(again.access_token.as_str(), fx.github.refreshes()),
		(a.access_token.as_str(), before + 1),
		"a long-lived token is handed out as stored"
	);

	let forced = fx.token(staff, true, As::Tedi).await.unwrap();
	assert_eq!(fx.github.refreshes(), before + 2, "force_refresh refreshes a valid token");
	assert_ne!(forced.access_token, a.access_token);
	assert!(fx.github.honours(&forced.access_token));
}

#[tokio::test]
async fn a_revoked_grant_breaks_the_connection_and_says_so() {
	let fx = fixture!();
	let (staff, person) = fx.staff_connected("revoked").await;
	fx.github.revoke(person.id);

	let refused = fx.token(staff, true, As::Tedi).await.unwrap_err();
	assert_eq!((refused.code(), refused.message()), (Code::FailedPrecondition, "connection_broken: revoked"));
	let listed = &fx.list(staff, As::Tedi).await.unwrap()[0];
	assert_eq!((state(listed), listed.broken_reason.as_str()), (ConnectionState::Broken, "revoked"));
	assert_eq!(fx.events_of(&person).await.last().unwrap().0, "broken");
}

#[tokio::test]
async fn a_lapsed_grant_reads_expired_without_asking_github() {
	let fx = fixture!();
	let (staff, person) = fx.staff_connected("lapsed").await;
	sqlx::query("UPDATE user_identities SET refresh_expires_at = 1 WHERE provider = 'github' AND subject = $1")
		.bind(person.id.to_string())
		.execute(fx.pool())
		.await
		.unwrap();
	let before = fx.github.refreshes();

	let listed = &fx.list(staff, As::Tedi).await.unwrap()[0];
	assert_eq!((state(listed), listed.broken_reason.as_str(), listed.lapses_at), (ConnectionState::Broken, "expired", 1));
	assert_eq!(fx.events_of(&person).await.last().unwrap().0, "active", "a read writes nothing");

	let refused = fx.token(staff, false, As::Tedi).await.unwrap_err();
	assert_eq!(refused.message(), "connection_broken: expired");
	assert_eq!(fx.github.refreshes(), before);
	assert_eq!(fx.events_of(&person).await.last().unwrap().0, "broken", "the broker's call writes it, and the stream hears");
}

#[tokio::test]
async fn a_rename_seen_on_refresh_is_an_event_and_a_rotation_alone_is_not() {
	let fx = fixture!();
	let (staff, person) = fx.staff_connected("rename").await;
	let seen = fx.events_of(&person).await.len();

	fx.token(staff, true, As::Tedi).await.unwrap();
	assert_eq!(fx.events_of(&person).await.len(), seen, "new tokens, nothing a consumer reads");

	fx.github.rename(person.id, "renamed-login");
	let token = fx.token(staff, true, As::Tedi).await.unwrap();
	assert_eq!(token.connection.unwrap().login, "renamed-login");
	assert_eq!(fx.events_of(&person).await.last().unwrap(), &("active".to_owned(), Some("renamed-login".to_owned())));
}

#[tokio::test]
async fn the_account_page_connects_github_to_the_signed_in_account() {
	let fx = fixture!();
	let mut browser = Browser::default();
	let email = address("connect");
	assert_eq!(fx.surface.sign_in_with_code(&email, &mut browser).await.status, StatusCode::OK);
	let account = UserId::from_raw(sqlx::query_scalar("SELECT id FROM users WHERE email = $1").bind(&email).fetch_one(fx.pool()).await.unwrap());

	let no_csrf = fx
		.surface
		.send(Method::POST, "/auth/connections/connect", ORIGIN, Some(json!({ "provider": "github" })), &mut browser, false)
		.await;
	assert_eq!((no_csrf.status, no_csrf.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("csrf")));
	let foreign = fx
		.surface
		.post("/auth/connections/connect", common::web::INVEST, json!({ "provider": "github" }), &mut browser)
		.await;
	assert_eq!((foreign.status, foreign.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("origin")));
	sqlx::query("UPDATE users SET email_verified = FALSE WHERE id = $1")
		.bind(account.raw())
		.execute(fx.pool())
		.await
		.unwrap();
	let unverified = fx.connect(&mut browser).await;
	assert_eq!((unverified.status, unverified.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("email_unverified")));
	sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
		.bind(account.raw())
		.execute(fx.pool())
		.await
		.unwrap();

	let mine = person("mine", false);
	let asked = fx.connect(&mut browser).await;
	assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
	let url = asked.body["url"].as_str().unwrap().to_owned();
	assert!(url.contains("/login/oauth/authorize?"), "{url}");
	assert_eq!(fx.come_back(&url, &mine, &mut browser).await, "/account?section=connections");
	assert_eq!(fx.account_of(&mine).await, Some(account), "on the signed-in account, whatever GitHub's address");
	let email_now: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
		.bind(account.raw())
		.fetch_one(fx.pool())
		.await
		.unwrap();
	assert_eq!(email_now, email, "the account's address is never touched by a connect");

	let methods = fx.methods(&mut browser).await;
	assert_eq!(methods["githubInstallUrl"], "https://github.com/apps/ev-team/installations/new");
	let listed = &methods["connections"][0];
	assert_eq!((listed["login"].as_str(), listed["state"].as_str()), (Some(mine.login.as_str()), Some("active")));
	assert_eq!(listed["usedBy"], json!([]), "no app is brokered an investor's connection");
	fx.users.set_role(account, Role::Operator).await.unwrap();
	assert_eq!(fx.methods(&mut browser).await["connections"][0]["usedBy"], json!(["Team tasks"]));

	let another = person("another", true);
	let url = fx.connect(&mut browser).await.body["url"].as_str().unwrap().to_owned();
	assert_eq!(fx.come_back(&url, &another, &mut browser).await, "/account?section=connections&auth_error=provider_taken");
	assert_eq!(fx.account_of(&another).await, None);

	let mut stranger = Browser::default();
	fx.surface.sign_in_with_code(&address("stranger"), &mut stranger).await;
	let url = fx.connect(&mut stranger).await.body["url"].as_str().unwrap().to_owned();
	assert_eq!(fx.come_back(&url, &mine, &mut stranger).await, "/account?section=connections&auth_error=identity_taken");
	assert_eq!(fx.account_of(&mine).await, Some(account), "an identity never moves between accounts");

	let switched = person("switched", true);
	let url = fx.connect(&mut stranger).await.body["url"].as_str().unwrap().to_owned();
	fx.surface.sign_in_with_code(&address("someone-else"), &mut stranger).await;
	assert_eq!(fx.come_back(&url, &switched, &mut stranger).await, "/account?section=connections&auth_error=session");
	assert_eq!(fx.account_of(&switched).await, None, "the browser is someone else's now");

	let same_mailbox = Person {
		emails: json!([{ "email": email, "primary": true, "verified": true }]),
		..person("same-mailbox", true)
	};
	assert_eq!(
		fx.github_sign_in(&same_mailbox, &mut Browser::default()).await,
		"/cabinet?auth_error=provider_taken",
		"the mailbox opens an account connected to another GitHub account"
	);
}

#[tokio::test]
async fn connecting_wants_a_fresh_sign_in() {
	let fx = fixture!();
	let mut browser = Browser::default();
	fx.surface.sign_in_with_code(&address("stale"), &mut browser).await;
	if !age_session(&browser, 600).await {
		return;
	}
	let stale = fx.connect(&mut browser).await;
	assert_eq!((stale.status, stale.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("reauth_required")));
	let removing = fx.surface.post("/auth/connections/remove", ORIGIN, json!({ "provider": "github" }), &mut browser).await;
	assert_eq!((removing.status, removing.body["error"].as_str()), (StatusCode::FORBIDDEN, Some("reauth_required")));
}

#[tokio::test]
async fn removing_drops_the_row_and_gives_the_grant_back_unless_it_is_the_only_way_in() {
	let fx = fixture!();
	let connected = person("remove", true);
	let mut browser = Browser::default();
	fx.github_sign_in(&connected, &mut browser).await;

	let removed = fx.surface.post("/auth/connections/remove", ORIGIN, json!({ "provider": "github" }), &mut browser).await;
	assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
	assert_eq!(fx.account_of(&connected).await, None);
	assert_eq!(fx.events_of(&connected).await.last().unwrap().0, "removed");
	assert_eq!(fx.github.revoked_grants().len(), 1, "GitHub was asked to take the grant back");
	let again = fx.surface.post("/auth/connections/remove", ORIGIN, json!({ "provider": "github" }), &mut browser).await;
	assert_eq!((again.status, again.body["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_connected")));

	let only = person("only-way-in", false);
	let mut browser = Browser::default();
	fx.github_sign_in(&only, &mut browser).await;
	let refused = fx.surface.post("/auth/connections/remove", ORIGIN, json!({ "provider": "github" }), &mut browser).await;
	assert_eq!((refused.status, refused.body["error"].as_str()), (StatusCode::CONFLICT, Some("last_method")));
	assert!(fx.account_of(&only).await.is_some());
}

#[tokio::test]
async fn the_stream_carries_what_the_client_may_see_at_read_time() {
	let fx = fixture!();
	let (staff, _) = fx.staff_connected("stream-staff").await;
	let investor = person("stream-investor", true);
	fx.github_sign_in(&investor, &mut Browser::default()).await;
	let investor_id = fx.account_of(&investor).await.unwrap();
	let google = fx.users.resolve(common::google("stream-google", true), 0).await.unwrap();
	fx.users.set_role(google.id(), Role::Operator).await.unwrap();
	let last: i64 = sqlx::query_scalar("SELECT max(position) FROM connection_events").fetch_one(fx.pool()).await.unwrap();

	let page = fx.pull(0, 0, As::Tedi).await.unwrap();
	assert!(!page.events.is_empty());
	assert!(page.events.iter().all(|e| e.user_id == staff.to_string()), "neither an investor's nor a google identity");
	assert_eq!(page.next_position, last, "the cursor is the maximum position scanned");

	let one = fx.pull(0, 1, As::Tedi).await.unwrap();
	assert_eq!(one.events.len(), 1);
	assert_eq!(one.next_position, one.events[0].position);
	let replay = fx.pull(one.events[0].position - 1, 1, As::Tedi).await.unwrap();
	assert_eq!(replay.events[0].event_id, one.events[0].event_id);

	fx.users.set_role(investor_id, Role::Operator).await.unwrap();
	let page = fx.pull(0, 0, As::Tedi).await.unwrap();
	assert!(page.events.iter().any(|e| e.user_id == investor_id.to_string()), "the seat is read at read time");
}

fn consent_query(client: &str, return_to: &str) -> String {
	form_urlencoded::Serializer::new(String::new())
		.append_pair("client_id", client)
		.append_pair("provider", "github")
		.append_pair("return_to", return_to)
		.finish()
}

/// `(status, Location, html)` of a page request as the browser makes it.
async fn page(fx: &Fx, request: axum::http::request::Builder, body: Body, browser: &mut Browser) -> (StatusCode, Option<String>, String) {
	let request = match browser.cookies.is_empty() {
		true => request,
		false => request.header(header::COOKIE, browser.header()),
	};
	let response = fx.surface.router.clone().oneshot(request.body(body).unwrap()).await.unwrap();
	browser.absorb(response.headers());
	let status = response.status();
	let location = response.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_owned());
	let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
	(status, location, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn consent_page(fx: &Fx, client: &str, return_to: &str, browser: &mut Browser) -> (StatusCode, Option<String>, String) {
	page(fx, Request::builder().uri(format!("{CONSENT}?{}", consent_query(client, return_to))), Body::empty(), browser).await
}

fn hidden(html: &str, name: &str) -> String {
	let marker = format!("name=\"{name}\" value=\"");
	let start = html.find(&marker).unwrap_or_else(|| panic!("no hidden {name} in {html}")) + marker.len();
	html[start..].split('"').next().unwrap().to_owned()
}

/// Open the consent page and press its button.
async fn consent(fx: &Fx, return_to: &str, browser: &mut Browser) -> (StatusCode, Option<String>, String) {
	let (status, _, html) = consent_page(fx, "tedi", return_to, browser).await;
	assert_eq!(status, StatusCode::OK, "{html}");
	let form = form_urlencoded::Serializer::new(String::new())
		.append_pair("csrf", &hidden(&html, "csrf"))
		.append_pair("client_id", &hidden(&html, "client_id"))
		.append_pair("provider", &hidden(&html, "provider"))
		.append_pair("return_to", &hidden(&html, "return_to"))
		.finish();
	let request = Request::builder()
		.method(Method::POST)
		.uri(CONSENT)
		.header(header::ORIGIN, ORIGIN)
		.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
	page(fx, request, Body::from(form), browser).await
}

fn tasks() -> String {
	format!("{ORIGIN}/team/tasks")
}

fn not_consented() -> String {
	format!("not_consented: {ORIGIN}/api/auth/connections/consent?client_id=tedi&provider=github")
}

#[tokio::test]
async fn an_investor_is_brokered_once_they_consent_to_the_client_and_no_longer_once_they_withdraw() {
	let fx = fixture!();
	let person = person("consenting", true);
	let mut browser = Browser::default();
	fx.github_sign_in(&person, &mut browser).await;
	let investor = fx.account_of(&person).await.unwrap();

	let refused = fx.token(investor, false, As::Tedi).await.unwrap_err();
	assert_eq!((refused.code(), refused.message()), (Code::FailedPrecondition, not_consented().as_str()));
	assert!(fx.list(investor, As::Tedi).await.unwrap().is_empty());
	let stranger = fx.token(UserId::from_raw(Uuid::new_v4()), false, As::Tedi).await.unwrap_err();
	assert_eq!(stranger.message(), not_consented(), "an unknown account reads as any unserved one");
	let before = fx.pull(0, 0, As::Tedi).await.unwrap().next_position;

	let (status, location, _) = consent(&fx, &tasks(), &mut browser).await;
	assert_eq!((status, location.as_deref()), (StatusCode::SEE_OTHER, Some(format!("{ORIGIN}/team/tasks").as_str())));
	let token = fx.token(investor, false, As::Tedi).await.expect("consented");
	assert!(fx.github.honours(&token.access_token));
	assert_eq!(fx.list(investor, As::Tedi).await.unwrap().len(), 1);
	assert_eq!(fx.token(investor, false, As::Sa).await.unwrap_err().code(), Code::PermissionDenied, "consent is per client");
	let granted = fx.pull(before, 0, As::Tedi).await.unwrap();
	let snapshot = granted.events.iter().find(|e| e.user_id == investor.to_string()).expect("the grant is on the stream");
	assert_eq!(state(snapshot.connection.as_ref().unwrap()), ConnectionState::Active);

	let methods = fx.methods(&mut browser).await;
	assert_eq!(methods["consents"], json!([{ "provider": "github", "clientId": "tedi", "name": "Team tasks" }]));
	let again = consent_page(&fx, "tedi", &tasks(), &mut browser).await;
	assert_eq!(
		(again.0, again.1.as_deref()),
		(StatusCode::SEE_OTHER, Some(format!("{ORIGIN}/team/tasks").as_str())),
		"already given: straight back"
	);

	let withdrawn = fx
		.surface
		.post("/auth/connections/consent/withdraw", ORIGIN, json!({ "clientId": "tedi", "provider": "github" }), &mut browser)
		.await;
	assert_eq!(withdrawn.status, StatusCode::OK, "{}", withdrawn.body);
	assert_eq!(fx.token(investor, false, As::Tedi).await.unwrap_err().message(), not_consented(), "at once");
	assert!(fx.list(investor, As::Tedi).await.unwrap().is_empty());
	let page = fx.pull(granted.next_position, 0, As::Tedi).await.unwrap();
	let last = page.events.iter().rfind(|e| e.user_id == investor.to_string()).expect("the withdrawal is on the stream");
	assert_eq!(state(last.connection.as_ref().unwrap()), ConnectionState::Removed);
	assert_eq!(fx.methods(&mut browser).await["consents"], json!([]));
	let twice = fx
		.surface
		.post("/auth/connections/consent/withdraw", ORIGIN, json!({ "clientId": "tedi", "provider": "github" }), &mut browser)
		.await;
	assert_eq!((twice.status, twice.body["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_consented")));
}

#[tokio::test]
async fn the_consent_page_signs_in_first_and_asks_only_for_what_the_registry_allows() {
	let fx = fixture!();
	let mut anonymous = Browser::default();
	let (status, location, _) = consent_page(&fx, "tedi", &tasks(), &mut anonymous).await;
	assert!(status.is_redirection(), "{status}");
	let back = form_urlencoded::Serializer::new(String::new())
		.append_pair("returnTo", &format!("/api{CONSENT}?{}", consent_query("tedi", &tasks())))
		.finish();
	assert_eq!(location.unwrap(), format!("{ORIGIN}/api/auth/login?{back}"));

	let mut browser = Browser::default();
	fx.surface.sign_in_with_code(&address("asked"), &mut browser).await;
	for (client, return_to) in [
		("sa", tasks()),
		("nobody", tasks()),
		("tedi", "https://evil.example/".to_owned()),
		("tedi", "/team/tasks".to_owned()),
	] {
		let (status, location, _) = consent_page(&fx, client, &return_to, &mut browser).await;
		assert_eq!((status, location), (StatusCode::BAD_REQUEST, None), "{client} {return_to}");
	}
	let (status, _, html) = consent_page(&fx, "tedi", &tasks(), &mut browser).await;
	assert_eq!(status, StatusCode::OK);
	assert!(html.contains("Team tasks"), "{html}");

	let forged = Request::builder()
		.method(Method::POST)
		.uri(CONSENT)
		.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
	let body = format!("csrf=forged&{}", consent_query("tedi", &tasks()));
	assert_eq!(page(&fx, forged, Body::from(body), &mut browser).await.0, StatusCode::FORBIDDEN);
	let mine: i64 = sqlx::query_scalar("SELECT count(*) FROM connection_consents").fetch_one(fx.pool()).await.unwrap();
	assert_eq!(mine, 0, "a forged press consents to nothing");
}

#[tokio::test]
async fn staff_need_no_consent_and_a_staff_withdrawal_removes_nothing_from_the_stream() {
	let fx = fixture!();
	let person = person("staff-consent", true);
	let mut browser = Browser::default();
	fx.github_sign_in(&person, &mut browser).await;
	let staff = fx.account_of(&person).await.unwrap();
	fx.users.set_role(staff, Role::Operator).await.unwrap();
	fx.token(staff, false, As::Tedi).await.expect("no click");
	consent(&fx, &tasks(), &mut browser).await;
	let before = fx.pull(0, 0, As::Tedi).await.unwrap().next_position;
	fx.surface
		.post("/auth/connections/consent/withdraw", ORIGIN, json!({ "clientId": "tedi", "provider": "github" }), &mut browser)
		.await;
	assert!(fx.pull(before, 0, As::Tedi).await.unwrap().events.is_empty(), "still served by the seat");
	fx.token(staff, false, As::Tedi).await.expect("the seat still serves");
}
