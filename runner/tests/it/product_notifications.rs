//! Notification settings per product and an operator's send (`docs/SCOPES-AND-APPROVALS.md`
//! §6.1, §6.2): who may read and change a product's settings, that its channel switches and
//! the account's both hold on delivery and in the inbox, and that a send reaches exactly the
//! people it may, within its limits, on record.

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use common::web::{Browser, ORIGIN, Surface, address, surface_on};
use concierge::{
	infrastructure::{notification_sends::PgNotificationSends, notifications::PgNotifications, scope_catalogs::PgScopeCatalogs, users::PgUsers},
	notice_link::NoticeLinkBases,
	notification::{INBOX_VIEW_HEADER, Notifications, RateLimiter},
	notification_admin::{Announcer, MAX_RECIPIENTS, NotificationAdmin, SENDS_PER_HOUR},
	ports::{NotificationRepository, ScopeCatalogRepository, UserDirectoryRepository},
	product_notifications::ProductSettings,
};
use domain::scope_catalog::{NotificationChannel, NotificationTopic, ScopeCatalog, TopicDelivery};
use evconcierge_auth::{Claims, TokenType};
use evconcierge_contracts::concierge::v1::{
	GetProductNotificationSettingsRequest, GetUnreadCountRequest, ListNotificationsRequest, MarkReadRequest, ProductNotificationSettings, SendNotificationRequest, SendNotificationResponse,
	SetProductChannelRequest, SetProductTopicRequest, UserAudience, notification_admin_service_server::NotificationAdminService, notification_service_server::NotificationService,
	product_notification_service_server::ProductNotificationService, send_notification_request::Audience,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tonic::{Code, Request, Status};
use uuid::Uuid;

use crate::common;

const CABINET: &str = "https://evinvest.test/cabinet";
/// An ordinary topic of the money plane, which nobody but its own service writes on.
const BANK_TOPIC: &str = "bank:send_test";
/// `SEND_ADVISORY_LOCK` of `infrastructure::notification_sends`: what another replica holds
/// while it sends.
const SEND_LOCK: i64 = 0x4e4f_5449_4659;

/// One product, with an opt-in topic, a default one, a required one and two channels of its
/// own: `telegram` off until asked for, `push` on.
struct Product {
	id: String,
	origin: String,
}
impl Product {
	fn topic(&self, name: &str) -> String {
		format!("{}:{name}", self.id)
	}
}

struct Fx {
	db: Arc<common::Db>,
	notifications: Arc<PgNotifications>,
	users: Arc<PgUsers>,
	settings: ProductSettings,
	admin: NotificationAdmin,
}
impl Fx {
	async fn new() -> Option<Self> {
		let db = Arc::new(common::Db::migrated().await?);
		let notifications = Arc::new(PgNotifications::new(db.pool.clone()));
		let users = Arc::new(PgUsers::new(db.pool.clone()));
		Some(Self {
			settings: ProductSettings::new(notifications.clone(), users.clone(), common::notice_links()),
			admin: NotificationAdmin::new(users.clone(), common::announcer(&db.pool)),
			db,
			notifications,
			users,
		})
	}

	async fn user(&self, tag: &str) -> Uuid {
		self.users.resolve(common::google(tag, true), 0).await.unwrap().id().raw()
	}

	async fn staff(&self, role: &str) -> Uuid {
		let id = self.user(role).await;
		seat(&self.db.pool, id, role).await;
		id
	}

	async fn member(&self, tag: &str, product: &Product) -> Uuid {
		let id = self.user(tag).await;
		join(&self.db.pool, product, id).await;
		id
	}

	async fn read(&self, user: Uuid) -> ProductNotificationSettings {
		self.settings
			.get_product_notification_settings(as_user(GetProductNotificationSettingsRequest {}, user))
			.await
			.expect("read the settings")
			.into_inner()
	}

	async fn switch(&self, user: Uuid, product: &Product, channel: &str, enabled: bool) -> Result<ProductNotificationSettings, Status> {
		let request = SetProductChannelRequest {
			scope: product.id.clone(),
			channel: channel.into(),
			enabled,
		};
		self.settings.set_product_channel(as_user(request, user)).await.map(tonic::Response::into_inner)
	}

	async fn choose(&self, user: Uuid, product: &Product, topic: &str, subscribed: bool, email_enabled: bool) -> Result<ProductNotificationSettings, Status> {
		let request = SetProductTopicRequest {
			scope: product.id.clone(),
			topic: topic.into(),
			subscribed,
			email_enabled,
		};
		self.settings.set_product_topic(as_user(request, user)).await.map(tonic::Response::into_inner)
	}

	/// (in-app, email) of a service's emit.
	async fn emit(&self, user: Uuid, topic: &str, delivery: TopicDelivery) -> (bool, bool) {
		let key = Uuid::new_v4().to_string();
		let outcome = self.notifications.emit(user, topic, "k", "t", "", "", &key, now(), delivery).await.unwrap();
		(outcome.in_app, outcome.email)
	}

	async fn send(&self, sender: Uuid, request: SendNotificationRequest) -> Result<SendNotificationResponse, Status> {
		self.admin.send_notification(as_user(request, sender)).await.map(tonic::Response::into_inner)
	}

	async fn count(&self, table: &'static str) -> i64 {
		count(&self.db.pool, table).await
	}
}

macro_rules! fx {
	() => {
		match Fx::new().await {
			Some(fx) => fx,
			None => return,
		}
	};
}

fn now() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn topic(key: String, default_subscribed: bool, required: bool) -> NotificationTopic {
	NotificationTopic {
		topic: key,
		label: "News".into(),
		description: String::new(),
		default_subscribed,
		required,
		required_reason: if required { "Members must be told".into() } else { String::new() },
	}
}

async fn product(pool: &PgPool) -> Product {
	let tag = Uuid::new_v4().simple().to_string()[..12].to_string();
	let product = Product {
		id: format!("p_{tag}"),
		origin: format!("https://p{tag}.evinvest.ltd"),
	};
	sqlx::query("INSERT INTO tenants (id, namespace, granting_seats_hold_all, created_at, origins, return_paths, display_name) VALUES ($1, $1, FALSE, 0, $2, ARRAY['/'], 'A product')")
		.bind(&product.id)
		.bind(vec![product.origin.clone()])
		.execute(pool)
		.await
		.expect("register the scope");
	let channel = |key: &str, default_enabled| NotificationChannel {
		channel: key.into(),
		label: key.to_uppercase(),
		description: String::new(),
		default_enabled,
	};
	let catalog = ScopeCatalog {
		version: 1,
		approval_kinds: Vec::new(),
		notification_topics: vec![
			topic(product.topic("news"), false, false),
			topic(product.topic("trades"), true, false),
			topic(product.topic("terms"), true, true),
		],
		notification_channels: vec![channel("telegram", false), channel("push", true)],
		notification_settings_path: String::new(),
	};
	PgScopeCatalogs::new(pool.clone()).publish(&product.id, "itest", &catalog, now()).await.expect("publish");
	product
}

async fn join(pool: &PgPool, product: &Product, user: Uuid) {
	sqlx::query("INSERT INTO scope_members (scope, user_id, joined_at, joined_by, lifecycle_sequence, sequence, permissions) VALUES ($1, $2, 0, 'grant', 0, 1, '{}')")
		.bind(&product.id)
		.bind(user)
		.execute(pool)
		.await
		.expect("make the user a member");
}

async fn close(pool: &PgPool, product: &Product) {
	sqlx::query("UPDATE tenants SET state = 'closed' WHERE id = $1")
		.bind(&product.id)
		.execute(pool)
		.await
		.expect("close the scope");
}

async fn disable(pool: &PgPool, user: Uuid) {
	sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
		.bind(user)
		.execute(pool)
		.await
		.expect("disable the account");
}

async fn seat(pool: &PgPool, user: Uuid, role: &str) {
	sqlx::query("UPDATE users SET role = $2 WHERE id = $1").bind(user).bind(role).execute(pool).await.expect("seat");
}

async fn count(pool: &PgPool, table: &'static str) -> i64 {
	sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"))).fetch_one(pool).await.unwrap()
}

/// `user`'s first-party token, from a session that proved who they are just now.
fn as_user<T>(body: T, user: Uuid) -> Request<T> {
	as_user_since(body, user, now() as u64)
}

fn as_user_since<T>(body: T, user: Uuid, authenticated_at: u64) -> Request<T> {
	let mut request = Request::new(body);
	request.extensions_mut().insert(Claims {
		iss: "https://auth.concierge.test".into(),
		sub: user.to_string(),
		aud: "concierge".into(),
		exp: u64::MAX,
		iat: 0,
		typ: TokenType::Access,
		jti: None,
		token_version: 0,
		auth_time: Some(authenticated_at),
	});
	request
}

fn message(audience: Audience, topic: &str) -> SendNotificationRequest {
	SendNotificationRequest {
		audience: Some(audience),
		topic: topic.into(),
		title: "Maintenance tonight".into(),
		body: "From 22:00 to 23:00.\nNothing is lost.".into(),
		link: "/status".into(),
		link_scope: String::new(),
		idempotency_key: Uuid::new_v4().simple().to_string(),
	}
}

fn to(users: &[Uuid]) -> Audience {
	Audience::Users(UserAudience {
		user_ids: users.iter().map(Uuid::to_string).collect(),
	})
}

fn channel(settings: &ProductNotificationSettings, product: &Product, key: &str) -> (bool, bool) {
	let product = settings.products.iter().find(|p| p.scope == product.id).expect("the product is listed");
	let channel = product.channels.iter().find(|c| c.channel == key).expect("the channel is listed");
	(channel.enabled, channel.account_enabled)
}

fn refused<T: std::fmt::Debug>(result: Result<T, Status>, code: Code, prefix: &str) {
	let status = result.expect_err(prefix);
	assert_eq!(status.code(), code, "{status:?}");
	assert!(status.message().starts_with(prefix), "{prefix}: {status:?}");
}

// --- settings per product -------------------------------------------------------------------

#[tokio::test]
async fn a_member_sees_their_products_and_nothing_of_any_other() {
	let fx = fx!();
	let (mine, foreign, closed) = (product(&fx.db.pool).await, product(&fx.db.pool).await, product(&fx.db.pool).await);
	let user = fx.member("member", &mine).await;
	join(&fx.db.pool, &closed, user).await;
	close(&fx.db.pool, &closed).await;

	let settings = fx.read(user).await;
	assert_eq!(settings.products.iter().map(|p| p.scope.as_str()).collect::<Vec<_>>(), [mine.id.as_str()]);
	let shown = &settings.products[0];
	assert_eq!(shown.display_name, "A product");
	assert_eq!(
		shown.channels.iter().map(|c| (c.channel.as_str(), c.enabled, c.account_enabled)).collect::<Vec<_>>(),
		[("in_app", true, true), ("email", true, true), ("telegram", false, true), ("push", true, true)]
	);
	assert_eq!(
		shown.topics.iter().map(|t| (t.topic.clone(), t.subscribed, t.required)).collect::<Vec<_>>(),
		[(mine.topic("news"), false, false), (mine.topic("trades"), true, false), (mine.topic("terms"), true, true)]
	);
	assert_eq!(fx.count("notification_subscribers").await, 0, "a read creates nothing");

	// Not a member, closed and never registered are one answer, and none is written.
	let unknown = Product {
		id: "nobody".into(),
		origin: String::new(),
	};
	for other in [&foreign, &closed, &unknown] {
		refused(
			fx.switch(user, other, "email", false).await,
			Code::InvalidArgument,
			"unknown_scope: no product of yours has this name",
		);
		refused(
			fx.choose(user, other, &other.topic("news"), true, true).await,
			Code::InvalidArgument,
			"unknown_scope: no product of yours has this name",
		);
	}
	assert_eq!(fx.count("notification_channel_switches").await, 0);
	assert_eq!(fx.count("notification_subscriptions").await, 0);
	assert!(fx.read(fx.user("outsider").await).await.products.is_empty());
}

#[tokio::test]
async fn a_topic_is_changed_only_through_its_own_product() {
	let fx = fx!();
	let (a, b) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	let user = fx.member("two", &a).await;
	join(&fx.db.pool, &b, user).await;

	let settings = fx.choose(user, &a, &a.topic("news"), true, false).await.unwrap();
	let news = |p: &Product| {
		let topics = &settings.products.iter().find(|s| s.scope == p.id).unwrap().topics;
		topics.iter().find(|t| t.topic == p.topic("news")).map(|t| (t.subscribed, t.email_enabled)).unwrap()
	};
	assert_eq!((news(&a), news(&b).0), ((true, false), false), "one product's choice is not the other's");

	for foreign in [b.topic("news"), "platform:announcements".into(), "bank:payments".into(), a.topic("made-up")] {
		refused(fx.choose(user, &a, &foreign, true, true).await, Code::InvalidArgument, "unknown topic");
	}
	refused(fx.choose(user, &a, &a.topic("terms"), false, false).await, Code::FailedPrecondition, "required_topic:");
	refused(fx.choose(user, &a, &a.topic("terms"), true, false).await, Code::FailedPrecondition, "required_topic:");
	fx.choose(user, &a, &a.topic("terms"), true, true).await.expect("a screen may write the locked row back as it is");
}

#[tokio::test]
async fn a_channel_goes_out_only_when_the_account_and_the_product_both_allow_it() {
	let fx = fx!();
	let (a, b) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	let user = fx.member("switches", &a).await;
	join(&fx.db.pool, &b, user).await;
	let by_default = TopicDelivery::ByDefault;

	assert_eq!(fx.emit(user, &a.topic("trades"), by_default).await, (true, true), "on until switched off");
	let settings = fx.switch(user, &a, "email", false).await.unwrap();
	assert_eq!((channel(&settings, &a, "email"), channel(&settings, &b, "email")), ((false, true), (true, true)));
	assert_eq!(fx.emit(user, &a.topic("trades"), by_default).await, (true, false));
	assert_eq!(fx.emit(user, &b.topic("trades"), by_default).await, (true, true), "the other product is untouched");
	fx.switch(user, &a, "in_app", false).await.unwrap();
	assert_eq!(fx.emit(user, &a.topic("trades"), by_default).await, (false, false));
	assert_eq!(fx.emit(user, &a.topic("terms"), TopicDelivery::Required).await, (true, true), "a required notice passes both");
	assert_eq!(fx.emit(user, "platform:announcements", by_default).await, (true, true), "a platform topic is no product's");

	// The account's switch wins over a product's that is on, and gives way to nothing.
	let sub = fx.notifications.subscriber_of_user(user).await.unwrap().unwrap();
	fx.notifications.set_channel_enabled(sub.id, None, Some(false)).await.unwrap();
	assert_eq!(fx.emit(user, &b.topic("trades"), by_default).await, (true, false));
	assert_eq!(channel(&fx.read(user).await, &b, "email"), (true, false), "the screen can say why nothing comes");

	let settings = fx.switch(user, &a, "in_app", true).await.unwrap();
	assert_eq!(channel(&settings, &a, "in_app"), (true, true));
	assert_eq!(fx.emit(user, &a.topic("trades"), by_default).await, (true, false));
}

#[tokio::test]
async fn a_product_keeps_the_switches_of_the_channels_it_declares() {
	let fx = fx!();
	let (a, b) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	let user = fx.member("extras", &a).await;
	join(&fx.db.pool, &b, user).await;

	let settings = fx.switch(user, &a, "telegram", true).await.unwrap();
	assert_eq!((channel(&settings, &a, "telegram"), channel(&settings, &b, "telegram")), ((true, true), (false, true)));
	fx.switch(user, &a, "push", false).await.unwrap();
	assert_eq!(channel(&fx.read(user).await, &a, "push"), (false, true));
	for unknown in ["sms", "", "in-app", "EMAIL"] {
		refused(fx.switch(user, &a, unknown, true).await, Code::InvalidArgument, "unknown_channel:");
	}
}

#[tokio::test]
async fn a_products_in_app_switch_hides_its_inbox_and_nothing_else() {
	let fx = fx!();
	let (a, b) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	let user = fx.staff("admin").await;
	join(&fx.db.pool, &a, user).await;
	join(&fx.db.pool, &b, user).await;
	for topic in [a.topic("trades"), b.topic("trades"), "platform:announcements".into()] {
		fx.emit(user, &topic, TopicDelivery::ByDefault).await;
	}
	fx.emit(user, &a.topic("terms"), TopicDelivery::Required).await;
	fx.switch(user, &a, "in_app", false).await.unwrap();

	let service = Notifications::new(
		fx.notifications.clone(),
		fx.users.clone(),
		Arc::new(RateLimiter::new(std::time::Duration::from_secs(3600), 5)),
		Arc::new(NoticeLinkBases::cabinet_only(CABINET)),
	);
	let summary = async || {
		let mut list = as_user(ListNotificationsRequest::default(), user);
		list.metadata_mut().insert(INBOX_VIEW_HEADER, "all".parse().unwrap());
		let page = service.list_notifications(list).await.unwrap().into_inner();
		let mut topics: Vec<String> = page.notifications.into_iter().map(|n| n.topic).collect();
		topics.sort();
		(topics, page.unread_count)
	};
	let sorted = |mut topics: Vec<String>| {
		topics.sort();
		topics
	};
	assert_eq!(
		summary().await,
		(sorted(vec![a.topic("terms"), b.topic("trades"), "platform:announcements".into()]), 3),
		"the product's ordinary notice is hidden, its required one and everyone else's stay"
	);
	let unread = service.get_unread_count(as_user(GetUnreadCountRequest::default(), user)).await.unwrap().into_inner();
	assert_eq!(unread.unread_count, 1, "the platform inbox does not hear of a product's switch");

	let mut none = as_user(
		MarkReadRequest {
			ids: vec![Uuid::new_v4().to_string()],
			all: false,
		},
		user,
	);
	none.metadata_mut().insert(INBOX_VIEW_HEADER, "all".parse().unwrap());
	assert_eq!(service.mark_read(none).await.unwrap().into_inner().unread_count, 3, "mark-read answers the badge's own count");

	fx.switch(user, &a, "in_app", true).await.unwrap();
	assert_eq!(summary().await.1, 4, "switching it on again brings the history back");
}

/// The account page links to a product's own settings screen, and only inside the cabinet this
/// plane configured for that very scope, whatever a stored catalog says.
#[tokio::test]
async fn a_products_settings_link_leads_into_its_own_cabinet_alone() {
	let fx = fx!();
	let invest = Product {
		id: "invest".into(),
		origin: String::new(),
	};
	let unconfigured = product(&fx.db.pool).await;
	let user = fx.member("settings-link", &invest).await;
	join(&fx.db.pool, &unconfigured, user).await;
	let mut version = now() as u64;
	let mut publish = async |scope: &str, path: &str| {
		version += 1;
		let catalog = ScopeCatalog {
			version,
			approval_kinds: Vec::new(),
			notification_topics: Vec::new(),
			notification_channels: Vec::new(),
			notification_settings_path: path.into(),
		};
		PgScopeCatalogs::new(fx.db.pool.clone()).publish(scope, "itest", &catalog, now()).await.expect("publish");
	};
	let url = async |scope: &str| {
		let settings = fx.read(user).await;
		settings.products.into_iter().find(|p| p.scope == scope).expect("the product is listed").settings_url
	};

	assert_eq!(url("invest").await, "", "no catalog names a screen");
	publish("invest", "/settings/notifications").await;
	assert_eq!(url("invest").await, "https://invest.evinvest.test/cabinet/settings/notifications");
	let written = fx.switch(user, &invest, "email", false).await.unwrap();
	let row = written.products.iter().find(|p| p.scope == "invest").unwrap();
	assert_eq!(row.settings_url, "https://invest.evinvest.test/cabinet/settings/notifications", "a write answers it too");

	publish(&unconfigured.id, "/settings/notifications").await;
	assert_eq!(url(&unconfigured.id).await, "", "a scope without a configured cabinet gets no link");
	for bad in ["https://evil.example", "//evil.example", "/../admin"] {
		publish("invest", bad).await;
		assert_eq!(url("invest").await, "", "{bad}: a stored path is checked again");
	}
}

// --- the web surface ------------------------------------------------------------------------

async fn signed_in(fx: &Surface, tag: &str) -> (Browser, Uuid) {
	let mut browser = Browser::default();
	let done = fx.sign_in_with_code(&address(tag), &mut browser).await;
	assert_eq!(done.status, StatusCode::OK, "{:?}", done.body);
	let id = Uuid::parse_str(fx.get("/auth/me", &mut browser).await.body["id"].as_str().unwrap()).unwrap();
	(browser, id)
}

#[tokio::test]
async fn the_web_routes_read_and_write_products_on_the_platforms_origin_alone() {
	let Some(db) = common::Db::migrated().await else { return };
	let (mine, foreign) = (product(&db.pool).await, product(&db.pool).await);
	let fx = surface_on(Arc::new(db)).await;
	let (mut browser, id) = signed_in(&fx, "web").await;
	join(&fx.db.pool, &mine, id).await;

	assert_eq!(fx.get("/auth/notifications/products", &mut Browser::default()).await.status, StatusCode::UNAUTHORIZED);
	let read = fx.get("/auth/notifications/products", &mut browser).await;
	assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
	assert_eq!(read.body["products"].as_array().unwrap().len(), 1);
	let product = &read.body["products"][0];
	assert_eq!(
		product["channels"][2],
		json!({ "channel": "telegram", "label": "TELEGRAM", "description": "", "enabled": false, "account_enabled": true })
	);
	assert_eq!(product["topics"][2]["required"], true);
	assert_eq!(product["settings_url"], "", "the key is always there");

	let channel = |scope: &str, channel: &str| json!({ "scope": scope, "channel": channel, "enabled": false });
	let done = fx.post("/auth/notifications/products/channel", ORIGIN, channel(&mine.id, "email"), &mut browser).await;
	assert_eq!((done.status, &done.body["products"][0]["channels"][1]["enabled"]), (StatusCode::OK, &json!(false)));
	let topic = |scope: &str, topic: String, subscribed: bool| json!({ "scope": scope, "topic": topic, "subscribed": subscribed, "email_enabled": subscribed });
	let done = fx
		.post("/auth/notifications/products/topic", ORIGIN, topic(&mine.id, mine.topic("news"), true), &mut browser)
		.await;
	assert_eq!((done.status, &done.body["products"][0]["topics"][0]["subscribed"]), (StatusCode::OK, &json!(true)));

	for (path, body, status, code) in [
		("channel", channel(&foreign.id, "email"), StatusCode::BAD_REQUEST, "unknown_scope"),
		("channel", channel(&mine.id, "sms"), StatusCode::BAD_REQUEST, "unknown_channel"),
		("topic", topic(&foreign.id, foreign.topic("news"), true), StatusCode::BAD_REQUEST, "unknown_scope"),
		("topic", topic(&mine.id, foreign.topic("news"), true), StatusCode::BAD_REQUEST, "unknown_topic"),
		("topic", topic(&mine.id, mine.topic("terms"), false), StatusCode::CONFLICT, "required_topic"),
	] {
		let answer = fx.post(&format!("/auth/notifications/products/{path}"), ORIGIN, body, &mut browser).await;
		assert_eq!((answer.status, answer.body), (status, json!({ "error": code })));
	}

	// The product's own host, a stranger, and a request without the CSRF token.
	for origin in [mine.origin.as_str(), "https://evil.example"] {
		let read = fx.send(Method::GET, "/auth/notifications/products", origin, None, &mut browser, false).await;
		assert_eq!((read.status, read.body), (StatusCode::FORBIDDEN, json!({ "error": "origin_not_allowed" })), "{origin}");
		let write = fx.post("/auth/notifications/products/channel", origin, channel(&mine.id, "email"), &mut browser).await;
		assert_eq!((write.status, write.body), (StatusCode::FORBIDDEN, json!({ "error": "origin_not_allowed" })), "{origin}");
	}
	let forged = fx
		.send(
			Method::POST,
			"/auth/notifications/products/channel",
			ORIGIN,
			Some(channel(&mine.id, "in_app")),
			&mut browser,
			false,
		)
		.await;
	assert_eq!((forged.status, forged.body), (StatusCode::FORBIDDEN, json!({ "error": "csrf" })));
}

#[tokio::test]
async fn the_web_send_needs_the_seat_and_answers_the_same_codes() {
	let Some(db) = common::Db::migrated().await else { return };
	let fx = surface_on(Arc::new(db)).await;
	let (mut browser, id) = signed_in(&fx, "console").await;
	let body = |key: &str| json!({ "user_ids": [id], "topic": "platform:announcements", "title": "Hello", "idempotency_key": key });
	let send = async |browser: &mut Browser, origin: &str, body: Value| {
		let answer = fx.post("/auth/notifications/send", origin, body, browser).await;
		(answer.status, answer.body)
	};

	for role in ["investor", "operator"] {
		seat(&fx.db.pool, id, role).await;
		assert_eq!(send(&mut browser, ORIGIN, body("k")).await, (StatusCode::FORBIDDEN, json!({ "error": "forbidden" })), "{role}");
	}
	seat(&fx.db.pool, id, "admin").await;
	let (status, sent) = send(&mut browser, ORIGIN, body("k")).await;
	assert_eq!((status, &sent["delivered"], &sent["replayed"]), (StatusCode::OK, &json!(1), &json!(false)), "{sent}");
	let (status, again) = send(&mut browser, ORIGIN, body("k")).await;
	assert_eq!((status, &again["send_id"], &again["replayed"]), (StatusCode::OK, &sent["send_id"], &json!(true)));

	let with = |key: &str, field: &str, value: Value| {
		let mut body = body(key);
		body[field] = value;
		body
	};
	for (body, status, code) in [
		(with("k", "title", json!("Other")), StatusCode::CONFLICT, "idempotency_conflict"),
		(with("a", "scope", json!("invest")), StatusCode::BAD_REQUEST, "invalid_audience"),
		(with("b", "user_ids", Value::Null), StatusCode::BAD_REQUEST, "invalid_audience"),
		(with("c", "user_ids", json!([Uuid::new_v4()])), StatusCode::NOT_FOUND, "unknown_user"),
		(with("d", "link", json!("https://evil.example")), StatusCode::BAD_REQUEST, "invalid_link"),
	] {
		assert_eq!(send(&mut browser, ORIGIN, body).await, (status, json!({ "error": code })));
	}
	let foreign = send(&mut browser, common::web::INVEST, body("e")).await;
	assert_eq!(foreign, (StatusCode::FORBIDDEN, json!({ "error": "origin_not_allowed" })));
	assert_eq!(count(&fx.db.pool, "notification_sends").await, 1);
}

// --- an operator's send ---------------------------------------------------------------------

#[tokio::test]
async fn only_a_persisted_admin_or_owner_seat_sends() {
	let fx = fx!();
	let reader = fx.user("reader").await;
	for role in ["investor", "operator"] {
		let caller = fx.staff(role).await;
		refused(
			fx.send(caller, message(to(&[reader]), "platform:announcements")).await,
			Code::PermissionDenied,
			"insufficient role",
		);
	}
	refused(
		fx.send(Uuid::new_v4(), message(to(&[reader]), "platform:announcements")).await,
		Code::PermissionDenied,
		"insufficient role",
	);
	let disabled = fx.staff("admin").await;
	disable(&fx.db.pool, disabled).await;
	refused(fx.send(disabled, message(to(&[reader]), "platform:announcements")).await, Code::PermissionDenied, "");
	assert_eq!((fx.count("notifications").await, fx.count("notification_sends").await), (0, 0));
	for role in ["admin", "owner"] {
		let caller = fx.staff(role).await;
		assert_eq!(fx.send(caller, message(to(&[reader]), "platform:announcements")).await.unwrap().delivered, 1, "{role}");
	}
}

#[tokio::test]
async fn a_send_honours_every_choice_and_records_who_got_what() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let news = p.topic("news");
	let admin = fx.staff("admin").await;
	let untouched = fx.member("untouched", &p).await;
	let follower = fx.member("follower", &p).await;
	fx.choose(follower, &p, &news, true, true).await.unwrap();
	let left = fx.member("left", &p).await;
	fx.choose(left, &p, &news, false, false).await.unwrap();
	let muted = fx.member("muted", &p).await;
	fx.choose(muted, &p, &news, true, true).await.unwrap();
	fx.switch(muted, &p, "email", false).await.unwrap();
	fx.switch(muted, &p, "in_app", false).await.unwrap();
	let outsider = fx.user("outsider").await;
	let disabled = fx.member("disabled", &p).await;
	disable(&fx.db.pool, disabled).await;

	let all = [untouched, follower, left, muted, outsider, disabled, follower];
	let sent = fx.send(admin, message(to(&all), &news)).await.unwrap();
	assert_eq!(
		(sent.recipients, sent.delivered, sent.in_app, sent.email, sent.suppressed, sent.ineligible),
		(6, 2, 2, 1, 2, 2),
		"a repeated id counts once"
	);

	let mut got: Vec<(Uuid, String, bool, bool)> = sqlx::query_as("SELECT user_id, outcome, in_app, email FROM notification_send_recipients WHERE send_id = $1::UUID")
		.bind(&sent.send_id)
		.fetch_all(&fx.db.pool)
		.await
		.unwrap();
	got.sort();
	let mut expected = vec![
		(untouched, "delivered".to_owned(), true, false),
		(follower, "delivered".to_owned(), true, true),
		(left, "suppressed".to_owned(), false, false),
		(muted, "suppressed".to_owned(), false, false),
		(outsider, "ineligible".to_owned(), false, false),
		(disabled, "ineligible".to_owned(), false, false),
	];
	expected.sort();
	assert_eq!(got, expected);
	let record: (Uuid, String, String, String, Option<String>) = sqlx::query_as("SELECT sender_user_id, topic, title, body, audience_scope FROM notification_sends")
		.fetch_one(&fx.db.pool)
		.await
		.unwrap();
	assert_eq!(record, (admin, news.clone(), "Maintenance tonight".into(), "From 22:00 to 23:00.\nNothing is lost.".into(), None));
	let mailed: Vec<Uuid> = sqlx::query_scalar("SELECT s.user_id FROM notification_deliveries d JOIN notification_subscribers s ON s.id = d.subscriber_id WHERE d.kind = 'notification'")
		.fetch_all(&fx.db.pool)
		.await
		.unwrap();
	assert_eq!(mailed, [follower]);

	// The whole scope: its active members, nobody else.
	let sent = fx.send(admin, message(Audience::Scope(p.id.clone()), &news)).await.unwrap();
	assert_eq!((sent.recipients, sent.delivered, sent.suppressed, sent.ineligible), (4, 2, 2, 0));
	let scope: Option<String> = sqlx::query_scalar("SELECT audience_scope FROM notification_sends WHERE id = $1::UUID")
		.bind(&sent.send_id)
		.fetch_one(&fx.db.pool)
		.await
		.unwrap();
	assert_eq!(scope, Some(p.id));
}

#[tokio::test]
async fn a_retry_sends_once_and_a_reused_key_is_refused() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let (admin, owner) = (fx.staff("admin").await, fx.staff("owner").await);
	let (a, b) = (fx.member("a", &p).await, fx.member("b", &p).await);
	let first = message(to(&[a, b]), &p.topic("news"));

	let (one, two) = tokio::join!(fx.send(admin, first.clone()), fx.send(admin, first.clone()));
	let (one, two) = (one.unwrap(), two.unwrap());
	assert_eq!((&one.send_id, one.replayed ^ two.replayed), (&two.send_id, true), "two at once are one send");
	assert_eq!((fx.count("notifications").await, fx.count("notification_sends").await), (2, 1));
	assert_eq!(two.delivered, 2, "the replay answers the first result");

	let reordered = SendNotificationRequest {
		audience: Some(to(&[b, a, b])),
		..first.clone()
	};
	assert!(fx.send(admin, reordered).await.unwrap().replayed, "the same people in another order");
	for other in [
		SendNotificationRequest {
			title: "Another".into(),
			..first.clone()
		},
		SendNotificationRequest {
			audience: Some(to(&[a])),
			..first.clone()
		},
		SendNotificationRequest {
			audience: Some(Audience::Scope(p.id.clone())),
			..first.clone()
		},
	] {
		refused(fx.send(admin, other).await, Code::AlreadyExists, "idempotency_conflict:");
	}
	assert!(!fx.send(owner, first.clone()).await.unwrap().replayed, "a key is one operator's own");
	close(&fx.db.pool, &p).await;
	assert!(fx.send(admin, first).await.unwrap().replayed, "a retry is answered even after the scope closed");
}

#[tokio::test]
async fn a_send_outside_its_bounds_writes_nothing() {
	let fx = fx!();
	let (p, closed) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	close(&fx.db.pool, &closed).await;
	let bank = ScopeCatalog {
		version: now() as u64 + 1000,
		approval_kinds: Vec::new(),
		notification_topics: vec![topic(BANK_TOPIC.into(), true, false), topic("bank:send_required".into(), true, true)],
		notification_channels: Vec::new(),
		notification_settings_path: String::new(),
	};
	PgScopeCatalogs::new(fx.db.pool.clone())
		.publish("bank", "bridge", &bank, now())
		.await
		.expect("publish the bank's topic");
	let admin = fx.staff("admin").await;
	let member = fx.member("member", &p).await;
	let base = message(to(&[member]), &p.topic("news"));
	let with = |change: &dyn Fn(&mut SendNotificationRequest)| {
		let mut request = SendNotificationRequest {
			idempotency_key: Uuid::new_v4().simple().to_string(),
			..base.clone()
		};
		change(&mut request);
		request
	};
	let crowd: Vec<Uuid> = (0..=MAX_RECIPIENTS).map(|_| Uuid::new_v4()).collect();
	for (request, code, prefix) in [
		(with(&|r| r.audience = None), Code::InvalidArgument, "invalid_audience:"),
		(with(&|r| r.audience = Some(to(&[]))), Code::InvalidArgument, "invalid_audience:"),
		(with(&|r| r.audience = Some(to(&crowd))), Code::InvalidArgument, "invalid_audience:"),
		(
			with(&|r| r.audience = Some(Audience::Users(UserAudience { user_ids: vec!["me".into()] }))),
			Code::InvalidArgument,
			"invalid_audience:",
		),
		(with(&|r| r.audience = Some(to(&[member, Uuid::new_v4()]))), Code::NotFound, "unknown_user:"),
		(with(&|r| r.audience = Some(Audience::Scope("nobody".into()))), Code::NotFound, "unknown_scope:"),
		(with(&|r| r.audience = Some(Audience::Scope("' OR 1=1".into()))), Code::NotFound, "unknown_scope:"),
		(with(&|r| r.audience = Some(Audience::Scope(closed.id.clone()))), Code::FailedPrecondition, "scope_closed:"),
		(with(&|r| r.topic = closed.topic("news")), Code::FailedPrecondition, "scope_closed:"),
		(with(&|r| r.topic = p.topic("terms")), Code::FailedPrecondition, "required_topic:"),
		(with(&|r| r.topic = p.topic("made-up")), Code::InvalidArgument, "unknown_topic:"),
		(with(&|r| r.topic = "account:money-movement".into()), Code::InvalidArgument, "unknown_topic:"),
		(with(&|r| r.topic = "account:verification".into()), Code::InvalidArgument, "unknown_topic:"),
		(with(&|r| r.topic = BANK_TOPIC.into()), Code::InvalidArgument, "unknown_topic:"),
		(with(&|r| r.topic = "bank:send_required".into()), Code::InvalidArgument, "unknown_topic:"),
		(with(&|r| r.title = " ".into()), Code::InvalidArgument, "invalid_title:"),
		(with(&|r| r.title = "x".repeat(201)), Code::InvalidArgument, "invalid_title:"),
		(with(&|r| r.title = "two\nlines".into()), Code::InvalidArgument, "invalid_title:"),
		(with(&|r| r.body = "x".repeat(2001)), Code::InvalidArgument, "invalid_body:"),
		(with(&|r| r.body = "log in at https://evil.example".into()), Code::InvalidArgument, "invalid_body:"),
		(with(&|r| r.title = "Sign in at evil.example".into()), Code::InvalidArgument, "invalid_title:"),
		(with(&|r| r.body = "write to help@evil".into()), Code::InvalidArgument, "invalid_body:"),
		(with(&|r| r.link = "//evil.example".into()), Code::InvalidArgument, "invalid_link:"),
		(with(&|r| r.link = "/%2E./admin".into()), Code::InvalidArgument, "invalid_link:"),
		(with(&|r| r.link_scope = "Not A Scope".into()), Code::InvalidArgument, "invalid_link:"),
		(with(&|r| r.idempotency_key = String::new()), Code::InvalidArgument, "invalid_idempotency_key:"),
		(with(&|r| r.idempotency_key = "a b".into()), Code::InvalidArgument, "invalid_idempotency_key:"),
		(with(&|r| r.idempotency_key = "k".repeat(65)), Code::InvalidArgument, "invalid_idempotency_key:"),
	] {
		refused(fx.send(admin, request).await, code, prefix);
	}
	assert_eq!(
		(
			fx.count("notifications").await,
			fx.count("notification_sends").await,
			fx.count("notification_send_recipients").await
		),
		(0, 0, 0)
	);
}

#[tokio::test]
async fn a_scope_over_the_cap_is_refused_whole_and_one_at_the_cap_is_served() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let admin = fx.staff("admin").await;
	let crowd = async |n: i32| {
		sqlx::query(
			"WITH added AS (INSERT INTO users (id, auth_subject, email, email_verified, role, status, created_at, updated_at) \
			   SELECT gen_random_uuid(), gen_random_uuid()::TEXT, gen_random_uuid() || '@example.com', FALSE, 'investor', 'active', now(), now() FROM generate_series(1, $2) RETURNING id) \
			 INSERT INTO scope_members (scope, user_id, joined_at, joined_by, lifecycle_sequence, sequence, permissions) SELECT $1, id, 0, 'grant', 0, 1, '{}' FROM added",
		)
		.bind(&p.id)
		.bind(n)
		.execute(&fx.db.pool)
		.await
		.expect("fill the scope");
	};
	crowd(MAX_RECIPIENTS as i32).await;
	let sent = fx.send(admin, message(Audience::Scope(p.id.clone()), &p.topic("news"))).await.unwrap();
	assert_eq!((sent.recipients, sent.in_app, sent.email), (500, 500, 0));
	crowd(1).await;
	refused(
		fx.send(admin, message(Audience::Scope(p.id.clone()), &p.topic("news"))).await,
		Code::FailedPrecondition,
		"audience_too_large:",
	);
	assert_eq!(fx.count("notifications").await, 500, "nobody of the larger audience was written to");
}

#[tokio::test]
async fn sends_are_limited_per_operator_and_their_mail_across_all_of_them() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let news = p.topic("news");
	let (admin, owner) = (fx.staff("admin").await, fx.staff("owner").await);
	let (a, b) = (fx.member("a", &p).await, fx.member("b", &p).await);
	for user in [a, b] {
		fx.choose(user, &p, &news, true, true).await.unwrap();
	}

	// A daily budget of 5 leaves operators 2 mails.
	let tight = NotificationAdmin::new(
		fx.users.clone(),
		Announcer::new(Arc::new(PgNotificationSends::new(fx.db.pool.clone())), Arc::new(NoticeLinkBases::cabinet_only(CABINET)), 5),
	);
	tight.send_notification(as_user(message(to(&[a]), &news), admin)).await.unwrap();
	refused(tight.send_notification(as_user(message(to(&[a, b]), &news), owner)).await, Code::ResourceExhausted, "mail_quota:");
	assert_eq!(
		(fx.count("notifications").await, fx.count("notification_deliveries").await),
		(1, 1),
		"the refused send left no trace"
	);
	tight.send_notification(as_user(message(to(&[b]), &news), owner)).await.expect("what still fits is sent");

	for _ in 1..SENDS_PER_HOUR {
		fx.send(admin, message(to(&[a]), &news)).await.unwrap();
	}
	refused(fx.send(admin, message(to(&[a]), &news)).await, Code::ResourceExhausted, "throttled:");
	fx.send(owner, message(to(&[a]), &news)).await.expect("another operator has a budget of their own");
	sqlx::query("UPDATE notification_sends SET created_at = created_at - interval '61 minutes'")
		.execute(&fx.db.pool)
		.await
		.unwrap();
	fx.send(admin, message(to(&[a]), &news)).await.expect("the hour passes");
}

/// The daily budget is one for every kind of mail, and past it the dispatcher sends
/// nothing: operators must stop while there is still room for the codes people sign in with.
#[tokio::test]
async fn a_send_leaves_room_for_the_mail_people_wait_on() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let news = p.topic("news");
	let admin = fx.staff("admin").await;
	let (follower, quiet) = (fx.member("follower", &p).await, fx.member("quiet", &p).await);
	fx.choose(follower, &p, &news, true, true).await.unwrap();
	// Of 8 mails a day operators may queue 4, and none once 6 of any kind are taken.
	let sender = NotificationAdmin::new(
		fx.users.clone(),
		Announcer::new(Arc::new(PgNotificationSends::new(fx.db.pool.clone())), Arc::new(NoticeLinkBases::cabinet_only(CABINET)), 8),
	);
	let mail = async |n: i32, status: &str, age: &str| {
		sqlx::query(
			"INSERT INTO notification_deliveries (kind, recipient, payload, status, sent_at) \
			 SELECT 'email_code', 'someone@example.com', '{}', $2, CASE WHEN $2 = 'sent' THEN now() - $3::INTERVAL END FROM generate_series(1, $1)",
		)
		.bind(n)
		.bind(status)
		.bind(age)
		.execute(&fx.db.pool)
		.await
		.expect("queue other mail");
	};

	mail(50, "sent", "25 hours").await;
	mail(3, "sent", "1 hour").await;
	mail(2, "pending", "0").await;
	sender
		.send_notification(as_user(message(to(&[follower]), &news), admin))
		.await
		.expect("the sixth mail of the day fits, and yesterday's do not count");
	refused(
		sender.send_notification(as_user(message(to(&[follower]), &news), admin)).await,
		Code::ResourceExhausted,
		"mail_quota:",
	);
	sender
		.send_notification(as_user(message(to(&[quiet]), &news), admin))
		.await
		.expect("a send that queues no mail takes nothing from anyone");
}

/// Another replica may hold the send lock for as long as its send takes. Whoever waits here
/// must not wait with a database connection in hand, or every other request waits too.
#[tokio::test]
async fn waiting_sends_leave_the_database_to_everyone_else() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let member = fx.member("member", &p).await;
	let admin = fx.staff("admin").await;
	let mut other = <sqlx::PgConnection as sqlx::Connection>::connect(&fx.db.url).await.unwrap();
	sqlx::query("SELECT pg_advisory_lock($1)").bind(SEND_LOCK).execute(&mut other).await.unwrap();

	let mut waiting = tokio::task::JoinSet::new();
	for _ in 0..15 {
		let (sender, request) = (fx.admin.clone(), message(to(&[member]), &p.topic("news")));
		waiting.spawn(async move { sender.send_notification(as_user(request, admin)).await });
	}
	tokio::time::sleep(std::time::Duration::from_millis(500)).await;
	let answered = tokio::time::timeout(std::time::Duration::from_secs(2), fx.count("users")).await;
	assert!(answered.is_ok(), "the pool is spent on sends that wait");
	let first = tokio::time::timeout(std::time::Duration::from_secs(10), waiting.join_next()).await;
	let first = first.expect("a send gives up on a lock it cannot have").unwrap().unwrap();
	assert_eq!(first.unwrap_err().code(), Code::Unavailable);
	waiting.shutdown().await;

	sqlx::query("SELECT pg_advisory_unlock($1)").bind(SEND_LOCK).execute(&mut other).await.unwrap();
	assert_eq!(fx.count("notifications").await, 0);
	fx.send(admin, message(to(&[member]), &p.topic("news"))).await.expect("and sends again once it is free");
}

#[tokio::test]
async fn an_operators_attempts_are_limited_even_when_none_of_them_sends() {
	let fx = fx!();
	let member = fx.user("member").await;
	let (admin, owner) = (fx.staff("admin").await, fx.staff("owner").await);
	let first = message(to(&[member]), "platform:announcements");
	fx.send(admin, first.clone()).await.unwrap();
	// Twice the limit and more, so a window that turns in the middle does not matter.
	let mut stopped = None;
	for _ in 0..130 {
		if let Err(status) = fx.send(admin, first.clone()).await {
			stopped = Some(status);
			break;
		}
	}
	refused::<()>(Err(stopped.expect("retries without end")), Code::ResourceExhausted, "throttled:");
	fx.send(owner, first).await.expect("another operator is not held up");
}

/// Who sent what to whom outlives a rollback of the feature.
#[tokio::test]
async fn rolling_the_migration_back_keeps_the_record_of_sends() {
	let fx = fx!();
	let p = product(&fx.db.pool).await;
	let member = fx.member("member", &p).await;
	fx.switch(member, &p, "email", false).await.unwrap();
	let admin = fx.staff("admin").await;
	let request = message(to(&[member]), &p.topic("news"));
	fx.send(admin, request.clone()).await.unwrap();

	let run = async |sql: &'static str| {
		let mut tx = fx.db.pool.begin().await.unwrap();
		sqlx::raw_sql(sql).execute(&mut *tx).await.expect("the migration runs");
		tx.commit().await.unwrap();
	};
	run(include_str!("../../migrations/0055_product_notifications.down.sql")).await;
	assert_eq!((fx.count("notification_sends").await, fx.count("notification_send_recipients").await), (1, 1));
	run(include_str!("../../migrations/0055_product_notifications.up.sql")).await;
	assert_eq!(fx.count("notification_channel_switches").await, 0, "the switches are what a rollback forgets");
	assert!(fx.send(admin, request).await.unwrap().replayed, "the record still answers a retry");
}

/// A message reaches mailboxes under the platform's name, so an old session is not enough.
#[tokio::test]
async fn a_send_wants_a_recent_proof_of_who_asks() {
	let fx = fx!();
	let member = fx.user("member").await;
	let (admin, operator) = (fx.staff("admin").await, fx.staff("operator").await);
	let request = || message(to(&[member]), "platform:announcements");
	let old = now() as u64 - 3600;

	refused(
		fx.admin.send_notification(as_user_since(request(), admin, old)).await,
		Code::FailedPrecondition,
		"reauth_required:",
	);
	let mut unclaimed = as_user(request(), admin);
	unclaimed.extensions_mut().get_mut::<Claims>().unwrap().auth_time = None;
	refused(fx.admin.send_notification(unclaimed).await, Code::FailedPrecondition, "reauth_required:");
	refused(
		fx.admin.send_notification(as_user_since(request(), operator, old)).await,
		Code::PermissionDenied,
		"insufficient role",
	);
	assert_eq!(fx.count("notification_sends").await, 0);
}

#[tokio::test]
async fn a_web_send_wants_a_live_and_recently_proven_session() {
	let Some(db) = common::Db::migrated().await else { return };
	let fx = surface_on(Arc::new(db)).await;
	let email = address("reauth");
	let (mut browser, mut other) = (Browser::default(), Browser::default());
	fx.sign_in_with_code(&email, &mut browser).await;
	fx.sign_in_with_code(&email, &mut other).await;
	let id = Uuid::parse_str(fx.get("/auth/me", &mut browser).await.body["id"].as_str().unwrap()).unwrap();
	let body = json!({ "user_ids": [id], "topic": "platform:announcements", "title": "Hello", "idempotency_key": "k" });
	if !common::web::age_session(&browser, 3600).await {
		return;
	}

	let stale = fx.post("/auth/notifications/send", ORIGIN, body.clone(), &mut browser).await;
	assert_eq!((stale.status, stale.body), (StatusCode::FORBIDDEN, json!({ "error": "forbidden" })), "the seat is asked first");
	seat(&fx.db.pool, id, "admin").await;
	let stale = fx.post("/auth/notifications/send", ORIGIN, body.clone(), &mut browser).await;
	assert_eq!((stale.status, stale.body), (StatusCode::FORBIDDEN, json!({ "error": "reauth_required" })));

	// Signed out from another device: the access token this session holds is still good.
	let (mut victim, mut other) = (other, browser);
	let listed = fx.get("/auth/sessions", &mut other).await;
	let session = listed.body["sessions"].as_array().unwrap().iter().find(|s| s["current"] == false).expect("the other session")["id"].clone();
	let revoked = fx.send(Method::DELETE, "/auth/sessions", ORIGIN, Some(json!({ "session_id": session })), &mut other, true).await;
	assert_eq!(revoked.status, StatusCode::OK);
	let refused = fx.post("/auth/notifications/send", ORIGIN, body, &mut victim).await;
	assert_eq!((refused.status, refused.body), (StatusCode::UNAUTHORIZED, json!({ "error": "unauthenticated" })));
	assert_eq!(count(&fx.db.pool, "notification_sends").await, 0);
}

/// A product's notice must not carry its members into another product's cabinet.
#[tokio::test]
async fn a_products_notice_links_into_that_product_alone() {
	let fx = fx!();
	let (mine, other) = (product(&fx.db.pool).await, product(&fx.db.pool).await);
	let admin = fx.staff("admin").await;
	let member = fx.member("member", &mine).await;
	let linked = |topic: &str, scope: &str| SendNotificationRequest {
		link_scope: scope.into(),
		..message(to(&[member]), topic)
	};
	refused(fx.send(admin, linked(&mine.topic("news"), &other.id)).await, Code::InvalidArgument, "invalid_link:");
	fx.send(admin, linked(&mine.topic("news"), &mine.id)).await.expect("its own cabinet");
	fx.send(admin, linked("platform:announcements", &other.id)).await.expect("the platform speaks of any product");
}

/// What the plane logs, kept for a test to read.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Captured {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		self.0.lock().unwrap().extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

#[tokio::test]
async fn a_refused_send_is_logged_with_who_asked_and_why() {
	let fx = fx!();
	let (admin, operator) = (fx.staff("admin").await, fx.staff("operator").await);
	let surface = surface_on(fx.db.clone()).await;
	let (mut browser, visitor) = signed_in(&surface, "visitor").await;
	let logged = Captured::default();
	let sink = logged.clone();
	// With one dispatcher alive, tracing asks only the thread that reaches a log line first
	// whether anyone listens, and that may be another test's. With two it asks them all.
	let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
	let _guard = tracing::subscriber::set_default(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());

	let unknown = SendNotificationRequest {
		title: " ".into(),
		..message(to(&[operator]), "platform:announcements")
	};
	refused(fx.send(admin, unknown).await, Code::InvalidArgument, "invalid_title:");
	refused(fx.send(operator, message(to(&[admin]), "platform:announcements")).await, Code::PermissionDenied, "");
	let body = json!({ "user_ids": [admin], "topic": "platform:announcements", "title": "Hello", "idempotency_key": "k" });
	assert_eq!(surface.post("/auth/notifications/send", ORIGIN, body, &mut browser).await.status, StatusCode::FORBIDDEN);

	let text = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
	for (who, code) in [(admin, "invalid_title"), (operator, "forbidden"), (visitor, "forbidden")] {
		assert!(
			text.lines().any(|l| l.contains("WARN") && l.contains(&who.to_string()) && l.contains(code)),
			"{who} {code}: {text}"
		);
	}
}
