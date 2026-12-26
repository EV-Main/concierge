//! Postgres adapter for the notification plane.
//!
//! Subscribers, their per-topic subscriptions, the in-app inbox, and the outbound
//! email queue. Runtime queries (not the compile-time macros) keep `cargo build`
//! independent of a live database, mirroring the users and platform adapters.
//!
//! TWO INVARIANTS WORTH KNOWING BEFORE READING THE SQL:
//!
//! 1. `emit` is internally atomic — the inbox row and the email queue row are written
//!    in ONE transaction, so a queued email always has a durable notification behind
//!    it. `notifications_dedupe_idx` is what makes a retried at-least-once emit a
//!    no-op rather than a duplicate mail.
//!
//! 2. The inbox row is written even when in-app delivery is switched off. It is the
//!    durable record of what the platform decided to tell someone, it anchors the
//!    dedupe key, and it means re-enabling the channel restores history instead of
//!    showing a gap. Suppression is therefore a READ-path concern: `list` and
//!    `unread_count` return nothing while `in_app_enabled` is false.
//!
//! Timestamps cross the boundary as `EXTRACT(EPOCH FROM …)::BIGINT` unix seconds
//! rather than `TIMESTAMPTZ`, matching `AdminUserRow::created_at` — it keeps the
//! sqlx feature set narrow (no `time`/`chrono` decode path).

use async_trait::async_trait;
use domain::{
	error::DomainError,
	scope_catalog::{EMAIL_CHANNEL, IN_APP_CHANNEL, NotificationChannel, TopicDelivery},
};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::{
	notification::product_of,
	ports::{GovernanceMailQueued, InboxTopics, NotificationDispatchRepository, NotificationRepository},
};

/// The payload fields that arm a decision: the approval link and the code typed into
/// it. Every kind that ever carried a secret carried it under these two names, so a parked
/// row is redacted by key rather than by kind.
pub const SECRET_PAYLOAD_KEYS: &[&str] = &["approval_url", "code"];

pub struct PgNotifications {
	pool: PgPool,
}

impl PgNotifications {
	pub fn new(pool: PgPool) -> Self {
		Self { pool }
	}
}

/// A subscriber — signed-in (`user_id` set) or account-less (`user_id` NULL).
#[derive(Clone, sqlx::FromRow)]
pub struct SubscriberRow {
	pub id: Uuid,
	pub user_id: Option<Uuid>,
	pub email: String,
	pub email_verified: bool,
	pub in_app_enabled: bool,
	pub email_enabled: bool,
	pub confirmed: bool,
	pub unsubscribe_token: String,
}

/// A subscriber's stance on one topic it touched: followed (`subscribed`, with its mail
/// copy), or switched off. A topic it never touched has no row at all.
#[derive(Clone, sqlx::FromRow)]
pub struct SubscriptionRow {
	pub topic: String,
	pub subscribed: bool,
	/// The per-topic mail copy; meaningful only while `subscribed`.
	pub email_enabled: bool,
}

/// A scope as the settings screen names it.
#[derive(Clone, Debug, Eq, PartialEq, sqlx::FromRow)]
pub struct ProductRow {
	pub scope: String,
	pub display_name: String,
}

/// A subscriber's switch for one channel of one product, once touched.
#[derive(Clone, sqlx::FromRow)]
pub struct ChannelSwitchRow {
	pub scope: String,
	pub channel: String,
	pub enabled: bool,
}

/// One inbox entry.
#[derive(Clone, sqlx::FromRow)]
pub struct NotificationRow {
	pub id: Uuid,
	pub topic: String,
	pub kind: String,
	pub title: String,
	pub body: String,
	pub link: String,
	pub occurred_at: i64,
	pub created_at: i64,
	/// 0 when unread.
	pub read_at: i64,
}

/// What an `emit` actually did. `delivered` is the OR of the channel flags.
#[derive(Clone, Copy, Default)]
pub struct EmitOutcome {
	pub notification_id: Option<Uuid>,
	pub in_app: bool,
	pub email: bool,
	/// The dedupe key had already been used — nothing was written.
	pub deduped: bool,
}

/// One claimed email job, joined with everything the renderer needs.
#[derive(Clone, sqlx::FromRow)]
pub struct DeliveryJob {
	pub id: i64,
	pub kind: String,
	pub recipient: String,
	pub attempts: i32,
	/// `None` for a code mail, which is addressed to a mailbox rather than a subscriber.
	pub unsubscribe_token: Option<String>,
	pub confirm_token: Option<String>,
	pub topic: Option<String>,
	pub title: Option<String>,
	pub body: Option<String>,
	pub link: Option<String>,
	pub occurred_at: Option<i64>,
	/// The typed fields a governance mail renders from, including the one plaintext
	/// copy of its secret code. Nulled by [`NotificationDispatchRepository::mark_sent`];
	/// stripped of [`SECRET_PAYLOAD_KEYS`] when a delivery is parked as `failed`.
	pub payload: Option<serde_json::Value>,
}

/// [`InboxTopics`] as the four binds of `inbox_topics_sql`. `split_part` rather than
/// `LIKE ns || ':%'`: a namespace may hold `_`, which `LIKE` reads as a wildcard. The
/// `strpos` guard matches `InboxView::shows`: a key with no `:` has no namespace, where
/// `split_part` alone would call the whole key one.
fn inbox_topics(within: &InboxTopics) -> (bool, &[String], &[String], &[String]) {
	match within {
		InboxTopics::Every => (true, &[], &[], &[]),
		InboxTopics::AllBut { namespaces, keys } => (true, keys, namespaces, &[]),
		InboxTopics::Within { keys, namespaces, except } => (false, keys, namespaces, except),
	}
}

/// The predicate over `topic` for binds `$n`…`$n+3` in [`inbox_topics`]'s order. The first
/// bind says which way the namespaces count: shut out of everything, or alone let in.
fn inbox_topics_sql(n: usize) -> String {
	format!(
		"((topic = ANY(${k}) OR ${n} <> (strpos(topic, ':') > 0 AND split_part(topic, ':', 1) = ANY(${ns}))) AND NOT topic = ANY(${ex}))",
		k = n + 1,
		ns = n + 2,
		ex = n + 3
	)
}

fn repo_err(err: sqlx::Error) -> DomainError {
	DomainError::Repository(err.to_string())
}

/// 24 bytes of OS randomness, hex-encoded — the shape of every opaque token here.
///
/// Generated in Rust rather than with `gen_random_bytes()`: that lives in the
/// `pgcrypto` extension, which is not installed on our cluster, so the SQL version
/// failed at runtime even though the migration itself applied cleanly
/// (`gen_random_uuid()` is core Postgres; `gen_random_bytes()` is not). Minting tokens
/// here also spares the plane any need for rights to create extensions.
pub(crate) fn opaque_token() -> String {
	let mut bytes = [0u8; 24];
	getrandom::fill(&mut bytes).expect("CSPRNG unavailable");
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// NOTE: sqlx 0.9 refuses non-`'static` query strings (its SQL-injection guard), so
// the shared column lists below are repeated verbatim at each call site rather than
// composed with `format!`. Keep `(confirmed_at IS NOT NULL) AS confirmed` in step
// across the two subscriber reads.

#[async_trait]
impl NotificationRepository for PgNotifications {
	async fn subscriber_for_user(&self, user_id: Uuid, email: &str, email_verified: bool) -> Result<SubscriberRow, DomainError> {
		let mut conn = self.pool.acquire().await.map_err(repo_err)?;
		upsert_subscriber(&mut conn, user_id, email, email_verified).await
	}

	async fn subscriber_of_user(&self, user_id: Uuid) -> Result<Option<SubscriberRow>, DomainError> {
		sqlx::query_as::<_, SubscriberRow>(
			"SELECT id, user_id, email, email_verified, in_app_enabled, email_enabled, (confirmed_at IS NOT NULL) AS confirmed, unsubscribe_token \
			 FROM notification_subscribers WHERE user_id = $1",
		)
		.bind(user_id)
		.fetch_optional(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn subscriptions(&self, subscriber_id: Uuid) -> Result<Vec<SubscriptionRow>, DomainError> {
		// A subscription wins over an opt-out of the same topic: the previous binary follows
		// a topic without clearing the opt-out, and that is the newer word.
		sqlx::query_as::<_, SubscriptionRow>(
			"SELECT topic, TRUE AS subscribed, email_enabled FROM notification_subscriptions WHERE subscriber_id = $1 \
			 UNION ALL \
			 SELECT o.topic, FALSE, FALSE FROM notification_topic_optouts o WHERE o.subscriber_id = $1 \
			   AND NOT EXISTS (SELECT 1 FROM notification_subscriptions s WHERE s.subscriber_id = o.subscriber_id AND s.topic = o.topic) \
			 ORDER BY topic ASC",
		)
		.bind(subscriber_id)
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn set_channel_enabled(&self, subscriber_id: Uuid, in_app: Option<bool>, email: Option<bool>) -> Result<(), DomainError> {
		// COALESCE keeps this one statement for either switch: a NULL bind leaves the
		// column alone, so there is no read-modify-write race between the two channels.
		sqlx::query(
			"UPDATE notification_subscribers \
			 SET in_app_enabled = COALESCE($2, in_app_enabled), email_enabled = COALESCE($3, email_enabled), updated_at = now() \
			 WHERE id = $1",
		)
		.bind(subscriber_id)
		.bind(in_app)
		.bind(email)
		.execute(&self.pool)
		.await
		.map_err(repo_err)?;
		Ok(())
	}

	async fn set_topic_subscription(&self, subscriber_id: Uuid, topic: &str, subscribed: bool, email_enabled: bool) -> Result<(), DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		set_topic(&mut tx, subscriber_id, topic, subscribed, email_enabled).await?;
		tx.commit().await.map_err(repo_err)
	}

	async fn emit(
		&self,
		user_id: Uuid,
		topic: &str,
		kind: &str,
		title: &str,
		body: &str,
		link: &str,
		dedupe_key: &str,
		occurred_at: i64,
		delivery: TopicDelivery,
	) -> Result<EmitOutcome, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		let emission = Emission {
			user_id,
			topic,
			kind,
			title,
			body,
			link,
			dedupe_key,
			occurred_at,
			delivery,
			untouched: Untouched::Skipped,
		};
		let outcome = deliver(&mut tx, &emission).await?;
		tx.commit().await.map_err(repo_err)?;
		Ok(outcome)
	}

	async fn record(
		&self,
		user_id: Uuid,
		email: &str,
		email_verified: bool,
		topic: &str,
		kind: &str,
		title: &str,
		body: &str,
		dedupe_key: &str,
		occurred_at: i64,
	) -> Result<bool, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		let sub = upsert_subscriber(&mut tx, user_id, email, email_verified).await?;
		// No `notification_subscriptions` read: that gate is the whole difference from
		// `emit`. `DO NOTHING` on the dedupe index is what makes a retry a no-op.
		let inserted = sqlx::query(
			"INSERT INTO notifications (subscriber_id, topic, kind, title, body, dedupe_key, occurred_at) \
			 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (subscriber_id, dedupe_key) DO NOTHING RETURNING id",
		)
		.bind(sub.id)
		.bind(topic)
		.bind(kind)
		.bind(title)
		.bind(body)
		.bind(dedupe_key)
		.bind(occurred_at)
		.fetch_optional(&mut *tx)
		.await
		.map_err(repo_err)?;
		tx.commit().await.map_err(repo_err)?;
		Ok(inserted.is_some())
	}

	async fn list(&self, subscriber_id: Uuid, cursor: Option<Uuid>, limit: i64, unread_only: bool, topic: Option<&str>, within: &InboxTopics) -> Result<Vec<NotificationRow>, DomainError> {
		// Keyset pagination on (created_at, id): the cursor row's own key is resolved in a
		// subquery, so the caller never has to encode or trust a composite cursor.
		//
		// The ORDER BY is table-QUALIFIED for correctness, not neatness. The select list
		// aliases `EXTRACT(EPOCH FROM created_at)::BIGINT AS created_at`, and an unqualified
		// `ORDER BY created_at` binds to that OUTPUT alias — whole seconds — while the WHERE
		// clause can only see the table's microsecond TIMESTAMPTZ. Sorting and paging then
		// disagree, and rows repeat across pages whenever several notifications land in the
		// same second, which a fan-out makes routine.
		// `inbox_paginates_by_keyset_and_marks_read` reproduces it and pins the fix.
		let (every, keys, namespaces, except) = inbox_topics(within);
		sqlx::query_as::<_, NotificationRow>(sqlx::AssertSqlSafe(format!(
			"SELECT id, topic, kind, title, body, link, occurred_at, \
			        EXTRACT(EPOCH FROM created_at)::BIGINT AS created_at, \
			        COALESCE(EXTRACT(EPOCH FROM read_at)::BIGINT, 0) AS read_at \
			 FROM notifications \
			 WHERE subscriber_id = $1 \
			   AND ($2::UUID IS NULL OR (created_at, id) < ROW((SELECT created_at FROM notifications WHERE id = $2 AND subscriber_id = $1), $2)) \
			   AND (NOT $3 OR read_at IS NULL) \
			   AND ($4::TEXT IS NULL OR topic = $4) \
			   AND {} \
			 ORDER BY notifications.created_at DESC, notifications.id DESC LIMIT $5",
			inbox_topics_sql(6)
		)))
		.bind(subscriber_id)
		.bind(cursor)
		.bind(unread_only)
		.bind(topic)
		.bind(limit)
		.bind(every)
		.bind(keys)
		.bind(namespaces)
		.bind(except)
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn unread_count(&self, subscriber_id: Uuid, within: &InboxTopics) -> Result<i64, DomainError> {
		let (every, keys, namespaces, except) = inbox_topics(within);
		let row = sqlx::query(sqlx::AssertSqlSafe(format!(
			"SELECT count(*) AS n FROM notifications WHERE subscriber_id = $1 AND read_at IS NULL AND {}",
			inbox_topics_sql(2)
		)))
		.bind(subscriber_id)
		.bind(every)
		.bind(keys)
		.bind(namespaces)
		.bind(except)
		.fetch_one(&self.pool)
		.await
		.map_err(repo_err)?;
		row.try_get::<i64, _>("n").map_err(repo_err)
	}

	async fn mark_read(&self, subscriber_id: Uuid, ids: &[Uuid], all: bool, within: &InboxTopics) -> Result<u64, DomainError> {
		let (every, keys, namespaces, except) = inbox_topics(within);
		// Scoped by subscriber_id as well as id: an id from another subscriber's inbox must
		// not be markable, even though ids are unguessable UUIDs. And by `within`, so
		// "mark all read" in one inbox leaves another's unread.
		let result = sqlx::query(sqlx::AssertSqlSafe(format!(
			"UPDATE notifications SET read_at = now() \
			 WHERE subscriber_id = $1 AND ($2 OR id = ANY($3)) AND read_at IS NULL AND {}",
			inbox_topics_sql(4)
		)))
		.bind(subscriber_id)
		.bind(all)
		.bind(ids)
		.bind(every)
		.bind(keys)
		.bind(namespaces)
		.bind(except)
		.execute(&self.pool)
		.await;
		Ok(result.map_err(repo_err)?.rows_affected())
	}

	async fn is_active_scope_member(&self, scope: &str, user_id: Uuid) -> Result<bool, DomainError> {
		sqlx::query_scalar(
			"SELECT EXISTS (SELECT 1 FROM scope_members m JOIN users u ON u.id = m.user_id \
			 WHERE m.scope = $1 AND m.user_id = $2 AND u.status = 'active')",
		)
		.bind(scope)
		.bind(user_id)
		.fetch_one(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn is_scope_member(&self, scope: &str, user_id: Uuid) -> Result<bool, DomainError> {
		sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scope_members WHERE scope = $1 AND user_id = $2)")
			.bind(scope)
			.bind(user_id)
			.fetch_one(&self.pool)
			.await
			.map_err(repo_err)
	}

	async fn subscribe_anonymous(&self, email: &str, topic: &str, throttle_secs: i64) -> Result<Option<(Uuid, String)>, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;

		// An account-less subscriber starts unconfirmed and email-only. `in_app_enabled`
		// is false because there is no cabinet to show anything in.
		let row = sqlx::query(
			"INSERT INTO notification_subscribers (user_id, email, email_verified, in_app_enabled, email_enabled, confirm_token, unsubscribe_token) \
			 VALUES (NULL, $1, FALSE, FALSE, TRUE, $2, $3) \
			 ON CONFLICT (lower(email)) WHERE user_id IS NULL \
			 DO UPDATE SET updated_at = now() \
			 RETURNING id, confirm_token, confirmed_at IS NOT NULL AS confirmed, \
			           COALESCE(EXTRACT(EPOCH FROM now() - confirm_sent_at)::BIGINT, $4 + 1) AS since_sent",
		)
		.bind(email)
		.bind(opaque_token())
		.bind(opaque_token())
		.bind(throttle_secs)
		.fetch_one(&mut *tx)
		.await
		.map_err(repo_err)?;

		let subscriber_id: Uuid = row.try_get("id").map_err(repo_err)?;
		let confirmed: bool = row.try_get("confirmed").map_err(repo_err)?;
		let since_sent: i64 = row.try_get("since_sent").map_err(repo_err)?;
		let confirm_token: Option<String> = row.try_get("confirm_token").map_err(repo_err)?;

		set_topic(&mut tx, subscriber_id, topic, true, true).await?;

		// Already confirmed ⇒ the subscription is simply added, silently, with no mail.
		// Still inside the throttle window ⇒ no second confirmation mail either. Both
		// paths look identical to the caller, which is what keeps this non-enumerable.
		let should_mail = !confirmed && since_sent > throttle_secs;
		if should_mail {
			sqlx::query("UPDATE notification_subscribers SET confirm_sent_at = now() WHERE id = $1")
				.bind(subscriber_id)
				.execute(&mut *tx)
				.await
				.map_err(repo_err)?;
			sqlx::query(
				"INSERT INTO notification_deliveries (notification_id, subscriber_id, kind, recipient) \
				 VALUES (NULL, $1, 'confirm', $2)",
			)
			.bind(subscriber_id)
			.bind(email)
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		}

		tx.commit().await.map_err(repo_err)?;
		Ok(if should_mail { confirm_token.map(|t| (subscriber_id, t)) } else { None })
	}

	async fn confirm(&self, token: &str) -> Result<bool, DomainError> {
		// One-shot: the token is cleared as it is spent, so a leaked confirmation link
		// cannot be replayed to re-confirm after an unsubscribe.
		let n = sqlx::query("UPDATE notification_subscribers SET confirmed_at = now(), confirm_token = NULL, email_verified = TRUE, updated_at = now() WHERE confirm_token = $1")
			.bind(token)
			.execute(&self.pool)
			.await
			.map_err(repo_err)?
			.rows_affected();
		Ok(n > 0)
	}

	async fn unsubscribe(&self, token: &str, topic: Option<&str>) -> Result<bool, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		let Some(row) = sqlx::query("SELECT id FROM notification_subscribers WHERE unsubscribe_token = $1")
			.bind(token)
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?
		else {
			return Ok(false);
		};
		let subscriber_id: Uuid = row.try_get("id").map_err(repo_err)?;

		match topic {
			Some(t) => set_topic(&mut tx, subscriber_id, t, false, false).await?,
			// The List-Unsubscribe contract is "stop mailing me", not "delete my
			// account": the master email switch goes off and every topic copy with it,
			// but the in-app channel and the inbox history are left untouched.
			None => {
				sqlx::query("UPDATE notification_subscribers SET email_enabled = FALSE, updated_at = now() WHERE id = $1")
					.bind(subscriber_id)
					.execute(&mut *tx)
					.await
					.map_err(repo_err)?;
			}
		}

		tx.commit().await.map_err(repo_err)?;
		Ok(true)
	}

	async fn scope_topics(&self) -> Result<Vec<domain::scope_catalog::NotificationTopic>, DomainError> {
		super::scope_catalogs::current_topics(&self.pool).await
	}

	async fn products_of(&self, user_id: Uuid) -> Result<Vec<ProductRow>, DomainError> {
		sqlx::query_as::<_, ProductRow>(
			"SELECT t.id AS scope, t.display_name FROM scope_members m \
			 JOIN users u ON u.id = m.user_id JOIN tenants t ON t.id = m.scope \
			 WHERE m.user_id = $1 AND u.status = 'active' AND t.state <> 'closed' ORDER BY t.id",
		)
		.bind(user_id)
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn scope_channels(&self, scope: &str) -> Result<Vec<NotificationChannel>, DomainError> {
		super::scope_catalogs::current_channels(&self.pool, scope).await
	}

	async fn scope_settings_path(&self, scope: &str) -> Result<String, DomainError> {
		super::scope_catalogs::current_settings_path(&self.pool, scope).await
	}

	async fn channel_switches(&self, subscriber_id: Uuid) -> Result<Vec<ChannelSwitchRow>, DomainError> {
		sqlx::query_as::<_, ChannelSwitchRow>("SELECT scope, channel, enabled FROM notification_channel_switches WHERE subscriber_id = $1")
			.bind(subscriber_id)
			.fetch_all(&self.pool)
			.await
			.map_err(repo_err)
	}

	async fn set_channel_switch(&self, subscriber_id: Uuid, scope: &str, channel: &str, enabled: bool) -> Result<(), DomainError> {
		sqlx::query(
			"INSERT INTO notification_channel_switches (subscriber_id, scope, channel, enabled) VALUES ($1, $2, $3, $4) \
			 ON CONFLICT (subscriber_id, scope, channel) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now()",
		)
		.bind(subscriber_id)
		.bind(scope)
		.bind(channel)
		.bind(enabled)
		.execute(&self.pool)
		.await
		.map_err(repo_err)?;
		Ok(())
	}
}

#[async_trait]
impl NotificationDispatchRepository for PgNotifications {
	async fn scope_topics(&self) -> Result<Vec<domain::scope_catalog::NotificationTopic>, DomainError> {
		super::scope_catalogs::current_topics(&self.pool).await
	}

	async fn claim_due(&self, limit: i64, lease_secs: i64) -> Result<Vec<DeliveryJob>, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;

		// SKIP LOCKED lets N dispatchers drain the same queue without coordinating.
		// Pushing `next_attempt_at` forward is the visibility lease: the row stays
		// 'pending', so a dispatcher that dies mid-send simply lets it come due again.
		// Copies of notices and confirmations go last: one announcement queues hundreds of
		// them, and a sign-in code behind those would expire unread.
		let claimed = sqlx::query(
			"WITH due AS ( \
			   SELECT id FROM notification_deliveries \
			   WHERE status = 'pending' AND next_attempt_at <= now() \
			   ORDER BY kind IN ('notification', 'confirm'), next_attempt_at, id LIMIT $1 FOR UPDATE SKIP LOCKED \
			 ) \
			 UPDATE notification_deliveries d \
			 SET attempts = d.attempts + 1, next_attempt_at = now() + make_interval(secs => $2) \
			 FROM due WHERE d.id = due.id RETURNING d.id",
		)
		.bind(limit)
		.bind(lease_secs as f64)
		.fetch_all(&mut *tx)
		.await
		.map_err(repo_err)?;

		let ids: Vec<i64> = claimed.iter().map(|r| r.try_get::<i64, _>("id").unwrap_or_default()).collect();
		if ids.is_empty() {
			tx.commit().await.map_err(repo_err)?;
			return Ok(Vec::new());
		}

		let jobs = sqlx::query_as::<_, DeliveryJob>(
			"SELECT d.id, d.kind, d.recipient, d.attempts, s.unsubscribe_token, s.confirm_token, \
			        n.topic, n.title, n.body, n.link, n.occurred_at, d.payload \
			 FROM notification_deliveries d \
			 LEFT JOIN notification_subscribers s ON s.id = d.subscriber_id \
			 LEFT JOIN notifications n ON n.id = d.notification_id \
			 WHERE d.id = ANY($1) ORDER BY d.kind IN ('notification', 'confirm'), d.id",
		)
		.bind(&ids)
		.fetch_all(&mut *tx)
		.await
		.map_err(repo_err)?;

		tx.commit().await.map_err(repo_err)?;
		Ok(jobs)
	}

	async fn mark_sent(&self, delivery_id: i64) -> Result<(), DomainError> {
		// `payload` is nulled here rather than left behind: it holds the one plaintext
		// copy of a governance mail's secret code, which has no reason to outlive the
		// message that carried it.
		sqlx::query("UPDATE notification_deliveries SET status = 'sent', sent_at = now(), last_error = '', payload = NULL WHERE id = $1")
			.bind(delivery_id)
			.execute(&self.pool)
			.await
			.map_err(repo_err)?;
		Ok(())
	}

	async fn mark_failed(&self, delivery_id: i64, error: &str, backoff_secs: i64, max_attempts: i32) -> Result<(), DomainError> {
		// The attempt counter was already bumped at claim time, so this only decides
		// whether the row gets another turn or is parked as 'failed'.
		//
		// A parked row is terminal — nothing re-reads it to send — so its secrets go the
		// way `mark_sent` sends them, but by REDACTION rather than nulling: the row is
		// kept for an operator to look at, and "which consilium, from whom, how much" is
		// what they look at. Only the link and the code that arms it are struck, since
		// those hand a still-pending seat to anyone holding a dump of the table (#66). A
		// retry keeps the payload intact: it is what the next attempt renders from.
		sqlx::query(
			"UPDATE notification_deliveries \
			 SET status = CASE WHEN attempts >= $4 THEN 'failed' ELSE 'pending' END, \
			     payload = CASE WHEN attempts >= $4 THEN payload - $5::TEXT[] ELSE payload END, \
			     next_attempt_at = now() + make_interval(secs => $3), \
			     last_error = left($2, 500) \
			 WHERE id = $1",
		)
		.bind(delivery_id)
		.bind(error)
		.bind(backoff_secs as f64)
		.bind(max_attempts)
		.bind(SECRET_PAYLOAD_KEYS)
		.execute(&self.pool)
		.await
		.map_err(repo_err)?;
		Ok(())
	}

	async fn sent_last_24h(&self) -> Result<i64, DomainError> {
		let row = sqlx::query("SELECT count(*) AS n FROM notification_deliveries WHERE status = 'sent' AND sent_at > now() - interval '24 hours'")
			.fetch_one(&self.pool)
			.await
			.map_err(repo_err)?;
		row.try_get::<i64, _>("n").map_err(repo_err)
	}
}

/// One notification to one person, before any preference is read.
pub(super) struct Emission<'a> {
	pub user_id: Uuid,
	pub topic: &'a str,
	pub kind: &'a str,
	pub title: &'a str,
	pub body: &'a str,
	pub link: &'a str,
	pub dedupe_key: &'a str,
	pub occurred_at: i64,
	pub delivery: TopicDelivery,
	pub untouched: Untouched,
}

/// What an account that neither follows an opt-in topic nor switched it off gets.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Untouched {
	/// Nothing: a service emits for every user, and only followers asked.
	Skipped,
	/// The in-app copy and no mail: an operator chose this very person.
	InApp,
}

/// The inbox row and the queued mail of one notification, in the caller's transaction:
/// every preference is applied here and nowhere else.
pub(super) async fn deliver(conn: &mut PgConnection, emission: &Emission<'_>) -> Result<EmitOutcome, DomainError> {
	let &Emission {
		user_id,
		topic,
		kind,
		title,
		body,
		link,
		dedupe_key,
		occurred_at,
		delivery,
		untouched,
	} = emission;
	let required = delivery == TopicDelivery::Required;

	let found = if required {
		// A required notice goes to the address the account holds NOW: the subscriber
		// row copies it only when something touches the row, and a legal notice must not
		// go to an address the member has since replaced.
		None
	} else {
		sqlx::query_as::<_, SubscriberRow>(
			"SELECT id, user_id, email, email_verified, in_app_enabled, email_enabled, \
			        (confirmed_at IS NOT NULL) AS confirmed, unsubscribe_token \
			 FROM notification_subscribers WHERE user_id = $1",
		)
		.bind(user_id)
		.fetch_optional(&mut *conn)
		.await
		.map_err(repo_err)?
	};
	let sub = match found {
		Some(sub) => sub,
		// Never touched their notification settings ⇒ no subscriber row ⇒ nothing to
		// deliver. Not an error: emitters fire for every user, not just followers.
		None if delivery == TopicDelivery::OptIn && untouched == Untouched::Skipped => return Ok(EmitOutcome::default()),
		// A default or required topic, or an operator's send, reaches them anyway; the row is made (or brought
		// up to date) as `record` does it.
		None => {
			let account: Option<(Option<String>, bool)> = sqlx::query_as("SELECT email, email_verified FROM users WHERE id = $1")
				.bind(user_id)
				.fetch_optional(&mut *conn)
				.await
				.map_err(repo_err)?;
			let Some((email, verified)) = account else {
				return Ok(EmitOutcome::default());
			};
			upsert_subscriber(&mut *conn, user_id, email.as_deref().unwrap_or_default(), verified).await?
		}
	};

	let topic_email = if required {
		// No subscription or opt-out row is read: they stay as the member left them, and
		// count again if a later catalog makes the topic ordinary.
		true
	} else {
		let (followed_email, opted_out): (Option<bool>, bool) = sqlx::query_as(
			"SELECT (SELECT email_enabled FROM notification_subscriptions WHERE subscriber_id = $1 AND topic = $2), \
			        EXISTS (SELECT 1 FROM notification_topic_optouts WHERE subscriber_id = $1 AND topic = $2)",
		)
		.bind(sub.id)
		.bind(topic)
		.fetch_one(&mut *conn)
		.await
		.map_err(repo_err)?;
		match followed_email {
			Some(email_enabled) => email_enabled,
			// Followed by default, with its mail copy on as a fresh follow has it.
			None if delivery == TopicDelivery::ByDefault && !opted_out => true,
			// Never asked for mail on it, so the in-app copy alone.
			None if untouched == Untouched::InApp && !opted_out => false,
			None => return Ok(EmitOutcome::default()),
		}
	};

	// The durable record is written regardless of channel state — see the module
	// header. `DO NOTHING` is what makes a retried emit idempotent.
	let inserted = sqlx::query(
		"INSERT INTO notifications (subscriber_id, topic, kind, title, body, link, dedupe_key, occurred_at) \
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (subscriber_id, dedupe_key) DO NOTHING RETURNING id",
	)
	.bind(sub.id)
	.bind(topic)
	.bind(kind)
	.bind(title)
	.bind(body)
	.bind(link)
	.bind(dedupe_key)
	.bind(occurred_at)
	.fetch_optional(&mut *conn)
	.await
	.map_err(repo_err)?;

	let Some(row) = inserted else {
		return Ok(EmitOutcome {
			deduped: true,
			..Default::default()
		});
	};
	let notification_id: Uuid = row.try_get("id").map_err(repo_err)?;

	// The product's own switches, beside the account's. A built-in or `bank:` topic belongs
	// to no product.
	let (product_in_app, product_email): (bool, bool) = match product_of(topic) {
		Some(scope) => sqlx::query_as(
			"SELECT COALESCE(bool_and(enabled) FILTER (WHERE channel = $3), TRUE), COALESCE(bool_and(enabled) FILTER (WHERE channel = $4), TRUE) \
			 FROM notification_channel_switches WHERE subscriber_id = $1 AND scope = $2",
		)
		.bind(sub.id)
		.bind(scope)
		.bind(IN_APP_CHANNEL)
		.bind(EMAIL_CHANNEL)
		.fetch_one(&mut *conn)
		.await
		.map_err(repo_err)?,
		None => (true, true),
	};

	// A required notice is read whatever the in-app switches say (`notification::readable`),
	// and mailed whatever the email switches say — the money plane's fee notice reaches
	// the mailbox on the same terms. What still has to hold for any mail: a confirmed
	// opt-in and an address we are actually allowed to mail.
	let in_app = (sub.in_app_enabled && product_in_app) || required;
	let email = ((sub.email_enabled && product_email) || required) && topic_email && sub.confirmed && sub.email_verified && !sub.email.is_empty();

	if email {
		sqlx::query(
			"INSERT INTO notification_deliveries (notification_id, subscriber_id, kind, recipient) \
			 VALUES ($1, $2, 'notification', $3)",
		)
		.bind(notification_id)
		.bind(sub.id)
		.bind(&sub.email)
		.execute(&mut *conn)
		.await
		.map_err(repo_err)?;
	}

	Ok(EmitOutcome {
		notification_id: Some(notification_id),
		in_app,
		email,
		deduped: false,
	})
}

/// Follow `topic` or switch it off, in the caller's transaction. Switching off deletes the
/// subscription — what an older binary reads as "not following" — and writes the opt-out
/// that tells it from a topic never touched; following clears that opt-out.
async fn set_topic(conn: &mut PgConnection, subscriber_id: Uuid, topic: &str, subscribed: bool, email_enabled: bool) -> Result<(), DomainError> {
	if subscribed {
		sqlx::query("DELETE FROM notification_topic_optouts WHERE subscriber_id = $1 AND topic = $2")
			.bind(subscriber_id)
			.bind(topic)
			.execute(&mut *conn)
			.await
			.map_err(repo_err)?;
		sqlx::query(
			"INSERT INTO notification_subscriptions (subscriber_id, topic, email_enabled) VALUES ($1, $2, $3) \
			 ON CONFLICT (subscriber_id, topic) DO UPDATE SET email_enabled = EXCLUDED.email_enabled, updated_at = now()",
		)
		.bind(subscriber_id)
		.bind(topic)
		.bind(email_enabled)
		.execute(&mut *conn)
		.await
		.map_err(repo_err)?;
	} else {
		sqlx::query("DELETE FROM notification_subscriptions WHERE subscriber_id = $1 AND topic = $2")
			.bind(subscriber_id)
			.bind(topic)
			.execute(&mut *conn)
			.await
			.map_err(repo_err)?;
		sqlx::query("INSERT INTO notification_topic_optouts (subscriber_id, topic) VALUES ($1, $2) ON CONFLICT DO NOTHING")
			.bind(subscriber_id)
			.bind(topic)
			.execute(&mut *conn)
			.await
			.map_err(repo_err)?;
	}
	Ok(())
}

/// Create-or-refresh the subscriber row behind a signed-in user on an open connection.
///
/// A signed-in subscriber is confirmed on sight: double opt-in guards the account-less
/// path, where nobody has proved anything. Whether the address may be mailed is
/// `email_verified`, copied from the account on every upsert and required by `emit` —
/// an account made by password sign-up starts unverified. Shared with the governance
/// adapter, which must resolve a recipient inside its own transaction.
pub(crate) async fn upsert_subscriber(conn: &mut PgConnection, user_id: Uuid, email: &str, email_verified: bool) -> Result<SubscriberRow, DomainError> {
	sqlx::query_as::<_, SubscriberRow>(
		"INSERT INTO notification_subscribers (user_id, email, email_verified, confirmed_at, unsubscribe_token) \
		 VALUES ($1, $2, $3, now(), $4) \
		 ON CONFLICT (user_id) WHERE user_id IS NOT NULL \
		 DO UPDATE SET email = EXCLUDED.email, email_verified = EXCLUDED.email_verified, updated_at = now() \
		 RETURNING id, user_id, email, email_verified, in_app_enabled, email_enabled, \
		           (confirmed_at IS NOT NULL) AS confirmed, unsubscribe_token",
	)
	.bind(user_id)
	.bind(email)
	.bind(email_verified)
	.bind(opaque_token())
	.fetch_one(&mut *conn)
	.await
	.map_err(repo_err)
}

/// Queue one governance mail, DELIBERATELY BYPASSING every notification preference.
///
/// `NotificationService.Emit` is opt-out on both channels and gated on a followed
/// topic. A security mail a subscriber can silently switch off is not a security mail:
/// an attacker who reaches the settings surface would otherwise be able to mute the
/// warning that a decision about them is being taken. So this writes straight to the
/// queue and never consults `notification_subscriptions`.
///
/// Idempotent by `dedupe_key`, so an at-least-once producer is safe to retry — and a key already present is told apart as the same mail (same
/// subscriber, same kind) or a foreign one; see [`GovernanceMailQueued`]. The conflicting
/// row is read after the insert yields to it: under READ COMMITTED an `ON CONFLICT DO
/// NOTHING` has waited for the other writer to commit, and queue rows are never deleted,
/// so it is there to read.
pub(crate) async fn enqueue_governance_mail(
	conn: &mut PgConnection,
	subscriber_id: Uuid,
	recipient: &str,
	kind: &str,
	dedupe_key: &str,
	payload: &serde_json::Value,
) -> Result<GovernanceMailQueued, DomainError> {
	let inserted = sqlx::query(
		"INSERT INTO notification_deliveries (notification_id, subscriber_id, kind, recipient, dedupe_key, payload) \
		 VALUES (NULL, $1, $2, $3, $4, $5) ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING RETURNING id",
	)
	.bind(subscriber_id)
	.bind(kind)
	.bind(recipient)
	.bind(dedupe_key)
	.bind(payload)
	.fetch_optional(&mut *conn)
	.await
	.map_err(repo_err)?;
	if inserted.is_some() {
		return Ok(GovernanceMailQueued::Inserted);
	}
	let (owner, owner_kind): (Uuid, String) = sqlx::query_as("SELECT subscriber_id, kind FROM notification_deliveries WHERE dedupe_key = $1")
		.bind(dedupe_key)
		.fetch_optional(&mut *conn)
		.await
		.map_err(repo_err)?
		.ok_or_else(|| DomainError::Repository("a governance mail's dedupe key conflicted with a row that is not there".into()))?;
	Ok(if owner == subscriber_id && owner_kind == kind {
		GovernanceMailQueued::SameMail
	} else {
		GovernanceMailQueued::Foreign
	})
}
