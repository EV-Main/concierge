//! Postgres adapter for an operator's send (`notification_sends`,
//! `notification_send_recipients`, migration 0055).
//!
//! The whole send is ONE transaction: every inbox row, every queued mail and the record of
//! who received what land together or not at all. A half-sent announcement would leave the
//! operator to choose between silence for some and a duplicate for others.

use async_trait::async_trait;
use domain::{error::DomainError, scope_catalog::TopicDelivery, scopes::ScopeState};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::notifications::{Emission, Untouched, deliver};
use crate::ports::NotificationSendRepository;

/// Serialises sends across replicas. Held for one send of at most a few hundred people,
/// and taken by nothing else, so only operators ever wait on it.
const SEND_ADVISORY_LOCK: i64 = 0x4e4f_5449_4659; // "NOTIFY"

/// `notifications.kind` of an operator's message: a cabinet picks its icon by it.
const KIND: &str = "announcement";

pub struct PgNotificationSends {
	pool: PgPool,
}
impl PgNotificationSends {
	pub fn new(pool: PgPool) -> Self {
		Self { pool }
	}
}

pub enum SendTo {
	/// Distinct ids.
	Users(Vec<Uuid>),
	/// The active members of a scope.
	Scope(String),
}

/// A send whose content was already checked.
pub struct NewSend {
	pub sender: Uuid,
	pub to: SendTo,
	pub topic: String,
	/// The scope whose ACTIVE members alone the topic reaches.
	pub topic_scope: Option<String>,
	pub delivery: TopicDelivery,
	pub title: String,
	pub body: String,
	pub link: String,
	pub idempotency_key: String,
	pub digest: Vec<u8>,
	pub client_ip: String,
	pub user_agent: String,
	pub max_recipients: usize,
	/// Sends one operator may make in an hour.
	pub hourly_sends: i64,
	/// Mails every operator together may queue in 24 hours.
	pub daily_mails: i64,
	/// Mails of every kind, waiting or sent in the last 24 hours, past which a send may add none.
	pub mail_ceiling: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, sqlx::FromRow)]
pub struct SendReceipt {
	pub id: Uuid,
	pub recipients: i32,
	pub delivered: i32,
	pub in_app: i32,
	pub email: i32,
	pub suppressed: i32,
	pub ineligible: i32,
}

#[derive(sqlx::FromRow)]
pub struct StoredSend {
	pub digest: Vec<u8>,
	#[sqlx(flatten)]
	pub receipt: SendReceipt,
}

pub enum SendOutcome {
	Sent(SendReceipt),
	/// The key was already used by this sender; whether for the same message is the
	/// digest's to say.
	Stored(StoredSend),
	Throttled,
	MailQuota,
	UnknownUser,
	AudienceTooLarge,
}

/// One person of the audience.
#[derive(sqlx::FromRow)]
struct Recipient {
	id: Uuid,
	eligible: bool,
}

fn repo_err(err: sqlx::Error) -> DomainError {
	DomainError::Repository(err.to_string())
}

async fn stored(conn: &mut PgConnection, sender: Uuid, idempotency_key: &str) -> Result<Option<StoredSend>, DomainError> {
	sqlx::query_as(
		"SELECT digest, id, recipients, delivered, in_app, email, suppressed, ineligible \
		 FROM notification_sends WHERE sender_user_id = $1 AND idempotency_key = $2",
	)
	.bind(sender)
	.bind(idempotency_key)
	.fetch_optional(conn)
	.await
	.map_err(repo_err)
}

/// The audience in id order. `None` when a named id is no account.
async fn audience(conn: &mut PgConnection, send: &NewSend) -> Result<Option<Vec<Recipient>>, DomainError> {
	match &send.to {
		SendTo::Users(ids) => {
			let found: Vec<Recipient> = sqlx::query_as(
				"SELECT u.id, u.status = 'active' AND ($2::TEXT IS NULL OR EXISTS (SELECT 1 FROM scope_members m WHERE m.scope = $2 AND m.user_id = u.id)) AS eligible \
				 FROM users u WHERE u.id = ANY($1) ORDER BY u.id",
			)
			.bind(ids)
			.bind(&send.topic_scope)
			.fetch_all(conn)
			.await
			.map_err(repo_err)?;
			Ok((found.len() == ids.len()).then_some(found))
		}
		// One more than the cap tells a scope that is too large from one that just fits.
		SendTo::Scope(scope) => sqlx::query_as(
			"SELECT u.id, ($2::TEXT IS NULL OR EXISTS (SELECT 1 FROM scope_members t WHERE t.scope = $2 AND t.user_id = u.id)) AS eligible \
			 FROM scope_members m JOIN users u ON u.id = m.user_id \
			 WHERE m.scope = $1 AND u.status = 'active' ORDER BY u.id LIMIT $3",
		)
		.bind(scope)
		.bind(&send.topic_scope)
		.bind(send.max_recipients as i64 + 1)
		.fetch_all(conn)
		.await
		.map(Some)
		.map_err(repo_err),
	}
}

#[async_trait]
impl NotificationSendRepository for PgNotificationSends {
	async fn stored(&self, sender: Uuid, idempotency_key: &str) -> Result<Option<StoredSend>, DomainError> {
		let mut conn = self.pool.acquire().await.map_err(repo_err)?;
		stored(&mut conn, sender, idempotency_key).await
	}

	async fn send(&self, send: &NewSend) -> Result<SendOutcome, DomainError> {
		// Every early return drops the transaction, which rolls it back.
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		// Another replica's send, or a row someone else is writing: the connection held here
		// is one the rest of the plane needs, and a retry with the same key is safe.
		sqlx::query("SET LOCAL lock_timeout = '3s'").execute(&mut *tx).await.map_err(repo_err)?;
		sqlx::query("SELECT pg_advisory_xact_lock($1)")
			.bind(SEND_ADVISORY_LOCK)
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		// Again under the lock: a concurrent retry may have committed since the caller looked.
		if let Some(earlier) = stored(&mut tx, send.sender, &send.idempotency_key).await? {
			return Ok(SendOutcome::Stored(earlier));
		}
		let recent: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_sends WHERE sender_user_id = $1 AND created_at > now() - interval '1 hour'")
			.bind(send.sender)
			.fetch_one(&mut *tx)
			.await
			.map_err(repo_err)?;
		if recent >= send.hourly_sends {
			return Ok(SendOutcome::Throttled);
		}
		let Some(audience) = audience(&mut tx, send).await? else {
			return Ok(SendOutcome::UnknownUser);
		};
		if audience.len() > send.max_recipients {
			return Ok(SendOutcome::AudienceTooLarge);
		}

		let (id, now): (Uuid, i64) = sqlx::query_as("SELECT gen_random_uuid(), EXTRACT(EPOCH FROM now())::BIGINT")
			.fetch_one(&mut *tx)
			.await
			.map_err(repo_err)?;
		let dedupe_key = format!("send:{id}");
		let mut receipt = SendReceipt {
			id,
			recipients: audience.len() as i32,
			delivered: 0,
			in_app: 0,
			email: 0,
			suppressed: 0,
			ineligible: 0,
		};
		let mut outcomes: Vec<&str> = Vec::with_capacity(audience.len());
		let mut in_app = Vec::with_capacity(audience.len());
		let mut email = Vec::with_capacity(audience.len());
		for person in &audience {
			let reached = if person.eligible {
				let emission = Emission {
					user_id: person.id,
					topic: &send.topic,
					kind: KIND,
					title: &send.title,
					body: &send.body,
					link: &send.link,
					dedupe_key: &dedupe_key,
					occurred_at: now,
					delivery: send.delivery,
					untouched: Untouched::InApp,
				};
				Some(deliver(&mut tx, &emission).await?)
			} else {
				None
			};
			let outcome = match reached {
				None => {
					receipt.ineligible += 1;
					"ineligible"
				}
				Some(r) if r.in_app || r.email => {
					receipt.delivered += 1;
					"delivered"
				}
				Some(_) => {
					receipt.suppressed += 1;
					"suppressed"
				}
			};
			let reached = reached.unwrap_or_default();
			receipt.in_app += i32::from(reached.in_app);
			receipt.email += i32::from(reached.email);
			outcomes.push(outcome);
			in_app.push(reached.in_app);
			email.push(reached.email);
		}

		// After the fact, when the number of mails is known; the rollback unqueues them.
		if receipt.email > 0 {
			let queued: i64 = sqlx::query_scalar("SELECT COALESCE(sum(email), 0)::BIGINT FROM notification_sends WHERE created_at > now() - interval '24 hours'")
				.fetch_one(&mut *tx)
				.await
				.map_err(repo_err)?;
			// Two counts, so that each reads its own partial index. The first already holds
			// what this send queued.
			let all_mail: i64 = sqlx::query_scalar(
				"SELECT (SELECT count(*) FROM notification_deliveries WHERE status = 'pending') \
				      + (SELECT count(*) FROM notification_deliveries WHERE status = 'sent' AND sent_at > now() - interval '24 hours')",
			)
			.fetch_one(&mut *tx)
			.await
			.map_err(repo_err)?;
			if queued + i64::from(receipt.email) > send.daily_mails || all_mail > send.mail_ceiling {
				return Ok(SendOutcome::MailQuota);
			}
		}

		sqlx::query(
			"INSERT INTO notification_sends (id, sender_user_id, idempotency_key, digest, audience_scope, topic, title, body, link, \
			                                 recipients, delivered, in_app, email, suppressed, ineligible, client_ip, user_agent) \
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
		)
		.bind(id)
		.bind(send.sender)
		.bind(&send.idempotency_key)
		.bind(&send.digest)
		.bind(match &send.to {
			SendTo::Scope(scope) => Some(scope),
			SendTo::Users(_) => None,
		})
		.bind(&send.topic)
		.bind(&send.title)
		.bind(&send.body)
		.bind(&send.link)
		.bind(receipt.recipients)
		.bind(receipt.delivered)
		.bind(receipt.in_app)
		.bind(receipt.email)
		.bind(receipt.suppressed)
		.bind(receipt.ineligible)
		.bind(&send.client_ip)
		.bind(&send.user_agent)
		.execute(&mut *tx)
		.await
		.map_err(repo_err)?;
		sqlx::query(
			"INSERT INTO notification_send_recipients (send_id, user_id, outcome, in_app, email) \
			 SELECT $1, * FROM UNNEST($2::UUID[], $3::TEXT[], $4::BOOLEAN[], $5::BOOLEAN[])",
		)
		.bind(id)
		.bind(audience.iter().map(|r| r.id).collect::<Vec<_>>())
		.bind(outcomes)
		.bind(in_app)
		.bind(email)
		.execute(&mut *tx)
		.await
		.map_err(repo_err)?;
		tx.commit().await.map_err(repo_err)?;
		Ok(SendOutcome::Sent(receipt))
	}

	async fn scope_state(&self, scope: &str) -> Result<Option<ScopeState>, DomainError> {
		let state: Option<String> = sqlx::query_scalar("SELECT state FROM tenants WHERE id = $1")
			.bind(scope)
			.fetch_optional(&self.pool)
			.await
			.map_err(repo_err)?;
		state.map(|raw| ScopeState::parse(&raw)).transpose()
	}

	async fn scope_topics(&self) -> Result<Vec<domain::scope_catalog::NotificationTopic>, DomainError> {
		super::scope_catalogs::current_topics(&self.pool).await
	}
}
