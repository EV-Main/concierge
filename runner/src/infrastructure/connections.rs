//! Postgres adapter for connections: the grant columns of `user_identities` (migration
//! 0052), the registry's `rp_clients.{staff,consent}_connection_providers`, the accounts'
//! `connection_consents` (0053) and the `connection_events` stream their triggers write.
//! Tokens arrive and leave sealed; nothing here can read one.

use async_trait::async_trait;
use domain::{auth::Provider, error::DomainError, users::UserId};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
	infrastructure::users::lock,
	ports::{BrokenReason, ClientProviders, ConnectionEventRow, ConnectionRepository, ConnectionRow, ConnectionState, Consent, LinkOutcome, NewGrant, Removal, SealedGrant},
};

const COLUMNS: &str = "user_id, provider, subject, login, display_name, state, broken_reason, linked_at, verified_at, access_sealed, access_expires_at, refresh_sealed, refresh_expires_at";

pub struct PgConnections {
	pool: PgPool,
}

impl PgConnections {
	pub fn new(pool: PgPool) -> Self {
		Self { pool }
	}
}

fn repo_err(err: sqlx::Error) -> DomainError {
	DomainError::Repository(err.to_string())
}

#[derive(sqlx::FromRow)]
struct Row {
	user_id: Uuid,
	provider: String,
	subject: String,
	login: Option<String>,
	display_name: Option<String>,
	state: String,
	broken_reason: Option<String>,
	linked_at: i64,
	verified_at: Option<i64>,
	access_sealed: Option<Vec<u8>>,
	access_expires_at: Option<i64>,
	refresh_sealed: Option<Vec<u8>>,
	refresh_expires_at: Option<i64>,
}

impl TryFrom<Row> for ConnectionRow {
	type Error = DomainError;

	fn try_from(row: Row) -> Result<Self, DomainError> {
		let corrupt = |what: &str| DomainError::Repository(format!("user_identities ({}, {}): {what}", row.provider, row.subject));
		let state = match (row.state.as_str(), row.broken_reason.as_deref()) {
			("linked", None) => ConnectionState::Linked,
			("active", None) => ConnectionState::Active,
			("broken", Some(reason)) => ConnectionState::Broken(reason.parse().map_err(|_| corrupt("unknown broken_reason"))?),
			_ => return Err(corrupt("state and broken_reason disagree")),
		};
		let grant = match (row.access_sealed, row.access_expires_at, row.refresh_sealed, row.refresh_expires_at) {
			(Some(access), Some(access_expires_at), Some(refresh), Some(refresh_expires_at)) => Some(SealedGrant {
				access,
				access_expires_at,
				refresh,
				refresh_expires_at,
			}),
			(None, None, None, None) => None,
			_ => return Err(corrupt("a partial grant")),
		};
		if grant.is_some() == (state == ConnectionState::Linked) {
			return Err(corrupt("the grant does not match the state"));
		}
		Ok(Self {
			user: UserId::from_raw(row.user_id),
			provider: row.provider.parse().map_err(|_| corrupt("unknown provider"))?,
			subject: row.subject,
			login: row.login,
			display_name: row.display_name,
			state,
			linked_at: row.linked_at,
			verified_at: row.verified_at,
			grant,
		})
	}
}

/// Write `grant` onto the identity row and mark it active, verified now.
async fn grant_row(conn: &mut PgConnection, provider: Provider, subject: &str, user: UserId, grant: &NewGrant, now: i64) -> Result<u64, DomainError> {
	let (login, display_name) = grant.profile.clone().unzip();
	let written = sqlx::query(
		"UPDATE user_identities SET
		     login = coalesce($4, login),
		     display_name = CASE WHEN $4::TEXT IS NULL THEN display_name ELSE $5 END,
		     state = 'active', broken_reason = NULL,
		     access_sealed = $6, access_expires_at = $7, refresh_sealed = $8, refresh_expires_at = $9,
		     granted_at = $10, verified_at = $10
		 WHERE provider = $1 AND subject = $2 AND user_id = $3",
	)
	.bind(provider.as_str())
	.bind(subject)
	.bind(user.raw())
	.bind(login)
	.bind(display_name.flatten())
	.bind(&grant.sealed.access)
	.bind(grant.sealed.access_expires_at)
	.bind(&grant.sealed.refresh)
	.bind(grant.sealed.refresh_expires_at)
	.bind(now)
	.execute(&mut *conn)
	.await
	.map_err(repo_err)?;
	Ok(written.rows_affected())
}

#[async_trait]
impl ConnectionRepository for PgConnections {
	async fn connections(&self, user: UserId) -> Result<Vec<ConnectionRow>, DomainError> {
		sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
			"SELECT {COLUMNS} FROM user_identities WHERE user_id = $1 ORDER BY provider, subject"
		)))
		.bind(user.raw())
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)?
		.into_iter()
		.map(ConnectionRow::try_from)
		.collect()
	}

	async fn connection(&self, user: UserId, provider: Provider) -> Result<Option<ConnectionRow>, DomainError> {
		sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM user_identities WHERE user_id = $1 AND provider = $2")))
			.bind(user.raw())
			.bind(provider.as_str())
			.fetch_optional(&self.pool)
			.await
			.map_err(repo_err)?
			.map(ConnectionRow::try_from)
			.transpose()
	}

	async fn record_grant(&self, user: UserId, provider: Provider, subject: &str, grant: NewGrant, now: i64) -> Result<(), DomainError> {
		let mut conn = self.pool.acquire().await.map_err(repo_err)?;
		match grant_row(&mut conn, provider, subject, user, &grant, now).await? {
			1 => Ok(()),
			_ => Err(DomainError::NotFound {
				entity: "identity of the account",
				id: format!("{}:{subject}", provider.as_str()),
			}),
		}
	}

	async fn link(&self, user: UserId, provider: Provider, subject: &str, grant: NewGrant, now: i64) -> Result<LinkOutcome, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		// `resolve`'s key: a sign-in by this identity racing the link must not both decide
		// "nobody has it yet".
		lock(&mut tx, &format!("identity:{}:{subject}", provider.as_str())).await?;
		let holder: Option<Uuid> = sqlx::query_scalar("SELECT user_id FROM user_identities WHERE provider = $1 AND subject = $2")
			.bind(provider.as_str())
			.bind(subject)
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?;
		match holder {
			Some(holder) if holder != user.raw() => return Ok(LinkOutcome::IdentityTaken),
			Some(_) => {}
			None => {
				let inserted = sqlx::query("INSERT INTO user_identities (provider, subject, user_id, linked_at) VALUES ($1, $2, $3, $4)")
					.bind(provider.as_str())
					.bind(subject)
					.bind(user.raw())
					.bind(now)
					.execute(&mut *tx)
					.await;
				match inserted {
					Ok(_) => {}
					Err(sqlx::Error::Database(db)) if db.constraint() == Some("user_identities_one_github") => return Ok(LinkOutcome::ProviderTaken),
					Err(e) => return Err(repo_err(e)),
				}
			}
		}
		let written = grant_row(&mut tx, provider, subject, user, &grant, now).await?;
		assert_eq!(written, 1, "the row was found or inserted under the identity's lock");
		tx.commit().await.map_err(repo_err)?;
		Ok(LinkOutcome::Linked)
	}

	async fn store_refresh(&self, user: UserId, provider: Provider, spent: &[u8], grant: NewGrant, now: i64) -> Result<bool, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		let subject: Option<String> = sqlx::query_scalar("SELECT subject FROM user_identities WHERE user_id = $1 AND provider = $2 AND refresh_sealed = $3 FOR UPDATE")
			.bind(user.raw())
			.bind(provider.as_str())
			.bind(spent)
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?;
		let Some(subject) = subject else {
			return Ok(false);
		};
		grant_row(&mut tx, provider, &subject, user, &grant, now).await?;
		tx.commit().await.map_err(repo_err)?;
		Ok(true)
	}

	async fn mark_broken(&self, user: UserId, provider: Provider, reason: BrokenReason) -> Result<(), DomainError> {
		let reason: &'static str = reason.into();
		sqlx::query("UPDATE user_identities SET state = 'broken', broken_reason = $3 WHERE user_id = $1 AND provider = $2 AND state <> 'linked'")
			.bind(user.raw())
			.bind(provider.as_str())
			.bind(reason)
			.execute(&self.pool)
			.await
			.map_err(repo_err)?;
		Ok(())
	}

	async fn remove(&self, user: UserId, provider: Provider) -> Result<Removal, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		// The account row first, as every credential writer takes it: a password or passkey
		// removed beside this must not leave the account with no way in.
		let verified: Option<bool> = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1 FOR UPDATE")
			.bind(user.raw())
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?;
		let Some(verified) = verified else {
			return Ok(Removal::NotConnected);
		};
		let row = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
			"SELECT {COLUMNS} FROM user_identities WHERE user_id = $1 AND provider = $2 FOR UPDATE"
		)))
		.bind(user.raw())
		.bind(provider.as_str())
		.fetch_optional(&mut *tx)
		.await
		.map_err(repo_err)?;
		let Some(row) = row else {
			return Ok(Removal::NotConnected);
		};
		let other_way: bool = sqlx::query_scalar(
			"SELECT $2 OR EXISTS (SELECT 1 FROM password_credentials WHERE user_id = $1)
			        OR EXISTS (SELECT 1 FROM passkey_credentials WHERE user_id = $1)
			        OR EXISTS (SELECT 1 FROM user_identities WHERE user_id = $1 AND provider <> $3)",
		)
		.bind(user.raw())
		.bind(verified)
		.bind(provider.as_str())
		.fetch_one(&mut *tx)
		.await
		.map_err(repo_err)?;
		if !other_way {
			return Ok(Removal::LastMethod);
		}
		sqlx::query("DELETE FROM user_identities WHERE user_id = $1 AND provider = $2")
			.bind(user.raw())
			.bind(provider.as_str())
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		let row = ConnectionRow::try_from(row)?;
		tx.commit().await.map_err(repo_err)?;
		Ok(Removal::Removed(Box::new(row)))
	}

	async fn client_providers(&self, client_id: &str) -> Result<ClientProviders, DomainError> {
		let (staff, consent) = sqlx::query_as::<_, (Vec<String>, Vec<String>)>("SELECT staff_connection_providers, consent_connection_providers FROM rp_clients WHERE client_id = $1")
			.bind(client_id)
			.fetch_one(&self.pool)
			.await
			.map_err(repo_err)?;
		Ok(ClientProviders { staff, consent })
	}

	async fn used_by(&self, provider: Provider) -> Result<Vec<String>, DomainError> {
		sqlx::query_scalar(
			"SELECT DISTINCT t.display_name FROM rp_clients c JOIN tenants t ON t.id = c.tenant_id
			 WHERE $1 = ANY (c.staff_connection_providers) AND c.disabled_at IS NULL AND t.state <> 'closed' AND t.display_name <> ''
			 ORDER BY t.display_name",
		)
		.bind(provider.as_str())
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn served(&self, user: UserId, client_id: &str) -> Result<Vec<String>, DomainError> {
		sqlx::query_scalar(
			"SELECT DISTINCT p FROM users u JOIN rp_clients c ON c.client_id = $2,
			     LATERAL (SELECT unnest(c.staff_connection_providers) WHERE u.role <> 'investor'
			              UNION ALL
			              SELECT k.provider FROM connection_consents k WHERE k.user_id = u.id AND k.client_id = c.client_id AND k.provider = ANY (c.consent_connection_providers)) AS s (p)
			 WHERE u.id = $1 AND u.status = 'active'
			 ORDER BY p",
		)
		.bind(user.raw())
		.bind(client_id)
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn consentable(&self, client_id: &str, provider: Provider) -> Result<Option<String>, DomainError> {
		sqlx::query_scalar(
			"SELECT t.display_name FROM rp_clients c JOIN tenants t ON t.id = c.tenant_id
			 WHERE c.client_id = $1 AND $2 = ANY (c.consent_connection_providers) AND c.disabled_at IS NULL AND t.state <> 'closed'",
		)
		.bind(client_id)
		.bind(provider.as_str())
		.fetch_optional(&self.pool)
		.await
		.map_err(repo_err)
	}

	async fn consents(&self, user: UserId) -> Result<Vec<Consent>, DomainError> {
		let rows = sqlx::query_as::<_, (String, String, String)>(
			"SELECT k.provider, k.client_id, t.display_name FROM connection_consents k
			 JOIN rp_clients c ON c.client_id = k.client_id JOIN tenants t ON t.id = c.tenant_id
			 WHERE k.user_id = $1 ORDER BY t.display_name, k.provider",
		)
		.bind(user.raw())
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)?;
		Ok(rows.into_iter().map(|(provider, client_id, name)| Consent { provider, client_id, name }).collect())
	}

	async fn consent(&self, user: UserId, client_id: &str, provider: Provider, now: i64) -> Result<(), DomainError> {
		sqlx::query("INSERT INTO connection_consents (user_id, client_id, provider, granted_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
			.bind(user.raw())
			.bind(client_id)
			.bind(provider.as_str())
			.bind(now)
			.execute(&self.pool)
			.await
			.map_err(repo_err)?;
		Ok(())
	}

	async fn withdraw(&self, user: UserId, client_id: &str, provider: Provider) -> Result<bool, DomainError> {
		let gone = sqlx::query("DELETE FROM connection_consents WHERE user_id = $1 AND client_id = $2 AND provider = $3")
			.bind(user.raw())
			.bind(client_id)
			.bind(provider.as_str())
			.execute(&self.pool)
			.await
			.map_err(repo_err)?;
		Ok(gone.rows_affected() == 1)
	}

	async fn events(&self, after: i64, scan: i64, client_id: &str) -> Result<Vec<ConnectionEventRow>, DomainError> {
		#[derive(sqlx::FromRow)]
		struct EventRow {
			position: i64,
			visible: bool,
			event_id: Uuid,
			user_id: Uuid,
			auth_subject: String,
			provider: String,
			subject: String,
			login: Option<String>,
			display_name: Option<String>,
			state: String,
			broken_reason: Option<String>,
			linked_at: i64,
			verified_at: Option<i64>,
			lapses_at: Option<i64>,
			occurred_at: i64,
		}
		// A row meant for one client is hidden where the staff rule serves the account anyway: a
		// withdrawn consent does not take away what the seat gives.
		let rows = sqlx::query_as::<_, EventRow>(
			"SELECT e.position,
			        CASE WHEN e.client_id IS NULL
			             THEN by_seat OR (e.provider = ANY (c.consent_connection_providers)
			                  AND EXISTS (SELECT 1 FROM connection_consents k WHERE k.user_id = e.user_id AND k.client_id = c.client_id AND k.provider = e.provider))
			             ELSE e.client_id = c.client_id AND NOT by_seat
			        END AS visible,
			        e.event_id, e.user_id, e.auth_subject, e.provider, e.subject,
			        e.login, e.display_name, e.state, e.broken_reason, e.linked_at, e.verified_at, e.lapses_at, e.occurred_at
			 FROM connection_events e JOIN users u ON u.id = e.user_id JOIN rp_clients c ON c.client_id = $2,
			      LATERAL (SELECT e.provider = ANY (c.staff_connection_providers) AND u.role <> 'investor') AS s (by_seat)
			 WHERE e.position > $1 ORDER BY e.position LIMIT $3",
		)
		.bind(after)
		.bind(client_id)
		.bind(scan)
		.fetch_all(&self.pool)
		.await
		.map_err(repo_err)?;
		Ok(rows
			.into_iter()
			.map(|r| ConnectionEventRow {
				position: r.position,
				visible: r.visible,
				event_id: r.event_id,
				user: UserId::from_raw(r.user_id),
				auth_subject: r.auth_subject,
				provider: r.provider,
				subject: r.subject,
				login: r.login,
				display_name: r.display_name,
				state: r.state,
				broken_reason: r.broken_reason,
				linked_at: r.linked_at,
				verified_at: r.verified_at,
				lapses_at: r.lapses_at,
				occurred_at: r.occurred_at,
			})
			.collect())
	}
}
