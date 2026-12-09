//! Postgres adapter for connections: the grant columns of `user_identities` (migration
//! 0052), the registry's `rp_clients.{staff,consent}_connection_providers`, the accounts'
//! `connection_consents` (0053) and the `connection_events` stream their triggers write.
//! Tokens arrive and leave sealed; nothing here can read one. A connection is GitHub's: no other
//! provider's grant is kept.

use async_trait::async_trait;
use domain::{auth::Provider, error::DomainError, users::UserId};
use ev::accounts_server::{Broken, GitHub, Grants, Held, Holding, Kept, Refresh, Sealed, SealedGrant, store::StoreError};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
	infrastructure::users::lock,
	ports::{ClientProviders, ConnectionEventRow, ConnectionRepository, Consent, LinkOutcome, Removal},
};

const COLUMNS: &str = "subject, login, display_name, state, broken_reason, linked_at, verified_at, access_sealed, access_expires_at, refresh_sealed, refresh_expires_at";
const GITHUB: &str = "github";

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

impl TryFrom<Row> for Held {
	type Error = DomainError;

	fn try_from(row: Row) -> Result<Self, DomainError> {
		let corrupt = |what: &str| DomainError::Repository(format!("user_identities (github, {}): {what}", row.subject));
		let grant = match (row.access_sealed, row.access_expires_at, row.refresh_sealed, row.refresh_expires_at) {
			(Some(access), Some(access_expires_at), Some(refresh), Some(refresh_expires_at)) => Some(SealedGrant {
				access: Sealed::from_stored(access),
				access_expires_at,
				refresh: Sealed::from_stored(refresh),
				refresh_expires_at,
			}),
			(None, None, None, None) => None,
			_ => return Err(corrupt("a partial grant")),
		};
		let holding = match (row.state.as_str(), row.broken_reason.as_deref(), grant) {
			("linked", None, None) => Holding::Linked,
			("active", None, Some(grant)) => Holding::Active(grant),
			("broken", Some(reason), Some(grant)) => Holding::Broken(reason.parse().map_err(|_| corrupt("unknown broken_reason"))?, grant),
			_ => return Err(corrupt("state, broken_reason and grant disagree")),
		};
		Ok(Self {
			subject: row.subject,
			login: row.login,
			name: row.display_name,
			holding,
			linked_at: row.linked_at,
			verified_at: row.verified_at,
		})
	}
}

/// Write `kept` onto the identity row and mark it active, verified now.
async fn grant_row(conn: &mut PgConnection, user: UserId, kept: &Kept, now: i64) -> Result<u64, DomainError> {
	let (login, name) = kept.profile.clone().map(|p| (p.login, p.name)).unzip();
	let written = sqlx::query(
		"UPDATE user_identities SET
		     login = coalesce($3, login),
		     display_name = CASE WHEN $3::TEXT IS NULL THEN display_name ELSE $4 END,
		     state = 'active', broken_reason = NULL,
		     access_sealed = $5, access_expires_at = $6, refresh_sealed = $7, refresh_expires_at = $8,
		     granted_at = $9, verified_at = $9
		 WHERE provider = 'github' AND subject = $1 AND user_id = $2",
	)
	.bind(&kept.subject)
	.bind(user.raw())
	.bind(login)
	.bind(name.flatten())
	.bind(kept.grant.access.as_bytes())
	.bind(kept.grant.access_expires_at)
	.bind(kept.grant.refresh.as_bytes())
	.bind(kept.grant.refresh_expires_at)
	.bind(now)
	.execute(&mut *conn)
	.await
	.map_err(repo_err)?;
	Ok(written.rows_affected())
}

impl Grants<GitHub> for PgConnections {
	type Account = UserId;

	async fn held(&self, account: &UserId) -> Result<Option<Held>, StoreError> {
		self.connection(*account).await.map_err(StoreError::new)
	}

	async fn keep(&self, account: &UserId, kept: Kept, now: i64) -> Result<(), StoreError> {
		let mut conn = self.pool.acquire().await.map_err(StoreError::new)?;
		match grant_row(&mut conn, *account, &kept, now).await.map_err(StoreError::new)? {
			1 => Ok(()),
			_ => Err(StoreError::new(DomainError::NotFound {
				entity: "identity of the account",
				id: format!("github:{}", kept.subject),
			})),
		}
	}

	async fn swap(&self, account: &UserId, spent: &Sealed<Refresh>, kept: Kept, now: i64) -> Result<bool, StoreError> {
		let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
		let held: Option<String> = sqlx::query_scalar("SELECT subject FROM user_identities WHERE user_id = $1 AND provider = 'github' AND refresh_sealed = $2 FOR UPDATE")
			.bind(account.raw())
			.bind(spent.as_bytes())
			.fetch_optional(&mut *tx)
			.await
			.map_err(StoreError::new)?;
		if held.is_none() {
			return Ok(false);
		}
		grant_row(&mut tx, *account, &kept, now).await.map_err(StoreError::new)?;
		tx.commit().await.map_err(StoreError::new)?;
		Ok(true)
	}

	async fn break_off(&self, account: &UserId, reason: Broken) -> Result<(), StoreError> {
		sqlx::query("UPDATE user_identities SET state = 'broken', broken_reason = $2 WHERE user_id = $1 AND provider = 'github' AND state = 'active'")
			.bind(account.raw())
			.bind(reason.as_str())
			.execute(&self.pool)
			.await
			.map_err(StoreError::new)?;
		Ok(())
	}
}

#[async_trait]
impl ConnectionRepository for PgConnections {
	async fn connection(&self, user: UserId) -> Result<Option<Held>, DomainError> {
		sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM user_identities WHERE user_id = $1 AND provider = '{GITHUB}'")))
			.bind(user.raw())
			.fetch_optional(&self.pool)
			.await
			.map_err(repo_err)?
			.map(Held::try_from)
			.transpose()
	}

	async fn link(&self, user: UserId, kept: Kept, now: i64) -> Result<LinkOutcome, DomainError> {
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		// `resolve`'s key: a sign-in by this identity racing the link must not both decide
		// "nobody has it yet".
		lock(&mut tx, &format!("identity:{GITHUB}:{}", kept.subject)).await?;
		let holder: Option<Uuid> = sqlx::query_scalar("SELECT user_id FROM user_identities WHERE provider = 'github' AND subject = $1")
			.bind(&kept.subject)
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?;
		match holder {
			Some(holder) if holder != user.raw() => return Ok(LinkOutcome::IdentityTaken),
			Some(_) => {}
			None => {
				let inserted = sqlx::query("INSERT INTO user_identities (provider, subject, user_id, linked_at) VALUES ('github', $1, $2, $3)")
					.bind(&kept.subject)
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
		let written = grant_row(&mut tx, user, &kept, now).await?;
		assert_eq!(written, 1, "the row was found or inserted under the identity's lock");
		tx.commit().await.map_err(repo_err)?;
		Ok(LinkOutcome::Linked)
	}

	async fn remove(&self, user: UserId) -> Result<Removal, DomainError> {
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
			"SELECT {COLUMNS} FROM user_identities WHERE user_id = $1 AND provider = '{GITHUB}' FOR UPDATE"
		)))
		.bind(user.raw())
		.fetch_optional(&mut *tx)
		.await
		.map_err(repo_err)?;
		let Some(row) = row else {
			return Ok(Removal::NotConnected);
		};
		let other_way: bool = sqlx::query_scalar(
			"SELECT $2 OR EXISTS (SELECT 1 FROM password_credentials WHERE user_id = $1)
			        OR EXISTS (SELECT 1 FROM passkey_credentials WHERE user_id = $1)
			        OR EXISTS (SELECT 1 FROM user_identities WHERE user_id = $1 AND provider <> 'github')",
		)
		.bind(user.raw())
		.bind(verified)
		.fetch_one(&mut *tx)
		.await
		.map_err(repo_err)?;
		if !other_way {
			return Ok(Removal::LastMethod);
		}
		sqlx::query("DELETE FROM user_identities WHERE user_id = $1 AND provider = 'github'")
			.bind(user.raw())
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		let row = Held::try_from(row)?;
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
			        e.provider = 'github' AND CASE WHEN e.client_id IS NULL
			             THEN by_seat OR (e.provider = ANY (c.consent_connection_providers)
			                  AND EXISTS (SELECT 1 FROM connection_consents k WHERE k.user_id = e.user_id AND k.client_id = c.client_id AND k.provider = e.provider))
			             ELSE e.client_id = c.client_id AND NOT by_seat
			        END AS visible,
			        e.event_id, e.user_id, e.auth_subject, e.subject,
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
