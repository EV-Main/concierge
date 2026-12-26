//! Postgres adapter for scope catalogs (`scope_catalogs`, migration 0034): every catalog
//! a namespace ever published, one row per version, the newest in force.

use async_trait::async_trait;
use domain::{
	error::DomainError,
	scope_catalog::{NotificationChannel, NotificationTopic, ScopeCatalog},
};
use sqlx::{PgExecutor, PgPool};

use crate::ports::{PublishOutcome, ScopeCatalogRepository};

pub struct PgScopeCatalogs {
	pool: PgPool,
}
impl PgScopeCatalogs {
	pub fn new(pool: PgPool) -> Self {
		Self { pool }
	}
}

fn repo_err(err: sqlx::Error) -> DomainError {
	DomainError::Repository(err.to_string())
}

fn parse(json: serde_json::Value) -> Result<ScopeCatalog, DomainError> {
	serde_json::from_value(json).map_err(|e| DomainError::Repository(format!("stored scope catalog is unreadable: {e}")))
}

/// The notification topics of every namespace's catalog in force. Shared by the
/// notification adapter, which offers them beside the built-in topics.
pub(crate) async fn current_topics<'e>(executor: impl PgExecutor<'e>) -> Result<Vec<NotificationTopic>, DomainError> {
	let catalogs: Vec<serde_json::Value> = sqlx::query_scalar("SELECT DISTINCT ON (namespace) catalog FROM scope_catalogs ORDER BY namespace, version DESC")
		.fetch_all(executor)
		.await
		.map_err(repo_err)?;
	let mut topics = Vec::new();
	for catalog in catalogs {
		topics.extend(parse(catalog)?.notification_topics);
	}
	Ok(topics)
}

/// The extra channels one namespace's catalog in force declares.
pub(crate) async fn current_channels<'e>(executor: impl PgExecutor<'e>, namespace: &str) -> Result<Vec<NotificationChannel>, DomainError> {
	let catalog: Option<serde_json::Value> = sqlx::query_scalar("SELECT catalog FROM scope_catalogs WHERE namespace = $1 ORDER BY version DESC LIMIT 1")
		.bind(namespace)
		.fetch_optional(executor)
		.await
		.map_err(repo_err)?;
	Ok(catalog.map(parse).transpose()?.map(|c| c.notification_channels).unwrap_or_default())
}

/// The settings screen one namespace's catalog in force names; empty for none.
pub(crate) async fn current_settings_path<'e>(executor: impl PgExecutor<'e>, namespace: &str) -> Result<String, DomainError> {
	let path: Option<Option<String>> = sqlx::query_scalar("SELECT catalog ->> 'notification_settings_path' FROM scope_catalogs WHERE namespace = $1 ORDER BY version DESC LIMIT 1")
		.bind(namespace)
		.fetch_optional(executor)
		.await
		.map_err(repo_err)?;
	Ok(path.flatten().unwrap_or_default())
}

/// The approval kinds of every namespace's catalog in force: what a scope policy's
/// thresholds are checked against when it is installed.
pub(crate) async fn current_kinds<'e>(executor: impl PgExecutor<'e>) -> Result<Vec<domain::scope_catalog::ApprovalKind>, DomainError> {
	let catalogs: Vec<serde_json::Value> = sqlx::query_scalar("SELECT DISTINCT ON (namespace) catalog FROM scope_catalogs ORDER BY namespace, version DESC")
		.fetch_all(executor)
		.await
		.map_err(repo_err)?;
	let mut kinds = Vec::new();
	for catalog in catalogs {
		kinds.extend(parse(catalog)?.approval_kinds);
	}
	Ok(kinds)
}

#[async_trait]
impl ScopeCatalogRepository for PgScopeCatalogs {
	async fn publish(&self, namespace: &str, published_by: &str, catalog: &ScopeCatalog, now: i64) -> Result<PublishOutcome, DomainError> {
		let version = i64::try_from(catalog.version).map_err(|_| DomainError::Validation("a catalog version is at most 2^63-1".into()))?;
		let mut tx = self.pool.begin().await.map_err(repo_err)?;
		// The namespace may have no tenant row (`bank`) and no catalog yet, so there is no
		// row to lock: two publishers of one namespace serialise on a lock named after it,
		// and the second sees what the first committed.
		sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('scope_catalog:' || $1, 0))")
			.bind(namespace)
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		let stored: Option<serde_json::Value> = sqlx::query_scalar("SELECT catalog FROM scope_catalogs WHERE namespace = $1 ORDER BY version DESC LIMIT 1")
			.bind(namespace)
			.fetch_optional(&mut *tx)
			.await
			.map_err(repo_err)?;
		if let Some(stored) = stored.map(parse).transpose()? {
			if stored == *catalog {
				return Ok(PublishOutcome::Unchanged);
			}
			if stored.version >= catalog.version {
				return Ok(PublishOutcome::Stale { stored: stored.version });
			}
		}
		let json = serde_json::to_value(catalog).map_err(|e| DomainError::Repository(format!("scope catalog does not encode: {e}")))?;
		sqlx::query("INSERT INTO scope_catalogs (namespace, version, catalog, published_at, published_by) VALUES ($1, $2, $3, $4, $5)")
			.bind(namespace)
			.bind(version)
			.bind(json)
			.bind(now)
			.bind(published_by)
			.execute(&mut *tx)
			.await
			.map_err(repo_err)?;
		tx.commit().await.map_err(repo_err)?;
		Ok(PublishOutcome::Published)
	}

	async fn current(&self, namespace: &str) -> Result<Option<ScopeCatalog>, DomainError> {
		sqlx::query_scalar::<_, serde_json::Value>("SELECT catalog FROM scope_catalogs WHERE namespace = $1 ORDER BY version DESC LIMIT 1")
			.bind(namespace)
			.fetch_optional(&self.pool)
			.await
			.map_err(repo_err)?
			.map(parse)
			.transpose()
	}

	async fn all_current(&self) -> Result<Vec<(String, ScopeCatalog)>, DomainError> {
		let rows: Vec<(String, serde_json::Value)> = sqlx::query_as("SELECT DISTINCT ON (namespace) namespace, catalog FROM scope_catalogs ORDER BY namespace, version DESC")
			.fetch_all(&self.pool)
			.await
			.map_err(repo_err)?;
		rows.into_iter().map(|(namespace, catalog)| Ok((namespace, parse(catalog)?))).collect()
	}
}
