//! `connections` module — an account's grants on outside platforms (GitHub first), held in
//! custody here and brokered to first-party apps' backends (`docs/CONNECTIONS.md`).
//!
//! [`Custody`] is the one place a grant is sealed, opened, refreshed or given back to the
//! provider: the web surface records it at sign-in and on "connect", and removes it;
//! [`Connections`] (`ConnectionService`) hands out access tokens. A refresh token never
//! leaves this module.
//!
//! The service is a seam like `ScopeInboxService`: outside the user auth layer, opened by a
//! client credential (`service_caller`) whose registry row lists the provider, and only for
//! accounts in a staff seat or that consented to the client (`ConnectionRepository::served`).
//!
//! `Result<_, Status>` is tonic's mandated handler signature; `Status` is a large type
//! we don't control, so the large-err lint does not apply in this module.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use domain::{auth::Provider, error::DomainError, users::UserId};
use evconcierge_auth::{
	github::{Delegation, GithubOauth, Profile, RefreshError},
	oauth::OAuthIdentity,
};
use evconcierge_contracts::concierge::v1::{
	self as proto, ConnectionToken, GetConnectionTokenRequest, ListConnectionsRequest, ListConnectionsResponse, PullConnectionEventsRequest, PullConnectionEventsResponse, connection_event,
	connection_service_server::ConnectionService,
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::{
	ports::{BrokenReason, ClientProviders, ConnectionEventRow, ConnectionRepository, ConnectionRow, ConnectionState, LinkOutcome, NewGrant, Removal, SealedGrant},
	seal::SealKey,
	service_caller::{ServiceCaller, ServiceCallers},
	support::{domain_to_status, filtered_page},
	web::single_flight::KeyedLocks,
};

const SEAM: &str = "connections";
/// An access token with less left than this is refreshed before it is handed out, so a
/// caller can finish what it does with it.
const REFRESH_MARGIN_SECS: i64 = 600;
const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 500;
/// The most stream rows one pull reads, visible or not.
const MAX_SCAN: i64 = 5_000;
/// The associated data's prefix: these blobs never open as another sealed kind.
const DOMAIN: &[u8] = b"concierge.connection.v1";

/// What a broker call came to.
pub enum Brokered {
	Token {
		access_token: String,
		expires_at: i64,
		row: Box<ConnectionRow>,
	},
	NotConnected,
	NotAuthorized,
	Broken(BrokenReason),
	/// The provider could not be asked; nothing changed.
	Unavailable,
}

/// The grants, and the one GitHub App they are grants of.
pub struct Custody {
	seal: SealKey,
	store: Arc<dyn ConnectionRepository>,
	github: GithubOauth,
	refreshes: KeyedLocks<String>,
}
impl Custody {
	/// Refreshes are single-flighted across replicas under `REDIS_URL`, in process without it.
	pub async fn try_new(seal: SealKey, store: Arc<dyn ConnectionRepository>, github: GithubOauth) -> color_eyre::Result<Self> {
		Ok(Self {
			seal,
			store,
			github,
			refreshes: KeyedLocks::from_env("connection").await?,
		})
	}

	pub(crate) fn store(&self) -> &Arc<dyn ConnectionRepository> {
		&self.store
	}

	fn sealed(&self, provider: Provider, subject: &str, user: UserId, delegation: &Delegation, profile: Option<Profile>) -> NewGrant {
		NewGrant {
			sealed: SealedGrant {
				access: self.seal.seal(&binding(provider, subject, user, "access"), delegation.access_token.as_bytes()),
				access_expires_at: delegation.access_expires_at,
				refresh: self.seal.seal(&binding(provider, subject, user, "refresh"), delegation.refresh_token.as_bytes()),
				refresh_expires_at: delegation.refresh_expires_at,
			},
			profile: profile.map(|p| (p.login, p.display_name)),
		}
	}

	fn open(&self, row: &ConnectionRow, slot: &str, sealed: &[u8]) -> Result<String, DomainError> {
		let plain = self.seal.open(&binding(row.provider, &row.subject, row.user, slot), sealed).ok_or_else(|| {
			DomainError::Repository(format!(
				"connection {}:{} of {} does not open under its own binding",
				row.provider.as_str(),
				row.subject,
				row.user
			))
		})?;
		String::from_utf8(plain).map_err(|_| DomainError::Repository("a sealed token is not UTF-8".into()))
	}

	fn grant_of(&self, provider: Provider, user: UserId, identity: &OAuthIdentity) -> Option<NewGrant> {
		let delegation = identity.delegation.as_ref()?;
		let login = identity.login.clone().expect("a provider that delegates names the account");
		Some(self.sealed(
			provider,
			&identity.subject,
			user,
			delegation,
			Some(Profile {
				login,
				display_name: identity.display_name.clone(),
			}),
		))
	}

	/// After a sign-in: the identity `resolve` opened keeps the grant the provider gave.
	pub async fn record_sign_in(&self, provider: Provider, user: UserId, identity: &OAuthIdentity, now: i64) -> Result<(), DomainError> {
		match self.grant_of(provider, user, identity) {
			Some(grant) => self.store.record_grant(user, provider, &identity.subject, grant, now).await,
			None => Ok(()),
		}
	}

	/// The account page's "connect".
	pub async fn link(&self, provider: Provider, user: UserId, identity: &OAuthIdentity, now: i64) -> Result<LinkOutcome, DomainError> {
		let grant = self
			.grant_of(provider, user, identity)
			.ok_or_else(|| DomainError::Precondition(format!("{} gives no grant to keep", provider.as_str())))?;
		self.store.link(user, provider, &identity.subject, grant, now).await
	}

	/// Drop the connection and give the grant back to the provider. The row goes first: the
	/// person asked us to let go, and a grant whose tokens we no longer hold opens nothing for
	/// us, so a provider that cannot be reached is logged, not answered.
	pub async fn remove(&self, provider: Provider, user: UserId) -> Result<Removal, DomainError> {
		let removal = self.store.remove(user, provider).await?;
		if let Removal::Removed(row) = &removal
			&& let Some(grant) = &row.grant
		{
			let access = self.open(row, "access", &grant.access)?;
			if let Err(e) = self.github.revoke_grant(&access).await {
				tracing::warn!(user = %user, error = %e, "connections: removed, but the provider did not take the grant back");
			}
		}
		Ok(removal)
	}

	/// An access token to act as `user` on `provider`, refreshed when it is near its end or
	/// `force` asks.
	pub async fn token(&self, provider: Provider, user: UserId, force: bool) -> Result<Brokered, DomainError> {
		let now = now_secs();
		let Some(row) = self.store.connection(user, provider).await? else {
			return Ok(Brokered::NotConnected);
		};
		let grant = match (row.state_at(now), &row.grant) {
			(ConnectionState::Linked, _) => return Ok(Brokered::NotAuthorized),
			(ConnectionState::Broken(reason), _) => {
				if row.state == ConnectionState::Active {
					self.store.mark_broken(user, provider, reason).await?;
				}
				return Ok(Brokered::Broken(reason));
			}
			(ConnectionState::Active, Some(grant)) => grant.clone(),
			(ConnectionState::Active, None) => unreachable!("an active row holds a grant (user_identities_grant)"),
		};
		if !force && grant.access_expires_at - now > REFRESH_MARGIN_SECS {
			return self.handed(row, &grant);
		}
		let key = format!("{}:{}", provider.as_str(), row.subject);
		match self.refreshes.run(key, self.refresh(provider, user, &grant)).await {
			Ok(answer) => answer,
			Err(e) => {
				tracing::error!(error = ?e, "connections: no turn to refresh");
				Ok(Brokered::Unavailable)
			}
		}
	}

	fn handed(&self, row: ConnectionRow, grant: &SealedGrant) -> Result<Brokered, DomainError> {
		Ok(Brokered::Token {
			access_token: self.open(&row, "access", &grant.access)?,
			expires_at: grant.access_expires_at,
			row: Box::new(row),
		})
	}

	/// Inside the key's single flight. The row is read again first: a refresh that ran while
	/// this one waited has spent the token `seen` holds, and a second use would break it.
	async fn refresh(&self, provider: Provider, user: UserId, seen: &SealedGrant) -> Result<Brokered, DomainError> {
		let now = now_secs();
		let Some(row) = self.store.connection(user, provider).await? else {
			return Ok(Brokered::NotConnected);
		};
		let current = match (row.state_at(now), &row.grant) {
			(ConnectionState::Active, Some(grant)) => grant.clone(),
			(ConnectionState::Linked, _) => return Ok(Brokered::NotAuthorized),
			(ConnectionState::Broken(reason), _) => return Ok(Brokered::Broken(reason)),
			(ConnectionState::Active, None) => unreachable!("an active row holds a grant (user_identities_grant)"),
		};
		if current.refresh != seen.refresh {
			return self.handed(row, &current);
		}
		let refresh_token = self.open(&row, "refresh", &current.refresh)?;
		match self.github.refresh(&refresh_token).await {
			Ok((delegation, profile)) => {
				let profile = profile
					.inspect_err(|e| tracing::warn!(user = %user, error = %e, "connections: profile not read after a refresh; the grant is kept"))
					.ok();
				let grant = self.sealed(provider, &row.subject, user, &delegation, profile);
				if !self.store.store_refresh(user, provider, &current.refresh, grant, now).await? {
					tracing::error!(user = %user, "connections: the row moved under a single-flighted refresh; the new grant is lost");
					return Ok(Brokered::Unavailable);
				}
				let row = self.store.connection(user, provider).await?.expect("written in the statement before");
				let grant = row.grant.clone().expect("a refreshed row holds its grant");
				self.handed(row, &grant)
			}
			Err(RefreshError::Revoked) => {
				self.store.mark_broken(user, provider, BrokenReason::Revoked).await?;
				Ok(Brokered::Broken(BrokenReason::Revoked))
			}
			Err(RefreshError::Unavailable(e)) => {
				tracing::warn!(user = %user, error = %e, "connections: the provider could not refresh");
				Ok(Brokered::Unavailable)
			}
		}
	}
}

/// `ConnectionService`.
#[derive(Clone)]
pub struct Connections {
	callers: ServiceCallers,
	store: Arc<dyn ConnectionRepository>,
	/// `None` ⇒ GitHub is not configured: listing works, no token is handed out.
	custody: Option<Arc<Custody>>,
	/// Where the consent page is (`PUBLIC_ORIGIN`).
	public_origin: String,
}
impl Connections {
	pub fn new(callers: ServiceCallers, store: Arc<dyn ConnectionRepository>, custody: Option<Arc<Custody>>, public_origin: String) -> Self {
		Self {
			callers,
			store,
			custody,
			public_origin,
		}
	}

	/// The calling client and what it may be brokered; refused when nothing.
	async fn client<T>(&self, request: &Request<T>) -> Result<(String, ClientProviders), Status> {
		let client = match self.callers.authenticate(request, SEAM).await? {
			ServiceCaller::Client(client) => client,
			ServiceCaller::Bridge => return Err(Status::permission_denied("the money plane is brokered no connection")),
		};
		if client.scope_closed {
			return Err(Status::failed_precondition("the scope is closed"));
		}
		let providers = self.store.client_providers(&client.client_id).await.map_err(domain_to_status)?;
		if providers.staff.is_empty() && providers.consent.is_empty() {
			return Err(Status::permission_denied("this client is brokered no connection"));
		}
		Ok((client.client_id, providers))
	}

	/// The account and the providers `client_id` is brokered for it now.
	async fn served(&self, user_id: &str, client_id: &str) -> Result<(UserId, Vec<String>), Status> {
		let user = UserId::from_raw(Uuid::parse_str(user_id).map_err(|_| Status::invalid_argument("user_id must be a concierge user id"))?);
		Ok((user, self.store.served(user, client_id).await.map_err(domain_to_status)?))
	}
}

fn now_secs() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is past 1970").as_secs() as i64
}

/// What a sealed token is bound to: provider, identity, account and slot.
fn binding(provider: Provider, subject: &str, user: UserId, slot: &str) -> Vec<u8> {
	[
		DOMAIN,
		b"\0",
		provider.as_str().as_bytes(),
		b"\0",
		subject.as_bytes(),
		b"\0",
		user.raw().as_bytes(),
		slot.as_bytes(),
	]
	.concat()
}

fn wire_provider(provider: Provider) -> proto::ConnectionProvider {
	match provider {
		Provider::Github => proto::ConnectionProvider::Github,
		Provider::Google => unreachable!("no client is brokered google (rp_clients_staff_connection_providers, rp_clients_consent_connection_providers)"),
	}
}

fn wire_state(state: &str) -> proto::ConnectionState {
	match state {
		"linked" => proto::ConnectionState::Linked,
		"active" => proto::ConnectionState::Active,
		"broken" => proto::ConnectionState::Broken,
		"removed" => proto::ConnectionState::Removed,
		other => unreachable!("connection_events_state admits no {other:?}"),
	}
}

fn wire(row: &ConnectionRow, now: i64) -> proto::Connection {
	let (state, broken_reason) = match row.state_at(now) {
		ConnectionState::Linked => (proto::ConnectionState::Linked, ""),
		ConnectionState::Active => (proto::ConnectionState::Active, ""),
		ConnectionState::Broken(reason) => (proto::ConnectionState::Broken, reason.into()),
	};
	proto::Connection {
		provider: wire_provider(row.provider).into(),
		external_id: row.subject.clone(),
		login: row.login.clone().unwrap_or_default(),
		display_name: row.display_name.clone().unwrap_or_default(),
		state: state.into(),
		broken_reason: broken_reason.to_owned(),
		linked_at: row.linked_at,
		verified_at: row.verified_at.unwrap_or_default(),
		lapses_at: row.grant.as_ref().map_or(0, |g| g.refresh_expires_at),
	}
}

fn wire_event(e: ConnectionEventRow) -> proto::ConnectionEvent {
	let provider: Provider = e.provider.parse().expect("the stream carries user_identities providers");
	proto::ConnectionEvent {
		event_id: e.event_id.to_string(),
		position: e.position,
		user_id: e.user.to_string(),
		auth_subject: e.auth_subject,
		occurred_at: e.occurred_at,
		kind: connection_event::Kind::ConnectionChanged.into(),
		connection: Some(proto::Connection {
			provider: wire_provider(provider).into(),
			external_id: e.subject,
			login: e.login.unwrap_or_default(),
			display_name: e.display_name.unwrap_or_default(),
			state: wire_state(&e.state).into(),
			broken_reason: e.broken_reason.unwrap_or_default(),
			linked_at: e.linked_at,
			verified_at: e.verified_at.unwrap_or_default(),
			lapses_at: e.lapses_at.unwrap_or_default(),
		}),
	}
}

#[tonic::async_trait]
impl ConnectionService for Connections {
	async fn list_connections(&self, request: Request<ListConnectionsRequest>) -> Result<Response<ListConnectionsResponse>, Status> {
		let (client_id, _) = self.client(&request).await?;
		let (user, providers) = self.served(&request.get_ref().user_id, &client_id).await?;
		let now = now_secs();
		let connections = self
			.store
			.connections(user)
			.await
			.map_err(domain_to_status)?
			.iter()
			.filter(|row| providers.iter().any(|p| p == row.provider.as_str()))
			.map(|row| wire(row, now))
			.collect();
		Ok(Response::new(ListConnectionsResponse { connections }))
	}

	async fn get_connection_token(&self, request: Request<GetConnectionTokenRequest>) -> Result<Response<ConnectionToken>, Status> {
		let (client_id, may) = self.client(&request).await?;
		let req = request.get_ref();
		let provider = match proto::ConnectionProvider::try_from(req.provider) {
			Ok(proto::ConnectionProvider::Github) => Provider::Github,
			_ => return Err(Status::invalid_argument("provider must be named")),
		};
		let listed = |list: &[String]| list.iter().any(|p| p == provider.as_str());
		if !listed(&may.staff) && !listed(&may.consent) {
			return Err(Status::permission_denied("this client is not brokered that provider"));
		}
		let (user, served) = self.served(&req.user_id, &client_id).await?;
		if !listed(&served) {
			// The same answer for every account not served, so it tells nothing about them.
			return Err(match listed(&may.consent) {
				true => Status::failed_precondition(format!(
					"not_consented: {}/api/auth/connections/consent?client_id={client_id}&provider={}",
					self.public_origin,
					provider.as_str()
				)),
				false => Status::not_found("not_connected"),
			});
		}
		let Some(custody) = &self.custody else {
			return Err(Status::unavailable("the provider is not configured"));
		};
		match custody.token(provider, user, req.force_refresh).await.map_err(domain_to_status)? {
			Brokered::Token { access_token, expires_at, row } => Ok(Response::new(ConnectionToken {
				access_token,
				expires_at,
				connection: Some(wire(&row, now_secs())),
			})),
			Brokered::NotConnected => Err(Status::not_found("not_connected")),
			Brokered::NotAuthorized => Err(Status::failed_precondition("not_authorized")),
			Brokered::Broken(reason) => Err(Status::failed_precondition(format!("connection_broken: {}", <&'static str>::from(reason)))),
			Brokered::Unavailable => Err(Status::unavailable("the provider could not be reached")),
		}
	}

	async fn pull_connection_events(&self, request: Request<PullConnectionEventsRequest>) -> Result<Response<PullConnectionEventsResponse>, Status> {
		let (client_id, _) = self.client(&request).await?;
		let req = request.into_inner();
		let limit = match req.limit {
			0 => DEFAULT_LIMIT,
			n => i64::from(n).min(MAX_LIMIT),
		};
		let scanned = self.store.events(req.after_position, MAX_SCAN, &client_id).await.map_err(domain_to_status)?;
		let (events, next_position) = filtered_page(scanned.into_iter().map(|e| (e.position, e.visible, e)), req.after_position, limit as usize);
		Ok(Response::new(PullConnectionEventsResponse {
			events: events.into_iter().map(wire_event).collect(),
			next_position,
		}))
	}
}
