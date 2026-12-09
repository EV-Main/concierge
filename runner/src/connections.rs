//! `connections` module — an account's GitHub grant, held in custody here and brokered to
//! first-party apps' backends (`docs/CONNECTIONS.md`).
//!
//! [`Custody`] (`ev::accounts_server`) is the one place a grant is sealed, opened, refreshed or
//! given back to GitHub: the web surface records it at sign-in and on "connect", and removes it;
//! [`Connections`] (`ConnectionService`) hands out access tokens. A refresh token never leaves
//! the custody.
//!
//! The service is a seam like `ScopeInboxService`: outside the user auth layer, opened by a
//! client credential (`service_caller`) whose registry row lists the provider, and only for
//! accounts in a staff seat or that consented to the client (`ConnectionRepository::served`).
//!
//! `Result<_, Status>` is tonic's mandated handler signature; `Status` is a large type
//! we don't control, so the large-err lint does not apply in this module.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use domain::users::UserId;
use ev::accounts_server::{Brokered, ConnectionState, Error, GitHub, Held};
use evconcierge_contracts::concierge::v1::{
	self as proto, ConnectionToken, GetConnectionTokenRequest, ListConnectionsRequest, ListConnectionsResponse, PullConnectionEventsRequest, PullConnectionEventsResponse, connection_event,
	connection_service_server::ConnectionService,
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::{
	infrastructure::connections::PgConnections,
	ports::{ClientProviders, ConnectionEventRow, ConnectionRepository},
	service_caller::{ServiceCaller, ServiceCallers},
	support::{domain_to_status, filtered_page},
};

const SEAM: &str = "connections";

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 500;
/// The most stream rows one pull reads, visible or not.
const MAX_SCAN: i64 = 5_000;
/// The grants, and the one GitHub App they are grants of.
pub type Custody = ev::accounts_server::Custody<GitHub, PgConnections>;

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

fn served_github(providers: &[String]) -> bool {
	providers.iter().any(|p| p == "github")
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

fn wire(held: &Held, now: i64) -> proto::Connection {
	let (state, broken_reason) = match held.state_at(now) {
		ConnectionState::Linked => (proto::ConnectionState::Linked, ""),
		ConnectionState::Active => (proto::ConnectionState::Active, ""),
		ConnectionState::Broken(reason) => (proto::ConnectionState::Broken, reason.as_str()),
	};
	proto::Connection {
		provider: proto::ConnectionProvider::Github.into(),
		external_id: held.subject.clone(),
		login: held.login.clone().unwrap_or_default(),
		display_name: held.name.clone().unwrap_or_default(),
		state: state.into(),
		broken_reason: broken_reason.to_owned(),
		linked_at: held.linked_at,
		verified_at: held.verified_at.unwrap_or_default(),
		lapses_at: held.grant().map_or(0, |g| g.refresh_expires_at),
	}
}

fn wire_event(e: ConnectionEventRow) -> proto::ConnectionEvent {
	proto::ConnectionEvent {
		event_id: e.event_id.to_string(),
		position: e.position,
		user_id: e.user.to_string(),
		auth_subject: e.auth_subject,
		occurred_at: e.occurred_at,
		kind: connection_event::Kind::ConnectionChanged.into(),
		connection: Some(proto::Connection {
			provider: proto::ConnectionProvider::Github.into(),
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
		let connections = match served_github(&providers) {
			true => self.store.connection(user).await.map_err(domain_to_status)?.iter().map(|held| wire(held, now_secs())).collect(),
			false => Vec::new(),
		};
		Ok(Response::new(ListConnectionsResponse { connections }))
	}

	async fn get_connection_token(&self, request: Request<GetConnectionTokenRequest>) -> Result<Response<ConnectionToken>, Status> {
		let (client_id, may) = self.client(&request).await?;
		let req = request.get_ref();
		if proto::ConnectionProvider::try_from(req.provider) != Ok(proto::ConnectionProvider::Github) {
			return Err(Status::invalid_argument("provider must be named"));
		}
		if !served_github(&may.staff) && !served_github(&may.consent) {
			return Err(Status::permission_denied("this client is not brokered that provider"));
		}
		let (user, served) = self.served(&req.user_id, &client_id).await?;
		if !served_github(&served) {
			// The same answer for every account not served, so it tells nothing about them.
			return Err(match served_github(&may.consent) {
				true => Status::failed_precondition(format!(
					"not_consented: {}/api/auth/connections/consent?client_id={client_id}&provider=github",
					self.public_origin,
				)),
				false => Status::not_found("not_connected"),
			});
		}
		let Some(custody) = &self.custody else {
			return Err(Status::unavailable("the provider is not configured"));
		};
		match custody.token(&user, req.force_refresh).await {
			Ok(Brokered::Token { access_token, expires_at, held }) => Ok(Response::new(ConnectionToken {
				access_token,
				expires_at,
				connection: Some(wire(&held, now_secs())),
			})),
			Ok(Brokered::NotConnected) => Err(Status::not_found("not_connected")),
			Ok(Brokered::Linked) => Err(Status::failed_precondition("not_authorized")),
			Ok(Brokered::Broken(reason)) => Err(Status::failed_precondition(format!("connection_broken: {}", reason.as_str()))),
			Err(e @ (Error::Provider(_) | Error::Flight(_))) => {
				tracing::warn!(user = %user, error = %e, "connections: the provider could not refresh");
				Err(Status::unavailable("the provider could not be reached"))
			}
			Err(e) => {
				tracing::error!(user = %user, error = ?e, "connections: no token brokered");
				Err(Status::internal("internal error"))
			}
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
