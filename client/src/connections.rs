//! An account's connections to outside platforms, brokered by concierge to this client's
//! backend (`ConnectionService`; docs/CONNECTIONS.md of concierge). The client's registry
//! row must list the provider; an account in a staff seat is served by the staff rule, any
//! other only once it consented to this client on concierge's consent page
//! ([`ConnectionUnusable::NotConsented`]). An account not served reads as having no connection.
//!
//! - [`connection_token`](ConciergeClient::connection_token) — an access token to act on
//!   the provider AS the user. On the provider refusing it, ask again once with
//!   `force_refresh`: that is how concierge learns of a revocation now.
//! - [`connections`](ConciergeClient::connections) — the user's login and name there.
//! - [`pull_connection_events`](ConciergeClient::pull_connection_events) — every change, as
//!   full snapshots: upsert the newer `position`, delete on `REMOVED`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tonic::Code;
use uuid::Uuid;

use super::{
	ConciergeClient, ConciergeError,
	proto::{Connection, ConnectionProvider, GetConnectionTokenRequest, ListConnectionsRequest, PullConnectionEventsRequest, PullConnectionEventsResponse},
};

/// An access token to act as the user on the provider. Never a refresh token: concierge
/// keeps that.
#[derive(Clone)]
pub struct ConnectionToken {
	pub access_token: String,
	pub expires_at: SystemTime,
	/// The user's login on the provider, as last seen.
	pub login: String,
}

impl std::fmt::Debug for ConnectionToken {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ConnectionToken")
			.field("expires_at", &self.expires_at)
			.field("login", &self.login)
			.finish_non_exhaustive()
	}
}

/// Why there is no token to act with. Every arm but [`Self::NotConsented`] means the same to
/// the person: connect (or reconnect) the provider on their concierge account page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionUnusable {
	/// The account has not consented to this client using the connection (or is not served at
	/// all). Send the person to `consent_url` with `&return_to=<absolute URL to come back to>`
	/// appended; the page signs them in first when needed.
	NotConsented { consent_url: String },
	/// No connection, or an account this client is not brokered.
	NotConnected,
	/// The identity signs in but grants nothing yet.
	NotAuthorized,
	/// The grant was revoked or lapsed; `reason` is `revoked` or `expired`.
	Broken { reason: String },
}

impl ConciergeClient {
	/// The user's connections of the providers this client may use.
	pub async fn connections(&self, user_id: Uuid) -> Result<Vec<Connection>, ConciergeError> {
		let request = self.with_credential(ListConnectionsRequest { user_id: user_id.to_string() });
		Ok(self.connections_service.clone().list_connections(request).await?.into_inner().connections)
	}

	/// An access token for `user_id` on `provider`, at least ten minutes from its end when
	/// the provider allows that much.
	pub async fn connection_token(&self, user_id: Uuid, provider: ConnectionProvider, force_refresh: bool) -> Result<Result<ConnectionToken, ConnectionUnusable>, ConciergeError> {
		let request = self.with_credential(GetConnectionTokenRequest {
			user_id: user_id.to_string(),
			provider: provider.into(),
			force_refresh,
		});
		let answer = match self.connections_service.clone().get_connection_token(request).await {
			Ok(answer) => answer.into_inner(),
			Err(status) => {
				return match (status.code(), status.message()) {
					(Code::NotFound, "not_connected") => Ok(Err(ConnectionUnusable::NotConnected)),
					(Code::FailedPrecondition, message) if message.starts_with("not_consented: ") => Ok(Err(ConnectionUnusable::NotConsented {
						consent_url: message.trim_start_matches("not_consented: ").to_owned(),
					})),
					(Code::FailedPrecondition, "not_authorized") => Ok(Err(ConnectionUnusable::NotAuthorized)),
					(Code::FailedPrecondition, message) if message.starts_with("connection_broken: ") => Ok(Err(ConnectionUnusable::Broken {
						reason: message.trim_start_matches("connection_broken: ").to_owned(),
					})),
					_ => Err(status.into()),
				};
			}
		};
		let expires_at = u64::try_from(answer.expires_at)
			.map(|secs| UNIX_EPOCH + Duration::from_secs(secs))
			.map_err(|_| ConciergeError::InvalidResponse(format!("GetConnectionToken answered expiry {}", answer.expires_at)))?;
		let connection = answer
			.connection
			.ok_or_else(|| ConciergeError::InvalidResponse("GetConnectionToken answered no connection".into()))?;
		Ok(Ok(ConnectionToken {
			access_token: answer.access_token,
			expires_at,
			login: connection.login,
		}))
	}

	/// Stream rows past `after` (exclusive); pass the answer's `next_position` next time.
	/// `limit` 0 means concierge's default (100); it clamps to 500.
	pub async fn pull_connection_events(&self, after: i64, limit: u32) -> Result<PullConnectionEventsResponse, ConciergeError> {
		let request = self.with_credential(PullConnectionEventsRequest { after_position: after, limit });
		Ok(self.connections_service.clone().pull_connection_events(request).await?.into_inner())
	}
}
