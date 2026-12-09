//! The web session locker: opaque cookie id → the server-held concierge token pair, kept by
//! `ev::accounts_server::Sessions` (docs/SESSIONS.md). The refresh token never reaches the
//! browser; the access JWT does (as the zone-shared `ev_access` cookie) and is re-minted here on
//! demand through the issuance service IN-PROCESS.
//!
//! The stored `user` summary is a login-time COPY, not the truth: every
//! [`WebSessions::fresh`] re-reads the principal from the directory (through [`Issuer`]) so a
//! role granted from the console shows up on the next `/auth/session`.

use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};

use axum_extra::extract::cookie::Cookie;
use color_eyre::eyre::{Context, bail};
use ev::accounts_server::{
	Cookies, Csrf, Error, Flights, Opened, Renewed, Sessions,
	store::{Kind, Memory, Redis, Store, StoreError},
};
use evconcierge_auth::{AuthError, AuthService};
use evconcierge_contracts::concierge::v1::{TokenResponse, UserSummary};
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tonic::{Code, Status};

use crate::web::now_secs;

/// Refresh the access token when it has less than this long to live, so a token
/// handed to a zone stays valid for the request that follows.
const ACCESS_SKEW_SECS: i64 = 30;
/// How long a session's re-authentication count lives at least: longer than any trip.
const REAUTH_COUNT_MIN_TTL_SECS: i64 = 3600;
/// Outlasts a rotation's round trip upstream and a dead holder's lease.
const FLIGHT_WAIT: Duration = Duration::from_secs(15);

/// The issuance calls behind the locker. A seam (rather than [`AuthService`] itself) so
/// the locker's tests can answer it without a directory.
pub trait Issuer {
	/// The user's CURRENT directory summary, as opposed to the copy the session stored at login.
	fn principal(&self, user_id: &str) -> impl Future<Output = Result<UserSummary, AuthError>> + Send;
	/// [`AuthService::refresh_to`].
	fn refresh_to(&self, refresh_token: &str, next_secret: &str) -> impl Future<Output = Result<TokenResponse, Status>> + Send;
}

impl Issuer for AuthService {
	async fn principal(&self, user_id: &str) -> Result<UserSummary, AuthError> {
		AuthService::principal(self, user_id).await
	}

	async fn refresh_to(&self, refresh_token: &str, next_secret: &str) -> Result<TokenResponse, Status> {
		AuthService::refresh_to(self, refresh_token, next_secret).await
	}
}

/// What a web session holds.
#[derive(Deserialize, Serialize)]
pub struct Tokens {
	access_token: String,
	access_expires_at: i64,
	refresh_token: String,
	refresh_expires_at: i64,
	#[serde(with = "summary")]
	user: UserSummary,
}

/// The summary as the directory encodes it, in base64.
mod summary {
	use base64::{Engine as _, engine::general_purpose::STANDARD};
	use evconcierge_contracts::concierge::v1::UserSummary;
	use prost::Message as _;
	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	pub fn serialize<S: Serializer>(user: &UserSummary, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&STANDARD.encode(user.encode_to_vec()))
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<UserSummary, D::Error> {
		let bytes = STANDARD.decode(String::deserialize(d)?).map_err(D::Error::custom)?;
		UserSummary::decode(bytes.as_slice()).map_err(D::Error::custom)
	}
}

/// Where sessions, sign-ins in flight and a tool's codes are kept: the central Redis when
/// `REDIS_URL` is set, shared by every replica and surviving restarts; this process otherwise.
#[derive(Clone)]
pub enum Kept {
	Redis(Redis),
	Memory(Arc<Memory>),
}

impl From<Option<ConnectionManager>> for Kept {
	fn from(redis: Option<ConnectionManager>) -> Self {
		match redis {
			Some(conn) => Self::Redis(Redis::new(conn)),
			None => Self::Memory(Arc::default()),
		}
	}
}

impl Store for Kept {
	async fn get(&self, kind: Kind, id: &str) -> Result<Option<Vec<u8>>, StoreError> {
		match self {
			Self::Redis(s) => s.get(kind, id).await,
			Self::Memory(s) => s.get(kind, id).await,
		}
	}

	async fn put(&self, kind: Kind, id: &str, value: Vec<u8>, expires_at: i64) -> Result<(), StoreError> {
		match self {
			Self::Redis(s) => s.put(kind, id, value, expires_at).await,
			Self::Memory(s) => s.put(kind, id, value, expires_at).await,
		}
	}

	async fn take(&self, kind: Kind, id: &str) -> Result<Option<Vec<u8>>, StoreError> {
		match self {
			Self::Redis(s) => s.take(kind, id).await,
			Self::Memory(s) => s.take(kind, id).await,
		}
	}

	async fn swap(&self, kind: Kind, id: &str, value: Vec<u8>, expires_at: i64) -> Result<Option<Vec<u8>>, StoreError> {
		match self {
			Self::Redis(s) => s.swap(kind, id, value, expires_at).await,
			Self::Memory(s) => s.swap(kind, id, value, expires_at).await,
		}
	}

	async fn remove(&self, kind: Kind, id: &str) -> Result<(), StoreError> {
		match self {
			Self::Redis(s) => s.remove(kind, id).await,
			Self::Memory(s) => s.remove(kind, id).await,
		}
	}
}

/// A fresh view of a live session, for the session route and the access cookie.
pub struct Fresh {
	pub user: UserSummary,
	pub access_token: String,
	pub remaining_secs: i64,
}

/// A confirmation trip of `/auth/authorize`, taken: the session's re-authentication count
/// when the trip began and now. It confirmed when the count moved in between — counted,
/// not timed, so a confirmation in the same second as the trip's start counts and one
/// just before it, in that same second, does not.
#[derive(Clone, Copy, Debug)]
pub struct Trip {
	pub began_at: u64,
	pub now: u64,
}
impl Trip {
	pub fn confirmed(self) -> bool {
		self.now > self.began_at
	}
}

/// A stored session's account and remaining life ([`WebSessions::holder`]).
pub struct Held {
	pub user_id: String,
	pub remaining_secs: i64,
}

/// A session whose `auth_time` just moved: what the route sets in the browser.
pub struct Reauthed {
	pub access_token: String,
	pub auth_time: u64,
	pub remaining_secs: i64,
}

pub struct WebSessions {
	pub(super) sessions: Sessions<Tokens, Kept>,
	redis: Option<ConnectionManager>,
	/// Without Redis: the confirmation trips of `/auth/authorize` (key → (the session's
	/// re-authentication count when it began, expires at)) and each session's count. With
	/// Redis both live there, so any replica can start, confirm or end a trip.
	trips: Mutex<HashMap<String, (u64, i64)>>,
	reauths: Mutex<HashMap<String, u64>>,
	/// Without Redis: until when each session counts as having just proved a second factor.
	factor_fresh: Mutex<HashMap<String, i64>>,
}
impl WebSessions {
	pub async fn from_env(secure: bool) -> color_eyre::Result<Self> {
		Ok(Self::new(super::redis_from_env().await?, secure))
	}

	pub(super) fn new(redis: Option<ConnectionManager>, secure: bool) -> Self {
		let flights = match &redis {
			Some(conn) => Flights::shared("websess", FLIGHT_WAIT, conn.clone()),
			None => Flights::local("websess", FLIGHT_WAIT),
		};
		Self {
			sessions: Sessions::new(Kept::from(redis.clone()), flights, Cookies::new("ev", secure, Csrf::DoubleSubmit)),
			redis,
			trips: Mutex::new(HashMap::new()),
			reauths: Mutex::new(HashMap::new()),
			factor_fresh: Mutex::new(HashMap::new()),
		}
	}

	pub fn cookies(&self) -> &Cookies {
		&self.sessions.cookies
	}

	/// The zone-shared access JWT's cookie.
	pub(super) fn access(&self, token: String, max_age: i64) -> Cookie<'static> {
		self.sessions.cookies.server(self.sessions.cookies.name("access"), token, max_age)
	}

	/// Remember that `/auth/authorize` sent session `session_id` to confirm, for `ttl_secs`,
	/// together with how many re-authentications that session had at that moment. `key`
	/// names the session, the client and the request; a second start under it restarts the
	/// trip. The count is read and the trip written in one step, so a re-authentication
	/// lands either before the trip (and does not confirm it) or after (and does).
	pub async fn start_trip(&self, session_id: &str, key: &str, ttl_secs: u64) -> color_eyre::Result<()> {
		match &self.redis {
			None => {
				let reauths = self.reauths.lock().await;
				let mut trips = self.trips.lock().await;
				let now = now_secs();
				trips.retain(|_, (_, expires)| *expires > now);
				let count = reauths.get(session_id).copied().unwrap_or(0);
				trips.insert(key.to_owned(), (count, now.saturating_add_unsigned(ttl_secs)));
			}
			Some(conn) => {
				let mut conn = conn.clone();
				let script = redis::Script::new("local c = redis.call('GET', KEYS[2]) or '0' redis.call('SET', KEYS[1], c, 'EX', ARGV[1]) return c");
				let _count: String = script
					.key(Self::trip_key(key))
					.key(Self::reauths_key(session_id))
					.arg(ttl_secs)
					.invoke_async(&mut conn)
					.await
					.context("confirmation trip start")?;
			}
		}
		Ok(())
	}

	/// The trip under `key`, ending it: a trip is taken once, so coming back twice is a new
	/// request. GET and DEL in one script, not `GETDEL`, which older Redis servers do not have.
	pub async fn take_trip(&self, session_id: &str, key: &str) -> color_eyre::Result<Option<Trip>> {
		match &self.redis {
			None => {
				let reauths = self.reauths.lock().await;
				let now = now_secs();
				let taken = self.trips.lock().await.remove(key).filter(|(_, expires)| *expires > now);
				Ok(taken.map(|(began_at, _)| Trip {
					began_at,
					now: reauths.get(session_id).copied().unwrap_or(0),
				}))
			}
			Some(conn) => {
				let mut conn = conn.clone();
				let script = redis::Script::new("local v = redis.call('GET', KEYS[1]) if not v then return nil end redis.call('DEL', KEYS[1]) return {v, redis.call('GET', KEYS[2]) or '0'}");
				let taken: Option<(u64, u64)> = script
					.key(Self::trip_key(key))
					.key(Self::reauths_key(session_id))
					.invoke_async(&mut conn)
					.await
					.context("confirmation trip take")?;
				Ok(taken.map(|(began_at, now)| Trip { began_at, now }))
			}
		}
	}

	/// Count a re-authentication of the session: every pending trip of it that began before
	/// is now confirmed. Kept as long as the session, and never shorter than an hour, so a
	/// pending trip cannot outlive the count it was measured against.
	async fn count_reauth(&self, session_id: &str, expires_at: i64) -> color_eyre::Result<()> {
		match &self.redis {
			None => {
				*self.reauths.lock().await.entry(session_id.to_owned()).or_default() += 1;
			}
			Some(conn) => {
				let mut conn = conn.clone();
				let script = redis::Script::new("local n = redis.call('INCR', KEYS[1]) redis.call('EXPIREAT', KEYS[1], ARGV[1]) return n");
				let _count: i64 = script
					.key(Self::reauths_key(session_id))
					.arg(expires_at.max(now_secs() + REAUTH_COUNT_MIN_TTL_SECS))
					.invoke_async(&mut conn)
					.await
					.context("re-authentication count")?;
			}
		}
		Ok(())
	}

	/// The session proved a second factor just now: for `ttl_secs` it may change the
	/// account's factors (`web::second_factor`).
	pub async fn mark_factor_fresh(&self, session_id: &str, ttl_secs: u64) -> color_eyre::Result<()> {
		match &self.redis {
			None => {
				let mut fresh = self.factor_fresh.lock().await;
				let now = now_secs();
				fresh.retain(|_, until| *until > now);
				fresh.insert(session_id.to_owned(), now.saturating_add_unsigned(ttl_secs));
			}
			Some(conn) => {
				let mut conn = conn.clone();
				let () = redis::cmd("SET")
					.arg(Self::factor_fresh_key(session_id))
					.arg(1)
					.arg("EX")
					.arg(ttl_secs)
					.query_async(&mut conn)
					.await
					.context("second-factor freshness")?;
			}
		}
		Ok(())
	}

	pub async fn factor_fresh(&self, session_id: &str) -> color_eyre::Result<bool> {
		match &self.redis {
			None => Ok(self.factor_fresh.lock().await.get(session_id).is_some_and(|until| *until > now_secs())),
			Some(conn) => {
				let mut conn = conn.clone();
				let exists: bool = redis::cmd("EXISTS")
					.arg(Self::factor_fresh_key(session_id))
					.query_async(&mut conn)
					.await
					.context("second-factor freshness")?;
				Ok(exists)
			}
		}
	}

	fn factor_fresh_key(session_id: &str) -> String {
		format!("sffresh:{session_id}")
	}

	fn trip_key(key: &str) -> String {
		format!("rpconfirm:{key}")
	}

	fn reauths_key(session_id: &str) -> String {
		format!("rpreauths:{session_id}")
	}

	/// Open a session for a freshly exchanged token pair; `None` when the response carries no
	/// user (an issuance bug — fail the login rather than store a half-session).
	pub async fn put(&self, tokens: TokenResponse) -> color_eyre::Result<Option<Opened>> {
		let Some(user) = tokens.user else { return Ok(None) };
		let held = Tokens {
			access_token: tokens.access_token,
			access_expires_at: tokens.access_expires_at,
			refresh_token: tokens.refresh_token,
			refresh_expires_at: tokens.refresh_expires_at,
			user,
		};
		Ok(Some(self.sessions.open(held, tokens.refresh_expires_at).await?))
	}

	/// The session's current view, refreshing the access token through the issuance
	/// service when it is about to expire. `Ok(None)` ⇒ the session is gone (expired,
	/// revoked upstream, or never existed) and its cookies should be cleared; `Err` ⇒
	/// the store itself failed and the session's fate is UNKNOWN — don't touch cookies.
	///
	/// The returned `user` is LIVE: re-read from the directory on every call (once — a
	/// refresh in the same call already carries it) and written back so the stored copy
	/// tracks it. A directory failure keeps the stored copy: an outage there must never
	/// sign anyone out or hide a console they hold.
	pub async fn fresh(&self, id: &str, auth: &impl Issuer) -> color_eyre::Result<Option<Fresh>> {
		let mut user_is_live = false;
		let renewed = self
			.sessions
			.renew(
				id,
				|s| s.payload.access_expires_at <= now_secs() + ACCESS_SKEW_SECS,
				async |held: &Tokens, next: &str| {
					let (renewed, live) = rotated(auth, held, next).await;
					user_is_live = live;
					Ok(renewed)
				},
			)
			.await?;
		let Some(mut s) = renewed else { return Ok(None) };
		if !user_is_live {
			match auth.principal(&s.payload.user.user_id).await {
				// Taken as DATA, whatever it says: ending the session stays the refresh path's job
				// (`AuthService::refresh_to` revokes the family).
				Ok(user) if user != s.payload.user => {
					let written = user.clone();
					if self.sessions.update(id, async move |s| s.payload.user = written).await?.is_none() {
						return Ok(None);
					}
					s.payload.user = user;
				}
				Ok(_) => {}
				Err(err) => tracing::warn!(error = %err, user_id = %s.payload.user.user_id, "web session: live principal read failed; serving the stored summary"),
			}
		}
		Ok(Some(Fresh {
			remaining_secs: s.remaining_secs(),
			user: s.payload.user,
			access_token: s.payload.access_token,
		}))
	}

	/// Move the session's `auth_time` after a re-authentication the caller has already
	/// decided, and keep the new access token the issuance service minted for it, with no
	/// rotation of the session in between. The inner `Err` is the issuance service's verdict,
	/// or `Unauthenticated` when the session is gone or is not `user_id`'s.
	pub async fn reauthenticated(&self, id: &str, user_id: &str, auth: &AuthService) -> color_eyre::Result<Result<Reauthed, Status>> {
		let done = self
			.sessions
			.update(id, async |s| {
				if s.payload.user.user_id != user_id {
					return Ok(Err(Status::unauthenticated("no such session")));
				}
				if s.unsettled() {
					bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown");
				}
				let moved = match auth.reauthenticate(&s.payload.refresh_token, user_id).await {
					Ok(moved) => moved,
					Err(status) => return Ok(Err(status)),
				};
				s.payload.access_token = moved.access_token.clone();
				s.payload.access_expires_at = moved.access_expires_at;
				self.count_reauth(id, s.expires_at).await?;
				Ok(Ok(Reauthed {
					access_token: moved.access_token,
					auth_time: moved.auth_time,
					remaining_secs: s.remaining_secs(),
				}))
			})
			.await?;
		done.unwrap_or_else(|| Ok(Err(Status::unauthenticated("no such session"))))
	}

	/// The session's CSRF token, for a form to carry.
	pub async fn csrf(&self, id: &str) -> color_eyre::Result<Option<String>> {
		Ok(self.sessions.read(id).await?.map(|s| s.csrf))
	}

	/// Whose the session is and how long it has left, as stored: no refresh, no directory read.
	pub async fn holder(&self, id: &str) -> color_eyre::Result<Option<Held>> {
		Ok(self.sessions.read(id).await?.map(|s| Held {
			remaining_secs: s.remaining_secs(),
			user_id: s.payload.user.user_id,
		}))
	}

	/// The session's refresh token (proves identity on ListSessions/RevokeSession). `Err`
	/// while a rotation is unsettled, until [`Self::fresh`] replays it: which token is live
	/// upstream is unknown before that.
	pub async fn refresh_token(&self, id: &str) -> color_eyre::Result<Option<String>> {
		let Some(s) = self.sessions.read(id).await? else { return Ok(None) };
		if s.unsettled() {
			bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown");
		}
		Ok(Some(s.payload.refresh_token))
	}

	/// Drop the session, returning its refresh token for upstream revocation. An unsettled
	/// rotation is replayed first, so the token returned is the live one.
	pub async fn forget(&self, id: &str, auth: &impl Issuer) -> color_eyre::Result<Option<String>> {
		let Some(replayed) = self
			.sessions
			.renew(id, |_| false, async |held: &Tokens, next: &str| Ok(rotated(auth, held, next).await.0))
			.await?
		else {
			return Ok(None);
		};
		if replayed.unsettled() {
			bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown");
		}
		let Some(s) = self.sessions.close(id).await? else { return Ok(None) };
		if s.unsettled() {
			bail!("web session {id}: a rotation began as it closed, so which refresh token is live is unknown");
		}
		Ok(Some(s.payload.refresh_token))
	}
}

/// Rotate the session's refresh token to `next`, written ahead of the call. Whether the answer
/// carried the live user rides along.
async fn rotated(auth: &impl Issuer, held: &Tokens, next: &str) -> (Renewed<Tokens>, bool) {
	match auth.refresh_to(&held.refresh_token, next).await {
		Ok(t) => {
			let (user, live) = match t.user {
				Some(user) => (user, true),
				None => (held.user.clone(), false),
			};
			let renewed = Renewed::Stored {
				expires_at: t.refresh_expires_at,
				payload: Tokens {
					access_token: t.access_token,
					access_expires_at: t.access_expires_at,
					refresh_token: t.refresh_token,
					refresh_expires_at: t.refresh_expires_at,
					user,
				},
			};
			(renewed, live)
		}
		// An auth verdict kills the session; a transport blip keeps it.
		Err(status) if matches!(status.code(), Code::Unauthenticated | Code::PermissionDenied) => (Renewed::Ended, false),
		Err(_) => (Renewed::Unsettled, false),
	}
}

impl From<Error> for super::sign_in::Refusal {
	fn from(e: Error) -> Self {
		super::sign_in::internal("web session store failed", e)
	}
}
