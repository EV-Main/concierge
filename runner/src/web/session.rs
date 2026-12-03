//! The web session locker: opaque cookie id → the server-held concierge token
//! pair. The refresh token never reaches the browser; the access JWT does (as the
//! zone-shared `ev_access` cookie) but is re-minted here on demand. Ported from
//! the cabinet BFF's session store, trimmed to the identity plane; refresh goes
//! through the issuance service IN-PROCESS rather than over gRPC.
//!
//! Storage mirrors the issuance side's `RefreshStore`: `REDIS_URL` set ⇒ one hash
//! per session in the central Redis, reaped by `EXPIREAT`, surviving restarts and
//! shared across replicas, as is each session's single flight (`single_flight`); unset ⇒
//! an in-process map (local/CI unaffected).
//!
//! The stored `user` summary is a login-time COPY, not the truth: every
//! [`WebSessions::fresh`] re-reads the principal from the directory (through
//! [`Issuer`]) so a role granted from the console shows up on the next
//! `/auth/session`, not after the next refresh rotation (up to the access TTL later).

use std::{collections::HashMap, future::Future};

use color_eyre::eyre::{Context, bail};
use evconcierge_auth::{AuthError, AuthService};
use evconcierge_contracts::concierge::v1::{TokenResponse, UserSummary};
use prost::Message;
use tokio::sync::Mutex;
use tonic::{Code, Status};

use crate::web::{now_secs, random_token, single_flight::KeyedLocks};

/// Refresh the access token when it has less than this long to live, so a token
/// handed to a zone stays valid for the request that follows.
const ACCESS_SKEW_SECS: i64 = 30;

const FIELDS: [&str; 6] = ["access_token", "access_expires_at", "refresh_token", "refresh_expires_at", "csrf", "user"];
const NEXT_REFRESH: &str = "next_refresh";
/// How long a session's re-authentication count lives at least: longer than any trip.
const REAUTH_COUNT_MIN_TTL_SECS: i64 = 3600;

/// One `HMGET` reply over [`FIELDS`] and [`NEXT_REFRESH`], in that order. Redis answers a
/// miss with a NIL per field rather than an error, so every element is optional and "all
/// NIL" is the only legitimate absence — anything between that and all of [`FIELDS`]
/// present is a torn hash.
type SessionFields = (Option<String>, Option<i64>, Option<String>, Option<i64>, Option<String>, Option<Vec<u8>>, Option<String>);

/// The issuance calls behind the locker. A seam (rather than [`AuthService`] itself) so
/// the locker's tests can answer it without a directory.
pub trait Issuer {
	/// The user's CURRENT directory summary, as opposed to the copy the session stored at login.
	fn principal(&self, user_id: &str) -> impl Future<Output = Result<UserSummary, AuthError>> + Send;
	/// [`AuthService::refresh_to`].
	fn refresh_to(&self, refresh_token: &str, next_secret: &str) -> impl Future<Output = Result<TokenResponse, Status>> + Send;
}

#[derive(Clone)]
pub struct WebSession {
	pub access_token: String,
	pub access_expires_at: i64,
	pub refresh_token: String,
	pub refresh_expires_at: i64,
	pub user: UserSummary,
	pub csrf: String,
	/// The secret a rotation not yet stored goes to, written ahead of it.
	next_refresh: Option<String>,
}

impl Issuer for AuthService {
	async fn principal(&self, user_id: &str) -> Result<UserSummary, AuthError> {
		AuthService::principal(self, user_id).await
	}

	async fn refresh_to(&self, refresh_token: &str, next_secret: &str) -> Result<TokenResponse, Status> {
		AuthService::refresh_to(self, refresh_token, next_secret).await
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
	store: Store,
	/// Without Redis: the confirmation trips of `/auth/authorize` (key → (the session's
	/// re-authentication count when it began, expires at)) and each session's count. With
	/// Redis both live there, so any replica can start, confirm or end a trip.
	trips: Mutex<HashMap<String, (u64, i64)>>,
	reauths: Mutex<HashMap<String, u64>>,
	/// Without Redis: until when each session counts as having just proved a second factor.
	factor_fresh: Mutex<HashMap<String, i64>>,
	/// Per-session single flight for the refresh path: two racing rotations of one
	/// refresh token read as theft upstream and revoke the family.
	locks: KeyedLocks<String>,
}
impl WebSessions {
	/// Back the store with Redis when `REDIS_URL` is set; otherwise keep the
	/// in-process map (matches `RefreshStore::from_env` one module over).
	pub async fn from_env() -> color_eyre::Result<Self> {
		let store = match std::env::var("REDIS_URL").ok().filter(|u| !u.is_empty()) {
			Some(url) => {
				let client = redis::Client::open(url.as_str()).context("invalid REDIS_URL")?;
				Store::Redis(client.get_connection_manager().await.context("web session store: redis connect")?)
			}
			None => Store::InProcess(Mutex::new(HashMap::new())),
		};
		let locks = KeyedLocks::from_env("websess").await?;
		Ok(Self {
			store,
			trips: Mutex::new(HashMap::new()),
			reauths: Mutex::new(HashMap::new()),
			factor_fresh: Mutex::new(HashMap::new()),
			locks,
		})
	}

	/// Remember that `/auth/authorize` sent session `session_id` to confirm, for `ttl_secs`,
	/// together with how many re-authentications that session had at that moment. `key`
	/// names the session, the client and the request; a second start under it restarts the
	/// trip. The count is read and the trip written in one step, so a re-authentication
	/// lands either before the trip (and does not confirm it) or after (and does).
	pub async fn start_trip(&self, session_id: &str, key: &str, ttl_secs: u64) -> color_eyre::Result<()> {
		match &self.store {
			Store::InProcess(_) => {
				let reauths = self.reauths.lock().await;
				let mut trips = self.trips.lock().await;
				let now = now_secs();
				trips.retain(|_, (_, expires)| *expires > now);
				let count = reauths.get(session_id).copied().unwrap_or(0);
				trips.insert(key.to_owned(), (count, now.saturating_add_unsigned(ttl_secs)));
			}
			Store::Redis(conn) => {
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
		match &self.store {
			Store::InProcess(_) => {
				let reauths = self.reauths.lock().await;
				let now = now_secs();
				let taken = self.trips.lock().await.remove(key).filter(|(_, expires)| *expires > now);
				Ok(taken.map(|(began_at, _)| Trip {
					began_at,
					now: reauths.get(session_id).copied().unwrap_or(0),
				}))
			}
			Store::Redis(conn) => {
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
		match &self.store {
			Store::InProcess(_) => {
				*self.reauths.lock().await.entry(session_id.to_owned()).or_default() += 1;
			}
			Store::Redis(conn) => {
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
		match &self.store {
			Store::InProcess(_) => {
				let mut fresh = self.factor_fresh.lock().await;
				let now = now_secs();
				fresh.retain(|_, until| *until > now);
				fresh.insert(session_id.to_owned(), now.saturating_add_unsigned(ttl_secs));
			}
			Store::Redis(conn) => {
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
		match &self.store {
			Store::InProcess(_) => Ok(self.factor_fresh.lock().await.get(session_id).is_some_and(|until| *until > now_secs())),
			Store::Redis(conn) => {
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

	/// Open a session for a freshly exchanged token pair. Returns
	/// `(session_id, csrf, max_age_secs)`; `None` when the response carries no user
	/// (an issuance bug — fail the login rather than store a half-session).
	pub async fn put(&self, tokens: TokenResponse) -> color_eyre::Result<Option<(String, String, i64)>> {
		let Some(user) = tokens.user else { return Ok(None) };
		let id = random_token(32);
		let csrf = random_token(32);
		let max_age = (tokens.refresh_expires_at - now_secs()).max(0);
		let session = WebSession {
			access_token: tokens.access_token,
			access_expires_at: tokens.access_expires_at,
			refresh_token: tokens.refresh_token,
			refresh_expires_at: tokens.refresh_expires_at,
			user,
			csrf: csrf.clone(),
			next_refresh: None,
		};
		self.store.save(&id, &session).await?;
		Ok(Some((id, csrf, max_age)))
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
		self.locks
			.run(id.to_owned(), async {
				let Some(mut s) = self.store.load(id).await? else { return Ok(None) };
				let now = now_secs();
				let mut user_is_live = false;

				if s.access_expires_at <= now + ACCESS_SKEW_SECS || s.next_refresh.is_some() {
					if s.refresh_expires_at <= now {
						self.store.remove(id).await?;
						return Ok(None);
					}
					match self.rotate(id, &mut s, auth).await? {
						Rotation::Stored { user_is_live: live } => user_is_live = live,
						Rotation::Ended => return Ok(None),
						// The possibly-stale access token is still the best available answer.
						Rotation::Unsettled => {}
					}
				}

				if !user_is_live {
					match auth.principal(&s.user.user_id).await {
						// Taken as DATA, whatever it says: a summary that has turned `disabled`
						// is not a verdict on the session here. Ending it stays the refresh path's
						// job (`AuthService::refresh_to` revokes the family) — a second place deciding
						// when a session dies would be a second place to disagree with the first.
						Ok(user) =>
							if user != s.user {
								s.user = user;
								self.store.save(id, &s).await?;
							},
						Err(err) => {
							tracing::warn!(error = %err, user_id = %s.user.user_id, "web session: live principal read failed; serving the stored summary");
						}
					}
				}

				Ok(Some(Fresh {
					user: s.user,
					access_token: s.access_token,
					remaining_secs: (s.refresh_expires_at - now).max(0),
				}))
			})
			.await?
	}

	/// Rotate the session's refresh token to a secret written ahead of the call, so a
	/// rotation whose answer never arrives (the request dropped, its lease lost, the reply
	/// lost) is replayed by the next one instead of presenting the spent token as theft.
	async fn rotate(&self, id: &str, s: &mut WebSession, auth: &impl Issuer) -> color_eyre::Result<Rotation> {
		let next = match &s.next_refresh {
			Some(next) => next.clone(),
			None => {
				let next = random_token(32);
				s.next_refresh = Some(next.clone());
				self.store.save(id, s).await?;
				next
			}
		};
		match auth.refresh_to(&s.refresh_token, &next).await {
			Ok(t) => {
				s.access_token = t.access_token;
				s.access_expires_at = t.access_expires_at;
				s.refresh_token = t.refresh_token;
				s.refresh_expires_at = t.refresh_expires_at;
				s.next_refresh = None;
				let user_is_live = t.user.map(|user| s.user = user).is_some();
				self.store.save(id, s).await?;
				Ok(Rotation::Stored { user_is_live })
			}
			// An auth verdict kills the session; a transport blip keeps it.
			Err(status) if matches!(status.code(), Code::Unauthenticated | Code::PermissionDenied) => {
				self.store.remove(id).await?;
				Ok(Rotation::Ended)
			}
			Err(_) => Ok(Rotation::Unsettled),
		}
	}

	/// Move the session's `auth_time` after a re-authentication the caller has already
	/// decided, and keep the new access token the issuance service minted for it. The
	/// whole step runs under the session's single-flight: the refresh handle is read and
	/// used with no rotation able to land in between (a rotated-out handle would be
	/// refused), and a concurrent [`Self::fresh`] cannot save its older access token over
	/// the new one. The inner `Err` is the issuance service's verdict, or `Unauthenticated` when
	/// the session is gone or is not `user_id`'s.
	pub async fn reauthenticated(&self, id: &str, user_id: &str, auth: &AuthService) -> color_eyre::Result<Result<Reauthed, tonic::Status>> {
		self.locks
			.run(id.to_owned(), async {
				let Some(s) = self.store.load(id).await? else {
					return Ok(Err(tonic::Status::unauthenticated("no such session")));
				};
				if s.user.user_id != user_id {
					return Ok(Err(tonic::Status::unauthenticated("no such session")));
				}
				if s.next_refresh.is_some() {
					bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown");
				}
				let moved = match auth.reauthenticate(&s.refresh_token, user_id).await {
					Ok(moved) => moved,
					Err(status) => return Ok(Err(status)),
				};
				if !self.store.set_access(id, &moved.access_token, moved.access_expires_at).await? {
					return Ok(Err(tonic::Status::unauthenticated("no such session")));
				}
				self.count_reauth(id, s.refresh_expires_at).await?;
				Ok(Ok(Reauthed {
					access_token: moved.access_token,
					auth_time: moved.auth_time,
					remaining_secs: (s.refresh_expires_at - now_secs()).max(0),
				}))
			})
			.await?
	}

	/// Whose the session is and how long it has left, as stored: no refresh, no directory read.
	pub async fn holder(&self, id: &str) -> color_eyre::Result<Option<Held>> {
		Ok(self.store.load(id).await?.map(|s| Held {
			user_id: s.user.user_id,
			remaining_secs: (s.refresh_expires_at - now_secs()).max(0),
		}))
	}

	/// The session's CSRF token (double-submit check).
	pub async fn csrf(&self, id: &str) -> color_eyre::Result<Option<String>> {
		Ok(self.store.load(id).await?.map(|s| s.csrf))
	}

	/// The session's refresh token (proves identity on ListSessions/RevokeSession). `Err`
	/// while a rotation is unsettled, until [`Self::fresh`] replays it: which token is live
	/// upstream is unknown before that.
	pub async fn refresh_token(&self, id: &str) -> color_eyre::Result<Option<String>> {
		let Some(s) = self.store.load(id).await? else { return Ok(None) };
		if s.next_refresh.is_some() {
			bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown");
		}
		Ok(Some(s.refresh_token))
	}

	/// Drop the session, returning its refresh token for upstream revocation. Waits
	/// out an in-flight [`Self::fresh`]: otherwise its save re-creates the session
	/// after this delete, and the token returned here is the one that refresh just
	/// rotated away from. An unsettled rotation is replayed first, for the same reason.
	pub async fn forget(&self, id: &str, auth: &impl Issuer) -> color_eyre::Result<Option<String>> {
		self.locks
			.run(id.to_owned(), async {
				let Some(mut s) = self.store.load(id).await? else { return Ok(None) };
				if s.next_refresh.is_some() {
					match self.rotate(id, &mut s, auth).await? {
						Rotation::Stored { .. } => {}
						Rotation::Ended => return Ok(None),
						Rotation::Unsettled => bail!("web session {id}: a rotation is unsettled, so which refresh token is live is unknown"),
					}
				}
				self.store.remove(id).await?;
				Ok(Some(s.refresh_token))
			})
			.await?
	}
}

enum Rotation {
	Stored {
		user_is_live: bool,
	},
	/// Upstream ended the session; it is removed.
	Ended,
	/// No verdict came back; the next rotation replays this one.
	Unsettled,
}

enum Store {
	InProcess(Mutex<HashMap<String, WebSession>>),
	Redis(redis::aio::ConnectionManager),
}
impl Store {
	fn key(id: &str) -> String {
		format!("websess:{id}")
	}

	async fn load(&self, id: &str) -> color_eyre::Result<Option<WebSession>> {
		match self {
			Self::InProcess(map) => Ok(map.lock().await.get(id).cloned()),
			Self::Redis(conn) => {
				let mut conn = conn.clone();
				let fields: SessionFields = redis::cmd("HMGET")
					.arg(Self::key(id))
					.arg(&FIELDS)
					.arg(NEXT_REFRESH)
					.query_async(&mut conn)
					.await
					.context("web session load")?;
				match fields {
					(None, None, None, None, None, None, None) => Ok(None),
					(Some(access_token), Some(access_expires_at), Some(refresh_token), Some(refresh_expires_at), Some(csrf), Some(user), next_refresh) => Ok(Some(WebSession {
						access_token,
						access_expires_at,
						refresh_token,
						refresh_expires_at,
						user: UserSummary::decode(user.as_slice()).context("web session user decode")?,
						csrf,
						next_refresh,
					})),
					_ => bail!("web session {id}: partial hash — store corrupted"),
				}
			}
		}
	}

	async fn save(&self, id: &str, s: &WebSession) -> color_eyre::Result<()> {
		match self {
			Self::InProcess(map) => {
				let now = now_secs();
				let mut map = map.lock().await;
				map.retain(|_, s| s.refresh_expires_at > now);
				map.insert(id.to_string(), s.clone());
			}
			Self::Redis(conn) => {
				let mut conn = conn.clone();
				let mut pipe = redis::pipe();
				pipe.atomic()
					.cmd("HSET")
					.arg(Self::key(id))
					.arg(FIELDS[0])
					.arg(&s.access_token)
					.arg(FIELDS[1])
					.arg(s.access_expires_at)
					.arg(FIELDS[2])
					.arg(&s.refresh_token)
					.arg(FIELDS[3])
					.arg(s.refresh_expires_at)
					.arg(FIELDS[4])
					.arg(&s.csrf)
					.arg(FIELDS[5])
					.arg(s.user.encode_to_vec());
				match &s.next_refresh {
					Some(next) => pipe.hset(Self::key(id), NEXT_REFRESH, next),
					None => pipe.hdel(Self::key(id), NEXT_REFRESH),
				};
				// Reap the session with its refresh window: past it, `fresh` would
				// remove it anyway (mirrors the in-process retain above).
				pipe.expire_at(Self::key(id), s.refresh_expires_at).exec_async(&mut conn).await.context("web session save")?;
			}
		}
		Ok(())
	}

	/// Replace the access token alone. `false` when the session is gone: nothing is written
	/// then (a bare `HSET` would conjure a half-hash that `load` reports as corrupted).
	async fn set_access(&self, id: &str, access_token: &str, access_expires_at: i64) -> color_eyre::Result<bool> {
		match self {
			Self::InProcess(map) => Ok(map
				.lock()
				.await
				.get_mut(id)
				.map(|s| {
					s.access_token = access_token.to_owned();
					s.access_expires_at = access_expires_at;
				})
				.is_some()),
			Self::Redis(conn) => {
				let mut conn = conn.clone();
				let script =
					redis::Script::new("if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end redis.call('HSET', KEYS[1], 'access_token', ARGV[1], 'access_expires_at', ARGV[2]) return 1");
				let written: i64 = script
					.key(Self::key(id))
					.arg(access_token)
					.arg(access_expires_at)
					.invoke_async(&mut conn)
					.await
					.context("web session set access")?;
				Ok(written == 1)
			}
		}
	}

	async fn remove(&self, id: &str) -> color_eyre::Result<()> {
		match self {
			Self::InProcess(map) => {
				map.lock().await.remove(id);
			}
			Self::Redis(conn) => {
				let mut conn = conn.clone();
				let _deleted: i64 = redis::cmd("DEL").arg(Self::key(id)).query_async(&mut conn).await.context("web session remove")?;
			}
		}
		Ok(())
	}
}
