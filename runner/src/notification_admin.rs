//! An operator writes to users (`docs/SCOPES-AND-APPROVALS.md` §6.2):
//! `NotificationAdminService` for a first-party token, and the web surface's
//! `POST /auth/notifications/send` (`web::account`). Both go through one [`Announcer`], so
//! the two doors can never check a message differently.
//!
//! The permission is `concierge:notifications:send`, read from the PERSISTED seat: this
//! reaches people's mailboxes under the platform's name, and break-glass elevation exists to
//! repair the owner register, not for that. It also means the sender always has an account
//! row for the record to name.
//!
//! `Result<_, Status>` is tonic's mandated handler signature; `Status` is a large type
//! we don't control, so the large-err lint does not apply in this module.
#![allow(clippy::result_large_err)]

use std::{sync::Arc, time::Duration};

use domain::{
	authz::Notifications as NotificationPermission,
	error::DomainError,
	scope_catalog::{TopicDelivery, message_text},
	scopes::{ScopeState, is_scope_name},
};
use evconcierge_auth::claims_of;
use evconcierge_contracts::concierge::v1::{SendNotificationRequest, SendNotificationResponse, notification_admin_service_server::NotificationAdminService, send_notification_request};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;

use crate::{
	authz::{REAUTH_FRESH_SECS, caller_gate, recently_authenticated},
	directory::audit_of,
	infrastructure::{
		notification_sends::{NewSend, SendOutcome, SendReceipt, SendTo, StoredSend},
		users::Audit,
	},
	notice_link::{NoticeLinkBases, cabinet_path},
	notification::{RateLimiter, product_of, topic},
	ports::{NotificationSendRepository, UserDirectoryRepository},
	support::domain_to_status,
};

/// The most people one send reaches. More is refused, never cut short.
pub const MAX_RECIPIENTS: usize = 500;
/// The most sends one operator makes in an hour.
pub const SENDS_PER_HOUR: i64 = 20;
/// The most calls one operator makes in an hour that get as far as the database, sent or not:
/// a refused send and a retry cost it as much as a send does.
const ATTEMPTS_PER_HOUR: u32 = 60;
/// The one topic of this plane's own an operator writes on. The others speak of one person's
/// account, in words only this plane knows to be true.
const ANNOUNCEMENTS: &str = "platform:announcements";
const TITLE_CHARS: usize = 200;
const BODY_CHARS: usize = 2000;
const KEY_CHARS: usize = 64;
/// What the record keeps of a client's own `User-Agent`.
const USER_AGENT_CHARS: usize = 300;

/// Why a send is refused. Nothing was written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SendRefusal {
	InvalidAudience,
	UnknownUser,
	UnknownScope,
	ScopeClosed,
	AudienceTooLarge,
	UnknownTopic,
	RequiredTopic,
	InvalidTitle(&'static str),
	InvalidBody(&'static str),
	InvalidLink,
	InvalidIdempotencyKey,
	IdempotencyConflict,
	Throttled,
	MailQuota,
}
impl SendRefusal {
	/// The stable part a client matches on, the same on both doors.
	pub fn code(&self) -> &'static str {
		match self {
			Self::InvalidAudience => "invalid_audience",
			Self::UnknownUser => "unknown_user",
			Self::UnknownScope => "unknown_scope",
			Self::ScopeClosed => "scope_closed",
			Self::AudienceTooLarge => "audience_too_large",
			Self::UnknownTopic => "unknown_topic",
			Self::RequiredTopic => "required_topic",
			Self::InvalidTitle(_) => "invalid_title",
			Self::InvalidBody(_) => "invalid_body",
			Self::InvalidLink => "invalid_link",
			Self::InvalidIdempotencyKey => "invalid_idempotency_key",
			Self::IdempotencyConflict => "idempotency_conflict",
			Self::Throttled => "throttled",
			Self::MailQuota => "mail_quota",
		}
	}

	pub fn grpc_code(&self) -> Code {
		match self {
			Self::InvalidAudience | Self::UnknownTopic | Self::InvalidTitle(_) | Self::InvalidBody(_) | Self::InvalidLink | Self::InvalidIdempotencyKey => Code::InvalidArgument,
			Self::UnknownUser | Self::UnknownScope => Code::NotFound,
			Self::ScopeClosed | Self::AudienceTooLarge | Self::RequiredTopic => Code::FailedPrecondition,
			Self::IdempotencyConflict => Code::AlreadyExists,
			Self::Throttled | Self::MailQuota => Code::ResourceExhausted,
		}
	}

	fn explained(&self) -> String {
		match self {
			Self::InvalidAudience => format!("name 1-{MAX_RECIPIENTS} user ids, or one scope"),
			Self::UnknownUser => "one of the ids names no account".into(),
			Self::UnknownScope => "no such scope".into(),
			Self::ScopeClosed => "the scope is closed".into(),
			Self::AudienceTooLarge => format!("the scope has more than {MAX_RECIPIENTS} active members"),
			Self::UnknownTopic => "operators write on `platform:announcements` or on a topic that a product publishes".into(),
			Self::RequiredTopic => "a required topic overrides its reader's choice, so only its own service writes on it".into(),
			Self::InvalidTitle(why) => format!("the title {why} (1-{TITLE_CHARS} characters, one line)"),
			Self::InvalidBody(why) => format!("the body {why} (at most {BODY_CHARS} characters)"),
			Self::InvalidLink =>
				"a link is a cabinet path that starts with one `/` and has no `.` or `..` segment, and link_scope a scope name — for a product's topic, that product's".into(),
			Self::InvalidIdempotencyKey => format!("1-{KEY_CHARS} characters of [A-Za-z0-9_-]"),
			Self::IdempotencyConflict => "the key was already used for another message".into(),
			Self::Throttled => format!("at most {SENDS_PER_HOUR} sends and {ATTEMPTS_PER_HOUR} attempts an hour"),
			Self::MailQuota => "no more mail fits in these 24 hours: the operators' share is used up, or the plane's own mail needs the rest".into(),
		}
	}
}

pub fn send_status(refusal: &SendRefusal) -> Status {
	Status::new(refusal.grpc_code(), format!("{}: {}", refusal.code(), refusal.explained()))
}

/// Who a message is for, as the caller wrote it.
pub enum Audience {
	Users(Vec<String>),
	Scope(String),
}

/// A message as the caller wrote it: nothing in it is checked yet.
pub struct Draft {
	/// `None` when the caller named nobody.
	pub audience: Option<Audience>,
	pub topic: String,
	pub title: String,
	pub body: String,
	pub link: String,
	pub link_scope: String,
	pub idempotency_key: String,
}

/// A send that is on record.
pub struct Sent {
	pub receipt: SendReceipt,
	/// Answered from the record of an earlier call with the same key.
	pub replayed: bool,
}

/// The one way an operator's message reaches anyone.
#[derive(Clone)]
pub struct Announcer {
	sends: Arc<dyn NotificationSendRepository>,
	links: Arc<NoticeLinkBases>,
	daily_mails: i64,
	mail_ceiling: i64,
	attempts: Arc<RateLimiter>,
	/// Whoever waits for another send waits here, before it holds a connection.
	turn: Arc<Semaphore>,
}
impl Announcer {
	/// Operators may queue half of `daily_mail_budget` in 24 hours, and nothing more once
	/// three quarters of it are taken by mail of any kind. The dispatcher counts every mail
	/// against the whole budget and at the end of it stops sign-in codes too, so half alone
	/// would not do: the other half may already be spent.
	pub fn new(sends: Arc<dyn NotificationSendRepository>, links: Arc<NoticeLinkBases>, daily_mail_budget: i64) -> Self {
		Self {
			sends,
			links,
			daily_mails: daily_mail_budget.div_euclid(2),
			mail_ceiling: daily_mail_budget.saturating_mul(3).div_euclid(4),
			attempts: Arc::new(RateLimiter::new(Duration::from_secs(3600), ATTEMPTS_PER_HOUR)),
			turn: Arc::new(Semaphore::new(1)),
		}
	}

	/// Send `draft` as `sender`, whose permission the caller has already checked.
	pub async fn send(&self, sender: Uuid, audit: Audit, draft: Draft) -> Result<Result<Sent, SendRefusal>, DomainError> {
		let outcome = self.attempt(sender, audit, draft).await;
		if let Ok(Err(refusal)) = &outcome {
			log_refused(sender, refusal.code());
		}
		outcome
	}

	async fn attempt(&self, sender: Uuid, audit: Audit, draft: Draft) -> Result<Result<Sent, SendRefusal>, DomainError> {
		let (to, link) = match self.checked(&draft) {
			Ok(checked) => checked,
			Err(refusal) => return Ok(Err(refusal)),
		};
		if !self.attempts.check(&sender.to_string()) {
			return Ok(Err(SendRefusal::Throttled));
		}
		let digest = digest_of(&to, &draft);
		// Before anything that may have changed since: a retry is answered from the record
		// even when the topic was withdrawn or the scope closed in between.
		if let Some(earlier) = self.sends.stored(sender, &draft.idempotency_key).await? {
			return Ok(replay(earlier, &digest));
		}
		if let SendTo::Scope(scope) = &to
			&& let Err(refusal) = self.open_scope(scope).await?
		{
			return Ok(Err(refusal));
		}
		let (topic_scope, delivery) = match self.topic(&draft.topic).await? {
			Ok(resolved) => resolved,
			Err(refusal) => return Ok(Err(refusal)),
		};
		// As a relying party's own emit: a product speaks for itself, so its notice must not
		// carry its members into another product's cabinet.
		if let Some(scope) = &topic_scope
			&& !draft.link_scope.is_empty()
			&& draft.link_scope != *scope
		{
			return Ok(Err(SendRefusal::InvalidLink));
		}
		let send = NewSend {
			sender,
			to,
			topic: draft.topic,
			topic_scope,
			delivery,
			title: draft.title,
			body: draft.body,
			link,
			idempotency_key: draft.idempotency_key,
			digest,
			client_ip: audit.client_ip,
			user_agent: audit.user_agent.chars().take(USER_AGENT_CHARS).collect(),
			max_recipients: MAX_RECIPIENTS,
			hourly_sends: SENDS_PER_HOUR,
			daily_mails: self.daily_mails,
			mail_ceiling: self.mail_ceiling,
		};
		let _turn = self.turn.acquire().await.map_err(|e| DomainError::Repository(e.to_string()))?;
		Ok(match self.sends.send(&send).await? {
			SendOutcome::Sent(receipt) => {
				tracing::info!(send = %receipt.id, %sender, topic = %send.topic, recipients = receipt.recipients, delivered = receipt.delivered, email = receipt.email, "operator notification sent");
				Ok(Sent { receipt, replayed: false })
			}
			SendOutcome::Stored(earlier) => replay(earlier, &send.digest),
			SendOutcome::Throttled => Err(SendRefusal::Throttled),
			SendOutcome::MailQuota => Err(SendRefusal::MailQuota),
			SendOutcome::UnknownUser => Err(SendRefusal::UnknownUser),
			SendOutcome::AudienceTooLarge => Err(SendRefusal::AudienceTooLarge),
		})
	}

	/// What the message itself must satisfy, decided without the database.
	fn checked(&self, draft: &Draft) -> Result<(SendTo, String), SendRefusal> {
		let key = &draft.idempotency_key;
		if key.is_empty() || key.len() > KEY_CHARS || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
			return Err(SendRefusal::InvalidIdempotencyKey);
		}
		if draft.title.trim().is_empty() {
			return Err(SendRefusal::InvalidTitle("is empty"));
		}
		message_text(&draft.title, TITLE_CHARS, false).map_err(SendRefusal::InvalidTitle)?;
		message_text(&draft.body, BODY_CHARS, true).map_err(SendRefusal::InvalidBody)?;
		cabinet_path(&draft.link).map_err(|_| SendRefusal::InvalidLink)?;
		let link = self.links.stored_link(&draft.link_scope, &draft.link).map_err(|_| SendRefusal::InvalidLink)?;
		let to = match &draft.audience {
			None => return Err(SendRefusal::InvalidAudience),
			Some(Audience::Scope(scope)) if is_scope_name(scope) => SendTo::Scope(scope.clone()),
			Some(Audience::Scope(_)) => return Err(SendRefusal::UnknownScope),
			Some(Audience::Users(raw)) => {
				if raw.is_empty() || raw.len() > MAX_RECIPIENTS {
					return Err(SendRefusal::InvalidAudience);
				}
				let mut ids = raw
					.iter()
					.map(|id| Uuid::parse_str(id))
					.collect::<Result<Vec<_>, _>>()
					.map_err(|_| SendRefusal::InvalidAudience)?;
				ids.sort_unstable();
				ids.dedup();
				SendTo::Users(ids)
			}
		};
		Ok((to, link))
	}

	async fn open_scope(&self, scope: &str) -> Result<Result<(), SendRefusal>, DomainError> {
		Ok(match self.sends.scope_state(scope).await? {
			None => Err(SendRefusal::UnknownScope),
			Some(ScopeState::Closed) => Err(SendRefusal::ScopeClosed),
			Some(ScopeState::Active | ScopeState::Frozen) => Ok(()),
		})
	}

	/// The scope whose members alone `key` reaches, and how it treats who never chose.
	async fn topic(&self, key: &str) -> Result<Result<(Option<String>, TopicDelivery), SendRefusal>, DomainError> {
		if let Some(built_in) = topic(key) {
			return Ok(if built_in.key == ANNOUNCEMENTS {
				Ok((None, TopicDelivery::OptIn))
			} else {
				Err(SendRefusal::UnknownTopic)
			});
		}
		let Some(published) = self.sends.scope_topics().await?.into_iter().find(|t| t.topic == key) else {
			return Ok(Err(SendRefusal::UnknownTopic));
		};
		// What is no product's is the money plane's: only it may say what happened to money.
		let Some(scope) = product_of(key) else {
			return Ok(Err(SendRefusal::UnknownTopic));
		};
		if published.required {
			return Ok(Err(SendRefusal::RequiredTopic));
		}
		if let Err(refusal) = self.open_scope(scope).await? {
			return Ok(Err(refusal));
		}
		Ok(Ok((Some(scope.to_owned()), published.delivery())))
	}
}

/// A refused send leaves no row, so this line is the only trace of who tried and why it
/// failed. Never the text: a log is read by more people than the message was meant for.
pub(crate) fn log_refused(sender: impl std::fmt::Display, code: &str) {
	tracing::warn!(%sender, code, "operator notification refused");
}

fn replay(earlier: StoredSend, digest: &[u8]) -> Result<Sent, SendRefusal> {
	if earlier.digest == digest {
		Ok(Sent {
			receipt: earlier.receipt,
			replayed: true,
		})
	} else {
		Err(SendRefusal::IdempotencyConflict)
	}
}

/// The message with its audience, as one hash. JSON keeps the fields apart: joined plainly,
/// moving a word from the title to the body would read as the same message.
fn digest_of(to: &SendTo, draft: &Draft) -> Vec<u8> {
	let audience = match to {
		SendTo::Users(ids) => serde_json::json!({ "users": ids.iter().map(Uuid::to_string).collect::<Vec<_>>() }),
		SendTo::Scope(scope) => serde_json::json!({ "scope": scope }),
	};
	let message = serde_json::json!([audience, draft.topic, draft.title, draft.body, draft.link, draft.link_scope]);
	Sha256::digest(message.to_string().as_bytes()).to_vec()
}

#[derive(Clone)]
pub struct NotificationAdmin {
	users: Arc<dyn UserDirectoryRepository>,
	announcer: Announcer,
}
impl NotificationAdmin {
	pub fn new(users: Arc<dyn UserDirectoryRepository>, announcer: Announcer) -> Self {
		Self { users, announcer }
	}
}

#[tonic::async_trait]
impl NotificationAdminService for NotificationAdmin {
	async fn send_notification(&self, request: Request<SendNotificationRequest>) -> Result<Response<SendNotificationResponse>, Status> {
		let gate = caller_gate(self.users.as_ref(), &request).await?;
		let sender = match (gate.id, gate.record) {
			(Some(id), Some(record)) if record.role.may(NotificationPermission::Send) => id.raw(),
			_ => {
				log_refused(&gate.sub, "forbidden");
				return Err(Status::permission_denied("insufficient role"));
			}
		};
		if !recently_authenticated(claims_of(&request).and_then(|claims| claims.auth_time)) {
			log_refused(sender, "reauth_required");
			return Err(Status::failed_precondition(format!(
				"reauth_required: the session was last proven more than {REAUTH_FRESH_SECS} seconds ago; re-authenticate and retry"
			)));
		}
		let audit = audit_of(&request);
		let req = request.into_inner();
		let draft = Draft {
			audience: req.audience.map(|audience| match audience {
				send_notification_request::Audience::Users(users) => Audience::Users(users.user_ids),
				send_notification_request::Audience::Scope(scope) => Audience::Scope(scope),
			}),
			topic: req.topic,
			title: req.title,
			body: req.body,
			link: req.link,
			link_scope: req.link_scope,
			idempotency_key: req.idempotency_key,
		};
		let sent = self
			.announcer
			.send(sender, audit, draft)
			.await
			.map_err(domain_to_status)?
			.map_err(|refusal| send_status(&refusal))?;
		let count = |n: i32| u32::try_from(n).unwrap_or_default();
		Ok(Response::new(SendNotificationResponse {
			send_id: sent.receipt.id.to_string(),
			replayed: sent.replayed,
			recipients: count(sent.receipt.recipients),
			delivered: count(sent.receipt.delivered),
			in_app: count(sent.receipt.in_app),
			email: count(sent.receipt.email),
			suppressed: count(sent.receipt.suppressed),
			ineligible: count(sent.receipt.ineligible),
		}))
	}
}
