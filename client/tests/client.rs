//! `evconcierge_client`: the authorize URL, the error mapping, redaction, and
//! the calls themselves against an in-process fake of concierge's gRPC.

use std::sync::{Arc, Mutex};

use ev::accounts_server::Verifier;
use evconcierge_client::{
	Authorize, ClientConfig, ClientTokens, ConciergeClient, ConciergeError, ConnectionUnusable, DEFAULT_INBOX_LIMIT, InboxQuery, MarkRead, Me, Prompt, ScopeCatalog, proto,
};
use proto::{
	ClientTokenResponse, ConnectionProvider, EmitRequest, EmitResponse, ExchangeCodeRequest, GetConnectionTokenRequest, GetScopeCatalogRequest, GetScopeChannelsRequest,
	GetScopeNotificationSettingsRequest, GetScopeUnreadCountRequest, GetUnreadCountResponse, JwksRequest, JwksResponse, ListConnectionsRequest, ListConnectionsResponse,
	ListNotificationsResponse, ListScopeNotificationsRequest, ListSessionsRequest, ListSessionsResponse, LogoutRequest, LogoutResponse, MarkReadResponse, MarkScopeNotificationsReadRequest,
	NotificationSettings, ProductChannel, PublishCatalogRequest, PublishCatalogResponse, PublishScopeCatalogRequest, PublishScopeCatalogResponse, PullConnectionEventsRequest,
	PullConnectionEventsResponse, RefreshClientTokenRequest, RefreshRequest, RevokeSessionRequest, RevokeSessionResponse, ScopeChannels, SetScopeChannelRequest,
	SetScopeTopicSubscriptionRequest, TokenResponse, UserProfile,
	auth_service_server::{AuthService, AuthServiceServer},
	connection_service_server::{ConnectionService, ConnectionServiceServer},
	scope_catalog_service_server::{ScopeCatalogService, ScopeCatalogServiceServer},
	scope_channel_service_server::{ScopeChannelService, ScopeChannelServiceServer},
	scope_inbox_service_server::{ScopeInboxService, ScopeInboxServiceServer},
};
use tonic::{
	Code, Request, Response, Status,
	transport::{Endpoint, Server, server::TcpIncoming},
};
use uuid::Uuid;

/// RFC 7636, Appendix B.
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

// --- the direction's inbox ----------------------------------------------------------------

const ANN: &str = "6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50";

// --- the calls, against a fake concierge --------------------------------------------------

/// A `GetConnectionToken` as the fake saw it: `x-ev-client-id`, `authorization`, the request.
type ConnectionCall = (Option<String>, Option<String>, GetConnectionTokenRequest);

/// A `PublishScopeCatalog` as the fake saw it: `x-ev-client-id`, `authorization`, `version`.
type ScopePublish = (Option<String>, Option<String>, u64);

// --- the authorize URL -------------------------------------------------------

#[test]
fn authorize_url_should_percent_encode_the_redirect_uri() {
	let verifier = Verifier::from_stored(RFC_VERIFIER.to_owned());
	let authorize = Authorize {
		concierge_origin: "https://evinvest.ltd",
		client_id: "sa",
		redirect_uri: "https://sa.evinvest.ltd/auth/callback?next=/café b&x=1",
		state: "st~a.te_-",
		verifier: &verifier,
		prompt: None,
	};

	assert_eq!(
		authorize.url(),
		"https://evinvest.ltd/api/auth/authorize?response_type=code&client_id=sa\
		 &redirect_uri=https%3A%2F%2Fsa.evinvest.ltd%2Fauth%2Fcallback%3Fnext%3D%2Fcaf%C3%A9%20b%26x%3D1\
		 &state=st~a.te_-&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
	);
}

#[test]
fn authorize_url_should_ask_for_the_account_picker_when_prompted() {
	let verifier = Verifier::from_stored(RFC_VERIFIER.to_owned());
	let authorize = Authorize {
		concierge_origin: "https://evinvest.ltd",
		client_id: "sa",
		redirect_uri: "https://sa.evinvest.ltd/cb",
		state: "st",
		verifier: &verifier,
		prompt: Some(Prompt::SelectAccount),
	};

	assert_eq!(
		authorize.url(),
		"https://evinvest.ltd/api/auth/authorize?response_type=code&client_id=sa&redirect_uri=https%3A%2F%2Fsa.evinvest.ltd%2Fcb\
		 &state=st&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&prompt=select_account"
	);
}

#[test]
fn authorize_url_should_not_double_the_slash_after_an_origin_that_ends_with_one() {
	let verifier = Verifier::from_stored(RFC_VERIFIER.to_owned());
	let authorize = Authorize {
		concierge_origin: "https://evinvest.ltd/",
		client_id: "sa",
		redirect_uri: "https://sa.evinvest.ltd/cb",
		state: "st",
		verifier: &verifier,
		prompt: None,
	};

	let url = authorize.url();

	assert!(url.starts_with("https://evinvest.ltd/api/auth/authorize?response_type=code&"), "{url}");
}

// --- errors -------------------------------------------------------------------------------

#[test]
fn unauthenticated_and_permission_denied_should_be_refused() {
	let unauthenticated = ConciergeError::from(Status::unauthenticated("wrong client secret"));
	let denied = ConciergeError::from(Status::permission_denied("not yours"));

	assert!(matches!(unauthenticated, ConciergeError::Refused { code: Code::Unauthenticated }), "{unauthenticated:?}");
	assert!(matches!(denied, ConciergeError::Refused { code: Code::PermissionDenied }), "{denied:?}");
	assert!(!unauthenticated.is_transient());
}

#[test]
fn invalid_argument_and_failed_precondition_should_be_rejected_with_concierge_message() {
	let invalid = ConciergeError::from(Status::invalid_argument("sa.x is outside the namespace"));
	let older = ConciergeError::from(Status::failed_precondition("catalog version 3 is older than 5"));

	assert!(
		matches!(&invalid, ConciergeError::Rejected { code: Code::InvalidArgument, message } if message == "sa.x is outside the namespace"),
		"{invalid:?}"
	);
	assert!(
		matches!(&older, ConciergeError::Rejected { code: Code::FailedPrecondition, message } if message == "catalog version 3 is older than 5"),
		"{older:?}"
	);
	assert!(!older.is_transient());
}

#[test]
fn unavailable_deadline_and_cancelled_should_be_unavailable_and_transient() {
	let unavailable = ConciergeError::from(Status::unavailable("connection refused"));
	let deadline = ConciergeError::from(Status::deadline_exceeded("timed out"));
	let cancelled = ConciergeError::from(Status::cancelled("cancelled"));

	assert!(matches!(&unavailable, ConciergeError::Unavailable(m) if m == "connection refused"), "{unavailable:?}");
	assert!(matches!(deadline, ConciergeError::Unavailable(_)), "{deadline:?}");
	assert!(matches!(cancelled, ConciergeError::Unavailable(_)), "{cancelled:?}");
	assert!(unavailable.is_transient());
}

#[test]
fn any_other_status_should_be_failed_and_not_transient() {
	let internal = ConciergeError::from(Status::internal("boom"));
	let not_found = ConciergeError::from(Status::not_found("no such user"));
	let unimplemented = ConciergeError::from(Status::unimplemented("older concierge"));

	assert!(matches!(&internal, ConciergeError::Failed { code: Code::Internal, message } if message == "boom"), "{internal:?}");
	assert!(matches!(not_found, ConciergeError::Failed { code: Code::NotFound, .. }), "{not_found:?}");
	assert!(matches!(unimplemented, ConciergeError::Failed { code: Code::Unimplemented, .. }), "{unimplemented:?}");
	assert!(!internal.is_transient());
}

// --- redaction ---------------------------------------------------------------------------

#[test]
fn client_tokens_debug_should_not_print_either_token() {
	let tokens = ClientTokens {
		user_id: Uuid::nil(),
		access_token: "access-SECRET-1".into(),
		access_expires_at: 1_700_000_000,
		refresh_token: "refresh-SECRET-2".into(),
		refresh_expires_at: 1_700_086_400,
	};

	let shown = format!("{tokens:?}");

	assert!(!shown.contains("access-SECRET-1"), "{shown}");
	assert!(!shown.contains("refresh-SECRET-2"), "{shown}");
	assert!(shown.contains("00000000-0000-0000-0000-000000000000"), "{shown}");
}

#[test]
fn client_config_debug_should_not_print_the_client_secret() {
	let shown = format!("{:?}", ClientConfig::new("http://concierge:55670", "sa", "client-SECRET"));

	assert!(!shown.contains("client-SECRET"), "{shown}");
	assert!(shown.contains("sa"), "{shown}");
}

#[tokio::test]
async fn evconcierge_client_debug_should_not_print_the_client_secret() {
	let channel = Endpoint::from_static("http://127.0.0.1:9").connect_lazy();
	let client = ConciergeClient::from_channel(channel, "sa", "client-SECRET").unwrap();

	let shown = format!("{client:?}");

	assert!(!shown.contains("client-SECRET"), "{shown}");
}

#[tokio::test]
async fn a_secret_that_cannot_travel_as_a_header_should_be_a_config_error() {
	let channel = Endpoint::from_static("http://127.0.0.1:9").connect_lazy();

	let error = ConciergeClient::from_channel(channel, "sa", "line\nbreak").unwrap_err();

	assert!(matches!(error, ConciergeError::Config(_)), "{error:?}");
}

#[test]
fn an_endpoint_that_is_not_a_uri_should_be_a_config_error() {
	let error = ConciergeClient::connect_lazy(ClientConfig::new("not a uri", "sa", "secret")).unwrap_err();

	assert!(matches!(error, ConciergeError::Config(_)), "{error:?}");
}

// --- GetMe's profile ----------------------------------------------------------------------

#[test]
fn get_me_profile_with_a_user_id_that_is_not_a_uuid_should_be_an_invalid_response() {
	let profile = UserProfile {
		user_id: "user-42".into(),
		..UserProfile::default()
	};

	let error = Me::try_from(profile).unwrap_err();

	assert!(matches!(error, ConciergeError::InvalidResponse(_)), "{error:?}");
}

#[test]
fn get_me_profile_should_keep_the_permissions_as_concierge_sent_them() {
	let profile = UserProfile {
		user_id: "6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50".into(),
		email: "ann@example.com".into(),
		permissions: vec!["sa.leads.read".into(), "sa.places.write".into()],
		..UserProfile::default()
	};

	let me = Me::try_from(profile).unwrap();

	assert_eq!(me.user_id, Uuid::parse_str("6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50").unwrap());
	assert_eq!(me.permissions, vec!["sa.leads.read".to_owned(), "sa.places.write".to_owned()]);
}

/// What the fake concierge answers and what it was sent.
#[derive(Clone, Default)]
struct FakeConcierge {
	answer_user_id: Arc<Mutex<String>>,
	refuse: Arc<Mutex<bool>>,
	exchanged: Arc<Mutex<Vec<ExchangeCodeRequest>>>,
	scope_publishes: Arc<Mutex<Vec<ScopePublish>>>,
	inbox_calls: Arc<Mutex<Vec<InboxCall>>>,
	inbox_refusal: Arc<Mutex<Option<Status>>>,
	connection_calls: Arc<Mutex<Vec<ConnectionCall>>>,
	connection_refusal: Arc<Mutex<Option<Status>>>,
}

impl FakeConcierge {
	fn answering(user_id: &str) -> Self {
		let fake = Self::default();
		*fake.answer_user_id.lock().unwrap() = user_id.to_owned();
		fake
	}

	fn token_response(&self) -> Result<Response<ClientTokenResponse>, Status> {
		if *self.refuse.lock().unwrap() {
			return Err(Status::unauthenticated("refresh family revoked"));
		}
		Ok(Response::new(ClientTokenResponse {
			user_id: self.answer_user_id.lock().unwrap().clone(),
			access_token: "access".into(),
			access_expires_at: 1_700_000_900,
			refresh_token: "refresh".into(),
			refresh_expires_at: 1_702_592_000,
		}))
	}

	fn inbox_call<T: std::fmt::Debug>(&self, rpc: &'static str, request: &Request<T>) -> Result<(), Status> {
		let header = |name: &str| request.metadata().get(name).map(|v| v.to_str().unwrap().to_owned());
		self.inbox_calls.lock().unwrap().push(InboxCall {
			rpc,
			client_id: header("x-ev-client-id"),
			authorization: header("authorization"),
			user_token: header("x-ev-user-token"),
			message: format!("{:?}", request.get_ref()),
		});
		match self.inbox_refusal.lock().unwrap().clone() {
			Some(status) => Err(status),
			None => Ok(()),
		}
	}

	fn inbox_calls(&self) -> Vec<InboxCall> {
		self.inbox_calls.lock().unwrap().clone()
	}
}

#[async_trait::async_trait]
impl AuthService for FakeConcierge {
	async fn refresh(&self, _: Request<RefreshRequest>) -> Result<Response<TokenResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn logout(&self, _: Request<LogoutRequest>) -> Result<Response<LogoutResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn list_sessions(&self, _: Request<ListSessionsRequest>) -> Result<Response<ListSessionsResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn revoke_session(&self, _: Request<RevokeSessionRequest>) -> Result<Response<RevokeSessionResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn jwks(&self, _: Request<JwksRequest>) -> Result<Response<JwksResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn exchange_code(&self, request: Request<ExchangeCodeRequest>) -> Result<Response<ClientTokenResponse>, Status> {
		self.exchanged.lock().unwrap().push(request.into_inner());
		self.token_response()
	}

	async fn refresh_client_token(&self, _: Request<RefreshClientTokenRequest>) -> Result<Response<ClientTokenResponse>, Status> {
		self.token_response()
	}

	async fn publish_catalog(&self, _: Request<PublishCatalogRequest>) -> Result<Response<PublishCatalogResponse>, Status> {
		Err(Status::failed_precondition("catalog version 3 is older than 5"))
	}
}

#[async_trait::async_trait]
impl ScopeCatalogService for FakeConcierge {
	async fn publish_scope_catalog(&self, request: Request<PublishScopeCatalogRequest>) -> Result<Response<PublishScopeCatalogResponse>, Status> {
		let header = |name: &str| request.metadata().get(name).map(|v| v.to_str().unwrap().to_owned());
		let seen = (header("x-ev-client-id"), header("authorization"), request.get_ref().version);
		self.scope_publishes.lock().unwrap().push(seen);
		Ok(Response::new(PublishScopeCatalogResponse::default()))
	}

	async fn get_scope_catalog(&self, _: Request<GetScopeCatalogRequest>) -> Result<Response<proto::ScopeCatalog>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}
}

#[async_trait::async_trait]
impl ConnectionService for FakeConcierge {
	async fn list_connections(&self, _: Request<ListConnectionsRequest>) -> Result<Response<ListConnectionsResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}

	async fn get_connection_token(&self, request: Request<GetConnectionTokenRequest>) -> Result<Response<proto::ConnectionToken>, Status> {
		let header = |name: &str| request.metadata().get(name).map(|v| v.to_str().unwrap().to_owned());
		let call = (header("x-ev-client-id"), header("authorization"), request.get_ref().clone());
		self.connection_calls.lock().unwrap().push(call);
		if let Some(refusal) = self.connection_refusal.lock().unwrap().clone() {
			return Err(refusal);
		}
		Ok(Response::new(proto::ConnectionToken {
			access_token: "ghu_TOKEN".into(),
			expires_at: 1_700_028_800,
			connection: Some(proto::Connection {
				login: "octocat".into(),
				..proto::Connection::default()
			}),
		}))
	}

	async fn pull_connection_events(&self, _: Request<PullConnectionEventsRequest>) -> Result<Response<PullConnectionEventsResponse>, Status> {
		Err(Status::unimplemented("not in this fake"))
	}
}

/// Serve `fake` on a loopback port and return a client pointed at it.
async fn serve(fake: FakeConcierge) -> ConciergeClient {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(
		Server::builder()
			.add_service(AuthServiceServer::new(fake.clone()))
			.add_service(ScopeCatalogServiceServer::new(fake.clone()))
			.add_service(ScopeInboxServiceServer::new(fake.clone()))
			.add_service(ScopeChannelServiceServer::new(fake.clone()))
			.add_service(ConnectionServiceServer::new(fake))
			.serve_with_incoming(TcpIncoming::from(listener)),
	);
	ConciergeClient::connect_lazy(ClientConfig::new(format!("http://{addr}"), "sa", "client-SECRET")).unwrap()
}

#[tokio::test]
async fn exchange_code_should_present_the_code_redirect_uri_verifier_and_client_credential() {
	let fake = FakeConcierge::answering("6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50");
	let client = serve(fake.clone()).await;

	let tokens = client
		.exchange_code("the-code", "https://sa.evinvest.ltd/cb", &Verifier::from_stored(RFC_VERIFIER.to_owned()))
		.await
		.unwrap();

	assert_eq!(tokens.user_id, Uuid::parse_str("6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50").unwrap());
	assert_eq!(
		fake.exchanged.lock().unwrap().as_slice(),
		[ExchangeCodeRequest {
			client_id: "sa".into(),
			client_secret: "client-SECRET".into(),
			code: "the-code".into(),
			redirect_uri: "https://sa.evinvest.ltd/cb".into(),
			code_verifier: RFC_VERIFIER.into(),
		}]
	);
}

#[tokio::test]
async fn exchange_code_should_be_an_invalid_response_when_concierge_answers_a_user_id_that_is_not_a_uuid() {
	let client = serve(FakeConcierge::answering("user-42")).await;

	let error = client
		.exchange_code("the-code", "https://sa.evinvest.ltd/cb", &Verifier::from_stored(RFC_VERIFIER.to_owned()))
		.await
		.unwrap_err();

	assert!(matches!(&error, ConciergeError::InvalidResponse(m) if m.contains("ExchangeCode")), "{error:?}");
}

#[tokio::test]
async fn refresh_client_token_should_be_refused_when_concierge_says_unauthenticated() {
	let fake = FakeConcierge::answering("6f1c8a4e-2b0d-4c61-9b8e-0a1d2c3e4f50");
	*fake.refuse.lock().unwrap() = true;
	let client = serve(fake).await;

	let error = client.refresh_client_token("rotated-out").await.unwrap_err();

	assert!(matches!(error, ConciergeError::Refused { code: Code::Unauthenticated }), "{error:?}");
}

#[tokio::test]
async fn publish_catalog_should_be_rejected_with_failed_precondition_for_an_older_version() {
	let client = serve(FakeConcierge::default()).await;

	let error = client.publish_catalog(evconcierge_client::Catalog::default()).await.unwrap_err();

	assert!(matches!(error, ConciergeError::Rejected { code: Code::FailedPrecondition, .. }), "{error:?}");
}

#[tokio::test]
async fn publish_scope_catalog_should_carry_the_client_credential_as_headers() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	client
		.publish_scope_catalog(ScopeCatalog {
			version: 1_760_000_000,
			..ScopeCatalog::default()
		})
		.await
		.unwrap();

	assert_eq!(
		fake.scope_publishes.lock().unwrap().as_slice(),
		[(Some("sa".to_owned()), Some("Bearer client-SECRET".to_owned()), 1_760_000_000)]
	);
}

#[tokio::test]
async fn a_call_to_a_concierge_nobody_listens_on_should_be_unavailable() {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	drop(listener);
	let client = ConciergeClient::connect_lazy(ClientConfig::new(format!("http://{addr}"), "sa", "secret")).unwrap();

	let error = client.refresh_client_token("r").await.unwrap_err();

	assert!(matches!(error, ConciergeError::Unavailable(_)), "{error:?}");
	assert!(error.is_transient());
}

/// An inbox call as the fake saw it: the RPC, `x-ev-client-id`, `authorization`,
/// `x-ev-user-token`, and the request message's `Debug`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct InboxCall {
	rpc: &'static str,
	client_id: Option<String>,
	authorization: Option<String>,
	user_token: Option<String>,
	message: String,
}

#[async_trait::async_trait]
impl ScopeInboxService for FakeConcierge {
	async fn list_scope_notifications(&self, request: Request<ListScopeNotificationsRequest>) -> Result<Response<ListNotificationsResponse>, Status> {
		self.inbox_call("list", &request)?;
		Ok(Response::new(ListNotificationsResponse {
			next_cursor: "c-2".into(),
			unread_count: 3,
			..ListNotificationsResponse::default()
		}))
	}

	async fn get_scope_unread_count(&self, request: Request<GetScopeUnreadCountRequest>) -> Result<Response<GetUnreadCountResponse>, Status> {
		self.inbox_call("unread", &request)?;
		Ok(Response::new(GetUnreadCountResponse { unread_count: 7 }))
	}

	async fn mark_scope_notifications_read(&self, request: Request<MarkScopeNotificationsReadRequest>) -> Result<Response<MarkReadResponse>, Status> {
		self.inbox_call("mark", &request)?;
		Ok(Response::new(MarkReadResponse { marked: 2, unread_count: 1 }))
	}

	async fn get_scope_notification_settings(&self, request: Request<GetScopeNotificationSettingsRequest>) -> Result<Response<NotificationSettings>, Status> {
		self.inbox_call("settings", &request)?;
		Ok(Response::new(NotificationSettings {
			email_enabled: true,
			..NotificationSettings::default()
		}))
	}

	async fn set_scope_topic_subscription(&self, request: Request<SetScopeTopicSubscriptionRequest>) -> Result<Response<NotificationSettings>, Status> {
		self.inbox_call("subscribe", &request)?;
		Ok(Response::new(NotificationSettings::default()))
	}

	async fn emit_scope_notification(&self, request: Request<EmitRequest>) -> Result<Response<EmitResponse>, Status> {
		self.inbox_call("emit", &request)?;
		Ok(Response::new(EmitResponse {
			notification_id: "n-1".into(),
			delivered: true,
			channels: vec![1],
		}))
	}
}

#[async_trait::async_trait]
impl ScopeChannelService for FakeConcierge {
	async fn get_scope_channels(&self, request: Request<GetScopeChannelsRequest>) -> Result<Response<ScopeChannels>, Status> {
		self.inbox_call("channels", &request)?;
		Ok(Response::new(ScopeChannels {
			channels: vec![ProductChannel {
				channel: "telegram".into(),
				enabled: true,
				..ProductChannel::default()
			}],
		}))
	}

	async fn set_scope_channel(&self, request: Request<SetScopeChannelRequest>) -> Result<Response<ScopeChannels>, Status> {
		self.inbox_call("switch", &request)?;
		Ok(Response::new(ScopeChannels::default()))
	}
}

fn ann() -> Uuid {
	Uuid::parse_str(ANN).unwrap()
}

#[test]
fn inbox_query_default_should_ask_for_twenty_of_every_topic() {
	assert_eq!(
		InboxQuery::default(),
		InboxQuery {
			cursor: String::new(),
			limit: 20,
			unread_only: false,
			topic: String::new(),
		}
	);
	assert_eq!(DEFAULT_INBOX_LIMIT, 20);
}

#[tokio::test]
async fn list_scope_notifications_should_send_the_client_credential_the_user_and_a_limit_of_twenty_by_default() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let page = client.list_scope_notifications(ann(), InboxQuery::default()).await.unwrap();

	assert_eq!(page.next_cursor, "c-2");
	assert_eq!(
		fake.inbox_calls(),
		[InboxCall {
			rpc: "list",
			client_id: Some("sa".into()),
			authorization: Some("Bearer client-SECRET".into()),
			user_token: None,
			message: format!(
				"{:?}",
				ListScopeNotificationsRequest {
					user_id: ANN.into(),
					limit: 20,
					..ListScopeNotificationsRequest::default()
				}
			),
		}]
	);
}

#[tokio::test]
async fn list_scope_notifications_should_send_twenty_rather_than_a_zero_limit() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	client.list_scope_notifications(ann(), InboxQuery { limit: 0, ..InboxQuery::default() }).await.unwrap();

	assert!(fake.inbox_calls()[0].message.contains("limit: 20,"), "{:?}", fake.inbox_calls());
}

#[tokio::test]
async fn list_scope_notifications_should_pass_the_cursor_filter_and_an_explicit_limit_through() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	client
		.list_scope_notifications(
			ann(),
			InboxQuery {
				cursor: "c-1".into(),
				limit: 50,
				unread_only: true,
				topic: "sa.leads".into(),
			},
		)
		.await
		.unwrap();

	assert_eq!(
		fake.inbox_calls()[0].message,
		format!(
			"{:?}",
			ListScopeNotificationsRequest {
				user_id: ANN.into(),
				cursor: "c-1".into(),
				limit: 50,
				unread_only: true,
				topic: "sa.leads".into(),
			}
		)
	);
}

#[tokio::test]
async fn scope_reads_should_carry_the_client_credential_and_no_user_token() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let unread = client.scope_unread_count(ann()).await.unwrap();
	let settings = client.scope_notification_settings(ann()).await.unwrap();

	assert_eq!(unread, 7);
	assert!(settings.email_enabled);
	let calls = fake.inbox_calls();
	assert_eq!(calls.iter().map(|c| c.rpc).collect::<Vec<_>>(), ["unread", "settings"]);
	for call in &calls {
		assert_eq!(call.client_id.as_deref(), Some("sa"), "{call:?}");
		assert_eq!(call.authorization.as_deref(), Some("Bearer client-SECRET"), "{call:?}");
		assert_eq!(call.user_token, None, "{call:?}");
		assert!(call.message.contains(ANN), "{call:?}");
	}
}

#[tokio::test]
async fn emit_scope_notification_should_carry_the_client_credential_and_no_user_token() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let emitted = client
		.emit_scope_notification(EmitRequest {
			user_id: ANN.into(),
			topic: "sa:leads:new".into(),
			kind: "lead".into(),
			title: "A new lead".into(),
			dedupe_key: "lead-1".into(),
			..EmitRequest::default()
		})
		.await
		.unwrap();

	assert!(emitted.delivered);
	let calls = fake.inbox_calls();
	assert_eq!(calls.len(), 1);
	assert_eq!(calls[0].rpc, "emit");
	assert_eq!(calls[0].client_id.as_deref(), Some("sa"));
	assert_eq!(calls[0].authorization.as_deref(), Some("Bearer client-SECRET"));
	assert_eq!(calls[0].user_token, None, "an emit acts for the service, not for a user");
	assert!(calls[0].message.contains("sa:leads:new"), "{:?}", calls[0]);
	assert!(calls[0].message.contains(ANN), "{:?}", calls[0]);
}

#[tokio::test]
async fn mark_scope_notifications_read_should_carry_the_raw_user_token_beside_the_client_credential() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let marked = client
		.mark_scope_notifications_read("user-ACCESS", MarkRead::Ids(vec!["n-1".into(), "n-2".into()]))
		.await
		.unwrap();

	assert_eq!(marked.marked, 2);
	assert_eq!(
		fake.inbox_calls(),
		[InboxCall {
			rpc: "mark",
			client_id: Some("sa".into()),
			authorization: Some("Bearer client-SECRET".into()),
			user_token: Some("user-ACCESS".into()),
			message: format!(
				"{:?}",
				MarkScopeNotificationsReadRequest {
					user_id: String::new(),
					ids: vec!["n-1".into(), "n-2".into()],
					all: false,
				}
			),
		}]
	);
}

#[tokio::test]
async fn mark_all_scope_notifications_read_should_send_all_and_no_ids() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	client.mark_scope_notifications_read("user-ACCESS", MarkRead::All).await.unwrap();

	assert_eq!(
		fake.inbox_calls()[0].message,
		format!(
			"{:?}",
			MarkScopeNotificationsReadRequest {
				user_id: String::new(),
				ids: vec![],
				all: true,
			}
		)
	);
}

#[tokio::test]
async fn set_scope_topic_subscription_should_carry_the_user_token_and_the_choice() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	client.set_scope_topic_subscription("user-ACCESS", "sa.leads", true, false).await.unwrap();

	let call = &fake.inbox_calls()[0];
	assert_eq!(call.user_token.as_deref(), Some("user-ACCESS"), "{call:?}");
	assert_eq!(call.authorization.as_deref(), Some("Bearer client-SECRET"), "{call:?}");
	assert_eq!(
		call.message,
		format!(
			"{:?}",
			SetScopeTopicSubscriptionRequest {
				user_id: String::new(),
				topic: "sa.leads".into(),
				subscribed: true,
				email_enabled: false,
			}
		)
	);
}

#[tokio::test]
async fn a_user_token_that_cannot_travel_as_a_header_should_be_a_config_error_before_any_call() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let error = client.mark_scope_notifications_read("line\nbreak", MarkRead::All).await.unwrap_err();

	assert!(matches!(error, ConciergeError::Config(_)), "{error:?}");
	assert_eq!(fake.inbox_calls(), []);
}

#[tokio::test]
async fn an_inbox_write_for_a_non_member_should_be_rejected_with_concierge_message() {
	let fake = FakeConcierge::default();
	*fake.inbox_refusal.lock().unwrap() = Some(Status::failed_precondition("not a member of the scope"));
	let client = serve(fake).await;

	let error = client.set_scope_topic_subscription("user-ACCESS", "sa.leads", true, true).await.unwrap_err();

	assert!(
		matches!(&error, ConciergeError::Rejected { code: Code::FailedPrecondition, message } if message == "not a member of the scope"),
		"{error:?}"
	);
}

#[tokio::test]
async fn an_inbox_read_with_a_refused_credential_should_be_refused() {
	let fake = FakeConcierge::default();
	*fake.inbox_refusal.lock().unwrap() = Some(Status::unauthenticated("invalid scope inbox client credential"));
	let client = serve(fake).await;

	let error = client.scope_unread_count(ann()).await.unwrap_err();

	assert!(matches!(error, ConciergeError::Refused { code: Code::Unauthenticated }), "{error:?}");
}

#[tokio::test]
async fn connection_token_should_carry_the_credential_and_answer_the_token() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let token = client.connection_token(ann(), ConnectionProvider::Github, true).await.unwrap().unwrap();

	assert_eq!(token.access_token, "ghu_TOKEN");
	assert_eq!(token.login, "octocat");
	assert_eq!(token.expires_at, std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_028_800));
	assert!(!format!("{token:?}").contains("ghu_TOKEN"), "Debug never prints the token");
	let (client_id, authorization, sent) = fake.connection_calls.lock().unwrap()[0].clone();
	assert_eq!((client_id.as_deref(), authorization.as_deref()), (Some("sa"), Some("Bearer client-SECRET")));
	assert_eq!(
		sent,
		GetConnectionTokenRequest {
			user_id: ann().to_string(),
			provider: ConnectionProvider::Github.into(),
			force_refresh: true,
		}
	);
}

#[tokio::test]
async fn a_connection_concierge_cannot_use_should_be_an_answer_and_anything_else_an_error() {
	for (status, unusable) in [
		(Status::not_found("not_connected"), ConnectionUnusable::NotConnected),
		(Status::failed_precondition("not_authorized"), ConnectionUnusable::NotAuthorized),
		(Status::failed_precondition("connection_broken: revoked"), ConnectionUnusable::Broken { reason: "revoked".into() }),
	] {
		let fake = FakeConcierge::default();
		*fake.connection_refusal.lock().unwrap() = Some(status);
		let client = serve(fake).await;
		assert_eq!(client.connection_token(ann(), ConnectionProvider::Github, false).await.unwrap().unwrap_err(), unusable);
	}

	let fake = FakeConcierge::default();
	*fake.connection_refusal.lock().unwrap() = Some(Status::unavailable("the provider could not be reached"));
	let client = serve(fake).await;
	let error = client.connection_token(ann(), ConnectionProvider::Github, false).await.unwrap_err();
	assert!(error.is_transient(), "{error:?}");
}

#[tokio::test]
async fn scope_channels_should_name_the_user_and_a_switch_should_carry_their_token() {
	let fake = FakeConcierge::default();
	let client = serve(fake.clone()).await;

	let channels = client.scope_channels(ann()).await.unwrap();
	client.set_scope_channel("user-ACCESS", "telegram", false).await.unwrap();

	assert_eq!((channels[0].channel.as_str(), channels[0].enabled), ("telegram", true));
	let calls = fake.inbox_calls();
	assert_eq!((calls[0].rpc, calls[0].user_token.as_deref()), ("channels", None), "{calls:?}");
	assert_eq!(calls[0].message, format!("{:?}", GetScopeChannelsRequest { user_id: ANN.into() }));
	assert_eq!((calls[1].rpc, calls[1].user_token.as_deref()), ("switch", Some("user-ACCESS")), "{calls:?}");
	assert!(calls.iter().all(|c| c.authorization.as_deref() == Some("Bearer client-SECRET")), "{calls:?}");
	assert_eq!(
		calls[1].message,
		format!(
			"{:?}",
			SetScopeChannelRequest {
				user_id: String::new(),
				channel: "telegram".into(),
				enabled: false,
			}
		)
	);
}
