//! Composition root for the `concierge` modular monolith.
//!
//! `concierge` is the identity/platform plane (a sibling to the banking money
//! plane). One runner binary mounts its internal modules — `auth` (token issuance,
//! served by [`evconcierge_auth::AuthService`]), `directory` (user profile/admin),
//! `bridge` (the cross-plane producer), `platform` (platform/cabinet config),
//! `approvals` (the consilium), `notification`, and `log` — on a single
//! tonic server. It opens the Postgres control plane and applies its migrations on
//! boot (the identity records + the cross-plane bridge outbox). Logs are a DEFERRED
//! stub. There is no money plane here: the consilium mounted here decides OWNERSHIP,
//! and the money plane runs its own over its own mirrored roster.

use std::{path::Path, sync::Arc, time::Duration};

use color_eyre::{
	Result,
	eyre::{Context, bail, ensure, eyre},
};
use concierge::{
	bridge, bridge_tls, config, directory,
	infrastructure::{
		self,
		email::transport::{EmailTransport, NoopTransport, SmtpTransport},
	},
	log, notification, platform,
	relying_party::{self, ClientTokenAuthenticator, RelyingParties},
	web,
};
use ev::{
	accounts_server::{Flights, GitHub, Google, Providers, Seal},
	error_monitoring::{self, Config as SentryConfig},
};
use evconcierge_auth::{AuthConfig, AuthService, Verifier, VerifierConfig, grpc_auth_layer, provisioner_channel};
use evconcierge_contracts::concierge::v1::{
	CheckRequest, CheckResponse,
	approval_execution_service_server::ApprovalExecutionServiceServer,
	approval_service_server::ApprovalServiceServer,
	auth_service_server::AuthServiceServer,
	connection_service_server::ConnectionServiceServer,
	health_service_server::{HealthService, HealthServiceServer},
	log_service_server::LogServiceServer,
	notification_admin_service_server::NotificationAdminServiceServer,
	notification_service_server::NotificationServiceServer,
	platform_service_server::PlatformServiceServer,
	product_notification_service_server::ProductNotificationServiceServer,
	scope_catalog_service_server::ScopeCatalogServiceServer,
	scope_channel_service_server::ScopeChannelServiceServer,
	scope_events_server::ScopeEventsServer,
	scope_inbox_service_server::ScopeInboxServiceServer,
	scope_registry_server::ScopeRegistryServer,
	user_directory_server::UserDirectoryServer,
	user_events_server::UserEventsServer,
};
use tonic::{Request, Response, Status, server::NamedService, transport::Server};
use tonic_web::GrpcWebLayer;
use tower::{Layer, ServiceBuilder};
use tower_http::trace::TraceLayer;

const MIN_IDENTITY_PEPPER_LEN: usize = 32;
/// Outlasts GitHub's refresh round trip and a dead holder's lease.
const CONNECTION_REFRESH_WAIT: Duration = Duration::from_secs(15);

// Sentry must be initialised before the async runtime starts — no #[tokio::main].
fn main() -> Result<()> {
	color_eyre::install()?;
	dotenvy::dotenv().ok();

	// The deploy contract, straight out of the image: the gitops preflight runs
	// this against the built image and diffs it with the cluster Secret's keys,
	// so a missing variable is caught before the rollout, not as a
	// CrashLoopBackOff after it.
	if let Some(profile) = print_required_vars_for() {
		for var in config::AppConfig::required_var_names(&profile) {
			println!("{var}");
		}
		return Ok(());
	}

	// Exits 78 (EX_CONFIG) on a bad environment: "the config is wrong, a restart
	// cannot help", as opposed to the 1 a dependency blip gets.
	let config = ev::settings::or_exit(config::AppConfig::from_env());

	// Guard must stay alive for the duration of main — dropping it flushes events.
	// `None` DSN → `init` returns `None`, so this binding is simply inert.
	let _sentry_guard = error_monitoring::init(&SentryConfig {
		dsn: config.sentry_dsn.clone(),
		environment: config.app_env.clone(),
		traces_sample_rate: SentryConfig::traces_sample_rate_for(&config.app_env),
		release: None,
		// A Sentry project is a DSN and the planes share one, so without this an
		// issue names only the pod it came from. Same name as OTEL_SERVICE_NAME, so
		// a Sentry issue, a trace and a log line agree.
		service: Some("concierge-runner".to_string()),
	});

	let _otel_guard = init_tracing(&config.app_env);

	// Before the runtime, like Sentry: the bridge TLS acceptor is built inside `run`
	// and would panic without a process-level provider (see the function's docs).
	bridge_tls::install_crypto_provider();

	tokio::runtime::Builder::new_multi_thread()
		.enable_all()
		.build()
		.context("failed to build tokio runtime")?
		.block_on(run(config))
}

async fn run(config: config::AppConfig) -> Result<()> {
	// Before anything can measure a proposal: an unparsable cap must stop the boot rather
	// than leave the floor at a value nobody chose.
	let floor_caps = domain::floors::MoneyCaps::try_new(&config.approval_floor_per_operation_usdt, &config.approval_floor_daily_usdt).map_err(|e| eyre!(e))?;
	tracing::info!(per_operation_usdt = floor_caps.per_operation(), daily_usdt = floor_caps.daily(), "approval money floors in force");
	domain::floors::configure(floor_caps).map_err(|e| eyre!(e))?;
	// `OWNER_SUBJECTS`, pre-loaded from env. It does two things and then retires: it seeds
	// the genesis roster below, and until the registry is populated it lets a listed
	// subject authorize as an owner. Shared by every service that resolves or reports a
	// role, so the rule is stated once.
	let break_glass = Arc::new(concierge::authz::BreakGlass::new(config.owner_subjects.clone()));
	// Every configuration refusal comes BEFORE the first side effect — the database
	// connection, the migrations, genesis. A pod that is going to exit over its config must
	// not have upgraded the schema on its way out (#132).
	let auth_config = AuthConfig::from_env().context("failed to load auth configuration")?;
	// The auth crate's optional seams (absent ⇒ inert plane) are a dev/CI
	// affordance; production must never boot inert. Same for the session/refresh
	// stores' in-process fallback — restart-lossy, dev-only.
	if config.app_env == "production" {
		ensure!(
			auth_config.signing.is_some(),
			"production requires the auth signing triple (AUTH_SIGNING_KEY_PEM/AUTH_SIGNING_KID/AUTH_JWKS_JSON)"
		);
		ensure!(auth_config.google.is_some(), "production requires GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET");
		ensure!(
			std::env::var("REDIS_URL").is_ok_and(|v| !v.is_empty()),
			"production requires REDIS_URL (web sessions + refresh state must survive restarts)"
		);
		// A test secret passes (or fails) every token without a person behind it, so in
		// production it would quietly switch the check off.
		ensure!(
			!web::is_test_secret(&config.turnstile_secret),
			"production requires a real TURNSTILE_SECRET, not one of Cloudflare's test secrets"
		);
	}
	let dev_redirects = relying_party::parse_dev_redirects(&std::env::var("RP_DEV_REDIRECT_URIS").unwrap_or_default(), config.app_env == "production")?;
	let dev_origins = web::origins::DevOrigins::parse(&std::env::var("SCOPE_DEV_ORIGINS").unwrap_or_default(), config.app_env == "production")?;
	let stepup_origins = web::stepup::parse_origins(&config.stepup_proof_origins, &config.public_origin, config.app_env == "production")?;
	let seal_key = config
		.second_factor_seal_key_file
		.as_deref()
		.map(|path| Seal::from_file(Path::new(path)).wrap_err("SECOND_FACTOR_SEAL_KEY_FILE"))
		.transpose()?;
	// Every GitHub sign-in records a grant, and a grant is only ever kept sealed: there is no
	// "GitHub without custody".
	let connection_seal = match (&auth_config.github, config.connection_seal_key_file.as_deref()) {
		(Some(_), Some(path)) => Some(Seal::from_file(Path::new(path)).wrap_err("CONNECTION_SEAL_KEY_FILE")?),
		(Some(_), None) => bail!("GITHUB_CLIENT_ID is set and CONNECTION_SEAL_KEY_FILE is not: every GitHub sign-in records a grant, which is kept only sealed"),
		(None, _) => None,
	};
	let notice_links = Arc::new(concierge::notice_link::NoticeLinkBases::parse(
		&config.notice_link_bases,
		&config.cabinet_url,
		&config.public_origin,
		config.app_env == "production",
	)?);
	let kyc_provider = build_kyc_provider(&config)?;
	// Fail the BOOT, not the first start. A provider that cannot say where its session
	// URLs live turns the redirect check into a no-op, and the whole point of that check
	// is that the plane stops trusting any `https:` the vendor happens to return. A
	// process that has quietly lost a defence is worse than one that refuses to come up,
	// because nothing about it looks wrong — the same reasoning that makes `KYC_STUB` in
	// production an `ensure!` below rather than a warning.
	if let Some(provider) = kyc_provider.as_ref() {
		ensure!(
			!provider.session_origins().is_empty(),
			"the {} KYC provider declares no session origin — check DIDIT_BASE_URL (or KYC_RETURN_URL under KYC_STUB): it must parse as an absolute URL with a host",
			provider.name()
		);
	}
	// Also the BOOT and not the first start. A non-positive TTL makes every case stale
	// the instant it is written, so each `/kyc/start` would buy a new BILLED vendor
	// session and the user would spend `START_MAX_PER_WINDOW` in five clicks — a
	// misconfiguration that costs money and looks, from the outside, like verification
	// simply never working.
	ensure!(
		config.kyc_case_ttl_secs > 0,
		"KYC_CASE_TTL_SECS must be positive (got {}): a non-positive value abandons every case as soon as it is opened",
		config.kyc_case_ttl_secs
	);
	// The plane applies pending control-plane migrations on boot (idempotent). New
	// migration FILES are authored with the sqlx CLI (`sqlx migrate add …`), never
	// hand-written.
	let pool = infrastructure::db::connect_sized(&config.database_url, config.db_max_connections)
		.await
		.context("failed to connect to the database")?;
	infrastructure::db::migrate(&pool).await.context("failed to apply database migrations")?;

	// The owner roster's adapter, built here rather than beside the other services because
	// genesis runs off it — before anything is served.
	let pg_governance = Arc::new(infrastructure::governance::PgGovernance::new(pool.clone()));

	// Genesis: the fund's first owner registry, written before the surface is up. A no-op
	// on every boot after the first one — see `concierge::genesis` for why that is a
	// property of the data rather than a flag. Only a control-plane failure stops the
	// boot; a refusal is logged and retried on the next start.
	concierge::genesis::seed(pg_governance.as_ref(), break_glass.subjects())
		.await
		.context("failed to seed the genesis owner registry")?;

	// Product-analytics capture (native PostHog). A `None` key makes capture a
	// silent no-op, so this is safe to construct unconfigured.
	let _analytics = ev::analytics::Analytics::new(config.posthog_key.clone(), config.posthog_host.clone());

	tracing::info!(bind = %config.bind, "concierge listening");

	// The user directory repository: the only writer of the identity control plane and
	// the cross-plane outbox. Shared by the directory service and the provisioner loop,
	// both of which see only the port.
	let users: Arc<dyn concierge::ports::UserDirectoryRepository> = Arc::new(infrastructure::users::PgUsers::new(pool.clone()));

	// Auth issuance. `AuthConfig` is host-only (signing key, Google client, refresh
	// TTLs); with no `AUTH_SIGNING_KEY_PEM` configured the service runs inert. The
	// provisioner channel is the auth → directory seam: auth holds the `Provisioner`
	// (called from `Exchange`/`Refresh`), and the directory keeps the receiver and
	// drains it against Postgres — provisioning/looking-up/revoking the matching user.
	// The inbound verifier must expect exactly what issuance stamps, so read the
	// issuer/audience off the loaded (env-resolved, plane-asserted) `auth_config`
	// before it moves into the service — never re-read the env with copied defaults.
	let issuer = auth_config.issuer.clone();
	let audiences = auth_config.client_audience.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
	// The provisioner loop resolves roles through the same `BreakGlass` the RBAC gate
	// uses, so an issued session carries exactly the authority the gate will grant it —
	// and the flag saying whether that authority is the register's or the environment's.
	let (provisioner, provision_rx) = provisioner_channel();
	tokio::spawn(directory::run_provisioner(provision_rx, users.clone(), break_glass.clone()));

	// Relying parties: first-party clients on other origins signing users in through this
	// plane (`relying_party`). The registry is data (migrations 0025 and 0031 seed `sa` and
	// `invest`); each
	// client's secret comes from `RP_CLIENT_SECRET_<ID>` and is written to the registry as
	// a digest here, so a rotation is an env change and a restart. Dev-only loopback
	// redirect targets come from `RP_DEV_REDIRECT_URIS`, refused in production.
	let grants: Arc<dyn concierge::ports::GrantRepository> = Arc::new(infrastructure::grants::PgGrants::new(pool.clone()));
	let relying_parties = Arc::new(RelyingParties::new(
		Arc::new(infrastructure::relying_parties::PgRelyingParties::new(pool.clone())),
		users.clone(),
		grants.clone(),
		dev_redirects,
	));
	let client_audiences = relying_parties
		.sync_registry(|var| std::env::var(var).ok())
		.await
		.context("failed to load the relying-party registry")?;
	// The scope registry. Its origins widen the sign-in routes' CORS and `Origin` check,
	// the passkey verifier and OAuth `returnTo`; the allowlist is
	// refreshed in the background (below, beside the dispatch loops), so closing a scope
	// needs no restart.
	let scope_repo: Arc<dyn concierge::ports::ScopeRepository> = Arc::new(infrastructure::scopes::PgScopes::new(pool.clone()));
	let allowlist = Arc::new(
		web::allowlist::SignInAllowlist::live_with(scope_repo.clone(), &config.public_origin, dev_origins)
			.await
			.context("failed to build the sign-in allowlist")?,
	);
	let connection_store: Arc<dyn concierge::ports::ConnectionRepository> = Arc::new(infrastructure::connections::PgConnections::new(pool.clone()));
	let providers = Providers {
		google: auth_config.google.clone().map(Google::new),
		github: auth_config.github.clone().map(GitHub::new),
	};
	let custody = match (connection_seal, &providers.github) {
		(Some(seal), Some(github)) => {
			let refreshes = match std::env::var("REDIS_URL").ok().filter(|u| !u.is_empty()) {
				Some(url) => Flights::shared(
					"connection",
					CONNECTION_REFRESH_WAIT,
					redis::Client::open(url)
						.context("invalid REDIS_URL")?
						.get_connection_manager()
						.await
						.context("connection refreshes: redis connect")?,
				),
				None => Flights::local("connection", CONNECTION_REFRESH_WAIT),
			};
			Some(Arc::new(concierge::connections::Custody::new(
				github.clone(),
				infrastructure::connections::PgConnections::new(pool.clone()),
				seal,
				refreshes,
			)))
		}
		_ => None,
	};
	let auth_service = AuthService::try_new(auth_config, provisioner)
		.await
		.context("failed to build the auth service")?
		.with_client_grants(relying_parties.clone());

	// Inbound verification choke point: a `Verifier` over this plane's own `Jwks` RPC.
	// Built lazily so boot does not block on a self-dial; the first verify warms the
	// cache. With no signing key, the served JWKS is empty and every inbound verify
	// fails closed (`UnknownKid`/`JwksFetch` → UNAUTHENTICATED/UNAVAILABLE), so no
	// directory/admin mutation can run unauthenticated. The JWKS is dialed at an
	// override env, else this plane's own bind address (it serves its own JWKS
	// in-process).
	// A relying party's tokens are verified by a SECOND verifier, never by widening this
	// one: the plane's verifier guards every RPC, and an audience added to it would open
	// all of them. The client verifier is mounted on `GetMe` alone (below).
	let client_verifier_config = VerifierConfig {
		issuer: issuer.clone(),
		audiences: client_audiences,
		allowed_types: vec![evconcierge_auth::TokenType::Access],
		jwks_grpc_endpoint: std::env::var("AUTH_JWKS_GRPC_ENDPOINT").unwrap_or_else(|_| format!("http://{}", config.bind)),
	};
	let verifier_config = VerifierConfig {
		issuer,
		audiences,
		allowed_types: vec![evconcierge_auth::TokenType::Access],
		jwks_grpc_endpoint: std::env::var("AUTH_JWKS_GRPC_ENDPOINT").unwrap_or_else(|_| format!("http://{}", config.bind)),
	};
	verifier_config.assert_plane().context("verifier config carries a cross-plane identity")?;
	let verifier_config_audiences = verifier_config.audiences.clone();
	let verifier = Verifier::try_new(verifier_config).context("failed to build the inbound token verifier")?;
	// The same verifier proves who asked for a money decision when the bridge presents
	// that person's token (`approvals`, D24(1)); a client's proof goes to the client verifier.
	let approval_user_tokens: Arc<dyn concierge::ports::UserTokenVerifier> = Arc::new(verifier.clone());

	// `tonic-web` (`GrpcWebLayer` + `accept_http1`) lets browser/WASM clients reach
	// the services over gRPC-Web with no separate proxy. `TraceLayer` emits a span
	// per request through the same `tracing` subscriber (and Sentry integration).
	//
	// The auth choke point: every non-public service is wrapped in `auth.layer(...)`,
	// which authenticates the inbound bearer token before any handler gets a body and
	// injects the verified `Claims`. `HealthService` (BFF liveness) and `AuthService`
	// (the token-issuance surface: `Exchange`/`Refresh`/`Jwks`) are deliberately left
	// UNWRAPPED — they are public.
	//
	// The one exception is `UserDirectory.GetMe`, which ALSO admits a relying party's
	// access token (`aud` = the client's audience) — by exact method path, so no other
	// method of that service or any other opens to it. The plane's own verifier never
	// learns those audiences, and the money plane pins its own, so such a token is
	// refused everywhere else by construction.
	ensure!(
		client_verifier_config.audiences.iter().all(|aud| !verifier_config_audiences.contains(aud)),
		"a relying party's audience collides with this plane's own — its tokens would open every RPC"
	);
	// The same authenticator checks the user token a scope's backend presents to write in
	// that user's scope inbox (`scope_inbox`).
	let client_tokens = if client_verifier_config.audiences.is_empty() {
		None
	} else {
		let client_verifier = Verifier::try_new(client_verifier_config).context("failed to build the relying-party token verifier")?;
		Some(ClientTokenAuthenticator::new(client_verifier, relying_parties.clone()))
	};
	let auth = match &client_tokens {
		None => grpc_auth_layer(verifier),
		Some(client_tokens) => {
			let get_me = format!("/{}/GetMe", <UserDirectoryServer<directory::Directory> as NamedService>::NAME);
			grpc_auth_layer(verifier).with_restricted(client_tokens.clone(), [get_me])
		}
	};

	// The cross-plane bridge producer: the one-way identity→money seam the banking
	// plane PULLS from. Mounted OUTSIDE the user `auth` layer — it is a
	// service-to-service seam authenticated by its own shared bridge service token, not
	// a user access token.
	let bridge = bridge::Bridge::new(pool.clone(), Some(config.bridge_service_token.clone()));

	// The relying-party streams and the scope catalog: service seams like the bridge,
	// outside the user auth layer, opened by the bridge token or a client's own secret
	// (`service_caller`).
	let service_callers = concierge::service_caller::ServiceCallers::new(
		Some(config.bridge_service_token.clone()),
		Arc::new(infrastructure::relying_parties::PgRelyingParties::new(pool.clone())),
	);
	let scope_events = concierge::scope_events::ScopeEvents::new(service_callers.clone(), Arc::new(infrastructure::scope_events::PgScopeEvents::new(pool.clone())));
	let catalog_repo: Arc<dyn concierge::ports::ScopeCatalogRepository> = Arc::new(infrastructure::scope_catalogs::PgScopeCatalogs::new(pool.clone()));
	let scope_catalogs = concierge::scope_catalog::ScopeCatalogs::new(service_callers.clone(), catalog_repo.clone());
	// Approvals (`docs/SCOPES-AND-APPROVALS.md` §5): the proposers' side is a service seam
	// like the catalog it reads kinds from; the people's side sits inside the auth layer.
	let approval_repo: Arc<dyn concierge::ports::ApprovalRepository> = Arc::new(infrastructure::approvals::PgApprovals::new(pool.clone()));
	// This plane's own approvals (`concierge:*`) are carried out by this loop once passed:
	// there is no other proposer to pull them.
	tokio::spawn(concierge::approvals::run_executor(approval_repo.clone(), std::time::Duration::from_secs(30)));
	let mut approval_execution = concierge::approvals::ApprovalExecution::new(service_callers.clone(), approval_repo.clone(), catalog_repo.clone()).with_user_tokens(approval_user_tokens);
	// A relying party proves who asked with that person's token issued to IT (D24(1)): the
	// client verifier, never this plane's, which no client token passes.
	if let Some(client_tokens) = &client_tokens {
		approval_execution = approval_execution.with_client_tokens(Arc::new(client_tokens.clone()));
	}

	// The TLS listener for the same seam (banking#199, phase 2). Validated and READ here,
	// before anything is served: a half-configured listener or an unreadable PEM is a
	// boot refusal, never a listener quietly not started. Production without it is a
	// WARN for now, because the rollout order puts the key material (rpi5.nix) and the
	// Service/NetworkPolicy (devops) ahead of this release; it becomes a refusal once
	// banking dials `https://` and nothing else.
	let bridge_tls = bridge_tls::from_config(&config).context("bridge TLS listener misconfigured")?;
	if config.app_env == "production" && bridge_tls.is_none() {
		tracing::warn!("BRIDGE_TLS_BIND is unset in production: the money plane can reach the bridge only in cleartext on BIND, with no proof of who answered (EV-invest/banking#199)");
	}

	let platform_repo: Arc<dyn concierge::ports::PlatformConfigRepository> = Arc::new(infrastructure::platform::PgPlatform::new(pool.clone()));

	// The notification plane. One adapter serves both ports: the service writes the
	// inbox + queued mail transactionally, the dispatcher drains the queue.
	let pg_notifications = Arc::new(infrastructure::notifications::PgNotifications::new(pool.clone()));
	let notification_repo: Arc<dyn concierge::ports::NotificationRepository> = pg_notifications.clone();
	let dispatch_repo: Arc<dyn concierge::ports::NotificationDispatchRepository> = pg_notifications;
	// An operator's send, one for both of its doors (gRPC and web).
	let announcer = concierge::notification_admin::Announcer::new(
		Arc::new(infrastructure::notification_sends::PgNotificationSends::new(pool.clone())),
		notice_links.clone(),
		config.notification_daily_email_budget,
	);
	// A direction's own inbox and channel switches, reached by its backend with its client
	// credential (D21).
	let scope_inbox = concierge::scope_inbox::ScopeInbox::new(service_callers.clone(), notification_repo.clone(), users.clone(), client_tokens, notice_links.clone());
	// An account's provider grants, brokered to staff tools by client credential.
	let connections = concierge::connections::Connections::new(service_callers, connection_store, custody.clone(), config.public_origin.clone());

	// Real SMTP when configured, else a logging no-op — the same "unconfigured ⇒
	// silent no-op" contract the analytics/Sentry seams use. The whole emit → queue →
	// render path still runs locally and in CI; only the final hop is suppressed.
	let transport: Arc<dyn EmailTransport> = match (&config.smtp_host, &config.smtp_username, &config.smtp_password) {
		(Some(host), Some(username), Some(password)) =>
			Arc::new(SmtpTransport::try_new(host, config.smtp_port, username.clone(), password.clone()).context("failed to build the SMTP transport")?),
		_ => {
			tracing::warn!("SMTP not configured — notification emails will be logged, not delivered");
			Arc::new(NoopTransport)
		}
	};

	let mail_wake = Arc::new(tokio::sync::Notify::new());
	tokio::spawn(concierge::dispatch::run_dispatcher(
		dispatch_repo,
		transport,
		concierge::dispatch::DispatcherConfig {
			mail_from: config.mail_from.clone(),
			notice_links: notice_links.clone(),
			public_origin: config.public_origin.clone(),
			approvals_url: config.approvals_url.clone(),
			daily_budget: config.notification_daily_email_budget,
			interval: std::time::Duration::from_secs(config.notification_dispatch_interval_secs),
		},
		mail_wake.clone(),
	));

	// The hold sweep. Unlike consilium expiry — which is lazy, so nothing has to be
	// running for a stale proposal to be unusable — a hold's lapse must be a WRITE: the
	// money plane learns an account is unfrozen only from a `user_outbox` row. If this
	// loop stops, one operator's 24h brake quietly becomes indefinite.
	tokio::spawn(web::allowlist::run_refresh(allowlist.clone(), web::allowlist::REFRESH_EVERY));
	tokio::spawn(concierge::dispatch::run_hold_sweep(
		users.clone(),
		std::time::Duration::from_secs(config.hold_sweep_interval_secs),
	));

	let subscribe_limiter = Arc::new(notification::RateLimiter::new(
		std::time::Duration::from_secs(config.subscribe_rate_window_secs),
		config.subscribe_rate_limit,
	));
	let grant_write_limiter = Arc::new(notification::RateLimiter::new(
		std::time::Duration::from_secs(config.grant_write_rate_window_secs),
		config.grant_write_rate_limit,
	));

	// The site-level auth HTTP surface: the conductor rewrites the shared origin's
	// `/api/auth/*` + `/api/callback/auth/*` here, so login/session cookies land
	// first-party for every zone. Calls the SAME issuance service in-process.
	// Identity verification. The vendor sits behind `ports::KycProvider`, so its verdict
	// lands in the SAME `set_kyc_level` the operator console writes through — the event,
	// the outbox row and the money plane's mirror are identical either way, and banking
	// never learns a vendor exists.
	let kyc_cases: Arc<dyn concierge::ports::KycCaseRepository> = Arc::new(infrastructure::kyc::cases::PgKycCases::new(pool.clone()));
	let web_state = web::WebState::try_new(
		auth_service.clone(),
		config.public_origin.clone(),
		config.app_env == "production",
		web::SignInDeps {
			providers,
			turnstile: web::Turnstile::new(config.turnstile_secret.clone(), web::SITEVERIFY.to_string()),
			credentials: Arc::new(infrastructure::credentials::PgCredentials::new(pool.clone())),
			mail_wake,
			allowlist: allowlist.clone(),
			subscribe_limiter: subscribe_limiter.clone(),
			stepup: (!stepup_origins.is_empty()).then_some(web::stepup::StepupDeps {
				origins: stepup_origins,
				ttl_secs: web::stepup::DEFAULT_TTL_SECS,
			}),
			second_factor: seal_key.map(|seal| web::second_factor::SecondFactorDeps {
				seal,
				store: Arc::new(infrastructure::second_factors::PgSecondFactors::new(pool.clone())),
			}),
			connections: custody.map(|custody| web::ConnectionDeps {
				custody,
				github_app_slug: config.github_app_slug.clone(),
			}),
		},
		web::KycDeps {
			users: users.clone(),
			cases: kyc_cases,
			notifications: notification_repo.clone(),
			announcer: announcer.clone(),
			notice_links: notice_links.clone(),
			governance: pg_governance,
			provider: kyc_provider,
			support_email: config.support_email.clone(),
			case_ttl_secs: config.kyc_case_ttl_secs,
		},
		Some(relying_parties),
	)
	.await
	.context("failed to build the auth web state")?;
	let web_listener = tokio::net::TcpListener::bind(config.web_bind).await.context("failed to bind the auth web listener")?;
	tracing::info!(bind = %config.web_bind, "auth web surface listening");
	let web_router = match mfe_assets(config.web_mfe_dir.as_deref()) {
		Some(assets) => web::mfe::mount(web::router(web_state), assets),
		None => web::router(web_state),
	};
	let web_server = async {
		// The peer address is the per-address limits' fallback when Cloudflare names no
		// client (`web::routes::ClientIp`).
		axum::serve(web_listener, web_router.into_make_service_with_connect_info::<std::net::SocketAddr>())
			.with_graceful_shutdown(await_signal())
			.await
			.context("concierge auth web server error")
	};

	// The TLS listener serves ONLY the service seams: the lifecycle pull banking dials
	// through `CONCIERGE_BRIDGE_ADDR`, the connection broker, and the scope stream, catalog and inbox
	// (`docs/SCOPES-AND-APPROVALS.md` §1). No gRPC-Web, no `accept_http1` — nothing a
	// browser reaches — and the credential checks stay inside the handlers, so TLS
	// is added proof, not a replacement. Unconfigured ⇒ resolves at once and lets the
	// `try_join!` below wait on the other two.
	let tls_bridge = bridge.clone();
	let tls_scope_events = scope_events.clone();
	let tls_scope_catalogs = scope_catalogs.clone();
	let tls_approval_execution = approval_execution.clone();
	let tls_scope_inbox = scope_inbox.clone();
	let tls_connections = connections.clone();
	let bridge_tls_server = async {
		let Some(listener) = bridge_tls else {
			return Ok(());
		};
		if listener.is_mutual() {
			tracing::info!(bind = %listener.bind, "bridge TLS listener up (mTLS: client certificate required)");
		} else {
			tracing::info!(bind = %listener.bind, "bridge TLS listener up");
		}
		Server::builder()
			.tls_config(listener.tls_config())
			.context("failed to build the bridge TLS acceptor")?
			.layer(TraceLayer::new_for_grpc())
			.add_service(UserEventsServer::new(tls_bridge))
			.add_service(ScopeEventsServer::new(tls_scope_events))
			.add_service(ScopeCatalogServiceServer::new(tls_scope_catalogs))
			.add_service(ApprovalExecutionServiceServer::new(tls_approval_execution))
			.add_service(ScopeChannelServiceServer::new(tls_scope_inbox.clone()))
			.add_service(ScopeInboxServiceServer::new(tls_scope_inbox))
			.add_service(ConnectionServiceServer::new(tls_connections))
			.serve_with_shutdown(listener.bind, await_signal())
			.await
			.context("concierge bridge TLS server error")
	};

	let grpc_server = async {
		Server::builder()
			.accept_http1(true)
			.layer(ServiceBuilder::new().layer(TraceLayer::new_for_grpc()).layer(GrpcWebLayer::new()).into_inner())
			.add_service(HealthServiceServer::new(Health))
			.add_service(AuthServiceServer::new(auth_service))
			.add_service(UserEventsServer::new(bridge))
			.add_service(ScopeEventsServer::new(scope_events))
			.add_service(ScopeCatalogServiceServer::new(scope_catalogs))
			.add_service(ApprovalExecutionServiceServer::new(approval_execution))
			.add_service(ScopeChannelServiceServer::new(scope_inbox.clone()))
			.add_service(ScopeInboxServiceServer::new(scope_inbox))
			.add_service(ConnectionServiceServer::new(connections))
			.add_service(auth.layer(UserDirectoryServer::new(
				directory::Directory::new(users.clone(), grants, break_glass.clone()).with_grant_write_limiter(grant_write_limiter),
			)))
			.add_service(auth.layer(PlatformServiceServer::new(platform::Platform::new(users.clone(), break_glass.clone(), platform_repo))))
			.add_service(auth.layer(ProductNotificationServiceServer::new(concierge::product_notifications::ProductSettings::new(
				notification_repo.clone(),
				users.clone(),
				notice_links.clone(),
			))))
			.add_service(auth.layer(NotificationAdminServiceServer::new(concierge::notification_admin::NotificationAdmin::new(
				users.clone(),
				announcer,
			))))
			.add_service(auth.layer(NotificationServiceServer::new(notification::Notifications::new(
				notification_repo,
				users.clone(),
				subscribe_limiter,
				notice_links,
			))))
			.add_service(auth.layer(LogServiceServer::new(log::Logs::new())))
			.add_service(auth.layer(ScopeRegistryServer::new(concierge::scopes::ScopeRegistry::new(scope_repo))))
			.add_service(auth.layer(ApprovalServiceServer::new(concierge::approvals::Approvals::new(users, break_glass, approval_repo, catalog_repo))))
			.serve_with_shutdown(config.bind, await_signal())
			.await
			.context("concierge gRPC server error")
	};

	tokio::select! {
		served = async { tokio::try_join!(grpc_server, web_server, bridge_tls_server) } => served.map(|_| ()),
		never = config::AppConfig::watch_drift() => match never {},
	}
}

/// The identity-verification vendor, or `None` when it is not configured.
///
/// Unconfigured is a supported state, not a broken one: `/kyc/start` and the webhook
/// answer 503 and the console's manual `SetKycLevel` keeps working. A user meets that
/// state as the SAME "temporarily unavailable, write to us" answer a vendor outage
/// produces — the difference between the two is an operator's problem, not theirs. It is deliberately
/// NOT wired the way the mailer is — an absent mailer silently logs, whereas an absent
/// webhook secret would mean accepting a verdict nobody signed, so this seam has no
/// degraded arm at all.
///
/// `KYC_STUB` swaps in the no-network provider so the whole flow runs on a laptop. It is
/// refused in production, where it would be a way to hand out KYC levels.
fn build_kyc_provider(config: &config::AppConfig) -> Result<Option<Arc<dyn concierge::ports::KycProvider>>> {
	use infrastructure::kyc::{didit, stub};

	// Built from the PUBLIC origin, never from `bind`: what an operator registers in the
	// vendor console must be the address the conductor serves, which reaches this surface
	// under an `/api` prefix the conductor adds.
	let webhook_url = format!("{}/api/kyc/callback/didit", config.public_origin.trim_end_matches('/'));

	if config.kyc_stub {
		ensure!(
			config.app_env != "production",
			"KYC_STUB must never be set in production — it would let anyone sign their own verification verdict"
		);
		let secret = config.didit_webhook_secret.clone().unwrap_or_else(|| "kyc-stub-secret".to_string());
		tracing::warn!(webhook = %webhook_url, "kyc: running the STUB provider — no vendor is contacted and verdicts are locally signed");
		let mut stub = stub::StubKyc::new(secret, config.kyc_return_url.clone());
		if let Some(pepper) = identity_pepper(config) {
			stub = stub.with_identity_pepper(pepper);
		}
		return Ok(Some(Arc::new(stub)));
	}

	let (Some(api_key), Some(workflow_id), Some(webhook_secret)) = (config.didit_api_key.clone(), config.didit_workflow_id.clone(), config.didit_webhook_secret.clone()) else {
		tracing::warn!("kyc: DIDIT_API_KEY/DIDIT_WORKFLOW_ID/DIDIT_WEBHOOK_SECRET incomplete — verification is off; the level stays a manual SetKycLevel decision");
		return Ok(None);
	};
	tracing::info!(webhook = %webhook_url, "kyc: didit provider configured — this is the URL to register in the vendor console");
	let identity_pepper = identity_pepper(config);
	if identity_pepper.is_none() {
		// Once, at boot, and never fatal. Without the pepper nothing links two accounts
		// verified on the same document — which is where this plane stood before the
		// column existed — so the gap has to be visible, and refusing to boot over it
		// would take sign-in down for everybody to close a hole that was already open.
		//
		// `error!` and not `warn!`, for the same reason the duplicate hold uses one:
		// `error_monitoring::tracing_layer()` forwards it to Sentry, and that is the only
		// channel here that reaches a person. This line is the WHOLE signal that a control
		// the schema, the docs and the PR all describe as in place is in fact switched
		// off — and since the secret is not required in production, no boot check, no
		// deploy preflight and no test will say it for us.
		tracing::error!("kyc: KYC_IDENTITY_PEPPER is not set — identity dedup is DISABLED; two accounts verified on the same document will not be linked");
	}
	Ok(Some(Arc::new(didit::DiditKyc::new(didit::DiditConfig {
		base_url: config.didit_base_url.clone(),
		api_key,
		workflow_id,
		webhook_secret,
		// Where the BROWSER lands when the flow ends — a user-facing page, never the
		// webhook path, which answers POST only.
		return_url: config.kyc_return_url.clone(),
		identity_pepper,
	}))))
}

/// The shortest `KYC_IDENTITY_PEPPER` this plane will use as a key.
///
/// The entire protection of `kyc_cases.identity_digest` is the entropy of this value. The
/// HMAC message is `country:number` — a few dozen bits and fully enumerable — so anyone
/// holding a dump of the table plus ONE known pairing of document to digest (their own
/// account is one) can brute-force a hand-typed key offline and then recover the document
/// number behind every stored row. That is precisely the PII `0010_kyc_cases.sql` promises
/// this database does not hold, handed over by a weak secret rather than by the schema.
/// The bundles to serve under `/mfe/concierge/*`, or `None` — logged — when there are none.
fn mfe_assets(dir: Option<&str>) -> Option<web::mfe::MfeAssets> {
	let Some(dir) = dir else {
		tracing::info!("WEB_MFE_DIR is unset: /mfe/concierge/* is not served");
		return None;
	};
	match web::mfe::MfeAssets::open(Path::new(dir)) {
		Ok(assets) => Some(assets),
		Err(e) => {
			tracing::error!(error = ?e, "micro-frontend bundles unavailable: /mfe/concierge/* is not served");
			None
		}
	}
}

/// The configured identity pepper, or `None` — with the reason on the way out.
///
/// A value too short to be a key is REFUSED, not stretched or accepted: a weak pepper that
/// is taken silently leaves a deployment looking configured while the column it fills is
/// reversible. `error!` rather than a boot failure for the same reason the absent case is
/// not fatal — sign-in must not go down over a detection that degrades — but it is the
/// loud channel, because "switched on but worthless" is the one state nobody would check.
fn identity_pepper(config: &config::AppConfig) -> Option<String> {
	let pepper = config.kyc_identity_pepper.as_deref().map(str::trim).filter(|p| !p.is_empty())?;
	if pepper.len() < MIN_IDENTITY_PEPPER_LEN {
		tracing::error!(
			min = MIN_IDENTITY_PEPPER_LEN,
			"kyc: KYC_IDENTITY_PEPPER is too short to be a key — identity dedup is DISABLED; generate one with `openssl rand -hex 32`"
		);
		return None;
	}
	Some(pepper.to_string())
}

/// Resolve on SIGTERM or ctrl-c so the server drains in-flight RPCs instead of
/// dropping them (banking's `await_signal`, scaled down to the one listener this
/// plane runs). If a listener can't be installed, never resolve — the server then
/// runs until the process is killed, exactly the pre-graceful behaviour.
async fn await_signal() {
	#[cfg(unix)]
	{
		use tokio::signal::unix::{SignalKind, signal};
		match signal(SignalKind::terminate()) {
			Ok(mut term) => {
				tokio::select! {
					result = tokio::signal::ctrl_c() => {
						if let Err(err) = result {
							tracing::error!("failed to listen for ctrl_c: {err}");
							std::future::pending::<()>().await;
						}
					},
					_ = term.recv() => {},
				}
			}
			Err(err) => {
				tracing::error!("failed to install SIGTERM handler: {err}");
				std::future::pending::<()>().await;
			}
		}
	}
	#[cfg(not(unix))]
	if let Err(err) = tokio::signal::ctrl_c().await {
		tracing::error!("failed to listen for ctrl_c: {err}");
		std::future::pending::<()>().await;
	}
	tracing::info!("shutdown signal received — draining");
}

/// Liveness probe for the gRPC surface.
#[derive(Default)]
struct Health;

#[tonic::async_trait]
impl HealthService for Health {
	async fn check(&self, _request: Request<CheckRequest>) -> Result<Response<CheckResponse>, Status> {
		Ok(Response::new(CheckResponse { status: "ok".to_string() }))
	}
}

/// `--print-required-vars[=PROFILE]` (default `production`). Hand-rolled: this
/// binary has no other CLI surface, and a whole arg parser for one flag is not
/// worth the dependency.
fn print_required_vars_for() -> Option<String> {
	const FLAG: &str = "--print-required-vars";

	let mut args = std::env::args().skip(1);
	let arg = args.next()?;
	match arg.split_once('=') {
		Some((FLAG, profile)) => Some(profile.to_string()),
		Some(_) => None,
		None if arg == FLAG => Some(args.next().unwrap_or_else(|| "production".to_string())),
		None => None,
	}
}

fn init_tracing(environment: &str) -> Option<ev::otel::Telemetry> {
	use tracing_subscriber::{EnvFilter, fmt, prelude::*};

	let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,concierge=debug,evconcierge_auth=debug"));
	let (otel_guard, otel_layers) = ev::otel::telemetry(&ev::otel::Config {
		environment: environment.to_string(),
		traces_sample_rate: ev::otel::Config::traces_sample_rate_for(environment),
	})
	.unzip();
	tracing_subscriber::registry()
		.with(filter)
		.with(fmt::layer())
		.with(error_monitoring::tracing_layer())
		.with(otel_layers)
		.init();
	otel_guard
}
