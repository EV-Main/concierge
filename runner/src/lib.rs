#![feature(default_field_values)]
// `ev::settings!` expands one recursion level per field, and `AppConfig` has outgrown
// the default limit of 128.
#![recursion_limit = "512"]
//! `concierge` — the identity/platform-plane runner library.
//!
//! The modular monolith's internal modules, exposed as a library so the binary
//! (`main.rs`) composes them and integration tests (`tests/`) can drive the real
//! adapters against a live Postgres. Mirrors the banking hub's lib+bin split.
//!
//! Hexagonal layout over the shared `domain`:
//!   directory       — the user/profile gRPC service + the auth→directory provisioner loop
//!   bridge          — the cross-plane (identity→money) producer over the user_outbox
//!   bridge_tls      — the TLS listener that serves the service seams to the money plane
//!   platform        — the platform/cabinet config service (maintenance · announcement · flags)
//!   authz           — the shared RBAC gate (persisted role + status/revocation enforcement),
//!                     plus the emergency access that retires itself at the first owner
//!   genesis         — the boot-time seeding of the fund's first owner registry
//!   ports           — the driven-port traits (`UserDirectoryRepository`, `PlatformConfigRepository`,
//!                     `NotificationRepository`, `NotificationDispatchRepository`)
//!   infrastructure  — driven adapters (Postgres control plane + the port implementations)
//!   support         — cross-module gRPC plumbing (domain-error → Status mapping)
//!   relying_party   — this plane as the IdP of first-party clients on other origins:
//!                     the registry, one-time codes and client refresh families behind
//!                     `/auth/authorize` and `AuthService.ExchangeCode`
//!   scopes          — the scope registry's read service (`ScopeRegistry`)
//!   scope_events    — `ScopeEvents`, the per-scope stream relying parties project from
//!   scope_catalog   — `ScopeCatalogService`: approval kinds and notification topics per namespace
//!   service_caller  — who calls a service-credential RPC: the bridge token or a client secret
//!   connections     — `ConnectionService`: an account's provider grants (GitHub), brokered to
//!                     the backends of first-party apps (`docs/CONNECTIONS.md`)
//!   seal            — secrets read back at rest (AES-256-GCM, bound to their row)
//!   approvals       — `ApprovalService` (people) and `ApprovalExecutionService` (proposers):
//!                     the consilium generalised to every scope, plus the executor loop of
//!                     this plane's own `concierge:*` kinds
//!   web             — the site-level auth HTTP surface (login/callback/session cookies)
//!   notification    — the notification plane: subscribers, the in-app inbox, queued email
//!   notice_link     — which cabinet a notice links to: `NOTICE_LINK_BASES` per scope
//!   dispatch        — the background loops: draining the outbound email queue, and the
//!                     hold sweep (a lapse must be a write, or the money plane never learns
//!                     the account is unfrozen); with the approval executor, the only loops
//!                     that act on their own
//!   log             — DEFERRED stub (no platform audit surface yet)

pub mod approvals;
pub mod authz;
pub mod bridge;
pub mod bridge_tls;
pub mod config;
pub mod connections;
pub mod directory;
pub mod dispatch;
pub mod genesis;
pub mod infrastructure;
pub mod log;
pub mod notice_link;
pub mod notification;
pub mod notification_admin;
pub mod platform;
pub mod ports;
pub mod product_notifications;
pub mod relying_party;
pub mod scope_catalog;
pub mod scope_events;
pub mod scope_inbox;
pub mod scopes;
pub mod second_factor;
pub mod service_caller;
pub mod support;
pub mod web;
