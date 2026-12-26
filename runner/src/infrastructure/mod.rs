//! Infrastructure: driven adapters over the concrete external systems the
//! concierge plane runs on.
//!
//! - [`db`] — Postgres **control plane**: pool and migrations-on-boot.
//! - [`users`] — the user directory repository: upsert/profile/admin mutations,
//!   each emitting cross-plane lifecycle events to `user_outbox` in the write tx.
//! - [`notifications`] — subscribers, subscriptions, the in-app inbox, and the
//!   outbound email queue (`emit` writes the inbox row and the queued mail in one tx).
//! - [`kyc`] — identity verification: the vendor adapter (and its no-network twin) plus
//!   the `kyc_cases` store a webhook resolves an identity through. The level itself is
//!   written by [`users`], exactly the way an operator's decision is.
//! - [`governance`] — the owner roster outside `approvals`: genesis, a resignation, and
//!   the mail queue that bypasses notification preferences.
//! - [`grants`] — grants over tenant namespaces and the tenants' published catalogs,
//!   decided and audited inside the transaction that writes them.
//! - [`relying_parties`] — the registry of first-party clients on other origins, their
//!   one-time authorization codes and their refresh families (all secrets as digests).
//! - [`scopes`] — the scope registry: tenants seen as directions, with their clients.
//! - [`scope_events`] — the relying-party streams: who each scope can see, and the
//!   scope events written in the transactions that change what they describe.
//! - [`scope_catalogs`] — the approval kinds and notification topics each namespace
//!   publishes, every version kept.
//! - [`approvals`] — proposals of every scope, their frozen rosters and history, each
//!   transition and its history row in one transaction.
//! - [`people`] — the decisions about people inside `approvals`: what may be asked at open
//!   and what an executed one writes, through the same `users` helpers every identity write uses.
//! - [`connections`] — the grants provider identities carry (`user_identities`) and the
//!   registry column that lets a client be brokered them.
//! - [`credentials`] — what this plane checks itself: emailed one-time codes and
//!   passwords.
//! - [`email`] — the SMTP transport seam and the rendered messages that cross it.

pub mod approvals;
pub mod connections;
pub mod credentials;
pub mod db;
pub mod email;
pub mod governance;
pub mod grants;
pub mod kyc;
pub mod notification_sends;
pub mod notifications;
pub mod people;
pub mod platform;
pub mod relying_parties;
pub mod scope_catalogs;
pub mod scope_events;
pub mod scopes;
pub mod second_factors;
pub mod users;
