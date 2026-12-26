//! A user's notification settings per product — a scope they are an ACTIVE member of
//! (`docs/SCOPES-AND-APPROVALS.md` §6.1): `ProductNotificationService` for a first-party
//! token, and the same reads and writes behind the web surface's
//! `/auth/notifications/products*` (`web::account`). The product's own backend reaches the
//! channel switches through `ScopeChannelService` ([`crate::scope_inbox`]).
//!
//! The membership check is the security boundary: a scope is answered or written only when
//! `NotificationRepository::products_of` lists it for the caller, and any other name is one
//! refusal, so nobody learns from here which scopes exist.
//!
//! `Result<_, Status>` is tonic's mandated handler signature; `Status` is a large type
//! we don't control, so the large-err lint does not apply in this module.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use domain::{
	error::DomainError,
	scope_catalog::{EMAIL_CHANNEL, IN_APP_CHANNEL},
	users::User,
};
use evconcierge_contracts::concierge::v1::{
	GetProductNotificationSettingsRequest, ProductChannel, ProductNotificationSettings, ProductNotifications, SetProductChannelRequest, SetProductTopicRequest,
	product_notification_service_server::ProductNotificationService,
};
use tonic::{Request, Response, Status};

use crate::{
	authz::caller_gate,
	infrastructure::notifications::{ChannelSwitchRow, SubscriberRow},
	notice_link::NoticeLinkBases,
	notification::{InboxView, REQUIRED_TOPIC, TopicChangeRefusal, check_topic_change, settings_of, subscriber_of, topics_json},
	ports::{NotificationRepository, UserDirectoryRepository},
	support::domain_to_status,
};

/// Why a change to a product's settings is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProductRefusal {
	/// Unknown, closed, or not the caller's: deliberately one case.
	UnknownScope,
	UnknownChannel,
	UnknownTopic,
	RequiredTopic,
}

/// Every product of `user` with its channels and topics. Written nowhere: an account that
/// never touched its settings reads the defaults its first change would create.
pub async fn product_settings(notifications: &dyn NotificationRepository, links: &NoticeLinkBases, user: &User) -> Result<ProductNotificationSettings, DomainError> {
	let sub = notifications.subscriber_of_user(user.id().raw()).await?;
	let mut products = Vec::new();
	for product in notifications.products_of(user.id().raw()).await? {
		let view = InboxView::Scope { namespace: product.scope.clone() };
		let topics = settings_of(notifications, &view, user.email().as_str(), user.email_verified(), sub.as_ref()).await?.topics;
		products.push(ProductNotifications {
			settings_url: links.settings_url(&product.scope, &notifications.scope_settings_path(&product.scope).await?),
			channels: channels_of(notifications, &product.scope, sub.as_ref()).await?,
			scope: product.scope,
			display_name: product.display_name,
			topics,
		});
	}
	Ok(ProductNotificationSettings {
		in_app_enabled: sub.as_ref().is_none_or(|s| s.in_app_enabled),
		email_enabled: sub.as_ref().is_none_or(|s| s.email_enabled),
		email: user.email().as_str().to_owned(),
		email_verified: user.email_verified(),
		products,
	})
}

pub async fn set_product_channel(
	notifications: &dyn NotificationRepository,
	links: &NoticeLinkBases,
	user: &User,
	scope: &str,
	channel: &str,
	enabled: bool,
) -> Result<Result<ProductNotificationSettings, ProductRefusal>, DomainError> {
	if !is_product_of(notifications, user, scope).await? {
		return Ok(Err(ProductRefusal::UnknownScope));
	}
	if let Err(refusal) = set_channel(notifications, user, scope, channel, enabled).await? {
		return Ok(Err(refusal));
	}
	product_settings(notifications, links, user).await.map(Ok)
}

pub async fn set_product_topic(
	notifications: &dyn NotificationRepository,
	links: &NoticeLinkBases,
	user: &User,
	scope: &str,
	topic: &str,
	subscribed: bool,
	email_enabled: bool,
) -> Result<Result<ProductNotificationSettings, ProductRefusal>, DomainError> {
	if !is_product_of(notifications, user, scope).await? {
		return Ok(Err(ProductRefusal::UnknownScope));
	}
	let view = InboxView::Scope { namespace: scope.to_owned() };
	if let Err(refusal) = check_topic_change(notifications, &view, topic, subscribed, email_enabled).await? {
		return Ok(Err(match refusal {
			TopicChangeRefusal::Unknown => ProductRefusal::UnknownTopic,
			TopicChangeRefusal::Required => ProductRefusal::RequiredTopic,
		}));
	}
	let sub = subscriber_of(notifications, user).await?;
	notifications.set_topic_subscription(sub.id, topic, subscribed, email_enabled).await?;
	product_settings(notifications, links, user).await.map(Ok)
}

/// Switch one channel of `scope` for a user the caller has already found to be its active
/// member: the write shared with the product's own backend.
pub(crate) async fn set_channel(notifications: &dyn NotificationRepository, user: &User, scope: &str, channel: &str, enabled: bool) -> Result<Result<(), ProductRefusal>, DomainError> {
	let known = channel == IN_APP_CHANNEL || channel == EMAIL_CHANNEL || notifications.scope_channels(scope).await?.iter().any(|c| c.channel == channel);
	if !known {
		return Ok(Err(ProductRefusal::UnknownChannel));
	}
	let sub = subscriber_of(notifications, user).await?;
	notifications.set_channel_switch(sub.id, scope, channel, enabled).await?;
	Ok(Ok(()))
}

/// The channels of one product with the subscriber's switches: this plane's two, then the
/// declared ones in the catalog's order.
pub(crate) async fn channels_of(notifications: &dyn NotificationRepository, scope: &str, sub: Option<&SubscriberRow>) -> Result<Vec<ProductChannel>, DomainError> {
	let switches: Vec<ChannelSwitchRow> = match sub {
		Some(sub) => notifications.channel_switches(sub.id).await?,
		None => Vec::new(),
	};
	let switched = |channel: &str, default: bool| switches.iter().find(|s| s.scope == scope && s.channel == channel).map_or(default, |s| s.enabled);
	let own = |channel: &str, label: &str, description: &str, account_enabled: bool| ProductChannel {
		channel: channel.to_owned(),
		label: label.to_owned(),
		description: description.to_owned(),
		enabled: switched(channel, true),
		account_enabled,
	};
	let mut channels = vec![
		own(IN_APP_CHANNEL, "In the app", "Shown in the list of notifications", sub.is_none_or(|s| s.in_app_enabled)),
		own(EMAIL_CHANNEL, "Email", "Sent to your account's address", sub.is_none_or(|s| s.email_enabled)),
	];
	channels.extend(notifications.scope_channels(scope).await?.into_iter().map(|c| ProductChannel {
		enabled: switched(&c.channel, c.default_enabled),
		channel: c.channel,
		label: c.label,
		description: c.description,
		account_enabled: true,
	}));
	Ok(channels)
}

/// The web surface's JSON for a [`ProductNotificationSettings`], field for field with the
/// message.
pub fn product_settings_json(settings: &ProductNotificationSettings) -> serde_json::Value {
	serde_json::json!({
		"in_app_enabled": settings.in_app_enabled,
		"email_enabled": settings.email_enabled,
		"email": settings.email,
		"email_verified": settings.email_verified,
		"products": settings.products.iter().map(|p| serde_json::json!({
			"scope": p.scope,
			"display_name": p.display_name,
			"settings_url": p.settings_url,
			"channels": p.channels.iter().map(|c| serde_json::json!({
				"channel": c.channel,
				"label": c.label,
				"description": c.description,
				"enabled": c.enabled,
				"account_enabled": c.account_enabled,
			})).collect::<Vec<_>>(),
			"topics": topics_json(&p.topics),
		})).collect::<Vec<_>>(),
	})
}

pub(crate) fn product_status(refusal: ProductRefusal) -> Status {
	match refusal {
		ProductRefusal::UnknownScope => Status::invalid_argument("unknown_scope: no product of yours has this name"),
		ProductRefusal::UnknownChannel => Status::invalid_argument("unknown_channel: the product has no such channel"),
		ProductRefusal::UnknownTopic => Status::invalid_argument("unknown topic"),
		ProductRefusal::RequiredTopic => Status::failed_precondition(REQUIRED_TOPIC),
	}
}

async fn is_product_of(notifications: &dyn NotificationRepository, user: &User, scope: &str) -> Result<bool, DomainError> {
	Ok(notifications.products_of(user.id().raw()).await?.iter().any(|p| p.scope == scope))
}

#[derive(Clone)]
pub struct ProductSettings {
	notifications: Arc<dyn NotificationRepository>,
	users: Arc<dyn UserDirectoryRepository>,
	links: Arc<NoticeLinkBases>,
}
impl ProductSettings {
	pub fn new(notifications: Arc<dyn NotificationRepository>, users: Arc<dyn UserDirectoryRepository>, links: Arc<NoticeLinkBases>) -> Self {
		Self { notifications, users, links }
	}

	/// The caller's own account, after the live-record gate. No RPC here takes a user id.
	async fn caller<T>(&self, request: &Request<T>) -> Result<User, Status> {
		let id = caller_gate(self.users.as_ref(), request)
			.await?
			.id
			.ok_or_else(|| Status::unauthenticated("caller is not a user"))?;
		self.users.find_by_id(id).await.map_err(domain_to_status)?.ok_or_else(|| Status::not_found("user not found"))
	}
}

#[tonic::async_trait]
impl ProductNotificationService for ProductSettings {
	async fn get_product_notification_settings(&self, request: Request<GetProductNotificationSettingsRequest>) -> Result<Response<ProductNotificationSettings>, Status> {
		let user = self.caller(&request).await?;
		product_settings(self.notifications.as_ref(), &self.links, &user)
			.await
			.map(Response::new)
			.map_err(domain_to_status)
	}

	async fn set_product_channel(&self, request: Request<SetProductChannelRequest>) -> Result<Response<ProductNotificationSettings>, Status> {
		let user = self.caller(&request).await?;
		let req = request.get_ref();
		set_product_channel(self.notifications.as_ref(), &self.links, &user, &req.scope, &req.channel, req.enabled)
			.await
			.map_err(domain_to_status)?
			.map(Response::new)
			.map_err(product_status)
	}

	async fn set_product_topic(&self, request: Request<SetProductTopicRequest>) -> Result<Response<ProductNotificationSettings>, Status> {
		let user = self.caller(&request).await?;
		let req = request.get_ref();
		set_product_topic(self.notifications.as_ref(), &self.links, &user, &req.scope, &req.topic, req.subscribed, req.email_enabled)
			.await
			.map_err(domain_to_status)?
			.map(Response::new)
			.map_err(product_status)
	}
}
