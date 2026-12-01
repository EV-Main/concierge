//! GitHub App user-to-server flow — the [`OAuthProvider::Github`] arm.
//!
//! [`OAuthProvider::Github`]: crate::oauth::OAuthProvider::Github
//!
//! GitHub speaks plain OAuth2, not OpenID Connect: there is no id_token to verify, so the
//! identity is read with the access token from the API — the numeric user id (stable
//! across renames, unlike the login), the login and name, and the PRIMARY email, verified
//! or not as GitHub says. The grant itself (an access token of hours, a refresh token of
//! months) is handed back as a [`Delegation`] for the caller to keep: the app must issue
//! EXPIRING user tokens, and an exchange without them is refused rather than kept as a
//! token nobody can refresh or bound in time.

use serde::Deserialize;

use crate::{AuthError, config::OAuthClientConfig, oauth::OAuthIdentity};

const AUTHORIZE_ENDPOINT: &str = "https://github.com/login/oauth/authorize";
const TOKEN_ENDPOINT: &str = "https://github.com/login/oauth/access_token";
const API: &str = "https://api.github.com";

pub struct GithubOauth {
	client_id: String,
	client_secret: String,
	http: reqwest::Client,
	token_endpoint: String,
	api: String,
}
impl GithubOauth {
	pub fn new(config: &OAuthClientConfig) -> Self {
		Self::with_endpoints(config, TOKEN_ENDPOINT, API)
	}

	/// At stand-in endpoints, for suites that drive a whole grant offline.
	#[cfg(feature = "test-support")]
	pub fn at(config: &OAuthClientConfig, token_endpoint: &str, api: &str) -> Self {
		Self::with_endpoints(config, token_endpoint, api)
	}

	pub(crate) fn with_endpoints(config: &OAuthClientConfig, token_endpoint: &str, api: &str) -> Self {
		Self {
			client_id: config.client_id.clone(),
			client_secret: config.client_secret.clone(),
			// GitHub refuses API calls without a User-Agent.
			http: reqwest::Client::builder().user_agent("evinvest-concierge").build().expect("a static reqwest client builds"),
			token_endpoint: token_endpoint.to_owned(),
			api: api.trim_end_matches('/').to_owned(),
		}
	}

	/// No `scope`: a GitHub App's reach is its installations' permissions, not scopes.
	pub fn authorize_url(&self, redirect_uri: &str, state: &str, code_challenge: &str) -> String {
		let query = form_urlencoded::Serializer::new(String::new())
			.append_pair("client_id", &self.client_id)
			.append_pair("redirect_uri", redirect_uri)
			.append_pair("state", state)
			.append_pair("code_challenge", code_challenge)
			.append_pair("code_challenge_method", "S256")
			.append_pair("prompt", "select_account")
			.finish();
		format!("{AUTHORIZE_ENDPOINT}?{query}")
	}

	pub async fn exchange_code(&self, code: &str, code_verifier: &str, redirect_uri: &str) -> Result<OAuthIdentity, AuthError> {
		let token = self
			.token_request(&[
				("client_id", self.client_id.as_str()),
				("client_secret", self.client_secret.as_str()),
				("code", code),
				("redirect_uri", redirect_uri),
				("code_verifier", code_verifier),
			])
			.await?;
		// A refused grant comes back 200 with `error` set (bad_verification_code, a PKCE
		// mismatch): the caller's sign-in, not an incident.
		if let Some(error) = token.error {
			return Err(AuthError::Provider(format!("github refused the code: {error}")));
		}
		let delegation = token
			.delegation(now_secs())
			.ok_or_else(|| AuthError::ProviderUnavailable("github answered no expiring user token: the GitHub App must have \"Expire user authorization tokens\" on".into()))?;

		let user: User = self.get(&delegation.access_token, "/user").await?;
		let emails: Vec<EmailEntry> = self.get(&delegation.access_token, "/user/emails").await?;
		let primary = emails
			.into_iter()
			.find(|e| e.primary)
			.ok_or_else(|| AuthError::Provider("github account has no primary email".into()))?;
		Ok(OAuthIdentity {
			subject: user.id.to_string(),
			email: primary.email,
			email_verified: primary.verified,
			login: Some(user.login),
			display_name: user.name.filter(|n| !n.is_empty()),
			delegation: Some(delegation),
		})
	}

	/// Spend `refresh_token` for a new grant (GitHub rotates both tokens). The profile read
	/// after it may fail on its own: the grant is still returned, because the old refresh
	/// token is spent and losing the new one would break the connection.
	pub async fn refresh(&self, refresh_token: &str) -> Result<(Delegation, Result<Profile, AuthError>), RefreshError> {
		let token = self
			.token_request(&[
				("client_id", self.client_id.as_str()),
				("client_secret", self.client_secret.as_str()),
				("grant_type", "refresh_token"),
				("refresh_token", refresh_token),
			])
			.await
			.map_err(|e| RefreshError::Unavailable(e.to_string()))?;
		match token.error.as_deref() {
			None => {}
			Some("bad_refresh_token" | "unauthorized") => return Err(RefreshError::Revoked),
			Some(other) => return Err(RefreshError::Unavailable(format!("github refused the refresh: {other}"))),
		}
		let delegation = token
			.delegation(now_secs())
			.ok_or_else(|| RefreshError::Unavailable("github refresh answered no expiring user token".into()))?;
		let profile = self.get::<User>(&delegation.access_token, "/user").await.map(|user| Profile {
			login: user.login,
			display_name: user.name.filter(|n| !n.is_empty()),
		});
		Ok((delegation, profile))
	}

	/// End the person's authorization of the app on GitHub (`DELETE
	/// /applications/{client_id}/grant`), which revokes every token of it.
	pub async fn revoke_grant(&self, access_token: &str) -> Result<(), AuthError> {
		let response = self
			.http
			.delete(format!("{}/applications/{}/grant", self.api, self.client_id))
			.basic_auth(&self.client_id, Some(&self.client_secret))
			.header(reqwest::header::ACCEPT, "application/vnd.github+json")
			.json(&serde_json::json!({ "access_token": access_token }))
			.send()
			.await
			.map_err(|e| AuthError::ProviderUnavailable(format!("github grant revocation failed: {e}")))?;
		match response.status() {
			reqwest::StatusCode::NO_CONTENT => Ok(()),
			status => Err(AuthError::ProviderUnavailable(format!("github grant revocation returned {status}"))),
		}
	}

	async fn token_request(&self, form: &[(&str, &str)]) -> Result<TokenResponse, AuthError> {
		let unavailable = |what: &str, e: reqwest::Error| AuthError::ProviderUnavailable(format!("github {what} failed: {e}"));
		let response = self
			.http
			.post(&self.token_endpoint)
			.header(reqwest::header::ACCEPT, "application/json")
			.form(form)
			.send()
			.await
			.map_err(|e| unavailable("token request", e))?;
		if !response.status().is_success() {
			return Err(AuthError::ProviderUnavailable(format!("github token endpoint returned {}", response.status())));
		}
		response.json().await.map_err(|e| unavailable("token response", e))
	}

	async fn get<T: for<'de> Deserialize<'de>>(&self, token: &str, path: &str) -> Result<T, AuthError> {
		let response = self
			.http
			.get(format!("{}{path}", self.api))
			.bearer_auth(token)
			.header(reqwest::header::ACCEPT, "application/vnd.github+json")
			.send()
			.await
			.map_err(|e| AuthError::ProviderUnavailable(format!("github {path} failed: {e}")))?;
		if !response.status().is_success() {
			return Err(AuthError::ProviderUnavailable(format!("github {path} returned {}", response.status())));
		}
		response.json().await.map_err(|e| AuthError::ProviderUnavailable(format!("malformed github {path}: {e}")))
	}
}

/// A user-to-server grant. Expiries are unix seconds.
#[derive(Clone)]
pub struct Delegation {
	pub access_token: String,
	pub access_expires_at: i64,
	pub refresh_token: String,
	pub refresh_expires_at: i64,
}

impl std::fmt::Debug for Delegation {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Delegation")
			.field("access_expires_at", &self.access_expires_at)
			.field("refresh_expires_at", &self.refresh_expires_at)
			.finish_non_exhaustive()
	}
}

/// Who the grant speaks for, as GitHub names them now.
#[derive(Clone, Debug)]
pub struct Profile {
	pub login: String,
	pub display_name: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
	/// GitHub no longer honours the refresh token: the person revoked the app, or the token
	/// was already spent or lapsed.
	#[error("github refused the refresh token")]
	Revoked,
	#[error("github refresh failed: {0}")]
	Unavailable(String),
}

fn now_secs() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is past 1970").as_secs() as i64
}

#[derive(Deserialize)]
struct TokenResponse {
	access_token: Option<String>,
	expires_in: Option<i64>,
	refresh_token: Option<String>,
	refresh_token_expires_in: Option<i64>,
	error: Option<String>,
}

impl TokenResponse {
	fn delegation(self, now: i64) -> Option<Delegation> {
		Some(Delegation {
			access_token: self.access_token?,
			access_expires_at: now + self.expires_in?,
			refresh_token: self.refresh_token?,
			refresh_expires_at: now + self.refresh_token_expires_in?,
		})
	}
}

#[derive(Deserialize)]
struct User {
	id: u64,
	login: String,
	name: Option<String>,
}

#[derive(Deserialize)]
struct EmailEntry {
	email: String,
	primary: bool,
	verified: bool,
}
