//! The URL that sends the browser to concierge's `GET /auth/authorize`. Its PKCE verifier and
//! `state` are `ev_lib::accounts_server`'s (`Verifier`, `random`); where they live between the
//! redirect and the callback is the relying party's call.

use ev::accounts_server::Verifier;

/// Ask concierge to show its account picker even when the browser is already signed in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prompt {
	SelectAccount,
}

/// Everything `GET /auth/authorize` takes. `redirect_uri` must be byte for byte the one
/// later passed to `exchange_code`, and registered for the client at concierge.
#[derive(Clone, Debug)]
pub struct Authorize<'a> {
	/// The public origin concierge's web surface answers on, without a trailing slash
	/// (`https://evinvest.ltd`); the path `/api/auth/authorize` is appended.
	pub concierge_origin: &'a str,
	pub client_id: &'a str,
	pub redirect_uri: &'a str,
	pub state: &'a str,
	pub verifier: &'a Verifier,
	pub prompt: Option<Prompt>,
}
impl Authorize<'_> {
	pub fn url(&self) -> String {
		let mut url = format!(
			"{}/api/auth/authorize?response_type=code&client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
			self.concierge_origin.trim_end_matches('/'),
			encode(self.client_id),
			encode(self.redirect_uri),
			encode(self.state),
			self.verifier.challenge(),
		);
		match self.prompt {
			Some(Prompt::SelectAccount) => url.push_str("&prompt=select_account"),
			None => {}
		}
		url
	}
}

/// RFC 3986 query-component encoding: everything but the unreserved set is `%XX`.
fn encode(value: &str) -> String {
	let mut out = String::with_capacity(value.len());
	for byte in value.bytes() {
		match byte {
			b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
			_ => out.push_str(&format!("%{byte:02X}")),
		}
	}
	out
}
