//! A scope catalog — what a namespace's services define beyond permissions: the approval
//! kinds it alone proposes and executes, and the notification topics it emits on
//! (`docs/SCOPES-AND-APPROVALS.md` §5.1, §6; `ScopeCatalogService`).
//!
//! Stored whole, one row per published version, as `concierge_iam::Catalog` is: which
//! kinds and topics were in force when is a query, and a withdrawn kind is still readable
//! for the proposals opened under it. The shape rules live here so the RPC and anything
//! else that ever writes a catalog refuse the same things.

use serde::{Deserialize, Serialize};

pub const MAX_KINDS: usize = 64;
pub const MAX_TOPICS: usize = 64;
pub const MAX_FIELDS: usize = 16;
pub const MAX_CHANNELS: usize = 8;
/// Required topics per catalog. A required topic reaches every member whatever they chose,
/// so it is a scope's few legal notices, not a channel: a cap a reviewer can read at a
/// glance keeps news from being published as one.
pub const MAX_REQUIRED_TOPICS: usize = 3;

const KIND_LABEL_BYTES: usize = 80;
const KIND_DESCRIPTION_BYTES: usize = 500;
const FIELD_LABEL_BYTES: usize = 60;
const TOPIC_BYTES: usize = 64;
const TOPIC_LABEL_BYTES: usize = 60;
const TOPIC_DESCRIPTION_BYTES: usize = 200;
const REQUIRED_REASON_BYTES: usize = 120;
const CHANNEL_LABEL_BYTES: usize = 60;
const CHANNEL_DESCRIPTION_BYTES: usize = 200;

/// The channels this plane delivers itself. Every product has them, so no catalog declares
/// one; the keys share one namespace with the declared channels, on the wire and in
/// `notification_channel_switches`.
pub const IN_APP_CHANNEL: &str = "in_app";
pub const EMAIL_CHANNEL: &str = "email";

/// Whole digits an amount may carry: beyond any real sum, and a bound on what one field
/// costs to store, hash and add up in the rolling window.
const AMOUNT_WHOLE_DIGITS: usize = 30;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalLevel {
	Platform,
	Scope,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
	Text,
	Amount,
	Bps,
	Flag,
	User,
	Timestamp,
	Count,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTest {
	AmountAbove,
	Rolling24hAmountAbove,
	AbsBpsAbove,
	FlagSet,
	CountAbove,
	Rolling24hCountAbove,
}

impl EscalationTest {
	/// The one field type each test reads.
	pub(crate) fn tests(self) -> FieldType {
		match self {
			Self::AmountAbove | Self::Rolling24hAmountAbove => FieldType::Amount,
			Self::AbsBpsAbove => FieldType::Bps,
			Self::FlagSet => FieldType::Flag,
			Self::CountAbove | Self::Rolling24hCountAbove => FieldType::Count,
		}
	}
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FieldSpec {
	pub key: String,
	pub label: String,
	pub field_type: FieldType,
	pub required: bool,
	/// May be given more than once. Only this plane's own kinds declare one (a policy's
	/// threshold overrides, one field each): a published kind cannot ask for it, and a
	/// catalog stored before the flag existed reads it as `false`.
	#[serde(default)]
	pub repeated: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Escalation {
	pub parameter: String,
	pub field_key: String,
	pub test: EscalationTest,
	pub default_threshold: String,
	pub currency: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalKind {
	pub name: String,
	pub label: String,
	pub description: String,
	pub level: ApprovalLevel,
	pub fields: Vec<FieldSpec>,
	pub escalations: Vec<Escalation>,
}
impl ApprovalKind {
	fn check(&self, namespace: &str) -> Result<(), String> {
		let name = &self.name;
		match name.split_once(':') {
			Some((ns, rest)) if ns == namespace && is_identifier(rest) => {}
			_ => return Err(format!("approval kind `{name}` is not `{namespace}:<name>`")),
		}
		plain_text(&self.label, KIND_LABEL_BYTES, false).map_err(|why| format!("approval kind `{name}` label {why}"))?;
		plain_text(&self.description, KIND_DESCRIPTION_BYTES, true).map_err(|why| format!("approval kind `{name}` description {why}"))?;
		if self.fields.len() > MAX_FIELDS {
			return Err(format!("approval kind `{name}` has more than {MAX_FIELDS} fields"));
		}
		for (i, field) in self.fields.iter().enumerate() {
			if !is_key(&field.key) || self.fields[..i].iter().any(|f| f.key == field.key) {
				return Err(format!("approval kind `{name}` field `{}` is not a unique `[a-z][a-z0-9_]{{0,31}}` key", field.key));
			}
			plain_text(&field.label, FIELD_LABEL_BYTES, false).map_err(|why| format!("approval kind `{name}` field `{}` label {why}", field.key))?;
		}
		if self.level == ApprovalLevel::Platform && !self.escalations.is_empty() {
			return Err(format!("approval kind `{name}` is decided by the platform and escalates nowhere"));
		}
		for (i, escalation) in self.escalations.iter().enumerate() {
			let parameter = &escalation.parameter;
			if !is_key(parameter) || self.escalations[..i].iter().any(|e| &e.parameter == parameter) {
				return Err(format!("approval kind `{name}` escalation `{parameter}` is not a unique `[a-z][a-z0-9_]{{0,31}}` key"));
			}
			// `floor_*` names this plane's own escalations: a publisher's one under that name
			// would be taken for the floor in `escalated_by` and in a scope's policy.
			if crate::floors::is_floor_parameter(parameter) {
				return Err(format!("approval kind `{name}` escalation `{parameter}`: `floor_*` names this plane's own floor"));
			}
			let Some(field) = self.fields.iter().find(|f| f.key == escalation.field_key) else {
				return Err(format!("approval kind `{name}` escalation `{parameter}` tests no field of the kind"));
			};
			if field.field_type != escalation.test.tests() {
				return Err(format!("approval kind `{name}` escalation `{parameter}` tests a field of the wrong type"));
			}
			// A test over a field the proposer may leave out is a test the proposer may
			// switch off, and an absent field escalates nothing.
			if !field.required {
				return Err(format!("approval kind `{name}` escalation `{parameter}` tests an optional field"));
			}
			let threshold = &escalation.default_threshold;
			let shaped = match escalation.test {
				EscalationTest::AmountAbove | EscalationTest::Rolling24hAmountAbove => is_canonical_amount(threshold) && is_currency(&escalation.currency),
				EscalationTest::AbsBpsAbove => is_unsigned_integer(threshold) && escalation.currency.is_empty(),
				EscalationTest::FlagSet => threshold.is_empty() && escalation.currency.is_empty(),
				EscalationTest::CountAbove | EscalationTest::Rolling24hCountAbove => is_unsigned_integer(threshold) && escalation.currency.is_empty(),
			};
			if !shaped {
				return Err(format!("approval kind `{name}` escalation `{parameter}` has a threshold or currency its test does not take"));
			}
		}
		crate::floors::check(self)
	}
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NotificationTopic {
	pub topic: String,
	pub label: String,
	pub description: String,
	pub default_subscribed: bool,
	/// A notice the scope must give its members (a fee change on a fund they hold): a
	/// member cannot switch it off, and an emit reaches them in-app and by mail to a
	/// verified address whatever they follow (`docs/SCOPES-AND-APPROVALS.md` §6). A
	/// catalog stored before the flag existed reads it as `false`; an ordinary topic is
	/// stored without it, so its JSON is what the previous binary wrote.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub required: bool,
	/// Why the topic is required, in the publisher's words: what a member reads beside the
	/// switch they cannot turn off. Set exactly when `required` is.
	#[serde(default, skip_serializing_if = "String::is_empty")]
	pub required_reason: String,
}
impl NotificationTopic {
	pub fn delivery(&self) -> TopicDelivery {
		if self.required {
			TopicDelivery::Required
		} else if self.default_subscribed {
			TopicDelivery::ByDefault
		} else {
			TopicDelivery::OptIn
		}
	}

	fn check(&self, namespace: &str) -> Result<(), String> {
		let topic = &self.topic;
		let mut segments = topic.split(':');
		let ours = segments.next() == Some(namespace);
		let rest: Vec<&str> = segments.collect();
		let shaped = !rest.is_empty()
			&& rest
				.iter()
				.all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'));
		if !ours || !shaped || topic.len() > TOPIC_BYTES {
			return Err(format!("notification topic `{topic}` is not `{namespace}:<segment>…` of at most {TOPIC_BYTES} bytes"));
		}
		plain_text(&self.label, TOPIC_LABEL_BYTES, false).map_err(|why| format!("notification topic `{topic}` label {why}"))?;
		plain_text(&self.description, TOPIC_DESCRIPTION_BYTES, true).map_err(|why| format!("notification topic `{topic}` description {why}"))?;
		// A reason is what a member is shown in place of the switch, so a required topic
		// without one would be a switch that silently does nothing; a reason on an ordinary
		// topic would tell members something that is not so.
		plain_text(&self.required_reason, REQUIRED_REASON_BYTES, !self.required).map_err(|why| format!("notification topic `{topic}` required_reason {why}"))?;
		if !self.required && !self.required_reason.is_empty() {
			return Err(format!("notification topic `{topic}` gives a required_reason but is not required"));
		}
		Ok(())
	}
}

/// A channel the namespace's own services deliver on (Telegram, push). This plane keeps the
/// members' switch for it and sends nothing on it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NotificationChannel {
	pub channel: String,
	pub label: String,
	pub description: String,
	/// The switch of a member who never touched it.
	pub default_enabled: bool,
}
impl NotificationChannel {
	fn check(&self) -> Result<(), String> {
		let channel = &self.channel;
		if !is_key(channel) {
			return Err(format!("notification channel `{channel}` is not a `[a-z][a-z0-9_]{{0,31}}` key"));
		}
		if channel == IN_APP_CHANNEL || channel == EMAIL_CHANNEL {
			return Err(format!("notification channel `{channel}` is this plane's own"));
		}
		plain_text(&self.label, CHANNEL_LABEL_BYTES, false).map_err(|why| format!("notification channel `{channel}` label {why}"))?;
		plain_text(&self.description, CHANNEL_DESCRIPTION_BYTES, true).map_err(|why| format!("notification channel `{channel}` description {why}"))
	}
}

/// How an emit on a topic treats a member's choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicDelivery {
	/// Only who follows it.
	OptIn,
	/// Who follows it, and every account that never touched it (`default_subscribed`).
	ByDefault,
	/// Every recipient, whatever they follow or switched off (`required`).
	Required,
}

/// One publication. Kinds, fields and topics keep the order they were published in: it is
/// the display order, so two publications differing only in order are different content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScopeCatalog {
	/// The unix seconds of the publisher's build commit.
	pub version: u64,
	pub approval_kinds: Vec<ApprovalKind>,
	pub notification_topics: Vec<NotificationTopic>,
	/// Left out of the JSON when empty, so a catalog without extra channels is stored as the
	/// previous binary wrote it and its republication still reads as unchanged.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub notification_channels: Vec<NotificationChannel>,
	/// The path of the product's own settings screen in its cabinet; empty for none, and then
	/// left out of the JSON for the same reason. The runner holds it to its rule for links.
	#[serde(default, skip_serializing_if = "String::is_empty")]
	pub notification_settings_path: String,
}

impl ScopeCatalog {
	/// Everything is `namespace`'s, within the bounds, and renderable. `reserved` are the
	/// topic keys this plane owns itself: a scope whose namespace happens to share a
	/// built-in topic's prefix must not shadow it.
	pub fn check(&self, namespace: &str, reserved: &[&str]) -> Result<(), String> {
		if self.approval_kinds.len() > MAX_KINDS || self.notification_topics.len() > MAX_TOPICS {
			return Err(format!("a scope catalog holds at most {MAX_KINDS} approval kinds and {MAX_TOPICS} notification topics"));
		}
		for (i, kind) in self.approval_kinds.iter().enumerate() {
			if self.approval_kinds[..i].iter().any(|k| k.name == kind.name) {
				return Err(format!("approval kind `{}` is published twice", kind.name));
			}
			kind.check(namespace)?;
		}
		for (i, topic) in self.notification_topics.iter().enumerate() {
			if self.notification_topics[..i].iter().any(|t| t.topic == topic.topic) {
				return Err(format!("notification topic `{}` is published twice", topic.topic));
			}
			if reserved.contains(&topic.topic.as_str()) {
				return Err(format!("notification topic `{}` is this plane's own", topic.topic));
			}
			topic.check(namespace)?;
		}
		if self.notification_channels.len() > MAX_CHANNELS {
			return Err(format!("a scope catalog declares at most {MAX_CHANNELS} notification channels"));
		}
		for (i, channel) in self.notification_channels.iter().enumerate() {
			if self.notification_channels[..i].iter().any(|c| c.channel == channel.channel) {
				return Err(format!("notification channel `{}` is declared twice", channel.channel));
			}
			channel.check()?;
		}
		let required = self.notification_topics.iter().filter(|t| t.required).count();
		if required > MAX_REQUIRED_TOPICS {
			return Err(format!(
				"a scope catalog marks at most {MAX_REQUIRED_TOPICS} notification topics required, not {required}: a required topic is a notice members cannot switch off"
			));
		}
		Ok(())
	}
}

/// Rendered into mail and screens as the publisher's words, never as markup: one line,
/// no control character, no link a reader could be sent to.
pub(crate) fn plain_text(text: &str, max_bytes: usize, may_be_empty: bool) -> Result<(), &'static str> {
	if text.is_empty() && !may_be_empty {
		return Err("is empty");
	}
	if text.len() > max_bytes {
		return Err("is too long");
	}
	if text.chars().any(char::is_control) {
		return Err("carries a control character");
	}
	no_disguise(text)
}

/// The text of a message a person on staff writes to users: characters, not bytes, and a
/// body may break lines. Otherwise the rule of a catalog's own texts: it is mailed under
/// this plane's name, so it must not carry a link of its own or hide what it says. Here a
/// bare host and an address are links too, this platform's own included: mail clients make
/// them so, and the message has a checked link beside the text. A catalog's texts are not held
/// to that part, because the ones in force were published before it.
pub fn message_text(text: &str, max_chars: usize, line_breaks: bool) -> Result<(), &'static str> {
	if text.chars().count() > max_chars {
		return Err("is too long");
	}
	if text.chars().any(|c| c.is_control() && !(line_breaks && c == '\n')) {
		return Err("carries a control character");
	}
	no_disguise(text)?;
	if text.contains(['@', '\u{ff20}']) {
		return Err("carries an address (`@`)");
	}
	if names_a_host(text) {
		return Err("carries a host name, or a full stop with no space after it");
	}
	Ok(())
}

/// A dot with no space on either side and two letters after it, as in `evil.example`. A
/// sentence puts a space after its full stop, a number a digit, `e.g.` a single letter.
fn names_a_host(text: &str) -> bool {
	let chars: Vec<char> = text.chars().collect();
	chars.windows(4).any(|w| {
		let [before, dot, first, second] = *w else { return false };
		match dot {
			'.' => !before.is_whitespace() && before != '.' && first.is_alphabetic() && second.is_alphabetic(),
			// Browsers read these as a dot. Chinese and Japanese end a sentence with the first
			// one and put no space after it, so only between Latin letters.
			'\u{3002}' | '\u{ff61}' | '\u{ff0e}' | '\u{2024}' => before.is_ascii_alphanumeric() && first.is_ascii_alphabetic() && second.is_ascii_alphabetic(),
			_ => false,
		}
	})
}

fn no_disguise(text: &str) -> Result<(), &'static str> {
	// Direction overrides and zero-width characters are not control characters, and they let
	// one line read as another once rendered next to a name or an address.
	if text
		.chars()
		.any(|c| matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
	{
		return Err("carries an invisible or direction-changing character");
	}
	let lower = text.to_ascii_lowercase();
	if lower.contains("://") || lower.contains("www.") {
		return Err("carries a link");
	}
	Ok(())
}

fn is_identifier(raw: &str) -> bool {
	let mut bytes = raw.bytes();
	bytes.next().is_some_and(|b| b.is_ascii_lowercase()) && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_key(raw: &str) -> bool {
	raw.len() <= 32 && is_identifier(raw)
}

pub(crate) fn is_currency(raw: &str) -> bool {
	let mut bytes = raw.bytes();
	(2..=16).contains(&raw.len()) && bytes.next().is_some_and(|b| b.is_ascii_uppercase()) && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_unsigned_integer(raw: &str) -> bool {
	raw == "0" || (!raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit()))
}

/// `0|[1-9][0-9]{0,29}`, then optionally `.` and at most 18 digits not ending in `0` — the
/// spelling `ApprovalAmount` requires, so a threshold compares with the amounts it tests.
pub(crate) fn is_canonical_amount(raw: &str) -> bool {
	let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
	let fraction_ok = raw
		.contains('.')
		.then(|| (1..=18).contains(&fraction.len()) && fraction.bytes().all(|b| b.is_ascii_digit()) && !fraction.ends_with('0'));
	is_unsigned_integer(whole) && whole.len() <= AMOUNT_WHOLE_DIGITS && fraction_ok.unwrap_or(true)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn amount_kind() -> ApprovalKind {
		ApprovalKind {
			name: "bank:account_transfer".into(),
			label: "Transfer between accounts".into(),
			description: String::new(),
			level: ApprovalLevel::Scope,
			fields: vec![
				FieldSpec {
					key: "from_account".into(),
					label: "From".into(),
					field_type: FieldType::Text,
					required: true,
					repeated: false,
				},
				FieldSpec {
					key: "amount".into(),
					label: "Amount".into(),
					field_type: FieldType::Amount,
					required: true,
					repeated: false,
				},
			],
			escalations: vec![Escalation {
				parameter: "per_operation".into(),
				field_key: "amount".into(),
				test: EscalationTest::AmountAbove,
				default_threshold: "1000".into(),
				currency: "USDT".into(),
			}],
		}
	}

	fn topic(key: &str) -> NotificationTopic {
		NotificationTopic {
			topic: key.into(),
			label: "Money movement".into(),
			description: "Deposits and withdrawals".into(),
			default_subscribed: false,
			required: false,
			required_reason: String::new(),
		}
	}

	fn required(key: &str) -> NotificationTopic {
		NotificationTopic {
			required: true,
			required_reason: "The fund's terms bind only after holders are told".into(),
			..topic(key)
		}
	}

	fn catalog(kinds: Vec<ApprovalKind>, topics: Vec<NotificationTopic>) -> ScopeCatalog {
		ScopeCatalog {
			version: 1,
			approval_kinds: kinds,
			notification_topics: topics,
			notification_channels: Vec::new(),
			notification_settings_path: String::new(),
		}
	}

	fn channel(key: &str) -> NotificationChannel {
		NotificationChannel {
			channel: key.into(),
			label: "Telegram".into(),
			description: String::new(),
			default_enabled: false,
		}
	}

	fn declaring(channels: Vec<NotificationChannel>) -> ScopeCatalog {
		ScopeCatalog {
			notification_channels: channels,
			..catalog(vec![], vec![])
		}
	}

	#[test]
	fn a_declared_channel_is_a_unique_key_that_is_not_this_planes_own() {
		assert_eq!(declaring(vec![channel("telegram"), channel("push")]).check("sa", &[]), Ok(()));
		for key in ["", "Telegram", "web-push", "sa:push", IN_APP_CHANNEL, EMAIL_CHANNEL] {
			assert!(declaring(vec![channel(key)]).check("sa", &[]).is_err(), "{key:?}");
		}
		assert!(declaring(vec![channel("push"), channel("push")]).check("sa", &[]).is_err(), "twice");
		assert!(
			declaring((0..=MAX_CHANNELS).map(|i| channel(&format!("c{i}"))).collect()).check("sa", &[]).is_err(),
			"over the cap"
		);
		let linked = NotificationChannel {
			label: "www.evil.example".into(),
			..channel("push")
		};
		assert!(declaring(vec![linked]).check("sa", &[]).is_err(), "a label is plain text");
	}

	#[test]
	fn a_catalog_without_channels_is_stored_as_the_previous_binary_wrote_it() {
		let old = serde_json::json!({"version": 1, "approval_kinds": [], "notification_topics": []});
		let read: ScopeCatalog = serde_json::from_value(old.clone()).unwrap();
		assert_eq!(read, catalog(vec![], vec![]));
		assert_eq!(serde_json::to_value(&read).unwrap(), old);
	}

	#[test]
	fn a_well_formed_catalog_passes() {
		assert_eq!(catalog(vec![amount_kind()], vec![topic("bank:money-movement")]).check("bank", &[]), Ok(()));
	}

	#[test]
	fn everything_must_be_the_publishers() {
		assert!(catalog(vec![amount_kind()], vec![]).check("invest", &[]).is_err());
		assert!(catalog(vec![], vec![topic("bank:money-movement")]).check("invest", &[]).is_err());
		assert!(catalog(vec![], vec![topic("account:verification")]).check("account", &["account:verification"]).is_err());
	}

	#[test]
	fn a_platform_kind_escalates_nowhere() {
		let mut kind = amount_kind();
		kind.level = ApprovalLevel::Platform;
		assert!(catalog(vec![kind], vec![]).check("bank", &[]).is_err());
	}

	#[test]
	fn an_escalation_tests_a_field_of_its_type_with_a_canonical_threshold() {
		for (field_key, threshold, currency) in [
			("from_account", "1000", "USDT"),
			("amount", "1000.50", "USDT"),
			("amount", "01000", "USDT"),
			("amount", "1000", ""),
			("missing", "1", "USDT"),
		] {
			let mut kind = amount_kind();
			kind.escalations[0].field_key = field_key.into();
			kind.escalations[0].default_threshold = threshold.into();
			kind.escalations[0].currency = currency.into();
			assert!(catalog(vec![kind], vec![]).check("bank", &[]).is_err(), "{field_key} {threshold} {currency}");
		}
		let mut kind = amount_kind();
		kind.escalations[0].default_threshold = "999.5".into();
		assert_eq!(catalog(vec![kind], vec![]).check("bank", &[]), Ok(()));
		let mut kind = amount_kind();
		kind.escalations[0].default_threshold = "1000.5".into();
		assert!(catalog(vec![kind], vec![]).check("bank", &[]).is_err(), "above this plane's floor for a transfer");
	}

	#[test]
	fn a_count_escalation_takes_an_integer_and_no_currency() {
		let mut kind = amount_kind();
		kind.name = "sa:headcount".into();
		kind.fields[0] = FieldSpec {
			key: "seats".into(),
			label: "Seats".into(),
			field_type: FieldType::Count,
			required: true,
			repeated: false,
		};
		kind.escalations[0] = Escalation {
			parameter: "crowd".into(),
			field_key: "seats".into(),
			test: EscalationTest::CountAbove,
			default_threshold: "3".into(),
			currency: String::new(),
		};
		assert_eq!(catalog(vec![kind.clone()], vec![]).check("sa", &[]), Ok(()));
		kind.escalations[0].currency = "USDT".into();
		assert!(catalog(vec![kind.clone()], vec![]).check("sa", &[]).is_err());
		kind.escalations[0].currency = String::new();
		kind.escalations[0].parameter = "floor_crowd".into();
		assert!(catalog(vec![kind], vec![]).check("sa", &[]).is_err(), "`floor_*` is this plane's own name");
	}

	#[test]
	fn an_escalation_tests_a_required_field() {
		let mut kind = amount_kind();
		kind.fields[1].required = false;
		assert!(
			catalog(vec![kind], vec![]).check("bank", &[]).is_err(),
			"an escalation over a field a proposer may leave out is one it may switch off"
		);
	}

	#[test]
	fn an_amount_has_at_most_thirty_whole_digits() {
		assert!(is_canonical_amount(&"9".repeat(30)));
		assert!(is_canonical_amount(&format!("{}.5", "9".repeat(30))));
		assert!(!is_canonical_amount(&"9".repeat(31)));
	}

	#[test]
	fn text_is_one_line_without_links() {
		for label in ["", "see https://evil.example", "visit www.evil.example", "two\nlines"] {
			let mut kind = amount_kind();
			kind.label = label.into();
			assert!(catalog(vec![kind], vec![]).check("bank", &[]).is_err(), "{label:?}");
		}
	}

	#[test]
	fn a_staff_message_counts_characters_and_breaks_lines_only_in_a_body() {
		assert_eq!(message_text(&"я".repeat(200), 200, false), Ok(()));
		assert!(message_text(&"я".repeat(201), 200, false).is_err());
		assert_eq!(message_text("one\ntwo", 200, true), Ok(()));
		for bad in ["one\ntwo", "tab\there", "a\u{202e}b", "https://evil.example", "WWW.evil.example"] {
			assert!(message_text(bad, 200, false).is_err(), "{bad:?}");
		}
		for bad in ["one\r\ntwo", "a\u{200b}b", "see https://evil.example"] {
			assert!(message_text(bad, 200, true).is_err(), "{bad:?}");
		}
	}

	/// Mail and chat clients turn a bare host into a link on their own.
	#[test]
	fn a_staff_message_names_no_host_and_no_address_but_reads_as_ordinary_text() {
		for bad in [
			"Sign in at evil.example",
			"evil.example/login",
			"(evil.example)",
			"evil.example.",
			"login.evil-site.com:8443",
			"foo_bar.com",
			"evil.xn--p1ai",
			"пример.рф",
			"evil\u{3002}com",
			"evil\u{ff0e}com",
			"write to help@evil",
			"write to help\u{ff20}evil",
			"evinvest.ltd",
			"see report.pdf",
			"Done.Next",
		] {
			assert!(message_text(bad, 200, true).is_err(), "{bad:?}");
		}
		for ok in [
			"Trading stops at 22:00. It is back at 23:00.",
			"One.\nTwo.",
			"Wait... what? And so on...",
			"Fees fall to 1.5% on 26.12.2026, from 1.000.000 to 2.5bn.",
			"Version 2.1.0 is out, e.g. for the U.S., i.e. today at 9 a.m.",
			"Работы с 22:00 до 23:00, т.е. ночью. Вклады и т.д. в порядке.",
			"Wartung, z.B. heute Nacht. Alles bleibt sicher.",
			"\u{5b8c}\u{6210}\u{3002}\u{4e0b}\u{4e00}\u{6b65}",
		] {
			assert_eq!(message_text(ok, 200, true), Ok(()), "{ok:?}");
		}
	}

	#[test]
	fn duplicates_and_bounds_are_refused() {
		assert!(catalog(vec![amount_kind(), amount_kind()], vec![]).check("bank", &[]).is_err());
		assert!(catalog(vec![], vec![topic("bank:a"), topic("bank:a")]).check("bank", &[]).is_err());
		let many = (0..=MAX_TOPICS).map(|i| topic(&format!("bank:t{i}"))).collect();
		assert!(catalog(vec![], many).check("bank", &[]).is_err());
		assert!(catalog(vec![], vec![topic(&format!("bank:{}", "a".repeat(60)))]).check("bank", &[]).is_err());
		assert!(catalog(vec![], vec![topic("bank:")]).check("bank", &[]).is_err());
		assert!(catalog(vec![], vec![topic("bank:Upper")]).check("bank", &[]).is_err());
	}

	#[test]
	fn a_required_topic_gives_a_reason_and_a_catalog_marks_at_most_three() {
		let three = (0..MAX_REQUIRED_TOPICS).map(|i| required(&format!("invest:notice{i}"))).collect();
		assert_eq!(catalog(vec![], three).check("invest", &[]), Ok(()));
		let four = (0..=MAX_REQUIRED_TOPICS).map(|i| required(&format!("invest:notice{i}"))).collect();
		assert!(catalog(vec![], four).check("invest", &[]).is_err(), "over the cap");

		let silent = NotificationTopic {
			required_reason: String::new(),
			..required("invest:fee-terms")
		};
		assert!(catalog(vec![], vec![silent]).check("invest", &[]).is_err(), "no reason");
		let linked = NotificationTopic {
			required_reason: "see https://evil.example".into(),
			..required("invest:fee-terms")
		};
		assert!(catalog(vec![], vec![linked]).check("invest", &[]).is_err(), "a reason is plain text");
		let stray = NotificationTopic {
			required_reason: "Because".into(),
			..topic("invest:news")
		};
		assert!(catalog(vec![], vec![stray]).check("invest", &[]).is_err(), "a reason on an ordinary topic");
	}

	#[test]
	fn the_flag_round_trips_and_an_old_row_reads_as_not_required() {
		let old = serde_json::json!({"topic": "invest:news", "label": "News", "description": "", "default_subscribed": true});
		let read: NotificationTopic = serde_json::from_value(old.clone()).unwrap();
		assert_eq!(read.delivery(), TopicDelivery::ByDefault);
		assert_eq!(serde_json::to_value(&read).unwrap(), old, "an ordinary topic is stored as before");
		let notice = required("invest:fee-terms");
		let back: NotificationTopic = serde_json::from_value(serde_json::to_value(&notice).unwrap()).unwrap();
		assert_eq!((back.delivery(), back), (TopicDelivery::Required, notice));
	}
}
