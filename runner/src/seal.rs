//! Secrets this plane has to read back, at rest: AES-256-GCM under a key it holds, each blob
//! bound by its caller to the row and slot it was written for.
//!
//! The binding is the AEAD's associated data, chosen by each user of a key and prefixed with
//! that user's own domain string: a blob copied onto another row, account or slot does not
//! open, and a row that does not open is an error, never a wrong answer.

use color_eyre::eyre::{Context, ensure};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

/// The envelope's first byte. A second key or cipher is a new version beside this one.
const VERSION: u8 = 1;

pub struct SealKey(LessSafeKey);

impl SealKey {
	/// `var` names the file: 32 random bytes, standard base64, alone in it.
	pub fn from_file(var: &str, path: &str) -> color_eyre::Result<Self> {
		use base64::{Engine, engine::general_purpose::STANDARD};
		let raw = std::fs::read_to_string(path).with_context(|| format!("{var} {path:?} is not readable"))?;
		let bytes = STANDARD.decode(raw.trim()).with_context(|| format!("{var} does not hold standard base64"))?;
		ensure!(bytes.len() == 32, "{var} must hold 32 bytes, it holds {}", bytes.len());
		Ok(Self(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bytes).expect("32 bytes is an AES-256 key"))))
	}

	pub(crate) fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
		let mut nonce = [0u8; NONCE_LEN];
		getrandom::fill(&mut nonce).expect("CSPRNG unavailable");
		let mut sealed = plaintext.to_vec();
		self.0
			.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut sealed)
			.expect("AES-GCM seals any length this plane writes");
		[&[VERSION][..], &nonce, &sealed].concat()
	}

	/// `None` for a blob that is not this key's under this binding.
	pub(crate) fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
		let (&version, rest) = sealed.split_first()?;
		if version != VERSION || rest.len() < NONCE_LEN {
			return None;
		}
		let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
		let mut buffer = ciphertext.to_vec();
		let plain = self.0.open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, Aad::from(aad), &mut buffer).ok()?;
		Some(plain.to_vec())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn key(byte: u8) -> SealKey {
		SealKey(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[byte; 32]).unwrap()))
	}

	#[test]
	fn a_blob_opens_only_under_its_own_binding_and_key() {
		let sealed = key(7).seal(b"row-a", b"secret");
		assert_eq!(key(7).open(b"row-a", &sealed).as_deref(), Some(&b"secret"[..]));
		assert!(key(7).open(b"row-b", &sealed).is_none(), "another binding");
		let mut flipped = sealed.clone();
		*flipped.last_mut().unwrap() ^= 1;
		assert!(key(7).open(b"row-a", &flipped).is_none(), "tampered");
		assert!(key(8).open(b"row-a", &sealed).is_none(), "another key");
	}
}
