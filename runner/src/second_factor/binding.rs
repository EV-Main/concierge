//! What a factor's sealed material is bound to: a blob copied onto another row, another
//! account or another kind does not open.

use domain::users::UserId;
use uuid::Uuid;

use super::FactorKind;

const DOMAIN: &[u8] = b"concierge.second_factor.v1";

/// A factor's material, as sealed.
pub enum Material {}

/// The row a blob belongs to.
pub(crate) struct Binding {
	pub factor: Uuid,
	pub user: UserId,
	pub kind: FactorKind,
}

impl ev::accounts_server::Binding for Binding {
	type Kind = Material;

	fn aad(&self) -> Vec<u8> {
		let kind: &'static str = self.kind.into();
		[DOMAIN, self.factor.as_bytes(), self.user.raw().as_bytes(), kind.as_bytes()].concat()
	}
}

#[cfg(test)]
mod tests {
	use ev::accounts_server::Binding as _;

	use super::*;

	#[test]
	fn the_binding_names_factor_account_and_kind() {
		let (factor, user) = (Uuid::new_v4(), Uuid::new_v4());
		let binding = |factor, user| Binding {
			factor,
			user: UserId::from_raw(user),
			kind: FactorKind::Totp,
		};
		let aad = binding(factor, user).aad();
		assert_eq!(
			aad,
			[DOMAIN, factor.as_bytes(), user.as_bytes(), b"totp"].concat(),
			"unchanged since 0048, or every sealed factor stops opening"
		);
		assert_ne!(aad, binding(Uuid::new_v4(), user).aad(), "another factor");
		assert_ne!(aad, binding(factor, Uuid::new_v4()).aad(), "another account");
	}
}
