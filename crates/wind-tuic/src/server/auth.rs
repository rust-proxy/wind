use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use uuid::Uuid;
use wind_core::UserId;

/// Supplies TUIC password material for a UUID.
///
/// Return the identity to bind and the raw password bytes. The server
/// derives and checks the token. Returning `None` still runs the dummy
/// comparison and consumes an authentication attempt.
#[async_trait]
pub trait TuicAuthenticator: Send + Sync + 'static {
	async fn lookup(&self, uuid: &Uuid) -> Option<(UserId, Arc<[u8]>)>;
}

/// Static credentials. The raw UUID bytes identify each authenticated user.
#[derive(Default)]
pub struct StaticTuicAuth {
	users: HashMap<Uuid, Arc<[u8]>>,
}

impl StaticTuicAuth {
	pub fn new(users: HashMap<Uuid, Arc<[u8]>>) -> Self {
		Self { users }
	}

	/// Build from the existing `HashMap<Uuid, String>` password config.
	pub fn from_passwords(users: &HashMap<Uuid, String>) -> Self {
		Self {
			users: users.iter().map(|(uuid, pw)| (*uuid, Arc::from(pw.as_bytes()))).collect(),
		}
	}
}

#[async_trait]
impl TuicAuthenticator for StaticTuicAuth {
	async fn lookup(&self, uuid: &Uuid) -> Option<(UserId, Arc<[u8]>)> {
		self.users.get(uuid).map(|pw| (UserId::new(uuid.into_bytes()), pw.clone()))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn static_tuic_auth_lookup() {
		let uuid = Uuid::nil();
		let mut map = HashMap::new();
		map.insert(uuid, "secret".to_string());
		let auth = StaticTuicAuth::from_passwords(&map);

		let (user, pw) = auth.lookup(&uuid).await.unwrap();
		assert_eq!(user.as_bytes(), uuid.as_bytes());
		assert_eq!(&*pw, b"secret");
		// Unknown UUID returns None (server must still run the dummy compare).
		assert!(auth.lookup(&Uuid::from_u128(1)).await.is_none());
	}
}
