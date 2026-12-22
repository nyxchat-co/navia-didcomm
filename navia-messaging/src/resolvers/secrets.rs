use crate::askardb::AskarDB;
use crate::messaging::CATEGORY_SECRET;
use async_trait::async_trait;
use navia_didcomm::error::{Error, ErrorKind, Result};
use navia_didcomm::secrets::{Secret, SecretsResolver};
use std::sync::Arc;

pub struct AskarSecretsResolver {
    db: Arc<AskarDB>,
}

impl AskarSecretsResolver {
    pub fn new(db: Arc<AskarDB>) -> Self {
        Self { db }
    }
}

#[async_trait()]
impl SecretsResolver for AskarSecretsResolver {
    async fn get_secret(&self, secret_id: &str) -> Result<Option<Secret>> {
        // A store failure is I/O. navia-didcomm never raises IoError itself, so on an unpack this
        // kind means the store and InvalidState stays navia-didcomm's own.
        self.db
            .get(CATEGORY_SECRET, secret_id)
            .await
            .map_err(|err| Error::new(ErrorKind::IoError, err))
    }

    async fn find_secrets<'a>(&self, secret_ids: &'a [&'a str]) -> Result<Vec<&'a str>> {
        let mut found_secrets = Vec::new();

        for &secret_id in secret_ids {
            if self.get_secret(secret_id).await?.is_some() {
                found_secrets.push(secret_id);
            }
        }

        Ok(found_secrets)
    }
}
