use crate::error::{Error, Result};
use askar_storage::any::{into_any_backend, AnyBackend};
use askar_storage::backend::postgres::PostgresStoreOptions;
use askar_storage::backend::OrderBy;
use askar_storage::crypto::buffer::SecretBytes;
use askar_storage::entry::{Entry, EntryKind, EntryOperation};
use askar_storage::sqlite::SqliteStoreOptions;
use askar_storage::{Backend, BackendSession, ManageBackend, PassKey, StoreKeyMethod};
use serde::{Deserialize, Serialize};

pub struct AskarDB {
    backend: AnyBackend,
}

impl AskarDB {
    pub fn new(backend: AnyBackend) -> Self {
        Self { backend }
    }

    pub async fn provision(db_url: &str, key: PassKey<'_>) -> Result<Self> {
        let options = PostgresStoreOptions::new(db_url)?;
        let backend = options
            .provision_backend(StoreKeyMethod::RawKey, key, None, false)
            .await?;
        Ok(Self::new(into_any_backend(backend)))
    }

    pub async fn provision_sqlite(path: &str, key: PassKey<'_>) -> Result<Self> {
        SqliteStoreOptions::from_path(path)
            .provision(StoreKeyMethod::RawKey, key, None, false)
            .await
            .map(into_any_backend)
            .map(Self::new)
            .map_err(|err| err.into())
    }

    pub async fn open(db_url: &str, key: PassKey<'_>) -> Result<Self> {
        let options = PostgresStoreOptions::new(db_url)?;
        let backend = options
            .open_backend(Some(StoreKeyMethod::RawKey), key, None)
            .await?;
        Ok(Self::new(into_any_backend(backend)))
    }

    pub async fn open_sqlite(path: &str, key: PassKey<'_>) -> Result<Self> {
        SqliteStoreOptions::from_path(path)
            .open(Some(StoreKeyMethod::RawKey), key, None)
            .await
            .map(into_any_backend)
            .map(Self::new)
            .map_err(|err| err.into())
    }

    pub async fn get_entry(&self, category: &str, name: &str) -> Result<Option<Entry>> {
        let mut session = self.backend.session(None, false)?;
        session
            .fetch(EntryKind::Item, category, name, false)
            .await
            .map_err(|err| err.into())
    }

    /// Reads the entry `name` in `category` as JSON for `T`.
    ///
    /// # Errors
    ///
    /// - `Malformed`: the stored value is not JSON for `T`, including an empty or cut-off value.
    /// - `InvalidState`: the store failed.
    pub async fn get<T>(&self, category: &str, name: &str) -> Result<Option<T>>
    where
        for<'a> T: Deserialize<'a>,
    {
        self.get_entry(category, name)
            .await?
            .map(|entry| serde_json::from_slice(entry.value.as_ref()).map_err(Error::from))
            .transpose()
    }

    /// Returns every entry of `category`, with its name and stored value.
    ///
    /// Only items are returned (the kind the other methods write), whatever
    /// they hold, secrets included. A category without entries gives an empty
    /// list.
    ///
    /// # Errors
    ///
    /// - `InvalidState`: the store failed.
    pub async fn scan_category(&self, category: &str) -> Result<Vec<Entry>> {
        let mut session = self.backend.session(None, false)?;
        session
            .fetch_all(
                Some(EntryKind::Item),
                Some(category),
                None,
                None,
                None,
                false,
                false,
            )
            .await
            .map_err(|err| err.into())
    }

    /// Returns up to `limit` entries of `category`, skipping the first
    /// `offset`, in the store's row order (insertion order, a replaced value
    /// keeps its place).
    ///
    /// Memory stays bounded by `limit`, whatever the category holds. A page
    /// shorter than `limit` is the last one. Walk a category by adding the
    /// number of entries a page returned to `offset`; when the walk removes
    /// entries as it goes, add only the number it kept, since the rows behind
    /// a removed one move up. Rows written or removed by someone else during
    /// the walk can make it skip or repeat an entry, so a caller that must
    /// see every row walks again. `limit` of 0 gives an empty page.
    ///
    /// # Errors
    ///
    /// - `InvalidState`: the store failed.
    pub async fn scan_category_page(
        &self,
        category: &str,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<Entry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let mut scan = self
            .backend
            .scan(
                None,
                Some(EntryKind::Item),
                Some(category.to_owned()),
                None,
                Some(offset),
                Some(i64::from(limit)),
                Some(OrderBy::Id),
                false,
            )
            .await?;
        let mut page = Vec::new();
        while let Some(batch) = scan.fetch_next().await? {
            page.extend(batch);
        }
        Ok(page)
    }

    /// Runs one write `operation` on the item `name` in `category` in its own transaction.
    async fn write(
        &self,
        operation: EntryOperation,
        category: &str,
        name: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        let mut session = self.backend.session(None, true)?;
        session
            .update(
                EntryKind::Item,
                operation,
                category,
                name,
                value,
                None,
                None,
            )
            .await?;
        session.close(true).await.map_err(|err| err.into())
    }

    pub async fn insert_entry(&self, category: &str, name: &str, value: &[u8]) -> Result<()> {
        self.write(EntryOperation::Insert, category, name, Some(value))
            .await
    }

    pub async fn insert<T: Serialize>(&self, category: &str, name: &str, value: &T) -> Result<()> {
        self.insert_entry(category, name, &serialize(value)?).await
    }

    pub async fn update_entry(&self, category: &str, name: &str, value: &[u8]) -> Result<()> {
        self.write(EntryOperation::Replace, category, name, Some(value))
            .await
    }

    pub async fn update<T: Serialize>(&self, category: &str, name: &str, value: &T) -> Result<()> {
        self.update_entry(category, name, &serialize(value)?).await
    }

    pub async fn remove(&self, category: &str, name: &str) -> Result<()> {
        self.write(EntryOperation::Remove, category, name, None)
            .await
    }
}

/// Serialises `value` into a buffer that is wiped when it is dropped, so a private key in `value`
/// leaves no plain copy behind, however long the JSON grows.
fn serialize<T: Serialize>(value: &T) -> Result<SecretBytes> {
    /// Appends to a [`SecretBytes`], which moves its content into a new wiped buffer when it grows.
    struct Wiping(SecretBytes);

    impl std::io::Write for Wiping {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut out = Wiping(SecretBytes::with_capacity(512));
    serde_json::to_writer(&mut out, value)?;
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_keeps_the_json_of_a_value_that_outgrows_the_first_buffer() {
        let value = serde_json::json!({"kty": "OKP", "d": "x".repeat(5_000), "n": 1.5});

        let wiped: SecretBytes = serialize(&value).unwrap();

        assert_eq!(&*wiped, serde_json::to_vec(&value).unwrap().as_slice());
    }
}
