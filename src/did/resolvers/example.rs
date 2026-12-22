use async_trait::async_trait;

use crate::{
    did::{DIDDoc, DIDResolver},
    error::Result,
};

/// Allows resolve pre-defined did's for `example` and other methods.
pub struct ExampleDIDResolver {
    known_dids: Vec<DIDDoc>,
}

impl ExampleDIDResolver {
    /// Makes a resolver that knows exactly the given DID documents.
    ///
    /// # Arguments
    /// * `known_dids` - The documents `resolve` may return, looked up by `id`
    pub fn new(known_dids: Vec<DIDDoc>) -> Self {
        ExampleDIDResolver { known_dids }
    }
}

#[async_trait]
impl DIDResolver for ExampleDIDResolver {
    async fn resolve(&self, did: &str) -> Result<Option<DIDDoc>> {
        Ok(self.known_dids.iter().find(|ddoc| ddoc.id == did).cloned())
    }
}
