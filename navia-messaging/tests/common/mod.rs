//! Helpers the integration tests share.
// Every test binary compiles this module and uses a part of it.
#![allow(dead_code)]

use askar_storage::generate_raw_store_key;
use navia_messaging::messaging::DidcommMessaging;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const URI: &str = "http://example.com/didcomm";

/// Removes a test store and the `-shm` / `-wal` sidecars SQLite leaves beside it.
pub fn remove_db(path: impl AsRef<Path>) {
    let path = path.as_ref();
    let _ = std::fs::remove_file(path);
    for suffix in ["-shm", "-wal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(sidecar);
    }
}

/// A messaging instance on a new SQLite store at `path`.
pub async fn setup_messaging(path: &str) -> DidcommMessaging {
    remove_db(path);
    let key = generate_raw_store_key(None).expect("Error generating store key");
    DidcommMessaging::provision_sqlite(path, key)
        .await
        .expect("Failed to provision messaging")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}
