mod common;

use askar_storage::generate_raw_store_key;
use common::remove_db;
use navia_messaging::askardb::AskarDB;
use navia_messaging::error::ErrorKind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct TestData {
    name: String,
    value: i32,
}

fn data(name: &str, value: i32) -> TestData {
    TestData {
        name: name.to_owned(),
        value,
    }
}

async fn in_memory_db() -> AskarDB {
    let key = generate_raw_store_key(None).expect("Error generating store key");
    AskarDB::provision_sqlite(":memory:", key)
        .await
        .expect("Failed to provision test database")
}

#[tokio::test]
async fn an_inserted_value_reads_back() {
    let db = in_memory_db().await;

    db.insert("test_category", "test_key", &data("test", 42))
        .await
        .expect("Failed to insert data");

    let retrieved = db.get("test_category", "test_key").await.unwrap();
    assert_eq!(retrieved, Some(data("test", 42)));
}

#[tokio::test]
async fn update_replaces_the_value() {
    let db = in_memory_db().await;
    db.insert("test_category", "test_key", &data("initial", 10))
        .await
        .unwrap();

    db.update("test_category", "test_key", &data("updated", 20))
        .await
        .expect("Failed to update data");

    let retrieved = db.get("test_category", "test_key").await.unwrap();
    assert_eq!(retrieved, Some(data("updated", 20)));
}

#[tokio::test]
async fn remove_deletes_the_value() {
    let db = in_memory_db().await;
    db.insert("test_category", "test_key", &data("to_remove", 99))
        .await
        .unwrap();

    db.remove("test_category", "test_key")
        .await
        .expect("Failed to remove data");

    let retrieved: Option<TestData> = db.get("test_category", "test_key").await.unwrap();
    assert_eq!(retrieved, None);
}

#[tokio::test]
async fn get_of_a_missing_key_is_none() {
    let db = in_memory_db().await;

    let retrieved: Option<TestData> = db.get("test_category", "nonexistent_key").await.unwrap();

    assert_eq!(retrieved, None);
}

#[tokio::test]
async fn one_key_holds_a_value_per_category() {
    let db = in_memory_db().await;
    db.insert("category1", "key", &data("category1", 1))
        .await
        .unwrap();
    db.insert("category2", "key", &data("category2", 2))
        .await
        .unwrap();

    let first: Option<TestData> = db.get("category1", "key").await.unwrap();
    let second: Option<TestData> = db.get("category2", "key").await.unwrap();

    assert_eq!(first, Some(data("category1", 1)));
    assert_eq!(second, Some(data("category2", 2)));
}

#[tokio::test]
async fn get_reports_malformed_for_a_truncated_entry() {
    let db = in_memory_db().await;

    // Stored values that end early, which serde reports as `Eof`.
    for (name, value) in [("truncated", &br#"{"name":"te"#[..]), ("empty", &b""[..])] {
        db.insert_entry("test_category", name, value).await.unwrap();

        let err = db
            .get::<TestData>("test_category", name)
            .await
            .expect_err(name);
        assert_eq!(err.kind(), ErrorKind::Malformed, "{name}: {err}");
    }
}

#[tokio::test]
async fn a_reopened_store_keeps_its_values() {
    let db_path = "test_reopen.db";
    remove_db(db_path);
    let key = generate_raw_store_key(None).expect("Error generating store key");

    let db = AskarDB::provision_sqlite(db_path, key.clone())
        .await
        .expect("Failed to provision database");
    db.insert("test_category", "test_key", &data("persistent", 123))
        .await
        .unwrap();
    drop(db);

    let db = AskarDB::open_sqlite(db_path, key)
        .await
        .expect("Failed to open database");
    let retrieved = db.get("test_category", "test_key").await.unwrap();
    assert_eq!(retrieved, Some(data("persistent", 123)));

    remove_db(db_path);
}

#[tokio::test]
async fn scan_category_returns_only_that_category() {
    let db = in_memory_db().await;
    db.insert_entry("cat_a", "one", b"first").await.unwrap();
    db.insert_entry("cat_a", "two", b"second").await.unwrap();
    db.insert_entry("cat_b", "three", b"third").await.unwrap();

    let mut got: Vec<(String, Vec<u8>)> = db
        .scan_category("cat_a")
        .await
        .expect("scan failed")
        .into_iter()
        .map(|e| (e.name.clone(), e.value.as_ref().to_vec()))
        .collect();
    got.sort();

    assert_eq!(
        got,
        vec![
            ("one".to_string(), b"first".to_vec()),
            ("two".to_string(), b"second".to_vec())
        ]
    );
    assert!(db.scan_category("missing").await.unwrap().is_empty());
}

#[tokio::test]
async fn scan_category_page_walks_a_category_in_pages() {
    let db = in_memory_db().await;
    for i in 0..7 {
        db.insert_entry("cat_a", &format!("k{i}"), b"v")
            .await
            .unwrap();
    }
    db.insert_entry("cat_b", "other", b"v").await.unwrap();

    let mut names = Vec::new();
    let mut sizes = Vec::new();
    let mut offset = 0;
    loop {
        let page = db.scan_category_page("cat_a", offset, 3).await.unwrap();
        sizes.push(page.len());
        offset += page.len() as u64;
        names.extend(page.into_iter().map(|e| e.name.clone()));
        if sizes.last() != Some(&3) {
            break;
        }
    }

    assert_eq!(sizes, vec![3, 3, 1]);
    assert_eq!(names, ["k0", "k1", "k2", "k3", "k4", "k5", "k6"]);
}

#[tokio::test]
async fn scan_category_page_edges() {
    let db = in_memory_db().await;
    db.insert_entry("cat", "a", b"1").await.unwrap();
    db.insert_entry("cat", "b", b"2").await.unwrap();

    assert!(db.scan_category_page("cat", 0, 0).await.unwrap().is_empty());
    assert!(db.scan_category_page("cat", 2, 5).await.unwrap().is_empty());
    assert!(db
        .scan_category_page("cat", u64::MAX, 5)
        .await
        .unwrap()
        .is_empty());
    assert!(db
        .scan_category_page("missing", 0, 5)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(db.scan_category_page("cat", 0, 100).await.unwrap().len(), 2);
}

#[tokio::test]
async fn scan_category_page_walk_that_removes_advances_by_the_kept() {
    let db = in_memory_db().await;
    for i in 0..10 {
        db.insert_entry("cat", &format!("k{i}"), b"v")
            .await
            .unwrap();
    }

    let mut seen = Vec::new();
    let mut offset = 0;
    loop {
        let page = db.scan_category_page("cat", offset, 4).await.unwrap();
        let len = page.len();
        for entry in page {
            seen.push(entry.name.clone());
            let n: usize = entry.name[1..].parse().unwrap();
            if n.is_multiple_of(2) {
                db.remove("cat", &entry.name).await.unwrap();
            } else {
                offset += 1;
            }
        }
        if len < 4 {
            break;
        }
    }

    assert_eq!(seen.len(), 10);
    let left = db.scan_category("cat").await.unwrap();
    assert_eq!(left.len(), 5);
}

#[tokio::test]
async fn get_error_text_does_not_quote_the_stored_value() {
    let db = in_memory_db().await;
    db.insert_entry("c", "k", b"TOPSECRETVALUE not json")
        .await
        .unwrap();

    let err = db.get::<TestData>("c", "k").await.unwrap_err();

    assert!(!format!("{err} {:?}", err.source).contains("TOPSECRET"));
}
