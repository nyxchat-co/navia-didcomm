mod common;

use askar_storage::generate_raw_store_key;
use common::{remove_db, setup_messaging, URI};
use navia_didcomm::protocols::routing::try_parse_forward;
use navia_messaging::error::ErrorKind;
use navia_messaging::messaging::DidcommMessaging;
use navia_messaging::Message;
use serde_json::json;

#[tokio::test]
async fn a_routed_message_reaches_the_recipient_through_the_mediator() {
    let dbs = [
        "test_integration_alice.db",
        "test_integration_bob.db",
        "test_integration_mediator.db",
    ];
    let alice = setup_messaging(dbs[0]).await;
    let bob = setup_messaging(dbs[1]).await;
    let mediator = setup_messaging(dbs[2]).await;

    let mediator_did = mediator.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let alice_did = alice
        .generate_did(URI.to_owned(), vec![mediator_did.clone()])
        .await
        .unwrap();
    let bob_did = bob
        .generate_did(URI.to_owned(), vec![mediator_did])
        .await
        .unwrap();

    let msg = Message::build(
        "integration-1".to_owned(),
        "test/integration".to_owned(),
        json!({"message": "Hello through mediator!"}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .finalize();

    let packed = alice
        .pack_routed(&msg, &bob_did, &alice_did)
        .await
        .expect("Failed to pack message");
    assert_eq!(packed.service_endpoint, URI);

    let (mediator_msg, mediator_metadata) = mediator
        .unpack_any(&packed.frame)
        .await
        .expect("Mediator failed to unpack");
    assert_eq!(
        mediator_msg.type_,
        "https://didcomm.org/routing/2.0/forward"
    );
    assert_eq!(mediator_msg.id, packed.ack_id);
    assert!(mediator_metadata.encrypted);
    assert!(!mediator_metadata.sender_proven);
    assert_eq!(mediator_msg.from, None);

    let forwarded_msg = serde_json::to_string(
        &try_parse_forward(&mediator_msg)
            .expect("Failed to parse forward to Bob")
            .forwarded_msg,
    )
    .expect("Failed to serialize forwarded message");
    let (bob_msg, bob_metadata) = bob
        .unpack_proven(&forwarded_msg)
        .await
        .expect("Bob failed to unpack");

    assert_eq!(bob_msg.id, "integration-1");
    assert_eq!(bob_msg.type_, "test/integration");
    assert_eq!(bob_msg.from, Some(alice_did));
    assert_eq!(bob_msg.to, Some(vec![bob_did]));
    assert!(bob_metadata.encrypted);
    assert!(bob_metadata.sender_proven);

    dbs.into_iter().for_each(remove_db);
}

#[tokio::test]
async fn replies_keep_their_thread_ids() {
    let dbs = ["test_thread_alice.db", "test_thread_bob.db"];
    let alice = setup_messaging(dbs[0]).await;
    let bob = setup_messaging(dbs[1]).await;
    let alice_did = alice.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let bob_did = bob.generate_did(URI.to_owned(), vec![]).await.unwrap();

    let msg1 = Message::build(
        "thread-1".to_owned(),
        "test/thread".to_owned(),
        json!({"step": 1}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .finalize();
    let packed1 = alice
        .pack_direct(&msg1, &bob_did, &alice_did)
        .await
        .unwrap();
    let (unpacked1, _) = bob.unpack_proven(&packed1).await.unwrap();
    assert_eq!(unpacked1.id, "thread-1");
    assert!(unpacked1.thid.is_none());

    let msg2 = Message::build(
        "thread-2".to_owned(),
        "test/thread".to_owned(),
        json!({"step": 2}),
    )
    .to(alice_did.clone())
    .from(bob_did.clone())
    .thid("thread-1".to_owned())
    .finalize();
    let packed2 = bob.pack_direct(&msg2, &alice_did, &bob_did).await.unwrap();
    let (unpacked2, _) = alice.unpack_proven(&packed2).await.unwrap();
    assert_eq!(unpacked2.id, "thread-2");
    assert_eq!(unpacked2.thid, Some("thread-1".to_owned()));

    let msg3 = Message::build(
        "thread-3".to_owned(),
        "test/thread".to_owned(),
        json!({"step": 3}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .thid("thread-1".to_owned())
    .pthid("thread-2".to_owned())
    .finalize();
    let packed3 = alice
        .pack_direct(&msg3, &bob_did, &alice_did)
        .await
        .unwrap();
    let (unpacked3, _) = bob.unpack_proven(&packed3).await.unwrap();
    assert_eq!(unpacked3.id, "thread-3");
    assert_eq!(unpacked3.thid, Some("thread-1".to_owned()));
    assert_eq!(unpacked3.pthid, Some("thread-2".to_owned()));

    dbs.into_iter().for_each(remove_db);
}

#[tokio::test]
async fn a_frame_for_bob_is_not_readable_with_alices_keys() {
    let dbs = ["test_error_alice.db", "test_error_bob.db"];
    let alice = setup_messaging(dbs[0]).await;
    let bob = setup_messaging(dbs[1]).await;
    let alice_did = alice.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let bob_did = bob.generate_did(URI.to_owned(), vec![]).await.unwrap();

    let msg = Message::build(
        "test-error".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "test"}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .finalize();
    let packed_msg = alice.pack_direct(&msg, &bob_did, &alice_did).await.unwrap();

    let err = alice
        .unpack_proven(&packed_msg)
        .await
        .expect_err("Alice unpacked a message encrypted for Bob");

    assert_eq!(err.kind(), ErrorKind::SecretNotFound, "{err}");

    dbs.into_iter().for_each(remove_db);
}

#[tokio::test]
async fn dids_minted_before_a_reopen_stay_usable() {
    let db_path = "test_persistence.db";
    remove_db(db_path);
    let key = generate_raw_store_key(None).unwrap();

    let messaging = DidcommMessaging::provision_sqlite(db_path, key.clone())
        .await
        .unwrap();
    let did = messaging
        .generate_did(URI.to_owned(), vec![])
        .await
        .unwrap();
    drop(messaging);

    let messaging = DidcommMessaging::open_sqlite(db_path, key).await.unwrap();
    let new_did = messaging
        .generate_did(URI.to_owned(), vec![])
        .await
        .unwrap();
    let msg = Message::build(
        "persist-test".to_owned(),
        "test/v1".to_owned(),
        json!({"data": "test"}),
    )
    .to(new_did.clone())
    .from(did.clone())
    .finalize();

    // The sender's key was stored before the reopen, the recipient's after it.
    let frame = messaging
        .pack_direct(&msg, &new_did, &did)
        .await
        .expect("both DIDs' keys are in the store");
    messaging.unpack_proven(&frame).await.unwrap();

    remove_db(db_path);
}

#[tokio::test]
async fn messages_keep_flowing_one_after_another() {
    let dbs = ["test_sequential_alice.db", "test_sequential_bob.db"];
    let alice = setup_messaging(dbs[0]).await;
    let bob = setup_messaging(dbs[1]).await;
    let alice_did = alice.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let bob_did = bob.generate_did(URI.to_owned(), vec![]).await.unwrap();

    for i in 0..5 {
        let msg = Message::build(
            format!("sequential-{i}"),
            "test/sequential".to_owned(),
            json!({"number": i}),
        )
        .to(bob_did.clone())
        .from(alice_did.clone())
        .finalize();

        let packed = alice.pack_direct(&msg, &bob_did, &alice_did).await.unwrap();
        let (unpacked, _) = bob.unpack_proven(&packed).await.unwrap();

        assert_eq!(unpacked.id, format!("sequential-{i}"));
    }

    dbs.into_iter().for_each(remove_db);
}
