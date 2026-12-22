use askar_storage::generate_raw_store_key;
use navia_didcomm::protocols::routing::try_parse_forward;
use navia_messaging::messaging::DidcommMessaging;
use navia_messaging::Message;
use serde_json::json;
use std::fs::remove_file;

const ALICE_DB: &str = "alice.db";
const BOB_DB: &str = "bob.db";
const MEDIATOR_DB: &str = "mediator.db";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("Basic example");
    let uri = "http://messaging.com/message".to_owned();

    let alice = provision_messaging(ALICE_DB).await;
    let bob = provision_messaging(BOB_DB).await;
    let mediator = provision_messaging(MEDIATOR_DB).await;

    let mediator_did = mediator.generate_did(uri.clone(), vec![]).await.unwrap();
    let alice_did = alice
        .generate_did(uri.clone(), vec![mediator_did.clone()])
        .await
        .unwrap();
    let bob_did = bob
        .generate_did(uri.clone(), vec![mediator_did.clone()])
        .await
        .unwrap();

    println!("=====================\n\n");
    println!("ALICE DID: {alice_did}");
    println!("BOB DID: {bob_did}");
    println!("MEDIATOR DID: {mediator_did}");
    println!("=====================\n\n");

    sealed_sender_through_a_mediator(&alice, &bob, &mediator, &alice_did, &bob_did, &mediator_did)
        .await;

    for db in [ALICE_DB, BOB_DB, MEDIATOR_DB] {
        remove_file(db).expect("Error deleting");
    }
}

async fn provision_messaging(path: &str) -> DidcommMessaging {
    let _ = remove_file(path);
    let key = generate_raw_store_key(None).expect("Error generating store key");

    DidcommMessaging::provision_sqlite(path, key)
        .await
        .unwrap_or_else(|_| panic!("Error provisioning db: {path}"))
}

async fn sealed_sender_through_a_mediator(
    alice: &DidcommMessaging,
    bob: &DidcommMessaging,
    mediator: &DidcommMessaging,
    alice_did: &str,
    bob_did: &str,
    mediator_did: &str,
) {
    // --- Building message from ALICE to BOB ---
    let msg = Message::build(
        "example-1".to_owned(),
        "example/v1".to_owned(),
        json!("example-body"),
    )
    .to(bob_did.to_owned())
    .from(alice_did.to_owned())
    .finalize();

    // --- Packing: authcrypt for Bob, anoncrypted again, forwarded through the routing key ---
    // The time fields are stamped, the mediator that opens the forward finds no sender in it.
    let packed = alice
        .pack_routed(&msg, bob_did, alice_did)
        .await
        .expect("Unable to pack");

    println!("Forward id (the ACK id) is {}\n", packed.ack_id);
    println!("Alice delivers to {}\n", packed.service_endpoint);
    println!("Alice is sending message \n{}\n", packed.frame);

    // --- Unpacking message by the mediator, which may not read a sender ---
    let (forward, metadata) = mediator
        .unpack_any(&packed.frame)
        .await
        .expect("Unable to unpack");

    println!("Mediator received message is \n{forward:?}\n");
    println!("Mediator received message unpack metadata is \n{metadata:?}\n");

    // --- Forwarding message by the mediator ---
    let frame = serde_json::to_string(&try_parse_forward(&forward).unwrap().forwarded_msg).unwrap();

    println!("Mediator is forwarding message \n{frame}\n");

    // --- Unpacking message by Bob, which proves the sender ---
    let (msg, metadata) = bob.unpack_proven(&frame).await.expect("Unable to unpack");

    println!("Bob received message is \n{msg:?}\n");
    println!("Bob received message unpack metadata is \n{metadata:?}\n");

    // --- A frame for a party Alice talks to directly, such as her mediator, is not forwarded ---
    let hello = Message::build(
        "example-2".to_owned(),
        "example/v1".to_owned(),
        json!("hello mediator"),
    )
    .to(mediator_did.to_owned())
    .from(alice_did.to_owned())
    .finalize();
    let frame = alice
        .pack_direct(&hello, mediator_did, alice_did)
        .await
        .expect("Unable to pack");
    let (hello, metadata) = mediator
        .unpack_proven(&frame)
        .await
        .expect("Unable to unpack");

    println!("Mediator received message is \n{hello:?}\n");
    println!("Mediator received message unpack metadata is \n{metadata:?}\n");
}
