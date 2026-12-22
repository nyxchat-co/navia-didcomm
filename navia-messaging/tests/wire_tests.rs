//! The wire a Nyx client puts on the network: `pack_direct`, `pack_routed`, `unpack_proven` and
//! `unpack_any`, run through a mediator store and a recipient store.

mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::{now, remove_db, setup_messaging, URI};
use navia_didcomm::protocols::routing::try_parse_forward;
use navia_messaging::error::ErrorKind;
use navia_messaging::messaging::{DidcommMessaging, FRAME_TTL_SECS};
use navia_messaging::{Message, PackEncryptedOptions};
use serde_json::{json, Value};

const FORWARD_TYPE: &str = "https://didcomm.org/routing/2.0/forward";

/// Alice, Bob and a mediator, each with a store. Alice's and Bob's DIDs name the mediator as
/// their routing key; `bare_did` is a DID of Bob's without one.
struct Wire {
    dbs: [String; 3],
    alice: DidcommMessaging,
    alice_did: String,
    bob: DidcommMessaging,
    bob_did: String,
    bare_did: String,
    mediator: DidcommMessaging,
    mediator_did: String,
}

impl Wire {
    async fn setup(name: &str) -> Self {
        let dbs = ["alice", "bob", "mediator"].map(|who| format!("test_wire_{name}_{who}.db"));
        let alice = setup_messaging(&dbs[0]).await;
        let bob = setup_messaging(&dbs[1]).await;
        let mediator = setup_messaging(&dbs[2]).await;

        let mediator_did = mediator
            .generate_did(URI.to_owned(), vec![])
            .await
            .expect("Failed to generate the mediator DID");
        let alice_did = alice
            .generate_did(URI.to_owned(), vec![mediator_did.clone()])
            .await
            .expect("Failed to generate Alice's DID");
        let bob_did = bob
            .generate_did(URI.to_owned(), vec![mediator_did.clone()])
            .await
            .expect("Failed to generate Bob's DID");
        let bare_did = bob
            .generate_did(URI.to_owned(), vec![])
            .await
            .expect("Failed to generate Bob's DID without a routing key");

        Self {
            dbs,
            alice,
            alice_did,
            bob,
            bob_did,
            bare_did,
            mediator,
            mediator_did,
        }
    }

    /// A message from Alice to `to`, without time fields.
    fn msg(&self, id: &str, to: &str) -> Message {
        Message::build(
            id.to_owned(),
            "test/wire".to_owned(),
            json!({"text": "hello"}),
        )
        .to(to.to_owned())
        .from(self.alice_did.clone())
        .finalize()
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        for db in &self.dbs {
            remove_db(db);
        }
    }
}

/// The JSON of the one attachment of `forward`, which a mediator would deliver to `next`.
fn delivered(forward: &Message) -> Value {
    try_parse_forward(forward)
        .expect("the message is a forward")
        .forwarded_msg
}

/// The protected header of a JWE, decoded.
fn protected_header(jwe: &Value) -> Value {
    let protected = jwe["protected"]
        .as_str()
        .expect("the JWE has a protected header");
    let decoded = URL_SAFE_NO_PAD
        .decode(protected)
        .expect("the protected header is base64url");
    serde_json::from_slice(&decoded).expect("the protected header is JSON")
}

#[tokio::test]
async fn every_layer_of_a_frame_is_encrypted_over_x25519() {
    let wire = Wire::setup("x25519_epk").await;
    let msg = wire.msg("x25519-epk", &wire.bob_did);

    let packed = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    // The forward is anoncrypted to the mediator, the attachment anoncrypted to Bob.
    let outer: Value = serde_json::from_str(&packed.frame).expect("the frame is JSON");
    assert_eq!(protected_header(&outer)["alg"], "ECDH-ES+A256KW");
    assert_eq!(protected_header(&outer)["epk"]["crv"], "X25519");

    let (forward, _) = wire
        .mediator
        .unpack_any(&packed.frame)
        .await
        .expect("The mediator failed to unpack");
    let inner = delivered(&forward);
    assert_eq!(protected_header(&inner)["alg"], "ECDH-ES+A256KW");
    assert_eq!(protected_header(&inner)["epk"]["crv"], "X25519");

    let attachment = serde_json::to_string(&inner).expect("Failed to serialize");
    let (_, meta) = wire
        .bob
        .unpack_proven(&attachment)
        .await
        .expect("Bob failed to unpack");
    assert!(meta.sender_proven);
    // The routed authcrypt layer is sealed between the two X25519 keys.
    assert_eq!(
        meta.encrypted_from_kid,
        Some(format!("{}#key-2", wire.alice_did))
    );
    assert_eq!(
        meta.encrypted_to_kids,
        Some(vec![format!("{}#key-2", wire.bob_did)])
    );

    // `pack_direct` seals its authcrypt frame the same way, padded to another floor.
    let direct = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");
    let direct: Value = serde_json::from_str(&direct).expect("the frame is JSON");
    assert_eq!(protected_header(&direct)["alg"], "ECDH-1PU+A256KW");
    assert_eq!(protected_header(&direct)["epk"]["crv"], "X25519");
}

#[tokio::test]
async fn pack_routed_round_trips_through_a_mediator_and_a_recipient() {
    let wire = Wire::setup("round_trip").await;
    let msg = wire.msg("round-trip", &wire.bob_did);

    let packed = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");
    assert_eq!(packed.service_endpoint, URI);

    // The mediator opens the forward and learns the next hop, but no sender.
    let (forward, mediator_meta) = wire
        .mediator
        .unpack_any(&packed.frame)
        .await
        .expect("The mediator failed to unpack");
    assert_eq!(forward.type_, FORWARD_TYPE);
    assert_eq!(forward.body, json!({"next": wire.bob_did}));
    assert_eq!(forward.from, None);
    assert!(mediator_meta.encrypted);
    assert!(!mediator_meta.sender_proven);
    assert!(mediator_meta.encrypted_from_kid.is_none());
    assert_eq!(forward.attachments.as_ref().map(Vec::len), Some(1));

    // The recipient proves the sender from the attachment.
    let attachment = serde_json::to_string(&delivered(&forward)).expect("Failed to serialize");
    let (received, meta) = wire
        .bob
        .unpack_proven(&attachment)
        .await
        .expect("Bob failed to unpack");
    assert!(meta.sender_proven);
    assert_eq!(received.from.as_deref(), Some(wire.alice_did.as_str()));
    assert_eq!(received.id, "round-trip");
    assert_eq!(received.body, json!({"text": "hello"}));
    assert!(received.created_time.is_some());
    assert!(received.expires_time.is_some());
}

#[tokio::test]
async fn the_stored_attachment_has_no_sender_in_its_header() {
    let wire = Wire::setup("no_skid").await;
    let msg = wire.msg("no-skid", &wire.bob_did);

    let packed = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    // What the mediator reads is what it stores: the forward and its attachment.
    let envelope: Value = serde_json::from_str(&packed.frame).expect("the frame is JSON");
    let (forward, _) = wire
        .mediator
        .unpack_any(&packed.frame)
        .await
        .expect("The mediator failed to unpack");
    let stored = delivered(&forward);

    for (what, jwe) in [("forward envelope", &envelope), ("attachment", &stored)] {
        let header = protected_header(jwe);
        let header = header.as_object().expect("the header is an object");
        assert!(!header.contains_key("skid"), "{what} has a skid");
        assert!(!header.contains_key("apu"), "{what} has an apu");
        let alg = header["alg"].as_str().expect("the header names an alg");
        assert!(alg.starts_with("ECDH-ES"), "{what} is {alg}, not anoncrypt");
    }
}

#[tokio::test]
async fn ack_id_is_the_forward_id_the_mediator_reads() {
    let wire = Wire::setup("ack_id").await;
    let msg = wire.msg("ack-id", &wire.bob_did);

    let first = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");
    let second = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    for packed in [&first, &second] {
        let (forward, meta) = wire
            .mediator
            .unpack_any(&packed.frame)
            .await
            .expect("The mediator failed to unpack");
        assert_eq!(forward.id, packed.ack_id);
        assert_eq!(meta.message_ids.first(), Some(&packed.ack_id));
        assert_ne!(packed.ack_id, "ack-id", "the ack id is not the message id");
    }

    // A fresh forward every time, even for the same message.
    assert_ne!(first.ack_id, second.ack_id);
    assert_ne!(first.frame, second.frame);
}

#[tokio::test]
async fn unpack_any_returns_a_forward_whose_next_the_unpacker_holds_a_key_for() {
    let wire = Wire::setup("no_unwrap").await;

    // `next` is a DID in the mediator's own store, so the mediator could open the attachment.
    let held_did = wire
        .mediator
        .generate_did(URI.to_owned(), vec![wire.mediator_did.clone()])
        .await
        .expect("Failed to generate a DID in the mediator's store");
    let msg = wire.msg("no-unwrap", &held_did);
    let packed = wire
        .alice
        .pack_routed(&msg, &held_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    // unpack_any leaves the forward closed: its type, id and sender are the forward's.
    let (forward, meta) = wire
        .mediator
        .unpack_any(&packed.frame)
        .await
        .expect("The mediator failed to unpack");
    assert_eq!(forward.type_, FORWARD_TYPE);
    assert_eq!(forward.id, packed.ack_id);
    assert_eq!(forward.body, json!({"next": held_did}));
    assert_eq!(forward.from, None);
    assert!(!meta.re_wrapped_in_forward);
    assert!(!meta.sender_proven);
    assert_eq!(meta.message_ids, std::slice::from_ref(&packed.ack_id));

    // unpack_proven opens the same frame down to Alice's message.
    let (received, meta) = wire
        .mediator
        .unpack_proven(&packed.frame)
        .await
        .expect("unpack_proven failed to open the forward");
    assert_eq!(received.id, "no-unwrap");
    assert_eq!(received.from.as_deref(), Some(wire.alice_did.as_str()));
    assert!(meta.re_wrapped_in_forward);
    assert!(meta.sender_proven);
    assert_eq!(meta.message_ids, [packed.ack_id, "no-unwrap".to_owned()]);
}

#[tokio::test]
async fn pack_direct_to_a_did_with_routing_keys_emits_no_forward() {
    let wire = Wire::setup("direct").await;
    let msg = wire.msg("direct", &wire.bob_did);

    let frame = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    // Bob opens it himself: it is the message, not a forward to him.
    let (received, meta) = wire
        .bob
        .unpack_proven(&frame)
        .await
        .expect("Bob failed to unpack");
    assert_eq!(received.type_, "test/wire");
    assert_eq!(received.id, "direct");
    assert!(meta.sender_proven);
    assert_eq!(meta.message_ids, vec!["direct".to_owned()]);

    // The mediator holds no key for it.
    let err = wire
        .mediator
        .unpack_any(&frame)
        .await
        .expect_err("The mediator unpacked a frame for Bob");
    assert_eq!(err.kind(), ErrorKind::SecretNotFound, "{err}");
}

#[tokio::test]
async fn pack_direct_is_authcrypt_without_a_signature() {
    let wire = Wire::setup("authcrypt").await;
    let msg = wire.msg("authcrypt", &wire.mediator_did);

    let frame = wire
        .alice
        .pack_direct(&msg, &wire.mediator_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    let envelope: Value = serde_json::from_str(&frame).expect("the frame is JSON");
    let header = protected_header(&envelope);
    assert!(header["alg"].as_str().unwrap().starts_with("ECDH-1PU"));
    assert!(header.get("skid").is_some());

    let (received, meta) = wire
        .mediator
        .unpack_proven(&frame)
        .await
        .expect("The mediator failed to unpack");
    assert_eq!(received.id, "authcrypt");
    assert!(meta.sender_proven);
    assert!(meta.sign_from.is_none());
    assert!(meta.signed_message.is_none());
}

#[tokio::test]
async fn pack_routed_without_a_routing_key_is_not_routable() {
    let wire = Wire::setup("not_routable").await;
    let msg = wire.msg("not-routable", &wire.bare_did);

    let err = wire
        .alice
        .pack_routed(&msg, &wire.bare_did, &wire.alice_did)
        .await
        .expect_err("Packed routed for a DID without a routing key");
    assert_eq!(err.kind(), ErrorKind::NotRoutable, "{err}");
}

#[tokio::test]
async fn pack_routed_with_two_routing_keys_is_unsupported() {
    let wire = Wire::setup("two_keys").await;
    let second_mediator = setup_messaging("test_wire_two_keys_second.db").await;
    let second_did = second_mediator
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate the second mediator DID");
    let crowded_did = wire
        .bob
        .generate_did(URI.to_owned(), vec![wire.mediator_did.clone(), second_did])
        .await
        .expect("Failed to generate Bob's DID");
    let msg = wire.msg("two-keys", &crowded_did);

    let err = wire
        .alice
        .pack_routed(&msg, &crowded_did, &wire.alice_did)
        .await
        .expect_err("Packed routed for a DID with two routing keys");
    assert_eq!(err.kind(), ErrorKind::Unsupported, "{err}");

    remove_db("test_wire_two_keys_second.db");
}

#[tokio::test]
async fn unpack_proven_refuses_a_frame_without_a_proven_sender() {
    let wire = Wire::setup("anon").await;
    let msg = wire.msg("anon", &wire.bob_did);

    // Anoncrypt only: Alice does not authcrypt it.
    let (anon, _) = wire
        .alice
        .pack_encrypted(
            &msg,
            &[&wire.bob_did],
            None,
            &PackEncryptedOptions::no_forward(),
        )
        .await
        .expect("Failed to pack")
        .remove(0);
    let err = wire
        .bob
        .unpack_proven(&anon)
        .await
        .expect_err("unpack_proven accepted an anoncrypt-only frame");
    assert_eq!(err.kind(), ErrorKind::SenderNotProven, "{err}");

    // unpack_any reads it and strips what the sender claimed.
    let (received, meta) = wire
        .bob
        .unpack_any(&anon)
        .await
        .expect("unpack_any refused an anoncrypt-only frame");
    assert!(!meta.sender_proven);
    assert_eq!(received.from, None);

    // The forward of a routed frame has no sender either.
    let packed = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");
    let err = wire
        .mediator
        .unpack_proven(&packed.frame)
        .await
        .expect_err("unpack_proven accepted a forward");
    assert_eq!(err.kind(), ErrorKind::SenderNotProven, "{err}");
}

#[tokio::test]
async fn unpack_proven_refuses_an_expired_frame() {
    let wire = Wire::setup("expired").await;
    let t = now();
    let msg = Message::build(
        "expired".to_owned(),
        "test/wire".to_owned(),
        json!({"text": "late"}),
    )
    .to(wire.bob_did.clone())
    .from(wire.alice_did.clone())
    .created_time(t - 7200)
    .expires_time(t - 3600)
    .finalize();

    // The public pack functions do not make a frame every receiver refuses.
    let err = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect_err("pack_direct packed an expired message");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");
    let err = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect_err("pack_routed packed an expired message");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");

    // So the frame is built with the low-level pack.
    let (frame, _) = wire
        .alice
        .pack_encrypted(
            &msg,
            &[&wire.bob_did],
            Some(&wire.alice_did),
            &PackEncryptedOptions::no_forward(),
        )
        .await
        .expect("Failed to pack")
        .remove(0);
    let err = wire
        .bob
        .unpack_proven(&frame)
        .await
        .expect_err("unpack_proven accepted an expired frame");
    assert_eq!(err.kind(), ErrorKind::Expired, "{err}");
}

#[tokio::test]
async fn pack_refuses_a_message_created_beyond_the_skew() {
    let wire = Wire::setup("future").await;
    let t = now();
    let msg = Message::build(
        "future".to_owned(),
        "test/wire".to_owned(),
        json!({"text": "early"}),
    )
    .to(wire.bob_did.clone())
    .from(wire.alice_did.clone())
    .created_time(t + 2 * 86_400)
    .expires_time(t + 3 * 86_400)
    .finalize();

    let err = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect_err("pack_direct packed a message from the future");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");

    // A receiver tells it apart from an expired frame: its own kind, `NotYetValid`.
    let (frame, _) = wire
        .alice
        .pack_encrypted(
            &msg,
            &[&wire.bob_did],
            Some(&wire.alice_did),
            &PackEncryptedOptions::no_forward(),
        )
        .await
        .expect("Failed to pack")
        .remove(0);
    let err = wire
        .bob
        .unpack_proven(&frame)
        .await
        .expect_err("unpack_proven accepted a frame from the future");
    assert_eq!(err.kind(), ErrorKind::NotYetValid, "{err}");
}

#[tokio::test]
async fn pack_stamps_the_time_fields_when_absent_and_keeps_explicit_ones() {
    let wire = Wire::setup("stamp").await;
    let msg = wire.msg("stamp", &wire.bob_did);

    for routed in [false, true] {
        let before = now();
        let received = if routed {
            let packed = wire
                .alice
                .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
                .await
                .expect("Failed to pack");
            let (forward, _) = wire.mediator.unpack_any(&packed.frame).await.unwrap();
            let attachment = serde_json::to_string(&delivered(&forward)).unwrap();
            wire.bob.unpack_proven(&attachment).await.unwrap().0
        } else {
            let frame = wire
                .alice
                .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
                .await
                .expect("Failed to pack");
            wire.bob.unpack_proven(&frame).await.unwrap().0
        };
        let after = now();

        let created = received.created_time.expect("created_time is stamped");
        assert!((before..=after).contains(&created), "routed: {routed}");
        assert_eq!(received.expires_time, Some(created + FRAME_TTL_SECS));
    }
    assert_eq!(FRAME_TTL_SECS, 2_592_000);

    // Explicit times stay, and the caller's message is not changed.
    let t = now();
    let explicit = Message::build(
        "explicit".to_owned(),
        "test/wire".to_owned(),
        json!({"text": "hello"}),
    )
    .to(wire.bob_did.clone())
    .from(wire.alice_did.clone())
    .created_time(t - 60)
    .expires_time(t + 600)
    .finalize();
    let frame = wire
        .alice
        .pack_direct(&explicit, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");
    let (received, _) = wire.bob.unpack_proven(&frame).await.unwrap();
    assert_eq!(received.created_time, Some(t - 60));
    assert_eq!(received.expires_time, Some(t + 600));
    assert!(msg.created_time.is_none() && msg.expires_time.is_none());
}

#[tokio::test]
async fn pack_needs_the_message_to_name_its_sender() {
    let wire = Wire::setup("no_from").await;
    let msg = Message::build(
        "no-from".to_owned(),
        "test/wire".to_owned(),
        json!({"text": "hello"}),
    )
    .to(wire.bob_did.clone())
    .finalize();

    let err = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect_err("pack_direct packed a message without `from`");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");
}

#[tokio::test]
async fn debug_of_packed_prints_no_frame_id_or_endpoint() {
    let wire = Wire::setup("debug").await;
    let msg = wire.msg("debug", &wire.bob_did);

    let packed = wire
        .alice
        .pack_routed(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    let printed = format!("{packed:?}");
    assert!(!packed.ack_id.is_empty() && !packed.service_endpoint.is_empty());
    assert!(!printed.contains(&packed.ack_id), "{printed}");
    assert!(!printed.contains(&packed.service_endpoint), "{printed}");
    assert!(!printed.contains(&packed.frame), "{printed}");
    assert!(
        printed.contains(&packed.frame.len().to_string()),
        "{printed}"
    );
}

#[tokio::test]
async fn unpack_refuses_an_oversized_sender_did_in_apu_before_resolving_it() {
    let wire = Wire::setup("giant_apu").await;
    let msg = wire.msg("giant-apu", &wire.bob_did);
    let packed = wire
        .alice
        .pack_direct(&msg, &wire.bob_did, &wire.alice_did)
        .await
        .expect("Failed to pack");

    // The sender's key id is read from `apu` before anything is decrypted, so a header that names
    // a 48 KB did:peer reaches the resolver without a valid key behind it.
    let giant_kid = format!(
        "did:peer:2{}#key-1",
        ".Vz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V".repeat(1000)
    );
    assert!(giant_kid.len() > 48_000);
    let mut jwe: Value = serde_json::from_str(&packed).expect("the frame is JSON");
    let mut header = protected_header(&jwe);
    header["apu"] = json!(URL_SAFE_NO_PAD.encode(&giant_kid));
    if header.get("skid").is_some() {
        header["skid"] = json!(giant_kid);
    }
    jwe["protected"] = json!(URL_SAFE_NO_PAD.encode(header.to_string()));

    let started = std::time::Instant::now();
    let err = wire
        .bob
        .unpack_any(&jwe.to_string())
        .await
        .expect_err("a frame that names an oversized did:peer unpacked");
    assert_eq!(err.kind(), ErrorKind::DIDNotResolved, "{err}");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "took {:?}",
        started.elapsed()
    );
}
