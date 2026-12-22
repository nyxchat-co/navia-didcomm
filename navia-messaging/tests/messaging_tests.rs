mod common;

use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use askar_storage::generate_raw_store_key;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::{now, remove_db, setup_messaging, URI};
use navia_messaging::askardb::AskarDB;
use navia_messaging::error::{Error, ErrorKind};
use navia_messaging::messaging::DidcommMessaging;
use navia_messaging::resolvers::did::AskarDIDResolver;
use navia_messaging::resolvers::secrets::AskarSecretsResolver;
use navia_messaging::{Message, PackEncryptedOptions, PadFloor};
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test]
async fn generate_did_mints_an_ed25519_key_and_an_x25519_key_agreement_key() {
    use navia_didcomm::did::{DIDResolver, VerificationMethodType};
    use navia_didcomm::secrets::{SecretMaterial, SecretsResolver};

    let db_path = "test_generate_did_keys.db";
    let messaging = setup_messaging(db_path).await;
    let did = messaging
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate DID");

    // did:peer:2.V<Ed25519>.E<X25519>.S<service>
    let parts: Vec<&str> = did.split('.').collect();
    assert_eq!(parts.len(), 4, "{did}");
    assert!(parts[1].starts_with("Vz6Mk"), "{did}");
    assert!(parts[2].starts_with("Ez6LS"), "{did}");
    assert!(parts[3].starts_with('S'), "{did}");

    // The store holds the private keys under #key-1 and #key-2, as JWKs.
    let secrets = AskarSecretsResolver::new(messaging.db.clone());
    for (fragment, crv) in [("#key-1", "Ed25519"), ("#key-2", "X25519")] {
        let secret = secrets
            .get_secret(&format!("{did}{fragment}"))
            .await
            .expect("Failed to read the secret")
            .unwrap_or_else(|| panic!("no secret for {fragment}"));
        let SecretMaterial::JWK { private_key_jwk } = &secret.secret_material else {
            panic!("{fragment} is not a JWK");
        };
        assert_eq!(private_key_jwk["kty"], "OKP", "{fragment}");
        assert_eq!(private_key_jwk["crv"], crv, "{fragment}");
        assert!(private_key_jwk["d"].is_string(), "{fragment}");
        assert!(private_key_jwk["x"].is_string(), "{fragment}");
        assert!(private_key_jwk.get("y").is_none(), "{fragment}");
    }

    // The document agrees on keys through #key-2.
    let resolver = AskarDIDResolver::new(
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("Failed to create the DID resolver"),
    );
    let doc = resolver
        .resolve(&did)
        .await
        .expect("Failed to resolve")
        .expect("The DID resolved to nothing");
    assert_eq!(doc.key_agreement, vec![format!("{did}#key-2")]);
    let key_agreement = doc
        .verification_method
        .iter()
        .find(|vm| vm.id == format!("{did}#key-2"))
        .expect("The document lacks #key-2");
    assert!(matches!(
        key_agreement.type_,
        VerificationMethodType::X25519KeyAgreementKey2020
    ));

    remove_db(db_path);
}

#[tokio::test]
async fn generate_did_mints_a_did_peer_with_or_without_routing_keys() {
    let db_path = "test_generate_did.db";
    let messaging = setup_messaging(db_path).await;

    for routing_keys in [vec![], vec!["did:peer:2.Vz6MkuZRouting".to_owned()]] {
        let did = messaging
            .generate_did(URI.to_owned(), routing_keys)
            .await
            .expect("Failed to generate DID");

        assert!(did.starts_with("did:peer:2."), "{did}");
    }

    remove_db(db_path);
}

#[tokio::test]
async fn pack_direct_and_unpack_proven_round_trip() {
    let alice_db = "test_alice_pack_unpack.db";
    let bob_db = "test_bob_pack_unpack.db";

    let alice = setup_messaging(alice_db).await;
    let bob = setup_messaging(bob_db).await;

    let alice_did = alice
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Alice DID");
    let bob_did = bob
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Bob DID");

    let msg = Message::build(
        "test-1".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "Hello Bob!"}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .finalize();

    let packed_msg = alice
        .pack_direct(&msg, &bob_did, &alice_did)
        .await
        .expect("Failed to pack message");

    let (unpacked_msg, unpack_metadata) = bob
        .unpack_proven(&packed_msg)
        .await
        .expect("Failed to unpack message");

    assert_eq!(unpacked_msg.id, "test-1");
    assert_eq!(unpacked_msg.type_, "test/v1");
    assert_eq!(unpacked_msg.from, Some(alice_did));
    assert_eq!(unpacked_msg.to, Some(vec![bob_did]));

    assert!(unpack_metadata.encrypted);
    assert!(unpack_metadata.sender_proven);

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn an_anoncrypt_frame_needs_unpack_any() {
    let alice_db = "test_alice_anon.db";
    let bob_db = "test_bob_anon.db";

    let alice = setup_messaging(alice_db).await;
    let bob = setup_messaging(bob_db).await;

    let bob_did = bob
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Bob DID");

    let msg = Message::build(
        "test-anon".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "Anonymous message"}),
    )
    .to(bob_did.clone())
    .finalize();

    let results = alice
        .pack_encrypted(&msg, &[&bob_did], None, &PackEncryptedOptions::no_forward())
        .await
        .expect("Failed to pack anonymous message");

    let (packed_msg, pack_metadata) = &results[0];

    assert!(pack_metadata.from_kid.is_none());

    // Bob refuses it where a sender is required and reads it where an anonymous one is allowed
    let err = unpack_error(&bob, packed_msg).await;
    assert_eq!(err.kind(), ErrorKind::SenderNotProven, "{err}");

    let (unpacked_msg, unpack_metadata) = bob
        .unpack_any(packed_msg)
        .await
        .expect("Failed to unpack message");

    assert!(unpack_metadata.encrypted);
    assert!(unpack_metadata.anonymous_sender);
    assert!(!unpack_metadata.sender_proven);
    assert_eq!(unpacked_msg.from, None);

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn add_secret_stores_the_secret_under_its_id() {
    use navia_didcomm::secrets::{SecretMaterial, SecretType};
    use navia_messaging::messaging::CATEGORY_SECRET;
    use navia_messaging::Secret;

    let db_path = "test_add_secret.db";
    let messaging = setup_messaging(db_path).await;

    let secret = Secret {
        id: "test-key-1".to_string(),
        type_: SecretType::JsonWebKey2020,
        secret_material: SecretMaterial::JWK {
            private_key_jwk: json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "test_x_value",
                "d": "test_d_value"
            }),
        },
    };

    messaging
        .add_secret(&secret)
        .await
        .expect("Failed to add secret");

    let stored: Option<Secret> = messaging
        .db
        .get(CATEGORY_SECRET, "test-key-1")
        .await
        .expect("Failed to read the secret back");
    assert_eq!(
        stored.map(|secret| secret.id),
        Some("test-key-1".to_owned())
    );

    remove_db(db_path);
}

#[tokio::test]
async fn one_frame_opens_for_every_recipient() {
    let alice_db = "test_alice_multi.db";
    let bob_db = "test_bob_multi.db";
    let carol_db = "test_carol_multi.db";

    let alice = setup_messaging(alice_db).await;
    let bob = setup_messaging(bob_db).await;
    let carol = setup_messaging(carol_db).await;

    let alice_did = alice.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let bob_did = bob.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let carol_did = carol.generate_did(URI.to_owned(), vec![]).await.unwrap();

    let msg = Message::build(
        "test-multi".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "Message to multiple people"}),
    )
    .to(bob_did.clone())
    .to(carol_did.clone())
    .from(alice_did.clone())
    .created_time(now())
    .expires_time(now() + 3600)
    .finalize();

    let results = alice
        .pack_encrypted(
            &msg,
            &[&bob_did, &carol_did],
            Some(&alice_did),
            &PackEncryptedOptions {
                pad: Some(PadFloor::Peer),
                ..PackEncryptedOptions::no_forward()
            },
        )
        .await
        .expect("Failed to pack for Bob");

    assert_eq!(1, results.len());

    let (packed_msg, pack_metadata) = &results[0];

    // A key id is its DID and a fragment: "did:peer:...#key-1".
    assert_eq!(2, pack_metadata.to_kids.len());
    let recipient_dids: Vec<String> = pack_metadata
        .to_kids
        .iter()
        .map(|kid| kid.split('#').next().unwrap_or("").to_string())
        .collect();

    assert!(recipient_dids.contains(&bob_did));
    assert!(recipient_dids.contains(&carol_did));

    let (unpacked_bob, _) = bob
        .unpack_proven(packed_msg)
        .await
        .expect("Bob failed to unpack");

    assert_eq!(unpacked_bob.id, "test-multi");

    let (unpacked_carol, _) = carol
        .unpack_proven(packed_msg)
        .await
        .expect("Carol failed to unpack");

    assert_eq!(unpacked_carol.id, "test-multi");

    remove_db(alice_db);
    remove_db(bob_db);
    remove_db(carol_db);
}

#[tokio::test]
async fn attachments_survive_a_round_trip() {
    use navia_messaging::Attachment;

    let alice_db = "test_alice_attach.db";
    let bob_db = "test_bob_attach.db";

    let alice = setup_messaging(alice_db).await;
    let bob = setup_messaging(bob_db).await;

    let alice_did = alice.generate_did(URI.to_owned(), vec![]).await.unwrap();
    let bob_did = bob.generate_did(URI.to_owned(), vec![]).await.unwrap();

    let attachment = Attachment::json(json!({
        "data": "attachment content"
    }))
    .finalize();

    let msg = Message::build(
        "test-attach".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "Message with attachment"}),
    )
    .to(bob_did.clone())
    .from(alice_did.clone())
    .attachment(attachment)
    .finalize();

    let packed_msg = alice
        .pack_direct(&msg, &bob_did, &alice_did)
        .await
        .expect("Failed to pack");

    let (unpacked_msg, _) = bob
        .unpack_proven(&packed_msg)
        .await
        .expect("Failed to unpack");

    assert_eq!(unpacked_msg.attachments.map(|a| a.len()), Some(1));

    remove_db(alice_db);
    remove_db(bob_db);
}

/// Unpacks `frame` and hands back the error, failing the test if the frame is accepted.
async fn unpack_error(messaging: &DidcommMessaging, frame: &str) -> Error {
    match messaging.unpack_proven(frame).await {
        Ok(_) => panic!("unpack accepted {frame:?}"),
        Err(err) => err,
    }
}

#[tokio::test]
async fn unpack_reports_malformed_for_a_frame_that_is_not_didcomm() {
    let db_path = "test_kind_malformed.db";
    let bob = setup_messaging(db_path).await;
    bob.generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Bob DID");

    for frame in [
        "{not json",
        r#"{"protected":"eyJ","ciphertext":"abc"}"#,
        "authentication required",
    ] {
        let err = unpack_error(&bob, frame).await;
        assert_eq!(err.kind(), ErrorKind::Malformed, "{frame:?}: {err}");
    }

    remove_db(db_path);
}

/// Alice and Bob, each with a store and a DID, and a message from Alice to Bob.
struct AliceToBob {
    alice: DidcommMessaging,
    alice_did: String,
    bob: DidcommMessaging,
    bob_did: String,
    msg: Message,
}

impl AliceToBob {
    async fn setup(alice_db: &str, bob_db: &str, id: &str) -> Self {
        let alice = setup_messaging(alice_db).await;
        let bob = setup_messaging(bob_db).await;

        let alice_did = alice
            .generate_did(URI.to_owned(), vec![])
            .await
            .expect("Failed to generate Alice DID");
        let bob_did = bob
            .generate_did(URI.to_owned(), vec![])
            .await
            .expect("Failed to generate Bob DID");

        let msg = Message::build(
            id.to_owned(),
            "test/v1".to_owned(),
            json!({"content": "from Alice to Bob"}),
        )
        .to(bob_did.clone())
        .from(alice_did.clone())
        .created_time(now())
        .expires_time(now() + 3600)
        .finalize();

        Self {
            alice,
            alice_did,
            bob,
            bob_did,
            msg,
        }
    }

    /// Packs the message for Bob without a forward: authcrypted from Alice when `authenticated`,
    /// anoncrypted otherwise.
    async fn pack(&self, authenticated: bool) -> String {
        let (frame, _) = self
            .alice
            .pack_encrypted(
                &self.msg,
                &[&self.bob_did],
                authenticated.then_some(self.alice_did.as_str()),
                &PackEncryptedOptions::no_forward(),
            )
            .await
            .expect("Failed to pack")
            .into_iter()
            .next()
            .expect("pack returned no frame");
        frame
    }
}

/// Sets the top-level `field` of a JSON frame to `value`.
fn with_field(frame: &str, field: &str, value: Value) -> String {
    let mut frame: Value = serde_json::from_str(frame).expect("the frame is JSON");
    frame[field] = value;
    frame.to_string()
}

/// Decodes the base64url protected header at `pointer` in a JSON frame, lets `edit` change it and
/// encodes it back. The frame is not re-encrypted or re-signed.
fn with_protected_header(frame: &str, pointer: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut frame: Value = serde_json::from_str(frame).expect("the frame is JSON");
    let slot = frame
        .pointer_mut(pointer)
        .expect("the frame has a protected header there");
    let decoded = URL_SAFE_NO_PAD
        .decode(slot.as_str().expect("the protected header is a string"))
        .expect("the protected header is base64url");
    let mut header: Value = serde_json::from_slice(&decoded).expect("the protected header is JSON");
    edit(&mut header);
    *slot = URL_SAFE_NO_PAD.encode(header.to_string()).into();
    frame.to_string()
}

/// The key id of a did:key over `key`, behind the multicodec prefix `codec`.
fn did_key_kid(codec: &[u8], key: &[u8]) -> String {
    let multibase = format!("z{}", bs58::encode([codec, key].concat()).into_string());
    format!("did:key:{multibase}#{multibase}")
}

#[tokio::test]
async fn unpack_reports_malformed_for_truncated_json() {
    let alice_db = "test_kind_truncated_alice.db";
    let bob_db = "test_kind_truncated_bob.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-truncated").await;
    let anoncrypt = pair.pack(false).await;
    let authcrypt = pair.pack(true).await;

    // JSON that ends early (a serde `Eof`), in the frame or in its protected header.
    let cut_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ECDH-ES+A256KW","#);
    let mut frames = vec![String::new(), r#"{"protected":"#.to_string()];
    for frame in [&anoncrypt, &authcrypt] {
        assert!(frame.is_ascii());
        frames.push(frame[..frame.len() / 2].to_string());
        frames.push(with_field(frame, "protected", cut_header.clone().into()));
    }

    for frame in frames {
        let err = unpack_error(&pair.bob, &frame).await;
        assert_eq!(err.kind(), ErrorKind::Malformed, "{frame:?}: {err}");
    }

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn unpack_reports_malformed_for_a_tampered_envelope() {
    let alice_db = "test_kind_tampered_alice.db";
    let bob_db = "test_kind_tampered_bob.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-tampered").await;
    let anoncrypt = pair.pack(false).await;
    let authcrypt = pair.pack(true).await;

    // A signed frame, packed through the resolvers a store uses.
    let did_resolver = AskarDIDResolver::new(
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("Failed to create the DID resolver"),
    );
    let secrets_resolver = AskarSecretsResolver::new(pair.alice.db.clone());
    let (signed, _) = pair
        .msg
        .pack_signed(&pair.alice_did, &did_resolver, &secrets_resolver)
        .await
        .expect("Failed to sign");

    // Faults of the envelope a sender controls.
    let frames = [
        (
            // apu names a sender key, which anoncrypt does not have.
            "anoncrypt with apu",
            with_protected_header(&anoncrypt, "/protected", |header| {
                header["apu"] = URL_SAFE_NO_PAD
                    .encode(format!("{}#key-2", pair.alice_did))
                    .into();
            }),
        ),
        (
            // ECDH-1PU derives the key over the tag, which fits only up to 124 bytes.
            "authcrypt with a 125-byte tag",
            with_field(&authcrypt, "tag", URL_SAFE_NO_PAD.encode([0u8; 125]).into()),
        ),
        (
            // Alice signs with an Ed25519 key.
            "signature alg ES256 for an Ed25519 signer",
            with_protected_header(&signed, "/signatures/0/protected", |header| {
                header["alg"] = "ES256".into();
            }),
        ),
    ];

    for (case, frame) in frames {
        let err = unpack_error(&pair.bob, &frame).await;
        assert_eq!(err.kind(), ErrorKind::Malformed, "{case}: {err}");
    }

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn unpack_keeps_the_kind_of_a_failed_sender_resolution() {
    let alice_db = "test_kind_sender_alice.db";
    let bob_db = "test_kind_sender_bob.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-sender").await;
    let authcrypt = pair.pack(true).await;

    // An authcrypt sender DID that does not resolve, or whose document this crate's resolver
    // cannot map, keeps the resolver's kind. did-peer implements only numalgo 0 and 2, so a
    // numalgo 4 DID does not resolve. did:key checks only the key length, so both did:key documents resolve, and the
    // resolver then refuses them: a secp256k1 key has no type here, and the P-256 bytes are not a
    // valid key. A sender key the document does not list stays DIDUrlNotFound.
    let cases = [
        (
            "did:peer:4nobody#key-1".to_string(),
            ErrorKind::DIDNotResolved,
        ),
        (
            did_key_kid(&[0xe7, 0x01], &[0x02; 33]),
            ErrorKind::Unsupported,
        ),
        (
            did_key_kid(&[0x80, 0x24], &[0xff; 33]),
            ErrorKind::Malformed,
        ),
        (
            format!("{}#key-9", pair.alice_did),
            ErrorKind::DIDUrlNotFound,
        ),
    ];

    for (kid, expected) in cases {
        let frame = with_sender_kid(&authcrypt, &kid);
        let err = unpack_error(&pair.bob, &frame).await;
        assert_eq!(err.kind(), expected, "{kid}: {err}");
    }

    remove_db(alice_db);
    remove_db(bob_db);
}

/// The key id the first recipient of a JWE frame is addressed by.
fn recipient_kid(frame: &str) -> String {
    let frame: Value = serde_json::from_str(frame).expect("the frame is JSON");
    frame["recipients"][0]["header"]["kid"]
        .as_str()
        .expect("the recipient header has a kid")
        .to_owned()
}

/// Names `kid` as the sender key of an authcrypt frame. The frame is not re-encrypted.
fn with_sender_kid(authcrypt: &str, kid: &str) -> String {
    // skid and apu both name the sender key and must agree.
    with_protected_header(authcrypt, "/protected", |header| {
        header["skid"] = kid.into();
        header["apu"] = URL_SAFE_NO_PAD.encode(kid).into();
    })
}

const DID_WEB: &str = "did:web:example.com";

/// A local DID cache client that already holds a did:web:example.com document with an X25519
/// key agreement key, so a lookup of that DID through it never fetches anything.
async fn did_cache_with_a_did_web_document() -> DIDCacheClient {
    let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("Failed to create the DID cache client");
    let kid = format!("{DID_WEB}#key-x25519");
    let doc: Document = serde_json::from_value(json!({
        "id": DID_WEB,
        "verificationMethod": [{
            "id": kid,
            "type": "X25519KeyAgreementKey2020",
            "controller": DID_WEB,
            "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
        }],
        "keyAgreement": [kid],
    }))
    .expect("the did:web document is well-formed");
    client.add_did_document(DID_WEB, doc).await;
    client
}

#[tokio::test]
async fn unpack_refuses_an_authcrypt_sender_whose_did_method_is_not_peer_or_key() {
    let alice_db = "test_kind_sender_method_alice.db";
    let bob_db = "test_kind_sender_method_bob.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-sender-method").await;
    let authcrypt = pair.pack(true).await;
    let bob = DidcommMessaging::new(
        pair.bob.db.clone(),
        did_cache_with_a_did_web_document().await,
    );

    // The sender DID comes from the unauthenticated skid and apu and is resolved before anything
    // is decrypted, so whoever gets a frame to Bob picks it. The did:web resolver panics on a DID
    // it cannot parse and fetches the document of one it can; Bob's cache already holds that
    // document, so no case reaches the network.
    for kid in [
        "did:web:a!b#key-1".to_string(),
        format!("{DID_WEB}#key-x25519"),
        "did:unknown:nobody#key-1".to_string(),
    ] {
        let frame = with_sender_kid(&authcrypt, &kid);
        let err = unpack_error(&bob, &frame).await;
        assert_eq!(err.kind(), ErrorKind::Unsupported, "{kid}: {err}");
    }

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn pack_refuses_a_recipient_whose_did_method_is_not_peer_or_key() {
    let key = generate_raw_store_key(None).expect("Error generating store key");
    let store = AskarDB::provision_sqlite(":memory:", key)
        .await
        .expect("Failed to provision the store");
    let alice = DidcommMessaging::new(Arc::new(store), did_cache_with_a_did_web_document().await);

    let msg = Message::build(
        "kind-recipient-method".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "to a did:web recipient"}),
    )
    .to(DID_WEB.to_owned())
    .finalize();

    // Anoncrypt uses no key of Alice's, so only the recipient DID decides the outcome.
    let err = match alice
        .pack_encrypted(&msg, &[DID_WEB], None, &PackEncryptedOptions::no_forward())
        .await
    {
        Ok(_) => panic!("pack encrypted to a did:web recipient"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::Unsupported, "{err}");
}

#[tokio::test]
async fn unpack_reports_io_error_for_a_secret_record_that_is_not_json() {
    use navia_messaging::messaging::CATEGORY_SECRET;

    let alice_db = "test_kind_secret_record_alice.db";
    let bob_db = "test_kind_secret_record_bob.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-secret-record").await;
    let anoncrypt = pair.pack(false).await;

    let kid = recipient_kid(&anoncrypt);

    // Bob's record for the key is cut off. The store reads it as Malformed, but the secrets
    // resolver reports every failed read as IoError, so to a consumer a record it cannot decode
    // looks like a store that is down, not like a bad frame. This pins that policy.
    pair.bob
        .db
        .update_entry(CATEGORY_SECRET, &kid, br#"{"id":"#)
        .await
        .expect("Failed to overwrite Bob's secret");
    let err = unpack_error(&pair.bob, &anoncrypt).await;
    assert_eq!(err.kind(), ErrorKind::IoError, "{err}");

    remove_db(alice_db);
    remove_db(bob_db);
}

#[tokio::test]
async fn unpack_reports_a_secret_in_this_store_that_cannot_be_decoded() {
    use navia_didcomm::secrets::{SecretMaterial, SecretType};
    use navia_messaging::messaging::CATEGORY_SECRET;
    use navia_messaging::Secret;

    let alice_db = "test_kind_secret_alice.db";
    let bob_db = "test_kind_secret_bob.db";
    let carol_db = "test_kind_secret_carol.db";
    let pair = AliceToBob::setup(alice_db, bob_db, "kind-secret").await;
    let anoncrypt = pair.pack(false).await;
    let carol = setup_messaging(carol_db).await;

    // Carol holds a secret under Bob's key-agreement kid, so the frame is hers to open, but the
    // secret's multibase value does not decode to a key. The fault is in her own store, not in
    // the frame.
    let kid = recipient_kid(&anoncrypt);

    // X25519 key bytes behind the X25519 public-key multicodec prefix (0xec, varint encoded).
    let public_key = [&[0xecu8, 0x01][..], &[0x09; 32]].concat();
    let cases = [
        (
            // 0xec sets the varint continuation bit and nothing follows it. Keep it at 5
            // continuation bytes or fewer: varint 0.9.0 panics on a 6th in debug builds.
            "an unreadable multicodec prefix",
            format!("z{}", bs58::encode([0xecu8]).into_string()),
            ErrorKind::Malformed,
        ),
        (
            "a public-key multicodec prefix on a secret",
            format!("z{}", bs58::encode(&public_key).into_string()),
            ErrorKind::IllegalArgument,
        ),
        (
            "base64url multibase instead of base58btc",
            format!("u{}", URL_SAFE_NO_PAD.encode(&public_key)),
            ErrorKind::IllegalArgument,
        ),
    ];

    for (case, private_key_multibase, expected) in cases {
        carol
            .add_secret(&Secret {
                id: kid.clone(),
                type_: SecretType::X25519KeyAgreementKey2020,
                secret_material: SecretMaterial::Multibase {
                    private_key_multibase,
                },
            })
            .await
            .expect("Failed to add Carol's secret");
        let err = unpack_error(&carol, &anoncrypt).await;
        assert_eq!(err.kind(), expected, "{case}: {err}");
        carol
            .db
            .remove(CATEGORY_SECRET, &kid)
            .await
            .expect("Failed to remove Carol's secret");
    }

    remove_db(alice_db);
    remove_db(bob_db);
    remove_db(carol_db);
}

#[tokio::test]
async fn pack_reports_illegal_argument_without_recipients() {
    let db_path = "test_kind_no_recipients.db";
    let alice = setup_messaging(db_path).await;
    let alice_did = alice
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Alice DID");

    let msg = Message::build(
        "kind-no-recipients".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "to nobody"}),
    )
    .from(alice_did.clone())
    .created_time(now())
    .expires_time(now() + 3600)
    .finalize();

    let err = match alice
        .pack_encrypted(
            &msg,
            &[],
            Some(&alice_did),
            &PackEncryptedOptions::no_forward(),
        )
        .await
    {
        Ok(_) => panic!("pack accepted an empty recipient list"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");

    remove_db(db_path);
}

#[tokio::test]
async fn pack_reports_secret_not_found_for_a_sender_the_store_does_not_hold() {
    let alice_db = "test_kind_foreign_sender_alice.db";
    let bob_db = "test_kind_foreign_sender_bob.db";
    let alice = setup_messaging(alice_db).await;
    let bob = setup_messaging(bob_db).await;

    let alice_did = alice
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Alice DID");
    let bob_did = bob
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate Bob DID");

    let msg = Message::build(
        "kind-foreign-sender".to_owned(),
        "test/v1".to_owned(),
        json!({"content": "sent with keys Alice lacks"}),
    )
    .to(alice_did.clone())
    .from(bob_did.clone())
    .finalize();

    // Bob's DID resolves, but his keys live only in Bob's store.
    for result in [
        alice.pack_direct(&msg, &alice_did, &bob_did).await,
        alice
            .pack_routed(&msg, &alice_did, &bob_did)
            .await
            .map(|packed| packed.frame),
    ] {
        let err = result.expect_err("pack sent with a key the store does not hold");
        assert_eq!(err.kind(), ErrorKind::SecretNotFound, "{err}");
    }

    remove_db(alice_db);
    remove_db(bob_db);
}
