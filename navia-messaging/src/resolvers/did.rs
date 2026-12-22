use affinidi_did_common::service::{Endpoint, Service as ResolvedService};
use affinidi_did_common::verification_method::{
    VerificationMethod as ResolvedVerificationMethod, VerificationRelationship,
};
use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use did_peer::DIDPeer;
use navia_didcomm::did::{
    DIDCommMessagingService, DIDDoc, DIDResolver, Service, ServiceKind, VerificationMaterial,
    VerificationMethod, VerificationMethodType,
};
use navia_didcomm::error::{Error, ErrorKind, Result};
use serde_json::{json, Value};
use std::future::{poll_fn, Future};
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

/// The DID methods [`AskarDIDResolver`] resolves. It refuses every other method as `Unsupported`
/// without looking the DID up.
///
/// An unpack resolves the sender DID from unauthenticated headers (`skid` and `apu`) before it
/// decrypts anything, so the sender picks which resolver runs. Other methods make the resolver
/// fetch documents from hosts the sender names, and run third-party resolver code that panics on
/// malformed input. did:peer is Nyx's wire DID, and did:key resolves locally from the DID itself.
/// Widening this list is a deliberate change.
const RESOLVABLE_DID_METHODS: [&str; 2] = ["peer", "key"];

/// The longest DID, in bytes, that [`AskarDIDResolver`] resolves; the cache client refuses a
/// longer did:key by the same limit.
///
/// A did:peer repeats the whole DID in every verification method id, controller and relationship
/// reference, so resolution grows with the square of its length. An unpack resolves the sender
/// from unauthenticated headers, so the sender picks the length.
const MAX_DID_BYTES: usize = 1_000;

/// The most dot-separated parts a did:peer may have, the leading numalgo included.
const MAX_DID_PEER_PARTS: usize = 12;

/// The error of this module's helpers, boxed so that their `Result`s stay small.
type Fallible<T> = std::result::Result<T, Box<Error>>;

fn fault(
    kind: ErrorKind,
    msg: impl std::fmt::Display + std::fmt::Debug + Send + Sync + 'static,
) -> Box<Error> {
    Box::new(Error::msg(kind, msg))
}

pub struct AskarDIDResolver {
    resolver: DIDCacheClient,
}

impl AskarDIDResolver {
    pub fn new(resolver: DIDCacheClient) -> Self {
        Self { resolver }
    }

    /// The document of a did:peer or did:key DID.
    ///
    /// did:peer goes through did-peer rather than the cache client. The client's own did:peer
    /// decoder reads the short service endpoint form `{"uri", "a", "r"}` as the long form first,
    /// which drops the accept list and the routing keys, and Nyx's did:peer DIDs carry their
    /// mediator in `r`. The document did-peer returns passes through JSON into the client's
    /// `Document` type, which the mappers below read. The client's size and part limits do not
    /// apply on this path, so [`check_did_peer_size`] enforces them first. did:key resolves
    /// locally from the DID itself: see [`did_key_failure`].
    async fn resolve_document(&self, did: &str) -> Fallible<Document> {
        if did_method(did) == Some("peer") {
            check_did_peer_size(did)?;
            let doc = DIDPeer
                .resolve(did)
                .await
                .map_err(|err| fault(ErrorKind::DIDNotResolved, err.to_string()))?;
            // did-peer resolves its keys as Multikey; expanding them is where a key that is not
            // valid base58 fails to resolve.
            let doc = DIDPeer::expand_keys(&doc)
                .await
                .map_err(|err| fault(ErrorKind::DIDNotResolved, err.to_string()))?;
            let doc = serde_json::to_value(doc)
                .map_err(|err| Box::new(Error::new(ErrorKind::Malformed, err)))?;
            return serde_json::from_value(doc)
                .map_err(|err| Box::new(Error::new(ErrorKind::Malformed, err)));
        }
        self.resolver
            .resolve(did)
            .await
            .map(|response| response.doc)
            .map_err(|err| Box::new(Error::new(did_key_failure(did), err)))
    }
}

/// The kind of a did:key the cache client could not resolve. A did:key resolves from its own
/// text, so one whose key part is well-formed base58 and still not a usable key (an unknown
/// multicodec, a wrong length) can never resolve: `Malformed`, which consumers treat as
/// permanent. A key part that is not base58, or a DID over the size limit, is `DIDNotResolved`.
fn did_key_failure(did: &str) -> ErrorKind {
    let readable = did.len() <= MAX_DID_BYTES
        && did
            .strip_prefix("did:key:z")
            .is_some_and(|key| bs58::decode(key).into_vec().is_ok());
    if readable {
        ErrorKind::Malformed
    } else {
        ErrorKind::DIDNotResolved
    }
}

/// Refuses a did:peer over [`MAX_DID_BYTES`] bytes or [`MAX_DID_PEER_PARTS`] parts as
/// `DIDNotResolved`, before anything parses it.
fn check_did_peer_size(did: &str) -> Fallible<()> {
    if did.len() > MAX_DID_BYTES {
        return Err(fault(
            ErrorKind::DIDNotResolved,
            format!(
                "The DID size of {} bytes exceeds the limit of {MAX_DID_BYTES}",
                did.len()
            ),
        ));
    }
    let parts = did.rsplit(':').next().map_or(0, |id| id.split('.').count());
    if parts > MAX_DID_PEER_PARTS {
        return Err(fault(
            ErrorKind::DIDNotResolved,
            format!(
                "The total number of keys and services must be at most {MAX_DID_PEER_PARTS}, \
                 but {parts} were found"
            ),
        ));
    }
    Ok(())
}

#[async_trait()]
impl DIDResolver for AskarDIDResolver {
    /// Resolves a did:peer DID through did-peer and a did:key DID through the cache client.
    /// A did:peer is resolved afresh on every call.
    ///
    /// # Errors
    ///
    /// - `Unsupported`: the DID's method is neither did:peer nor did:key, or the string is not a
    ///   DID; also a verification method or key type this resolver does not map.
    /// - `Malformed`: the method's resolver panicked on the DID, a did:key is well-formed base58
    ///   but not a usable key, the resolved document does not convert, a verification method
    ///   lacks usable key material, or a DIDComm service endpoint cannot be read.
    /// - `DIDNotResolved`: a did:peer is over 1000 bytes or 12 parts, or the DID did not resolve.
    async fn resolve(&self, did: &str) -> Result<Option<DIDDoc>> {
        if !did_method(did).is_some_and(|method| RESOLVABLE_DID_METHODS.contains(&method)) {
            return Err(Error::msg(
                ErrorKind::Unsupported,
                "DID method not supported",
            ));
        }
        // did-peer and the base58 decoder behind its key expansion slice at offsets they do not
        // check, so a malformed DID can panic inside them.
        let resolved_doc = catch_unwind(self.resolve_document(did))
            .await
            .map_err(|_| {
                Error::msg(
                    ErrorKind::Malformed,
                    "DID resolution failed on a malformed DID",
                )
            })?
            .map_err(|e| *e)?;

        let doc = DIDDoc {
            id: resolved_doc.id.to_string(),
            key_agreement: resolved_doc
                .key_agreement
                .iter()
                .map(map_verification_relationship_id)
                .collect(),
            authentication: resolved_doc
                .authentication
                .iter()
                .map(map_verification_relationship_id)
                .collect(),
            service: resolved_doc
                .service
                .iter()
                .map(map_service)
                .collect::<Fallible<_>>()
                .map_err(|e| *e)?,
            verification_method: resolved_doc
                .verification_method
                .iter()
                .map(map_verification_method)
                .collect::<Fallible<_>>()
                .map_err(|e| *e)?,
        };
        Ok(Some(doc))
    }
}

/// The method of `did`, read from its `did:<method>:` prefix.
fn did_method(did: &str) -> Option<&str> {
    let (method, _) = did.strip_prefix("did:")?.split_once(':')?;
    Some(method)
}

/// Runs `future` to completion, and hands back the panic payload as `Err` if polling it panics.
///
/// A future that panicked is not polled again. Asserting unwind safety holds for both resolvers:
/// did-peer is stateless, and the DID cache client writes its cache only after a document has
/// resolved, so a panic inside a method resolver leaves no half-written state behind.
async fn catch_unwind<F: Future>(future: F) -> std::thread::Result<F::Output> {
    let mut future = pin!(future);
    poll_fn(
        |cx| match panic::catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(payload) => Poll::Ready(Err(payload)),
        },
    )
    .await
}

fn map_verification_relationship_id(vr: &VerificationRelationship) -> String {
    vr.get_id().to_string()
}

fn map_service(sc: &ResolvedService) -> Fallible<Service> {
    let id = sc.id.as_ref().map(|u| u.to_string()).unwrap_or_default();
    let service_endpoint = if sc.type_.iter().any(|t| t == "DIDCommMessaging") {
        endpoint_to_didcomm_messaging_service(&sc.service_endpoint)?
    } else {
        ServiceKind::Other { value: Value::Null }
    };
    Ok(Service {
        id,
        service_endpoint,
    })
}

/// The key material `vm` carries under `name`. The document comes from whoever controls the DID,
/// so a missing property is `Malformed`.
fn key_property<'a>(vm: &'a ResolvedVerificationMethod, name: &str) -> Fallible<&'a Value> {
    vm.property_set.get(name).ok_or_else(|| {
        fault(
            ErrorKind::Malformed,
            format!("Verification method has no {name}"),
        )
    })
}

/// The key material `vm` carries under `name`, which must be a string. Anything else is
/// `Malformed`.
fn key_string<'a>(vm: &'a ResolvedVerificationMethod, name: &str) -> Fallible<&'a str> {
    key_property(vm, name)?.as_str().ok_or_else(|| {
        fault(
            ErrorKind::Malformed,
            format!("Verification method {name} is not a string"),
        )
    })
}

fn map_verification_method(vm: &ResolvedVerificationMethod) -> Fallible<VerificationMethod> {
    let (vmtype, material) = match vm.type_.as_str() {
        "JsonWebKey2020" => (
            VerificationMethodType::JsonWebKey2020,
            VerificationMaterial::JWK {
                public_key_jwk: key_property(vm, "publicKeyJwk")?.clone(),
            },
        ),
        "X25519KeyAgreementKey2019" => (
            VerificationMethodType::X25519KeyAgreementKey2019,
            VerificationMaterial::Base58 {
                public_key_base58: key_string(vm, "publicKeyBase58")?.to_owned(),
            },
        ),
        "Ed25519VerificationKey2018" => (
            VerificationMethodType::Ed25519VerificationKey2018,
            VerificationMaterial::Base58 {
                public_key_base58: key_string(vm, "publicKeyBase58")?.to_owned(),
            },
        ),
        "EcdsaSecp256k1VerificationKey2019" => (
            VerificationMethodType::EcdsaSecp256k1VerificationKey2019,
            VerificationMaterial::JWK {
                public_key_jwk: key_property(vm, "publicKeyJwk")?.clone(),
            },
        ),
        "X25519KeyAgreementKey2020" => (
            VerificationMethodType::X25519KeyAgreementKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: key_string(vm, "publicKeyMultibase")?.to_owned(),
            },
        ),
        "Ed25519VerificationKey2020" => (
            VerificationMethodType::Ed25519VerificationKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: key_string(vm, "publicKeyMultibase")?.to_owned(),
            },
        ),
        "Multikey" => convert_multikey_to_vm(key_string(vm, "publicKeyMultibase")?)?,
        _ => return Err(fault(ErrorKind::Unsupported, "Unsupported method")),
    };
    Ok(VerificationMethod {
        id: vm.id.to_string(),
        type_: vmtype,
        controller: vm.controller.to_string(),
        verification_material: material,
    })
}

/// The verification method type and material of a Multikey: Ed25519 and X25519 keys stay
/// multibase, P-256 and P-384 keys become JWKs.
fn convert_multikey_to_vm(
    public_key_multibase: &str,
) -> Fallible<(VerificationMethodType, VerificationMaterial)> {
    let Some(base58) = public_key_multibase.strip_prefix('z') else {
        return Err(fault(ErrorKind::Malformed, "Multibase must start with 'z'"));
    };
    let decoded = bs58::decode(base58)
        .into_vec()
        .map_err(|_| fault(ErrorKind::Malformed, "Invalid base58"))?;

    if decoded.len() < 2 {
        return Err(fault(ErrorKind::Malformed, "Decoded key too short"));
    }

    let multibase = |type_| {
        Ok((
            type_,
            VerificationMaterial::Multibase {
                public_key_multibase: public_key_multibase.to_string(),
            },
        ))
    };
    let jwk = |public_key_jwk| {
        Ok((
            VerificationMethodType::JsonWebKey2020,
            VerificationMaterial::JWK { public_key_jwk },
        ))
    };

    // The multicodec prefix is a varint: 0xed Ed25519, 0xec X25519, [0x80, 0x24] P-256 and
    // [0x81, 0x24] P-384.
    match decoded[0] {
        0xed => multibase(VerificationMethodType::Ed25519VerificationKey2020),
        0xec => multibase(VerificationMethodType::X25519KeyAgreementKey2020),
        0x80 if decoded.len() > 2 && decoded[1] == 0x24 => {
            jwk(p256_compressed_to_jwk(&decoded[2..])?)
        }
        0x81 if decoded.len() > 2 && decoded[1] == 0x24 => {
            jwk(p384_compressed_to_jwk(&decoded[2..])?)
        }
        first_byte => Err(fault(
            ErrorKind::Unsupported,
            format!("Unsupported multicodec prefix: 0x{first_byte:02x}"),
        )),
    }
}

fn p256_compressed_to_jwk(compressed: &[u8]) -> Fallible<Value> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::PublicKey;

    if compressed.len() != 33 {
        return Err(fault(
            ErrorKind::Malformed,
            "Invalid P-256 compressed key length",
        ));
    }

    let public_key = PublicKey::from_sec1_bytes(compressed)
        .map_err(|_| fault(ErrorKind::Malformed, "Invalid P-256 key"))?;

    let point = public_key.to_encoded_point(false);
    ec_jwk(
        "P-256",
        point.x().map(|x| &x[..]),
        point.y().map(|y| &y[..]),
    )
}

fn p384_compressed_to_jwk(compressed: &[u8]) -> Fallible<Value> {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    use p384::PublicKey;

    if compressed.len() != 49 {
        return Err(fault(
            ErrorKind::Malformed,
            "Invalid P-384 compressed key length",
        ));
    }

    let public_key = PublicKey::from_sec1_bytes(compressed)
        .map_err(|_| fault(ErrorKind::Malformed, "Invalid P-384 key"))?;

    let point = public_key.to_encoded_point(false);
    ec_jwk(
        "P-384",
        point.x().map(|x| &x[..]),
        point.y().map(|y| &y[..]),
    )
}

/// The public JWK of an EC key with the affine coordinates `x` and `y` on curve `crv`.
fn ec_jwk(crv: &str, x: Option<&[u8]>, y: Option<&[u8]>) -> Fallible<Value> {
    let x = x.ok_or_else(|| fault(ErrorKind::Malformed, "Missing x coordinate"))?;
    let y = y.ok_or_else(|| fault(ErrorKind::Malformed, "Missing y coordinate"))?;

    Ok(json!({
        "kty": "EC",
        "crv": crv,
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y)
    }))
}

fn endpoint_to_didcomm_messaging_service(endpoint: &Endpoint) -> Fallible<ServiceKind> {
    match endpoint {
        Endpoint::Url(url) => Ok(ServiceKind::DIDCommMessaging {
            value: DIDCommMessagingService {
                uri: url.to_string(),
                accept: None,
                routing_keys: vec![],
            },
        }),
        Endpoint::Map(value) => {
            let value = fix_routing_keys(value.clone());
            Ok(ServiceKind::DIDCommMessaging {
                value: serde_json::from_value(value)
                    .map_err(|e| Box::new(Error::new(ErrorKind::Malformed, e)))?,
            })
        }
        // `Endpoint` is `#[non_exhaustive]`: a shape added later is one this resolver cannot read.
        _ => Err(fault(
            ErrorKind::Malformed,
            "Unreadable DIDComm service endpoint",
        )),
    }
}

/// The resolver emits `routing_keys` where the DID document says `routingKeys`.
fn fix_routing_keys(mut value: Value) -> Value {
    if let Value::Object(ref mut map) = value {
        if let Some(v) = map.remove("routing_keys") {
            map.insert("routingKeys".to_string(), v);
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

    // Key vectors from navia-didcomm's src/utils/did.rs tests.
    const X25519_MULTIBASE: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
    const ED25519_MULTIBASE: &str = "z6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V";
    const X25519_BASE58: &str = "JhNWeSVLMYccCk7iopQW4guaSJTojqpMEELgSLhKwRr";
    const ED25519_BASE58: &str = "ByHnpUCFb1vAfh9CFZ8ZkmUZguURW8nSw889hy6rD8L7";

    /// Every verification method type the resolver maps, with the property its key sits under.
    const KEY_PROPERTIES: [(&str, &str); 7] = [
        ("JsonWebKey2020", "publicKeyJwk"),
        ("EcdsaSecp256k1VerificationKey2019", "publicKeyJwk"),
        ("X25519KeyAgreementKey2019", "publicKeyBase58"),
        ("Ed25519VerificationKey2018", "publicKeyBase58"),
        ("X25519KeyAgreementKey2020", "publicKeyMultibase"),
        ("Ed25519VerificationKey2020", "publicKeyMultibase"),
        ("Multikey", "publicKeyMultibase"),
    ];

    /// A verification method of `type_` whose other properties are those of the JSON object
    /// `properties`.
    fn vm(type_: &str, properties: Value) -> ResolvedVerificationMethod {
        let mut vm = json!({
            "id": "did:example:alice#key-1",
            "type": type_,
            "controller": "did:example:alice",
        });
        if let (Value::Object(vm), Value::Object(properties)) = (&mut vm, properties) {
            vm.extend(properties);
        }
        serde_json::from_value(vm).expect("the verification method is well-formed")
    }

    #[test]
    fn multibase_keys_of_2020_verification_methods_come_back_unquoted() {
        for (type_, key) in [
            ("X25519KeyAgreementKey2020", X25519_MULTIBASE),
            ("Ed25519VerificationKey2020", ED25519_MULTIBASE),
        ] {
            let mapped = map_verification_method(&vm(type_, json!({"publicKeyMultibase": key})))
                .expect(type_);
            match mapped.verification_material {
                VerificationMaterial::Multibase {
                    public_key_multibase,
                } => assert_eq!(public_key_multibase, key, "{type_}"),
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn base58_keys_of_2018_and_2019_verification_methods_come_back_unquoted() {
        for (type_, key) in [
            ("X25519KeyAgreementKey2019", X25519_BASE58),
            ("Ed25519VerificationKey2018", ED25519_BASE58),
        ] {
            let mapped =
                map_verification_method(&vm(type_, json!({"publicKeyBase58": key}))).expect(type_);
            match mapped.verification_material {
                VerificationMaterial::Base58 { public_key_base58 } => {
                    assert_eq!(public_key_base58, key, "{type_}")
                }
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn jwk_keys_come_back_as_the_jwk_object() {
        let jwk = json!({"kty": "EC", "crv": "secp256k1", "x": "AAAA", "y": "BBBB"});
        for type_ in ["JsonWebKey2020", "EcdsaSecp256k1VerificationKey2019"] {
            let mapped =
                map_verification_method(&vm(type_, json!({"publicKeyJwk": jwk}))).expect(type_);
            match mapped.verification_material {
                VerificationMaterial::JWK { public_key_jwk } => {
                    assert_eq!(public_key_jwk, jwk, "{type_}")
                }
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_verification_method_without_its_key_is_malformed() {
        for (type_, _) in KEY_PROPERTIES {
            // The key sits under a property this type does not use.
            let err = map_verification_method(&vm(type_, json!({"publicKeyHex": "00"})))
                .expect_err(type_);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{type_}: {err}");
        }
    }

    #[test]
    fn a_base58_or_multibase_key_that_is_not_a_string_is_malformed() {
        for (type_, property) in KEY_PROPERTIES {
            if property == "publicKeyJwk" {
                continue;
            }
            // An array that holds the key string.
            let err = map_verification_method(&vm(type_, json!({ property: [X25519_MULTIBASE] })))
                .expect_err(type_);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{type_}: {err}");
        }
    }

    fn multikey(codec: &[u8], key: &[u8]) -> String {
        format!("z{}", bs58::encode([codec, key].concat()).into_string())
    }

    #[test]
    fn a_multikey_over_an_ed25519_or_x25519_key_stays_multibase_with_its_own_type() {
        for (codec, type_) in [
            (0xed, VerificationMethodType::Ed25519VerificationKey2020),
            (0xec, VerificationMethodType::X25519KeyAgreementKey2020),
        ] {
            let key = multikey(&[codec, 0x01], &[0x09; 32]);
            let (mapped, material) = convert_multikey_to_vm(&key).expect("the key maps");
            assert_eq!(format!("{mapped:?}"), format!("{type_:?}"), "{codec:#x}");
            match material {
                VerificationMaterial::Multibase {
                    public_key_multibase,
                } => assert_eq!(public_key_multibase, key, "{codec:#x}"),
                other => panic!("{codec:#x}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_multikey_over_a_p256_or_p384_key_becomes_a_jwk_of_its_curve() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;

        let p256 = p256::SecretKey::from_slice(&[7; 32])
            .expect("a P-256 key")
            .public_key();
        let p384 = p384::SecretKey::from_slice(&[7; 48])
            .expect("a P-384 key")
            .public_key();
        let cases = [
            (
                "P-256",
                [0x80, 0x24],
                p256.to_encoded_point(true).as_bytes().to_vec(),
                p256.to_encoded_point(false).as_bytes().to_vec(),
            ),
            (
                "P-384",
                [0x81, 0x24],
                p384.to_encoded_point(true).as_bytes().to_vec(),
                p384.to_encoded_point(false).as_bytes().to_vec(),
            ),
        ];

        for (crv, codec, compressed, uncompressed) in cases {
            let (type_, material) =
                convert_multikey_to_vm(&multikey(&codec, &compressed)).expect(crv);
            assert_eq!(
                format!("{type_:?}"),
                format!("{:?}", VerificationMethodType::JsonWebKey2020),
                "{crv}"
            );
            let VerificationMaterial::JWK { public_key_jwk } = material else {
                panic!("{crv}: not a JWK");
            };
            let (x, y) = uncompressed[1..].split_at(uncompressed.len() / 2);
            assert_eq!(
                public_key_jwk,
                json!({
                    "kty": "EC",
                    "crv": crv,
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                }),
                "{crv}"
            );
        }
    }

    #[test]
    fn a_multikey_with_an_unknown_prefix_is_unsupported() {
        let err = convert_multikey_to_vm(&multikey(&[0xe7, 0x01], &[0x02; 33]))
            .expect_err("secp256k1 has no type here");
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }

    async fn local_resolver() -> AskarDIDResolver {
        AskarDIDResolver::new(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("Failed to create the DID cache client"),
        )
    }

    #[tokio::test]
    async fn resolve_still_resolves_did_peer_and_did_key() {
        let resolver = local_resolver().await;

        // A numalgo 2 did:peer with an X25519 key agreement key and an Ed25519 authentication key.
        let did_peer = format!("did:peer:2.E{X25519_MULTIBASE}.V{ED25519_MULTIBASE}");
        let doc = resolver
            .resolve(&did_peer)
            .await
            .expect("did:peer resolves")
            .expect("did:peer has a document");
        assert_eq!(doc.id, did_peer);
        assert_eq!(doc.key_agreement, [format!("{did_peer}#key-1")]);
        assert_eq!(doc.authentication, [format!("{did_peer}#key-2")]);
        let keys: Vec<_> = doc
            .verification_method
            .iter()
            .map(|vm| match &vm.verification_material {
                VerificationMaterial::Multibase {
                    public_key_multibase,
                } => (vm.id.clone(), public_key_multibase.clone()),
                other => panic!("{}: {other:?}", vm.id),
            })
            .collect();
        assert_eq!(
            keys,
            [
                (format!("{did_peer}#key-1"), X25519_MULTIBASE.to_owned()),
                (format!("{did_peer}#key-2"), ED25519_MULTIBASE.to_owned()),
            ]
        );

        // A did:key over an Ed25519 key also lists the X25519 key derived from it.
        let did_key = format!("did:key:{ED25519_MULTIBASE}");
        let doc = resolver
            .resolve(&did_key)
            .await
            .expect("did:key resolves")
            .expect("did:key has a document");
        assert_eq!(doc.id, did_key);
        assert_eq!(
            doc.authentication,
            [format!("{did_key}#{ED25519_MULTIBASE}")]
        );
        assert_eq!(doc.key_agreement.len(), 1);
        assert_eq!(doc.verification_method.len(), 2);
    }

    #[tokio::test]
    async fn resolve_refuses_a_malformed_did_of_another_method() {
        let resolver = local_resolver().await;

        // The did:web and did:pkh resolvers panic on a DID they cannot parse; the others are not
        // DIDs at all.
        for did in [
            "did:web:a!b",
            "did:pkh:eip155:1:0xab!cd",
            "not-a-did",
            "did:peer",
            "",
        ] {
            let err = resolver.resolve(did).await.expect_err(did);
            assert_eq!(err.kind(), ErrorKind::Unsupported, "{did:?}: {err}");
        }
    }

    #[tokio::test]
    async fn resolve_refuses_a_well_formed_did_of_another_method_without_looking_it_up() {
        // The cache holds a did:web document, so a lookup would return it without fetching it.
        let did_web = "did:web:example.com";
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("Failed to create the DID cache client");
        client
            .add_did_document(
                did_web,
                serde_json::from_value(json!({"id": did_web})).expect("a DID document"),
            )
            .await;
        let resolver = AskarDIDResolver::new(client);

        for did in [did_web, "did:unknown:nobody", "did:PEER:2"] {
            let err = resolver.resolve(did).await.expect_err(did);
            assert_eq!(err.kind(), ErrorKind::Unsupported, "{did:?}: {err}");
        }
    }

    #[tokio::test]
    async fn resolve_reports_malformed_when_the_method_resolver_panics() {
        let resolver = local_resolver().await;

        // did-peer slices past the end of a bare numalgo 2, and the base58 decoder behind did:peer
        // keys underflows on more leading '1's than its buffer holds.
        let ones = "1".repeat(133);
        for did in ["did:peer:2".to_owned(), format!("did:peer:2.Vz{ones}")] {
            let err = resolver.resolve(&did).await.expect_err(&did);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{did:?}: {err}");
        }
    }

    #[tokio::test]
    async fn resolve_reports_a_did_key_that_is_base58_but_no_key_as_malformed() {
        let resolver = local_resolver().await;

        // A long run of '1's made the base58 decoder panic under 4.0.0. The cache client's did:key
        // parser refuses the key by its multicodec first. Consumers treat `Malformed` as permanent
        // and `DIDNotResolved` as a failure to retry, and a did:key resolves from its own text.
        let ones = format!("did:key:z{}", "1".repeat(133));
        for did in [ones, "did:key:z2".to_owned()] {
            let err = resolver.resolve(&did).await.expect_err(&did);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{did:?}: {err}");
        }
    }

    #[tokio::test]
    async fn resolve_reports_a_did_key_that_is_not_base58_or_is_too_long_as_not_resolved() {
        let resolver = local_resolver().await;

        let too_long = format!("did:key:z{}", "2".repeat(MAX_DID_BYTES));
        for did in ["did:key:z0OIl".to_owned(), "did:key:2".to_owned(), too_long] {
            let started = std::time::Instant::now();
            let err = resolver.resolve(&did).await.expect_err(&did);
            assert_eq!(err.kind(), ErrorKind::DIDNotResolved, "{did:.40}: {err}");
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
    }

    /// A did:peer over `parts` dot-separated parts: the numalgo, then Ed25519 keys.
    fn did_peer_of_parts(parts: usize) -> String {
        format!(
            "did:peer:2{}",
            format!(".V{ED25519_MULTIBASE}").repeat(parts - 1)
        )
    }

    #[tokio::test]
    async fn resolve_refuses_a_did_peer_over_twelve_parts_or_a_thousand_bytes_at_once() {
        let resolver = local_resolver().await;

        let thirteen_parts = did_peer_of_parts(13);
        assert!(thirteen_parts.len() < MAX_DID_BYTES);
        let over_a_thousand = format!("did:peer:2.V{}", "z".repeat(MAX_DID_BYTES - 11));
        assert_eq!(over_a_thousand.len(), MAX_DID_BYTES + 1);
        let huge = format!(
            "did:peer:2{}",
            format!(".V{ED25519_MULTIBASE}").repeat(1000)
        );
        assert!(huge.len() > 48_000);

        for did in [thirteen_parts, over_a_thousand, huge] {
            let started = std::time::Instant::now();
            let err = resolver
                .resolve(&did)
                .await
                .expect_err("an oversized did:peer");
            assert_eq!(
                err.kind(),
                ErrorKind::DIDNotResolved,
                "{} bytes: {err}",
                did.len()
            );
            assert!(
                started.elapsed() < std::time::Duration::from_millis(500),
                "{} bytes took {:?}",
                did.len(),
                started.elapsed()
            );
        }
    }

    #[tokio::test]
    async fn resolve_resolves_a_did_peer_of_twelve_parts() {
        let resolver = local_resolver().await;

        let did = did_peer_of_parts(MAX_DID_PEER_PARTS);
        let doc = resolver
            .resolve(&did)
            .await
            .expect("a did:peer at the limit resolves")
            .expect("it has a document");
        assert_eq!(doc.authentication.len(), MAX_DID_PEER_PARTS - 1);
    }

    #[tokio::test]
    async fn resolve_keeps_accept_and_routing_keys_of_a_short_form_service() {
        let resolver = local_resolver().await;

        let service = json!({
            "t": "dm",
            "s": {
                "uri": "https://mediator.example/inbox",
                "a": ["didcomm/v2"],
                "r": ["did:example:mediator#key-1"],
            },
        });
        let did = format!(
            "did:peer:2.E{X25519_MULTIBASE}.V{ED25519_MULTIBASE}.S{}",
            URL_SAFE_NO_PAD.encode(service.to_string())
        );
        let doc = resolver
            .resolve(&did)
            .await
            .expect("the did:peer resolves")
            .expect("it has a document");

        let [Service {
            service_endpoint: ServiceKind::DIDCommMessaging { value },
            ..
        }] = doc.service.as_slice()
        else {
            panic!("expected one DIDCommMessaging service: {:?}", doc.service);
        };
        assert_eq!(value.uri, "https://mediator.example/inbox");
        assert_eq!(value.accept, Some(vec!["didcomm/v2".to_owned()]));
        assert_eq!(value.routing_keys, ["did:example:mediator#key-1"]);
    }

    #[test]
    fn serde_json_keeps_an_exponent_an_exponent() {
        // navia-server's forward budget counts the bytes a forward is delivered in, which holds
        // only while a number's exponent stays an exponent. Without `arbitrary_precision` the
        // number becomes `1000000000000000.0`.
        let value: Value = serde_json::from_str("1E15").expect("a JSON number");
        assert_eq!(value.to_string(), "1e+15");
    }

    #[tokio::test]
    async fn catch_unwind_keeps_polling_a_pending_future_until_it_finishes_or_panics() {
        let mut polls = 0;
        let ready = catch_unwind(poll_fn(|cx| {
            polls += 1;
            if polls < 3 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(polls)
        }))
        .await;
        assert_eq!(ready.expect("the future does not panic"), 3);

        let mut polls = 0;
        let panicked = catch_unwind(poll_fn(|cx| -> Poll<()> {
            polls += 1;
            if polls < 3 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            panic!("the third poll panics");
        }))
        .await;
        assert!(panicked.is_err());
    }
}
