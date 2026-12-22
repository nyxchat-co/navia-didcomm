use crate::askardb::AskarDB;
use crate::error::{Error, ErrorKind, Result};
use crate::resolvers::did::AskarDIDResolver;
use crate::resolvers::secrets::AskarSecretsResolver;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use askar_storage::PassKey;
use did_peer::{
    DIDPeer, DIDPeerCreateKeys, DIDPeerCreatedKeys, DIDPeerKeyType, DIDPeerKeys, DIDPeerService,
    DIDService,
};
use navia_didcomm::secrets::{generate_x25519_key_agreement, Secret, SecretMaterial, SecretType};
use navia_didcomm::{
    Message, PackEncryptedMetadata, PackEncryptedOptions, PadFloor, PadRequirement,
    SenderRequirement, UnpackMetadata, UnpackOptions,
};
use serde_json::json;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CATEGORY_SECRET: &str = "secret";

/// How long a frame stays valid, in seconds: 30 days, the retention of the mediator's queues.
/// `pack_direct` and `pack_routed` set `expires_time` this far after now when the message has
/// none.
pub const FRAME_TTL_SECS: u64 = 2_592_000;

/// A frame sealed by [`DidcommMessaging::pack_routed`], with what the sender needs to deliver it
/// and to match the mediator's answer.
#[derive(Clone, PartialEq, Eq)]
pub struct Packed {
    /// The frame, a `routing/2.0/forward` for the recipient's mediator.
    pub frame: String,
    /// The id of the forward: the id of the ACK or NACK the mediator answers with.
    pub ack_id: String,
    /// The service endpoint of the recipient's DID document, which names the mediator to
    /// deliver `frame` to.
    pub service_endpoint: String,
}

/// Prints the size of the frame only: the ids and the endpoint stay out of logs.
impl fmt::Debug for Packed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packed")
            .field("frame_len", &self.frame.len())
            .finish_non_exhaustive()
    }
}

/// The current time in seconds since the Unix epoch.
fn now_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|err| Error::new(ErrorKind::InvalidState, err))
}

/// `msg` with `created_time` and `expires_time` filled in for `now` where it has none, checked
/// the way a receiver checks them, so a frame that every receiver would refuse is not packed.
fn stamped(msg: &Message, now: u64) -> Result<Message> {
    let mut msg = msg.clone();
    msg.created_time.get_or_insert(now);
    msg.expires_time
        .get_or_insert(now.saturating_add(FRAME_TTL_SECS));
    msg.check_times(now, UnpackOptions::default().future_skew_secs)
        .map_err(|err| Error::new(ErrorKind::IllegalArgument, err))?;
    Ok(msg)
}

/// The private JWK of the Ed25519 key `generate_did` minted. It takes the private `d` out of
/// `key`, so the only copy left is in the returned JWK, which `SecretMaterial` wipes on drop.
fn ed25519_private_key_jwk(key: &mut DIDPeerCreatedKeys) -> serde_json::Value {
    let mut jwk = json!({"kty": "OKP", "crv": key.curve, "x": key.x});
    jwk["d"] = serde_json::Value::String(std::mem::take(&mut key.d));
    jwk
}

/// The one frame a pack for a single recipient yields.
fn single(
    results: Vec<(String, PackEncryptedMetadata)>,
) -> Result<(String, PackEncryptedMetadata)> {
    let mut results = results.into_iter();
    match (results.next(), results.next()) {
        (Some(result), None) => Ok(result),
        _ => Err(Error::msg(
            ErrorKind::InvalidState,
            "pack_encrypted did not return exactly one frame for one recipient",
        )),
    }
}

pub struct DidcommMessaging {
    pub db: Arc<AskarDB>,
    did_resolver: AskarDIDResolver,
    secrets_resolver: AskarSecretsResolver,
}

impl DidcommMessaging {
    pub fn new(db: Arc<AskarDB>, didcache_client: DIDCacheClient) -> Self {
        Self {
            did_resolver: AskarDIDResolver::new(didcache_client),
            secrets_resolver: AskarSecretsResolver::new(db.clone()),
            db,
        }
    }

    /// `db` with the local DID resolver.
    async fn with_local_resolver(db: AskarDB) -> Result<Self> {
        let didcache_client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build()).await?;
        Ok(Self::new(Arc::new(db), didcache_client))
    }

    pub async fn provision(db_url: &str, key: PassKey<'_>) -> Result<Self> {
        Self::with_local_resolver(AskarDB::provision(db_url, key).await?).await
    }

    pub async fn provision_sqlite(db_path: &str, key: PassKey<'_>) -> Result<Self> {
        Self::with_local_resolver(AskarDB::provision_sqlite(db_path, key).await?).await
    }

    pub async fn open(db_url: &str, key: PassKey<'_>) -> Result<Self> {
        Self::with_local_resolver(AskarDB::open(db_url, key).await?).await
    }

    pub async fn open_sqlite(db_path: &str, key: PassKey<'_>) -> Result<Self> {
        Self::with_local_resolver(AskarDB::open_sqlite(db_path, key).await?).await
    }

    pub async fn add_secret(&self, secret: &Secret) -> Result<()> {
        self.db.insert(CATEGORY_SECRET, &secret.id, secret).await
    }

    pub async fn add_secrets(&self, secrets: &[Secret]) -> Result<()> {
        for secret in secrets {
            self.add_secret(secret).await?
        }
        Ok(())
    }

    /// Packs `msg` with navia-didcomm's `pack_encrypted`, using this store's resolvers. It never
    /// signs: no Nyx frame carries a signature. It pads only when `opts.pad` says so, and a frame with a proven
    /// sender that it packs without padding is refused by [`Self::unpack_proven`] and
    /// [`Self::unpack_any`]. Prefer [`Self::pack_direct`] and [`Self::pack_routed`], which also
    /// stamp and check the time fields and pad.
    ///
    /// # Errors
    ///
    /// The kind is navia-didcomm's, passed through (see [`Error::kind`]):
    /// - `Malformed`: the frame, a DID document or a secret in this store is not well-formed,
    ///   including key material that is missing, is not a string or has a multicodec prefix that
    ///   cannot be read, and a did:peer or did:key DID that its method's resolver panics on.
    /// - `SecretNotFound`: the operation needs keys this store does not hold.
    /// - `NoCompatibleCrypto` / `Unsupported`: no algorithm both sides support, or one this build
    ///   does not implement. `Unsupported` also covers a DID whose method is neither did:peer nor
    ///   did:key, which is refused without being looked up.
    /// - `IllegalArgument`: bad arguments, such as an empty recipient list, or `from` with a
    ///   message that lacks `from`, `created_time` or `expires_time`.
    /// - `DIDNotResolved` / `DIDUrlNotFound`: a DID, or a key it should list, did not resolve.
    /// - `IoError`: the secrets store failed, or holds a record under the key's id that is not a
    ///   secret, such as truncated JSON.
    /// - `InvalidState`: anything else, such as a fault inside navia-didcomm or a stored key whose
    ///   type does not match its DID document.
    pub async fn pack_encrypted(
        &self,
        msg: &Message,
        to: &[&str],
        from: Option<&str>,
        opts: &PackEncryptedOptions,
    ) -> Result<Vec<(String, PackEncryptedMetadata)>> {
        msg.pack_encrypted(
            to,
            from,
            None,
            &self.did_resolver,
            &self.secrets_resolver,
            opts,
        )
        .await
        .map_err(Error::from)
    }

    /// Packs `msg` for the single recipient `to`: authcrypt from `from`, no forward and no
    /// signature. The frame goes to the recipient as it is, even when the recipient's DID
    /// document names routing keys. It is for frames the sender addresses to a party it talks to
    /// directly, such as its own mediator.
    ///
    /// `created_time` is set to now and `expires_time` to now + [`FRAME_TTL_SECS`] when `msg`
    /// has none. The receiving side refuses a frame without both.
    ///
    /// The message is padded to the next size on navia-didcomm's ladder, at least
    /// [`PadFloor::Control`] (2 048 bytes), so the size of the frame tells only the rung.
    /// The receiving side refuses a frame whose plaintext is off the ladder.
    ///
    /// # Errors
    ///
    /// As [`Self::pack_encrypted`], and:
    /// - `IllegalArgument`: `msg` has a `pad` header of its own.
    /// - `IllegalArgument`: `msg.expires_time` has passed or `msg.created_time` is further ahead
    ///   than the default skew of `unpack`, so every receiver would refuse the frame.
    /// - `InvalidState`: the system clock is before the Unix epoch, or navia-didcomm returned no
    ///   frame.
    pub async fn pack_direct(&self, msg: &Message, to: &str, from: &str) -> Result<String> {
        let stamped = stamped(msg, now_secs()?)?;
        let results = self
            .pack_encrypted(
                &stamped,
                &[to],
                Some(from),
                &PackEncryptedOptions {
                    pad: Some(PadFloor::Control),
                    ..PackEncryptedOptions::no_forward()
                },
            )
            .await?;

        let (frame, _) = single(results)?;
        Ok(frame)
    }

    /// Packs `msg` for the single recipient `to` as a sealed-sender frame: the message is
    /// authcrypted from `from` to `to`, that frame is anoncrypted to `to` again, and the result
    /// is the attachment of a `routing/2.0/forward` anoncrypted to the routing key in `to`'s DID
    /// document. The mediator that opens the forward finds no sender in it.
    ///
    /// The route is the one navia-didcomm derives from the recipient's DID document; exactly one
    /// routing key is supported. `created_time` and `expires_time` are stamped as in
    /// [`Self::pack_direct`].
    ///
    /// The message is padded before it is authcrypted, to the next size on navia-didcomm's
    /// ladder and at least [`PadFloor::Peer`] (4 096 bytes). The forward is never padded: the
    /// mediator that opens it has no sender to hide, and the size of the frame it passes on is
    /// the size of that padded message plus an overhead that depends on the lengths of the DIDs
    /// and the routing key. Two frames of one rung have the same length only when those DIDs
    /// have the same lengths; DIDs minted by [`Self::generate_did`] with one URI and routing key
    /// do.
    ///
    /// # Errors
    ///
    /// As [`Self::pack_direct`], and:
    /// - `NotRoutable`: `to` has no routing key or no service in its DID document, so no
    ///   mediator can take the frame.
    /// - `Unsupported`: `to` names more than one routing key (or a mediator behind a mediator),
    ///   so the frame would need more than one forward.
    pub async fn pack_routed(&self, msg: &Message, to: &str, from: &str) -> Result<Packed> {
        let stamped = stamped(msg, now_secs()?)?;
        let results = self
            .pack_encrypted(
                &stamped,
                &[to],
                Some(from),
                &PackEncryptedOptions {
                    protect_sender: true,
                    forward: true,
                    use_routing_multi: false,
                    pad: Some(PadFloor::Peer),
                    ..PackEncryptedOptions::default()
                },
            )
            .await?;

        let (frame, metadata) = single(results)?;
        let Some(service) = metadata.messaging_service else {
            return Err(Error::msg(
                ErrorKind::NotRoutable,
                "the recipient's DID document names no routing key",
            ));
        };
        // The forward ids come first and the message id last, so one routing key is two ids.
        let [ack_id, _] = <[String; 2]>::try_from(metadata.message_ids).map_err(|_| {
            Error::msg(
                ErrorKind::Unsupported,
                "the recipient's DID document names more than one routing key",
            )
        })?;

        Ok(Packed {
            frame,
            ack_id,
            service_endpoint: service.service_endpoint,
        })
    }

    /// Unpacks a DIDComm frame: decrypts it and verifies any signature.
    ///
    /// # Errors
    ///
    /// The kind is navia-didcomm's, passed through (see [`Error::kind`]):
    /// - `SenderNotProven`: `opts.sender` is `Proven` and the frame is not authcrypted (or it
    ///   is an anoncrypt envelope around a message that is not), the frame is not encrypted at
    ///   all, or the message's `from` is missing from an authcrypt message or is not the DID of
    ///   the key that authcrypted it (or of the signer).
    /// - `Expired`: `expires_time` has passed.
    /// - `NotYetValid`: `created_time` is further ahead than `opts.future_skew_secs`. It depends
    ///   on the receiver's clock and clears as that clock catches up.
    /// - `Malformed`: the frame, a DID document or a secret in this store is not well-formed,
    ///   including key material that is missing, is not a string or has a multicodec prefix that
    ///   cannot be read, and a did:peer or did:key DID that its method's resolver panics on. This
    ///   covers empty or truncated JSON, an anoncrypt envelope that carries `apu` or is addressed
    ///   to other keys than the authcrypt inside it, an authcrypt tag longer than 124 bytes, and a
    ///   signature `alg` that does not match the signer's key type. It also covers a message with
    ///   a proven sender that lacks `created_time` or `expires_time`.
    /// - `SecretNotFound`: the operation needs keys this store does not hold, including a key
    ///   removed while unpacking.
    /// - `NoCompatibleCrypto` / `Unsupported`: no algorithm both sides support, or one this build
    ///   does not implement, including a sender or signer key of a type it does not support.
    ///   `Unsupported` also covers a sender or signer DID whose method is neither did:peer nor
    ///   did:key: the frame's unauthenticated headers name that DID, and it is refused without
    ///   being looked up.
    /// - `IllegalArgument`: multibase key material (the sender's, the signer's or a secret in this
    ///   store) lacks the `z` prefix or carries an unknown or wrong multicodec prefix.
    /// - `DIDNotResolved` / `DIDUrlNotFound`: a DID, or a key it should list, did not resolve.
    ///   The DID resolver's kind for the sender or signer DID is kept, so a DID document it cannot
    ///   map reads as `Malformed` or `Unsupported`.
    /// - `IoError`: the secrets store failed, or holds a record under the key's id that is not a
    ///   secret, such as truncated JSON.
    /// - `InvalidState`: anything else, such as a fault inside navia-didcomm.
    pub async fn unpack(
        &self,
        msg: &str,
        opts: &UnpackOptions,
    ) -> Result<(Message, UnpackMetadata)> {
        Message::unpack(msg, &self.did_resolver, &self.secrets_resolver, opts)
            .await
            .map_err(Error::from)
    }

    /// Unpacks a frame and returns it only when its sender is proven: authcrypted, `from` equal
    /// to the DID of the key that authcrypted it, and `created_time` and `expires_time` present
    /// and current. [`UnpackMetadata::sender_proven`] is `true` in every `Ok`, and `from` is
    /// always set. A frame sealed by [`Self::pack_routed`] is proven once the forward is opened
    /// and its attachment is passed here.
    ///
    /// The `pad` header is removed, and a frame whose plaintext is not a padded size is
    /// `Malformed`: a packer that forgot to pad is an error, not a leak.
    ///
    /// # Errors
    ///
    /// As [`Self::unpack`]; an unproven sender is `SenderNotProven`.
    pub async fn unpack_proven(&self, frame: &str) -> Result<(Message, UnpackMetadata)> {
        self.unpack(
            frame,
            &UnpackOptions {
                pad: PadRequirement::Required,
                ..UnpackOptions::default()
            },
        )
        .await
    }

    /// Unpacks a frame whose sender may be unknown. A frame without a proven sender comes back
    /// with `from` removed and [`UnpackMetadata::sender_proven`] `false`; the time fields are
    /// checked only when present. A forward is returned as a forward, not unwrapped.
    ///
    /// Only a mediator opens frames this way: it reads the forward's `next` and attachment and
    /// must not read a sender. Everything else uses [`Self::unpack_proven`].
    ///
    /// A frame with a proven sender must have a padded plaintext, as in
    /// [`Self::unpack_proven`]; a forward and any other frame without a proven sender is not
    /// checked.
    ///
    /// # Errors
    ///
    /// As [`Self::unpack`], except that a frame without a proven sender is not
    /// `SenderNotProven`; one that is not encrypted at all or whose `from` contradicts its key
    /// still is.
    pub async fn unpack_any(&self, frame: &str) -> Result<(Message, UnpackMetadata)> {
        self.unpack(
            frame,
            &UnpackOptions {
                sender: SenderRequirement::AllowAnonymous,
                unwrap_re_wrapping_forward: false,
                pad: PadRequirement::Required,
                ..UnpackOptions::default()
            },
        )
        .await
    }

    /// Mints a `did:peer:2` DID with an Ed25519 verification key (`#key-1`) and an X25519
    /// key-agreement key (`#key-2`), and stores both private keys as `JsonWebKey2020` secrets.
    ///
    /// A peer whose key-agreement key is on another curve cannot authcrypt with these DIDs
    /// (`NoCompatibleCrypto`).
    pub async fn generate_did(&self, uri: String, routing_keys: Vec<String>) -> Result<String> {
        let (agreement_multikey, agreement_jwk) = generate_x25519_key_agreement()?;
        let keys = vec![
            DIDPeerCreateKeys::new(
                DIDPeerKeys::Verification,
                Some(DIDPeerKeyType::Ed25519),
                None,
            ),
            DIDPeerCreateKeys::new(DIDPeerKeys::Encryption, None, Some(agreement_multikey)),
        ];
        let services = vec![DIDPeerService::from(DIDService::new(
            uri,
            vec!["didcomm/v2".to_owned()],
            routing_keys,
            None,
        ))];
        let (did, mut created) = DIDPeer::create_peer_did(&keys, Some(&services))
            .map_err(|err| Error::new(ErrorKind::Malformed, err))?;
        // did-peer returns only the keys it generated, which is the Ed25519 key.
        let [verification] = created.as_mut_slice() else {
            return Err(Error::msg(
                ErrorKind::InvalidState,
                "did-peer returned an unexpected number of keys",
            ));
        };
        let secrets = [
            Secret {
                id: format!("{did}#key-1"),
                type_: SecretType::JsonWebKey2020,
                secret_material: SecretMaterial::JWK {
                    private_key_jwk: ed25519_private_key_jwk(verification),
                },
            },
            Secret {
                id: format!("{did}#key-2"),
                type_: SecretType::JsonWebKey2020,
                secret_material: agreement_jwk,
            },
        ];

        self.add_secrets(&secrets).await?;

        Ok(did)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message::build("id".to_owned(), "test/v1".to_owned(), json!({}))
            .to("did:example:bob".to_owned())
            .from("did:example:alice".to_owned())
            .finalize()
    }

    #[test]
    fn the_ed25519_jwk_takes_the_private_key_out_of_the_did_peer_copy() {
        let mut created = DIDPeerCreatedKeys {
            key_multibase: "z6Mk".to_owned(),
            curve: "Ed25519".to_owned(),
            d: "private".to_owned(),
            x: "public".to_owned(),
            y: None,
        };

        let jwk = ed25519_private_key_jwk(&mut created);

        assert_eq!(
            jwk,
            json!({"kty": "OKP", "crv": "Ed25519", "d": "private", "x": "public"})
        );
        assert!(created.d.is_empty());
    }

    #[test]
    fn stamped_sets_both_fields_from_now() {
        let msg = stamped(&message(), 1_000_000).unwrap();

        assert_eq!(msg.created_time, Some(1_000_000));
        assert_eq!(msg.expires_time, Some(1_000_000 + FRAME_TTL_SECS));
    }

    #[test]
    fn stamped_keeps_each_field_that_is_set() {
        let created = Message {
            created_time: Some(999_000),
            ..message()
        };
        let msg = stamped(&created, 1_000_000).unwrap();
        assert_eq!(msg.created_time, Some(999_000));
        assert_eq!(msg.expires_time, Some(1_000_000 + FRAME_TTL_SECS));

        let expires = Message {
            expires_time: Some(1_000_500),
            ..message()
        };
        let msg = stamped(&expires, 1_000_000).unwrap();
        assert_eq!(msg.created_time, Some(1_000_000));
        assert_eq!(msg.expires_time, Some(1_000_500));
    }

    #[test]
    fn stamped_refuses_what_a_receiver_refuses_at_the_boundaries() {
        let now = 1_000_000;
        let skew = UnpackOptions::default().future_skew_secs;
        let with = |created: u64, expires: u64| Message {
            created_time: Some(created),
            expires_time: Some(expires),
            ..message()
        };

        // expires_time == now is expired; one second later is not.
        let err = stamped(&with(now - 10, now), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IllegalArgument);
        assert!(stamped(&with(now - 10, now + 1), now).is_ok());

        // created_time at now + skew is accepted; one second later is not.
        assert!(stamped(&with(now + skew, now + skew + 10), now).is_ok());
        let err = stamped(&with(now + skew + 1, now + skew + 10), now).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IllegalArgument);
    }
}
