# API

The public surface of navia-didcomm at a glance. Every item has rustdoc with its arguments
and errors: run `cargo doc --no-deps --open` for the full text. Types are re-exported from the crate
root unless a module is named.

## Building a message

`Message::build(id, type_, body)` returns a `MessageBuilder`; `finalize()` makes the `Message`.

```rust
let msg = Message::build("1".into(), "example/v1".into(), json!({ "text": "hi" }))
    .to(bob.into())            // or .to_many(vec![...])
    .from(alice.into())
    .thid("thread-1".into())   // .pthid(...), .header(key, value)
    .created_time(now)
    .expires_time(now + 3600)
    .attachment(attachment)    // or .attachments(vec![...])
    .from_prior(jwt)           // the JWT that FromPrior::pack returns
    .finalize();
```

`Message` has public fields: `id`, `type_`, `body`, `from`, `to`, `thid`, `pthid`, `extra_headers`,
`created_time`, `expires_time`, `from_prior` and `attachments`. `Message::check_times(now,
future_skew_secs)` applies the lifetime rules that `unpack` applies, for a protocol that carries an
inner message.

Attachments: `AttachmentBuilder`, `Attachment`, and the data forms `AttachmentData` with
`Base64AttachmentData`, `JsonAttachmentData` and `LinksAttachmentData`.

## Packing

All three are methods of `Message` and return `Result`.

| Method | Returns | Use |
|---|---|---|
| `pack_encrypted(to, from, sign_by, did_resolver, secrets_resolver, options)` | `Vec<(String, PackEncryptedMetadata)>` | Anoncrypt when `from` is `None`, authcrypt when it is set. One frame per destination. |
| `pack_signed(sign_by, did_resolver, secrets_resolver)` | `(String, PackSignedMetadata)` | A signed message. A signature alone does not prove a sender on receipt. |
| `pack_plaintext(did_resolver)` | `String` | A plaintext message. `unpack` refuses it by default. |

`to` is a slice of DIDs. `from` is the sender DID or DID URL, and a message with a `from` must carry
`created_time` and `expires_time`. `sign_by` signs the message inside the encryption.

### PackEncryptedOptions

`Default::default()` is the usual choice; `PackEncryptedOptions::no_forward()` returns the same with
`forward` off.

| Field | Default | Meaning |
|---|---|---|
| `forward` | `true` | Wrap the frame in forwards when the recipient's DID document lists routing keys |
| `forward_headers` | `None` | Extra headers for the forward messages |
| `use_routing_multi` | `true` | Let several recipients behind one mediator share a `routing-multi/1.0` forward |
| `messaging_service` | `None` | The DID URL of the service to use; the first one when unset |
| `protect_sender` | `false` | Re-encrypt an authcrypt message so the sender is hidden from mediators |
| `enc_alg_auth` | `A256cbcHs512Ecdh1puA256kw` | Authcrypt algorithm |
| `enc_alg_anon` | `Xc20pEcdhEsA256kw` | Anoncrypt algorithm (`A256cbcHs512EcdhEsA256kw` and `A256gcmEcdhEsA256kw` also exist) |
| `pad` | `None` | `Some(PadFloor::Peer)` or `Some(PadFloor::Control)` pads to the size ladder |

### PackEncryptedMetadata

`messaging_service` (`MessagingServiceMetadata { id, service_endpoint }`: where to send the frame),
`from_kid`, `sign_by_kid`, `to_kids`, and `message_ids` (the forwards' ids, outermost first, then the
message's own).

## Unpacking

`Message::unpack(msg, did_resolver, secrets_resolver, options)` returns `(Message, UnpackMetadata)`.
It peels every layer it can: anoncrypt, authcrypt, signature, and forwards.

### UnpackOptions

| Field | Default | Meaning |
|---|---|---|
| `sender` | `SenderRequirement::Proven` | `Proven` refuses a message whose sender is not proven (`SenderNotProven`). `AllowAnonymous` returns it with `from` and `from_prior` removed. |
| `now` | `None` | Seconds since the Unix epoch; `None` reads the system clock, which `wasm32` lacks |
| `future_skew_secs` | `86_400` | How far ahead of `now` a `created_time` or `from_prior` `nbf` may be |
| `pad` | `PadRequirement::Ignore` | `Required` refuses a proven message whose plaintext is off the size ladder (`Malformed`) |
| `unwrap_re_wrapping_forward` | `true` | When a message is a forward wrapping a plaintext for this recipient, unpack both and return the inner one |
| `expect_decrypt_by_all_keys` | `false` | Require every key the secrets resolver holds for the recipient to decrypt |

The `pad` header is removed on unpack in both modes.

### UnpackMetadata

`sender_proven` is the field to read. The rest describes what was seen: `encrypted`,
`anonymous_sender`, `re_wrapped_in_forward`, `encrypted_from_kid`, `encrypted_to_kids`, `sign_from`,
`from_prior_issuer_kid`, the algorithms used (`enc_alg_auth`, `enc_alg_anon`, `sign_alg`),
`signed_message` (the JWS, if the message was signed), `from_prior`, and `message_ids` (outer layer
first, the message's own id last).

## DID rotation

`FromPrior::build(iss, sub)` takes `.aud`, `.exp`, `.nbf`, `.iat`, `.jti` and `.finalize()`. `pack(issuer_kid,
did_resolver, secrets_resolver)` signs it into the compact JWT that goes in the message's
`from_prior`, and returns it with the issuer key id. `unpack` returns the verified
value in `UnpackMetadata::from_prior` for a proven sender, after checking that `iss` is the DID of
the signing key, `sub` is the message's `from`, and `exp` and `nbf` are current.

## Resolvers

The application implements two traits; both are `async_trait` and `Send + Sync`.

```rust
#[async_trait]
pub trait DIDResolver: Send + Sync {
    async fn resolve(&self, did: &str) -> Result<Option<DIDDoc>>;
}

#[async_trait]
pub trait SecretsResolver: Send + Sync {
    async fn get_secret(&self, secret_id: &str) -> Result<Option<Secret>>;
    async fn find_secrets<'a>(&self, secret_ids: &'a [&'a str]) -> Result<Vec<&'a str>>;
}
```

- `did::DIDDoc` with `VerificationMethod`, `VerificationMaterial`, `Service` and
  `DIDCommMessagingService` (the routing keys and service endpoint live here).
- `secrets::Secret { id, type_, secret_material }`, `SecretType`, and `SecretMaterial` (`JWK`,
  `Multibase`, `Base58`). `Debug` never prints a key, and the key is wiped on drop.
- `secrets::generate_x25519_key_agreement()` returns a new X25519 public key as a Multikey and its
  private key as a `SecretMaterial::JWK`.
- `did::CachingDIDResolver::new(&resolver)` caches the documents another resolver returns.
  `pack_encrypted` uses one internally.
- `did::resolvers::ExampleDIDResolver::new(vec_of_docs)` and
  `secrets::resolvers::ExampleSecretsResolver::new(vec_of_secrets)` keep a fixed list in memory.
  They are for tests and examples.

## Routing

In `protocols::routing`:

| Function | Use |
|---|---|
| `try_parse_forward(&msg)` | Reads a `routing/2.0/forward`: `next` and the forwarded message |
| `try_parse_forward_multi(&msg)` | The same for `routing-multi/1.0` |
| `wrap_in_forward(msg, headers, to, routing_keys, enc_alg_anon, did_resolver)` | Wraps a frame in a forward onion; `IllegalArgument` for empty `routing_keys` |

A mediator unpacks with `SenderRequirement::AllowAnonymous`, reads the forward, and passes the inner
frame on unchanged.

## Errors

Every fallible call returns `error::Result<T>`. `Error::kind()` gives the `ErrorKind`;
`Error::context()` gives an `ErrorContext` with the operation, DID and message id when the library
had them. `is_retryable()`, `is_crypto_error()`, `is_protocol_error()` and `is_did_error()` classify
a kind; `to_diagnostic()` returns it as JSON; `log()` emits it as a `tracing` event under the
`tracing` feature.

| Kinds | Meaning |
|---|---|
| `DIDNotResolved`, `DIDUrlNotFound`, `DIDDocumentInvalid` | The DID or its key was not found, or the document is bad |
| `SecretNotFound`, `InvalidKeyMaterial`, `KeyDerivationFailed` | Missing or unusable private key |
| `Malformed`, `MissingRequiredField`, `ProtocolViolation`, `UnsupportedFormat` | The message is refused |
| `DecryptionFailed`, `EncryptionFailed`, `SignatureVerificationFailed`, `SignatureCreationFailed`, `CryptoOperationFailed` | A crypto step failed |
| `SenderNotProven` | `unpack` could not prove the sender |
| `Expired` | Permanent for that frame |
| `NotYetValid` | Clears when the receiver's clock catches up |
| `NoCompatibleCrypto`, `Unsupported` | No shared algorithm, or an unsupported method |
| `IllegalArgument` | The call is wrong, for example `from` without the time fields |
| `IoError`, `Timeout`, `ResourceExhausted`, `InvalidState` | Resolver I/O, limits, or a library error |

## Algorithms

| | |
|---|---|
| Key agreement | X25519, P-256 |
| Anoncrypt | XC20P (default), A256GCM, A256CBC-HS512, with ECDH-ES+A256KW |
| Authcrypt | A256CBC-HS512 with ECDH-1PU+A256KW |
| Signatures | EdDSA (Ed25519), ES256 (P-256), ES256K (secp256k1) |

The enums are `AnonCryptAlg`, `AuthCryptAlg` and `SignAlg` in `algorithms`.
