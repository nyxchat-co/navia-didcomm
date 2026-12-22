# Integration

How to use navia-didcomm from another Rust crate. The signatures are in [API.md](API.md); the runnable versions of the snippets are in [examples/](../examples).

## Dependency

The crate is consumed as a git dependency by tag (`publish = false` in `Cargo.toml`, there is no registry). `navia-messaging`, the second crate of this workspace, is taken from the same repository at the same tag:

```toml
[dependencies]
navia-didcomm = { git = "https://github.com/nyxchat-co/navia-didcomm", tag = "v5.0.1" }
navia-messaging = { git = "https://github.com/nyxchat-co/navia-didcomm", tag = "v5.0.1" }
```

Rust 1.81 or newer. Optional features: `tracing` (`Error::log` emits `tracing` events) and `testvectors` (pulls in `lazy_static`). The `uniffi` feature is empty.

## Resolvers

The crate resolves nothing itself. The application implements `DIDResolver` (`resolve(did) -> Option<DIDDoc>`) and `SecretsResolver` (`get_secret`, `find_secrets`). `ExampleDIDResolver` and `ExampleSecretsResolver` keep a fixed list in memory and are meant for tests and examples. `CachingDIDResolver::new(&resolver)` wraps another resolver and caches the documents it returns; `pack_encrypted` uses one internally.

A resolver is a small `async_trait` impl. This one serves documents from a map your app fills:

```rust
struct Dids(HashMap<String, DIDDoc>);

#[async_trait]
impl DIDResolver for Dids {
    async fn resolve(&self, did: &str) -> Result<Option<DIDDoc>> {
        Ok(self.0.get(did).cloned())
    }
}
```

Return `Ok(None)` for an unknown DID (the call then fails with `DIDNotResolved`) and `Err` for a
resolver that itself broke; the error keeps its kind. A `SecretsResolver` works the same way over
your key store: `get_secret(id)` returns the `Secret` for a key id, and `find_secrets(ids)` returns
the subset of `ids` it holds. Key ids must be full DID URLs (`did#key-1`) and match the ones in the
DID document. Secrets wipe their key on drop, so hand out clones and let them drop.

## Sending

A message with `from` must carry `created_time` and `expires_time`, otherwise `pack_encrypted` returns `IllegalArgument`.

```rust
let msg = Message::build(id, "example/v1".to_owned(), json!({ "text": "hi" }))
    .to(bob_did.to_owned())
    .from(alice_did.to_owned())
    .created_time(now)
    .expires_time(now + 3600)
    .finalize();

let packed = msg
    .pack_encrypted(
        &[bob_did],
        Some(alice_did),
        None, // sign_by
        &did_resolver,
        &secrets_resolver,
        &PackEncryptedOptions {
            pad: Some(PadFloor::Peer),
            ..Default::default()
        },
    )
    .await?;

for (frame, metadata) in packed {
    // `metadata.messaging_service` holds the endpoint to send `frame` to, when the
    // recipient has a service.
}
```

One frame comes back per destination. With the default options (`forward: true`) a recipient whose DID document lists routing keys gets `anoncrypt(forward(authcrypt(msg)))`, so a mediator sees only the next hop. `PackEncryptedOptions::no_forward()` returns the bare authcrypt frame.

## Receiving

```rust
let (msg, metadata) = Message::unpack(
    &frame,
    &did_resolver,
    &secrets_resolver,
    &UnpackOptions::default(),
)
.await?;
assert!(metadata.sender_proven);
```

The defaults refuse a message whose sender is not proven (`SenderNotProven`), an expired one (`Expired`) and one created more than 24 hours ahead of the clock (`NotYetValid`). `PadRequirement::Required` additionally refuses a proven message whose plaintext is off the size ladder. On `wasm32` there is no system clock: set `UnpackOptions::now`.

## Padding

An encrypted frame leaks the length of its plaintext. Padding hides it: with `pad` set, the
plaintext gains one top-level member, `pad`, a string of zeros that brings its serialization to a
rung of a fixed ladder: 2 048, 4 096, 16 384 and 65 536 bytes, then every 32 768 bytes. Whoever sees
only the frame learns the rung. The member is inside the encryption.

| Sender | Receiver |
|---|---|
| `PackEncryptedOptions { pad: Some(PadFloor::Peer), .. }`: at least 4 096 bytes, for a message to a peer | `UnpackOptions { pad: PadRequirement::Required, .. }`: a message with a proven sender whose plaintext is off the ladder is `Malformed` |
| `PadFloor::Control`: at least 2 048 bytes, for a control message to a mediator | `PadRequirement::Ignore` (the default): any length is accepted |

`unpack` removes `pad` in both modes, so the application never sees it. A message that already has
a `pad` member is refused with `IllegalArgument` when packing. Forwards are never padded: the
mediator that opens one has no sender to protect, and a message without a proven sender is not
checked on the ladder.

Two padded frames of one rung have the same length only when the DIDs, the service endpoint and the
routing key have the same lengths, since the forward around the inner message grows with them.
Mint all the DIDs of a deployment with the same URI and routing key if frame length matters.

`navia-messaging` applies this for you. Its `pack_direct` and `pack_routed` always pad (a floor of
`Control` and `Peer`), and its `unpack_proven` and `unpack_any` always require the ladder, so a
packer that forgot to pad is an error.

## The Nyx wire (navia-messaging)

Most applications want the presets of `navia-messaging`, not the options above. Over a store that
holds the DID secrets it offers `generate_did`, `pack_direct` (authcrypt to a party you talk to
directly, such as your mediator), `pack_routed` (a sealed-sender frame for a peer, through the
mediator in the peer's DID document) and `unpack_proven`. It stamps `created_time` and
`expires_time` (30 days), pads, and never signs. See its [README](../navia-messaging/README.md).

## Mediator

A mediator opens only the outer anoncrypt layer, so it has no sender to prove:

```rust
let (forward_msg, _) = Message::unpack(
    &frame,
    &did_resolver,
    &secrets_resolver,
    &UnpackOptions {
        sender: SenderRequirement::AllowAnonymous,
        ..Default::default()
    },
)
.await?;

if let Some(forward) = try_parse_forward(&forward_msg) {
    // forward.next: the DID or key the frame goes to;
    // forward.forwarded_msg: the inner frame, passed on unchanged.
}
```

`try_parse_forward_multi` reads the `routing-multi/1.0` form that `pack_encrypted` uses when several recipients share a mediator.

## Errors

`Error::kind()` returns an `ErrorKind`. The kinds a caller usually separates:

- `DIDNotResolved`, `DIDUrlNotFound`, `SecretNotFound`: the resolvers had no answer.
- `SenderNotProven`, `Malformed`, `DecryptionFailed`: the frame is refused.
- `Expired` is permanent for that frame; `NotYetValid` clears when the receiver's clock catches up.
- `IllegalArgument`: the call is wrong, for example `from` without the time fields.

## Tests

```bash
cargo test --all-features
```

The CI also runs `cargo clippy --all-features -- -D warnings` and `cargo bench --no-run`.
