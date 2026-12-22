# navia-didcomm

A [DIDComm v2](https://identity.foundation/didcomm-messaging/spec/) library in Rust. It packs and
unpacks encrypted, signed and plaintext messages, wraps them in forwards for mediators, and refuses
by default any message whose sender it cannot prove. It is the DIDComm layer of the
[Nyx](https://nyxchat.co) messenger, used by the `navia` mobile bindings and by the mediator.

**Licence.** Apache License 2.0. The code derives from `didcomm-rust` by DSR Corporation and SICPA;
see [NOTICE](NOTICE).

**Status.** The library is the DIDComm layer of the Nyx apps and is under active development. It
has not been audited by an external party; [SECURITY.md](SECURITY.md) says where to report a
vulnerability and will link an audit report when one exists.

**Build and test.** Rust 1.81 or newer.

```bash
git clone https://github.com/nyxchat-co/navia-didcomm.git && cd navia-didcomm
cargo build --workspace
cargo test --workspace --all-features
cargo run --example basic        # a complete pack and unpack round trip
```

## Features

- Encrypted (anoncrypt and authcrypt), signed and plaintext messages.
- Key agreement on X25519 and P-256; signatures with Ed25519, P-256 and Secp256k1. The DIDs that
  `navia-messaging` mints use Ed25519 for signing and X25519 for key agreement.
- Several recipients with one shared content key.
- The forward protocol, and sealed forwards: a mediator learns the next hop and no sender.
- `from_prior` DID rotation.
- `unpack` proves the sender, enforces message lifetimes, and can require size padding.
- Private keys are wiped from memory when a `Secret` is dropped, and never print.

## Install

The crates are not on crates.io. Take them as a git dependency by tag:

```toml
[dependencies]
navia-didcomm = { git = "https://github.com/nyxchat-co/navia-didcomm", tag = "v5.0.1" }
```

This repository is a workspace of two crates that share one version and one tag. `navia-didcomm`
is the protocol library. `navia-messaging` sits on top of it: the presets that pick the envelope
for a direct or a routed message, the did:peer and did:key resolver, and the Askar-backed store
(SQLite on a device, Postgres on a server). To use it, add
`navia-messaging = { git = "https://github.com/nyxchat-co/navia-didcomm", tag = "v5.0.1" }` and keep
both lines on the same tag, so that one copy of `navia-didcomm` is built.

Rust 1.81 or newer. Optional features: `tracing` (`Error::log` emits `tracing` events) and
`testvectors`.

## Use

```rust
use navia_didcomm::{Message, PackEncryptedOptions, UnpackOptions};
use serde_json::json;

// Alice sends. The resolvers are yours: see the integration guide.
let msg = Message::build("1".into(), "example/v1".into(), json!({ "text": "hi" }))
    .to(bob.into())
    .from(alice.into())
    .created_time(now)
    .expires_time(now + 3600)
    .finalize();

let packed = msg
    .pack_encrypted(&[bob], Some(alice), None, &dids, &secrets, &PackEncryptedOptions::default())
    .await?;
// One (frame, metadata) per destination; metadata.messaging_service names where to send it.

// Bob receives.
let (msg, meta) = Message::unpack(&frame, &dids, &secrets, &UnpackOptions::default()).await?;
assert!(meta.sender_proven);
```

`cargo run --example basic` runs a complete round trip; the other examples are in
[examples/](examples/).

## Behaviour to know

**The sender is proven or the message is refused.** With the default options `Message::unpack`
returns a message only when it was authcrypted, has a `from`, and that `from` is the DID of the
authcrypt sender key (and of the signer, for a signed message). A signature alone never proves a
sender; plaintext and bare signed messages fail with `ErrorKind::SenderNotProven`. A mediator, or
the recipient of an anoncrypt message, sets `UnpackOptions { sender: SenderRequirement::AllowAnonymous,
..Default::default() }` and gets the message back with `from` removed.

**Messages have a lifetime.** A message packed with `from` must carry `created_time` and
`expires_time`, or `pack_encrypted` returns `IllegalArgument`. `unpack` returns `Expired` when
`expires_time <= now` and `NotYetValid` when `created_time` is more than `future_skew_secs` (24
hours) ahead. `Expired` is permanent; `NotYetValid` clears when the receiver's clock catches up.
`UnpackOptions::now` sets the clock, which `wasm32` needs because it has none.

**Frames can hide their size.** `PackEncryptedOptions { pad: Some(PadFloor::Peer), .. }` pads the
plaintext to a ladder (2 048, 4 096, 16 384 and 65 536 bytes, then every 32 768), so the frame size
tells only the rung. `PadRequirement::Required` on unpack refuses a proven message that is off the
ladder. A forward is never padded.

**Routed frames are sealed.** For a recipient behind a mediator the frame is `anoncrypt(forward)`:
the forward carries the recipient's authcrypt message and is anoncrypted to each routing key. The
mediator opens only the outer layer. The forward has no `from` and no lifetime; the proven sender,
the times and the padding live in the inner message.

**One curve per pair.** Authcrypt (ECDH-1PU) needs the sender's and the recipient's key agreement
keys on one curve. A pair that mixes X25519 and P-256 fails with `NoCompatibleCrypto`, so mint all
the DIDs of a deployment the same way. `secrets::generate_x25519_key_agreement()` makes an X25519
key of its own.

## Limits

- The application implements `DIDResolver` and `SecretsResolver`; the crate resolves nothing itself.
  `ExampleDIDResolver` and `ExampleSecretsResolver` keep a fixed list in memory, for tests and
  examples.
- Keys are read from JWK, Base58 and Multibase verification material. Base58 and Multibase support
  only X25519 and Ed25519 keys; a private Base58 or Multibase key holds the private and public parts
  concatenated, and a Multibase value starts with its multicodec prefix.
- A key id in a DID document and in the secrets must be a full DID URL with a fragment
  (`did#key-1`), and they must match. A verification method that refers to another DID document is
  not supported.
- Encryption: X25519 and P-256; XC20P (ECDH-ES only, the default for anoncrypt), A256GCM (ECDH-ES
  only) and A256CBC-HS512 (the default for authcrypt); key wrapping ECDH-ES+A256KW and
  ECDH-1PU+A256KW. Signing: EdDSA, ES256, ES256K. P-384 keys are recognised but no path uses them.

## Documentation

- [docs/API.md](docs/API.md): the public API at a glance.
- [docs/INTEGRATION.md](docs/INTEGRATION.md): resolvers, sending, receiving, padding, mediators, errors.
- [navia-messaging/README.md](navia-messaging/README.md): the Nyx wire presets and the store.
- `cargo doc --no-deps --open`: the full reference, with the errors of each call.
- [CHANGELOG.md](CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The crate is licensed under Apache-2.0.
