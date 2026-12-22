## [5.0.1](https://github.com/nyxchat-co/navia-didcomm/compare/v5.0.0...v5.0.1) (2026-12-08)

### Bug Fixes

* `DidcommMessaging::add_secret` serialises a secret into a buffer that is wiped on drop and no longer leaves a plain `Vec<u8>` with the private JWK (both the X25519 and the Ed25519 `d`) on the heap. `AskarDB::insert` and `update` do the same for every value.
* `DidcommMessaging::generate_did` moves the Ed25519 private key out of did-peer's `DIDPeerCreatedKeys` into the JWK instead of copying it, so no unwiped copy outlives the call.

## [5.0.0](https://github.com/nyxchat-co/navia-didcomm/compare/v4.0.4...v5.0.0) (2026-12-08)

### ⚠ BREAKING CHANGES

* `DidcommMessaging::generate_did` mints an X25519 key-agreement key (`#key-2`, `Ez6LS...`, a `JsonWebKey2020` secret of type `OKP`/`X25519`) where it minted a P-256 one. The verification key stays Ed25519 (`#key-1`). The `epk` of a frame to such a DID is `OKP`/`X25519`, and the frames and DIDs are shorter (a direct frame by 77 bytes, a routed forward by about 295). The JWE algorithms are unchanged.
* DIDs minted before 5.0.0 cannot authcrypt with DIDs minted after: ECDH-1PU needs the sender and the recipient key on one curve, and a mixed pair fails with `NoCompatibleCrypto`. Every DID of a deployment has to be minted by 5.0.0.

### Features

* `navia_didcomm::secrets::generate_x25519_key_agreement()` returns a new X25519 public key as a Multikey and its private key as a JWK `SecretMaterial`, which wipes the key when it is dropped.

### Dependencies

* `RUSTSEC-2026-0387` (crypto-bigint 0.5.5, held by elliptic-curve 0.13) stays ignored, with the reason reworded: no long-term secret of a DID minted by this crate is on P-256 any more, so no secret runs through that code.

## [4.0.4](https://github.com/nyxchat-co/navia-didcomm/compare/v4.0.3...v4.0.4) (2026-12-07)

### Bug Fixes

* A did:key that is well-formed base58 and still not a usable key (an unknown multicodec, a wrong length) is `Malformed`, as under 4.0.0, where the decoder panicked on it. A did:key that is not base58, or is over 1000 bytes, stays `DIDNotResolved`. 4.0.3 reported every did:key that did not resolve as `Malformed`, which navia-core's `a_failed_sender_resolution_keeps_its_kind` pins as `DIDNotResolved` for `did:key:z0OIl`.

## [4.0.3](https://github.com/nyxchat-co/navia-didcomm/compare/v4.0.2...v4.0.3) (2026-12-07)

### Bug Fixes

* A did:peer over 1000 bytes or 12 dot-separated parts is refused as `DIDNotResolved` before it is parsed, as the cache client 0.6 did. 4.0.1 and 4.0.2 resolved any length, and resolution grows with the square of the DID, so a 48 KB sender DID in an unauthenticated `apu` took 33 s and 590 MB.
* `navia-messaging` enables `serde_json` `arbitrary_precision` itself. The cache client 0.8 no longer pulled it in, so a mediator's forward rewrite wrote `1E15` as `1000000000000000.0`, and a delivery could outgrow the frame budget.
* A did:key that does not resolve (an unknown multicodec, for one) is `Malformed` again, not `DIDNotResolved`. Consumers treat the first as permanent and acknowledge the frame, and the second as a failure to retry; a did:key resolves from its own text, so retrying never helps.

### Dependencies

* `affinidi-did-resolver-cache-sdk` is built with `local` only. The default `did-webvh` and `did-scid` features compiled `didwebvh-rs`, a third `affinidi-did-common` and `reqwest` into every consumer, behind a method gate that never lets them run.

### Tests

* The short service form `{"uri", "a", "r"}` of a did:peer resolves with its `accept` list and routing keys.

## [4.0.2](https://github.com/nyxchat-co/navia-didcomm/compare/v4.0.1...v4.0.2) (2026-12-07)

### Bug Fixes

* did:peer documents are resolved with their keys expanded from Multikey, as the cache client 0.6 did, so a did:peer whose key is not valid base58 fails to resolve (`DIDNotResolved`) as before. 4.0.1 left the keys as Multikey and failed such a DID later, as `Malformed`.

## [4.0.1](https://github.com/nyxchat-co/navia-didcomm/compare/v4.0.0...v4.0.1) (2026-12-07)

### Dependencies

* `navia-messaging` moves to `affinidi-did-resolver-cache-sdk` 0.8.57, which drops `reqwest` 0.11, `h2` 0.3, `rustls` 0.21, `rustls-webpki` 0.101 and `webpki-roots` 0.25 from the tree (RUSTSEC-2026-0258, -0346, -0349, -0098, -0099, -0104, -0381, -0382). No envelope, padding, sealed sender or pack and unpack output changes.
* did:peer is resolved with `did-peer` 0.7.5 rather than by the cache client, because the client's did:peer decoder drops the routing keys of the short service endpoint form.
* An invalid did:key that carries an unknown multicodec is now `DIDNotResolved` instead of `Malformed`; a bare `did:peer:2` stays `Malformed`.
* RUSTSEC-2026-0459 (`libsqlite3-sys` 0.30.1) stays ignored in `.cargo/audit.toml`: the fix needs sqlx 0.9, which askar-storage reaches only on its 0.6.0-dev line.

## [2.1.0](https://github.com/nyxchat-co/navia-didcomm/compare/v2.0.0...v2.1.0) (2026-11-27)

### ✨ Features

* pad packed plaintexts to a size ladder ([9510d17](https://github.com/nyxchat-co/navia-didcomm/commit/9510d17d8f6ea6d0096ced92dfb6991c426eb029))

### Notes

* `PackEncryptedOptions::pad` (`Some(PadFloor::Peer)` or `Some(PadFloor::Control)`, off by default) pads the plaintext with a `pad` header to the next rung of the ladder 2 048, 4 096, 16 384, 65 536 bytes, then every 32 768 bytes, at least the floor (4 096 for `Peer`, 2 048 for `Control`). The size of the frame then tells only the rung. `pack_encrypted` returns `IllegalArgument` for a message that already has a `pad` header, and does not pad forwards.
* `UnpackOptions::pad` (`PadRequirement::Ignore` by default) set to `Required` refuses with `Malformed` a message with a proven sender whose plaintext is off the ladder. `unpack` always removes the `pad` header.
* New public types `PadFloor` and `PadRequirement`; the new `pad` fields have defaults, but code that builds `PackEncryptedOptions` or `UnpackOptions` with a struct literal must use `..Default::default()`.

## [2.0.0](https://github.com/nyxchat-co/navia-didcomm/compare/v1.4.0...v2.0.0) (2026-11-25)

### ⚠ BREAKING CHANGES

* the 1.4.0 wire (proven senders, sealed forwards,
message lifetimes) is released as 2.0.0.

### 🐛 Bug Fixes

* release a breaking change as a major version ([ebf8e97](https://github.com/nyxchat-co/navia-didcomm/commit/ebf8e971e69f5fba4c5f3ba80c60aea3254930b3))

## [1.4.0](https://github.com/nyxchat-co/navia-didcomm/compare/v1.3.1...v1.4.0) (2026-11-25)

### ⚠ BREAKING CHANGES

* pack and unpack signatures changed; signed and
multi-hop routing paths are removed; expired and future frames are
refused (Expired, NotYetValid).

### ✨ Features

* proven senders, sealed forwards and message lifetimes ([bfcbf26](https://github.com/nyxchat-co/navia-didcomm/commit/bfcbf266b0b506b550aac60728d1aafb3353f733))

## 2.0.0 notes: the sealed-sender wire

### ⚠ BREAKING CHANGES

* `unpack` fails closed on the sender. `UnpackMetadata::authenticated` and `non_repudiation` are removed and replaced by `sender_proven`. By default (`UnpackOptions::sender = SenderRequirement::Proven`) a message is returned only when its sender is proven: an authcrypt layer, `from` present, `from` equal to the DID of the authcrypt `skid`, and, if the message is signed, the DID of the signer equal to `from`. A signature alone never proves the sender. Plaintext and bare JWS messages fail with the new `ErrorKind::SenderNotProven` in both modes, and so does any mismatch between `from`, `skid` and the signer. `SenderRequirement::AllowAnonymous` returns a message without a proven sender with `from` and `from_prior` set to `None` and `sender_proven == false`; mediators and anoncrypt recipients need it.
* Time fields are enforced. New `UnpackOptions::now` (`None` reads the system clock; on `wasm32` it is an `InvalidState` error, so set it there) and `UnpackOptions::future_skew_secs` (24 hours by default), new `ErrorKind::Expired` and `ErrorKind::NotYetValid`, new public `Message::check_times(now, future_skew_secs)`. A proven sender must have both `created_time` and `expires_time` (`Malformed` if one is missing); `expires_time <= now` is `Expired` (permanent: the frame can never be accepted) and `created_time > now + future_skew_secs` is `NotYetValid` (it depends on the receiver's clock and clears as that clock catches up or the sender's is corrected). A frame that is both is `Expired`. For an unproven sender the fields are enforced only if present. `pack_encrypted` with `from` and a message that lacks `message.from` or either time field returns `IllegalArgument`.
* `from_prior` is bound to the message: `iss` must equal the DID of the signing key and `sub` must equal the message `from` (`Malformed`), and `exp` and `nbf` are checked against `now` (`Expired` for `exp <= now`, `NotYetValid` for `nbf > now + future_skew_secs`).
* `PackEncryptedMetadata::message_ids` lists the ids of the forward messages as well, the outermost forward first and the message id last, the order `unpack` reports them in. `WrappedMessage` keeps the ids of its forwards.
* `wrap_in_forward_if_needed` is removed. `wrap_in_forward` returns `IllegalArgument` for empty `routing_keys`.
* `UnpackOptions` has three new fields: code that builds it with a struct literal must use `..UnpackOptions::default()`.
* `SecretMaterial` implements `Drop` (see below), so its fields can no longer be moved out of it: borrow them.

### 🐛 Bug Fixes

* The sender of an unpacked message can no longer be forged with an unauthenticated `from` header: the old `authenticated` flag was set without checking `from` against the key that authenticated the message.
* Ed25519 secret material that is not exactly 64 bytes (seed and public key) is `Malformed` instead of a panic, for base58 and multibase secrets alike; a multibase secret with a long varint prefix or a non-ASCII second character is an error instead of a panic.

### 🔒 Security

* `Debug` of `Secret` and `SecretMaterial` prints `<redacted>` instead of the private key.
* The private key strings of a `SecretMaterial` are wiped from memory when it is dropped, and the temporary copies made while loading a key (decoded bytes, the JWK) are wiped as well.

### ♻️ Compatibility

* `navia-messaging`, `navia` and `navia-server` use this crate and have to adapt: set `UnpackOptions::sender` where a message has no proven sender, give outgoing authcrypt messages `created_time` and `expires_time`, and read `sender_proven` where they read `authenticated`.
* The wire format of the messages is unchanged. A peer on 1.x receives what a 2.0 peer packs; a 2.0 peer refuses what a 1.x peer packed without time fields.

## [1.3.1](https://github.com/nyxchat-co/navia-didcomm/compare/v1.3.0...v1.3.1) (2026-09-30)

### 🐛 Bug Fixes

* report frame faults on unpack as Malformed or SecretNotFound ([fdf73c1](https://github.com/nyxchat-co/navia-didcomm/commit/fdf73c1782182a548d24cedf638e97ec37989dab))

## [1.3.0](https://github.com/nyxchat-co/navia-didcomm/compare/v1.2.0...v1.3.0) (2025-11-14)

### ⚠ BREAKING CHANGES

* pack_encrypted signature changed from `to: &str` to `to: &[String]`

### ✨ Features

* add multi-recipient DIDComm v2 encryption support ([8c89d89](https://github.com/nyxchat-co/navia-didcomm/commit/8c89d897307f631e43af794304c940b63414012e))
* add multi-recipient encryption and routing-multi protocol ([0b3f6b2](https://github.com/nyxchat-co/navia-didcomm/commit/0b3f6b260441fd18cdef2273d9fffaefc7ce9362))

### 🐛 Bug Fixes

* resolve clippy warnings ([a26824c](https://github.com/nyxchat-co/navia-didcomm/commit/a26824c363408fb1ea9e2cfb4a31d0fbada5dc51))
* restore advanced parameters in examples/advanced_params.rs ([6bfa56b](https://github.com/nyxchat-co/navia-didcomm/commit/6bfa56b13f29261969ab937f3a2df7d2e75a292e))

### 📝 Documentation

* document multi-recipient and routing optimizations ([a5b958a](https://github.com/nyxchat-co/navia-didcomm/commit/a5b958a438177d56fcdac9ceefce6c3aa7f79f60))
* update documentation to reflect current API ([42dbbbc](https://github.com/nyxchat-co/navia-didcomm/commit/42dbbbca081bf91c1fd41a692e095c643cfac57d))

### ♻️ Refactoring

* change pack_encrypted to accept &[&str] instead of &[String] ([c2d5edf](https://github.com/nyxchat-co/navia-didcomm/commit/c2d5edfb0e3fa3ed1d4d5f14c9854d9c18134c68))
* optimize pack_encrypted internal API to accept &[&str] ([7bf6397](https://github.com/nyxchat-co/navia-didcomm/commit/7bf6397c9f4d8052e93e0837017f8ccd9fbe5b86))

## [Unreleased]

### ✨ Features

* **Multi-recipient encryption**: `pack_encrypted` now supports encrypting for multiple recipients in a single operation
  - Single Content Encryption Key (CEK) shared across all recipients
  - Automatic recipient deduplication
  - Each recipient receives their own encrypted key in the JWE recipients array
  - All recipients must have compatible key types

* **Routing-mod/1.0 protocol support**: Advanced routing optimization protocol
  - Implements [routing-multi/1.0](https://identity.foundation/didcomm-messaging/spec/#routing-multi) extension
  - Enables single message delivery to multiple next-hop mediators via attachments
  - Recursive divergent path handling for complex multi-hop routing scenarios
  - Automatic fallback to standard DIDComm 2.0 forward protocol when needed
  - Example: David, Eve, Frank through shared mediators = 1 optimized message instead of 3

* **Complex multi-hop routing**: Full support for 3+ hop mediator chains
  - Recursive routing structure creation when paths diverge at any level
  - Verified end-to-end delivery through complex mediator topologies
  - Efficient message grouping when recipients share partial routing paths
  - Example: Recipients with paths like `[med1, med2, med3]` and `[med1, med2, med4]` optimally routed

* **Routing optimization**: Intelligent message routing minimizes network overhead
  - Analyzes mediator chains to find common routing paths
  - Groups recipients sharing mediators to reduce message count
  - Example: 10 recipients through same 2 mediators = 1 message instead of 10
  - Automatic detection of direct vs. mediated delivery
  - Prefix-based and suffix-based routing optimizations

* **API improvements**: Enhanced ergonomics and performance
  - `pack_encrypted` accepts `&[&str]` for zero-copy recipient list
  - Returns `Vec<(String, PackEncryptedMetadata)>` for optimal routing
  - Internal API optimized to use string slices throughout the call chain
  - Eliminates unnecessary String allocations in hot paths

### 🔄 Breaking Changes

* `pack_encrypted` signature changed:
  - **Before**: `to: &str` → **After**: `to: &[&str]`
  - **Before**: `Result<(String, PackEncryptedMetadata)>` → **After**: `Result<Vec<(String, PackEncryptedMetadata)>>`
  - Migration: Single recipient `&bob_did` → `&[bob_did]`, extract first result with `.into_iter().next().unwrap()`

### 🐛 Bug Fixes

* **Routing**: Fixed divergent path handling when recipients share initial mediators but then diverge
  - Now correctly creates routing-multi messages at divergence points
  - Properly encrypts for next hop mediator instead of first mediator in fallback code
  - Forward messages now point to correct destination after mediator decrypts
* **Code quality**: Removed unused `build_forward_message_multi` function
* **Clippy**: Fixed `cloned_ref_to_slice_refs` warning by using `std::slice::from_ref`

### 📝 Documentation

* Updated README.md with current API examples and routing-multi/1.0 protocol information
* Updated docs/API.md with accurate function signatures, metadata types, and routing protocol details
* Added comprehensive examples for single and multi-recipient scenarios
* Added routing-multi protocol reference and constants

### 🧪 Testing

* Increased test coverage from 190 to 228 tests
* Added multi-recipient test suite (16 tests including complex 3-hop routing)
  - All recipients can unpack same message (shared CEK verification)
  - Mixed direct and routed recipients
  - Varying routing depths (1-3 hops)
  - Mediator security (cannot decrypt content)
  - No common paths optimization
* Added routing optimization tests (11 tests)
* End-to-end verification of 3-hop routing with divergent paths

## [1.2.0](https://github.com/nyxchat-co/navia-didcomm/compare/v1.1.1...v1.2.0) (2025-10-06)

### ✨ Features

* add message ID tracking in pack_encrypted and unpack metadata ([137eaf2](https://github.com/nyxchat-co/navia-didcomm/commit/137eaf2a03da27339712848c6fb3546ac7cb1653))

## [1.1.1](https://github.com/nyxchat-co/navia-didcomm/compare/v1.1.0...v1.1.1) (2025-09-15)

### 🐛 Bug Fixes

* update tracing-subscriber to fix RUSTSEC-2025-0055 vulnerability ([d0abaa9](https://github.com/nyxchat-co/navia-didcomm/commit/d0abaa9678bc6957654917d164dccbf0eb1e424e))

## [1.1.0](https://github.com/nyxchat-co/navia-didcomm/compare/v1.0.3...v1.1.0) (2025-08-24)

### ✨ Features

* Add no_forward() constructor for PackEncryptedOptions ([173e39a](https://github.com/nyxchat-co/navia-didcomm/commit/173e39aa789d935f252b5f1c518557ea02d1bca5))

### 🐛 Bug Fixes

* handle both single and double quotes in version extraction ([a1cb0af](https://github.com/nyxchat-co/navia-didcomm/commit/a1cb0af5eb29ce1ac6952bec2978374f650486ea))
* replace cargo set-version with sed to avoid semver downgrade error ([2c08e56](https://github.com/nyxchat-co/navia-didcomm/commit/2c08e56bdd3f9abe54c7c7b88d197a0d3c8ae293))
* Replace unnecessary unwrap with if-let pattern in unpack module ([1dd95aa](https://github.com/nyxchat-co/navia-didcomm/commit/1dd95aa72d26692299c878a579ee4bfcbdec2b92))
* simplify PR preview package workflow ([1ac3086](https://github.com/nyxchat-co/navia-didcomm/commit/1ac30869adddd0f8d8385046efed310c0c466ded))
* update sed to only modify first version line in Cargo.toml ([e2d544c](https://github.com/nyxchat-co/navia-didcomm/commit/e2d544c82fd62d8fd61030912fb08e11ee5a4d23))
* update workflows for private Rust package handling ([a8de03b](https://github.com/nyxchat-co/navia-didcomm/commit/a8de03bad377194e952d49270779286a98698ce9))

### 📝 Documentation

* add GITHUB_TOKEN usage instructions for CI/CD ([ffde22d](https://github.com/nyxchat-co/navia-didcomm/commit/ffde22da486465291118f7a1ec4c40eed1f61d87))
* add instructions for using preview packages with private repositories ([f53a40f](https://github.com/nyxchat-co/navia-didcomm/commit/f53a40fb36f452d9b4caa1c544928be41f31a6fc))

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - TBD

### Added
- P-384 curve support for enhanced cryptographic operations
- P-521 curve support for maximum security scenarios (prepared)
- External key resolution mechanism
- Thread-safe DID resolution caching with `CachingDIDResolver`
- Comprehensive API documentation and integration guides
- Production-ready error handling with 19 structured error categories
- Integration testing suite with 11 end-to-end test scenarios
- Performance benchmarking across cryptographic algorithms
- Optional tracing/logging integration for diagnostics
- GitHub Actions CI/CD with automated release publishing
- Cross-platform testing (Linux, macOS, Windows)
- Private GitHub Packages publishing for enterprise use

### Security
- **CRITICAL**: Fixed timing attack vulnerabilities in key ID comparisons
- Implemented constant-time string comparison using `subtle` crate
- Enhanced memory safety with `RwLock` for thread-safe operations
- Validated all cryptographic implementations for production use
- Security auditing with `cargo audit` in CI pipeline

### Performance
- X25519 key agreement: ~103-178µs (fastest, recommended for mobile)  
- P-256 key agreement: 659-1,228µs (good compatibility)
- K-256 key agreement: 303-986µs (blockchain integration) 
- P-384 key agreement: Similar to P-256 (enterprise security)
- Ed25519 signatures: High-performance digital signatures

### Testing
- 190 total tests passing:
  - 172 unit tests covering core functionality
  - 11 integration tests for end-to-end message flows
  - 7 error diagnostics tests for structured error handling
- Multi-party conversation threading validation
- Cross-curve cryptographic compatibility testing
- Error handling and edge case coverage

### Changed
- Package name from `didcomm` to `navia-didcomm`
- Rust edition upgraded from 2018 to 2021
- Minimum supported Rust version set to 1.70
- Enhanced error messages for better developer experience
- Systematic error message format improvements across test suite

### Infrastructure
- Automated release workflow triggered by Cargo.toml version bumps
- Cross-platform CI validation for pull requests
- Dependency management with Dependabot
- Documentation generation and publishing

## [0.4.1] - 2024-07-28 (Legacy - Original Fork Point)

### Security
- **BREAKING**: Upgraded askar-crypto from 0.2 to 0.3.6
- **BREAKING**: Upgraded base64 from 0.13 to 0.22
- Added curve25519-dalek 4.1.3 and ed25519-dalek 2.2.0
- Updated sha2, uuid, and other dependencies

### Fixed
- Fixed base64 API compatibility across all modules
- Fixed K256 key format issues (missing crv field)
- Fixed test cases for stricter validation
- Resolved 4 critical test failures from dependency upgrades

### Changed
- Migrated from git-pinned askar-crypto to stable release
- Updated error message assertions for new base64 library
- Enhanced test robustness for upgraded cryptographic libraries

---

## Migration Guide

### From `didcomm` 0.4.x to `navia-didcomm` 1.0.0

#### Package Update
```toml
# Before
[dependencies]
didcomm = "0.4"

# After  
[dependencies]
navia-didcomm = "1.0"
```

#### Import Changes
```rust
// Before
use didcomm::{Message, PackEncryptedOptions};

// After - same API, just new crate name
use navia_didcomm::{Message, PackEncryptedOptions};
```

#### No Breaking API Changes
The public API remains the same - only the crate name has changed. All existing code should work with minimal changes.

#### New Features Available
- P-384/P-521 curve support
- Enhanced error handling
- Improved performance with DID caching
- Better documentation and examples

### Upgrading from Original `didcomm` (pre-fork)

If upgrading from the original sicpa-dlab/didcomm-rust:

1. **Security**: This version includes critical security updates
2. **Dependencies**: All dependencies are updated to latest secure versions
3. **API**: Core API is compatible, but check deprecated features
4. **Testing**: Run your test suite - error messages may have changed
