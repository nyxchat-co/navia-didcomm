## 3.1.0 (2026-12-03)

### Features

* `AskarDB::scan_category_page(category, offset, limit)` returns one page of a category in row order, on the SQLite and the Postgres backend alike, so a sweep over a large category holds one page in memory instead of all of it. A walk that removes entries as it goes adds only the entries it kept to `offset`.

## 3.0.0 (2026-11-27)

### ⚠ BREAKING CHANGES

* Built on navia-didcomm 2.1.0. `pack_direct` pads the message to the size ladder with a floor of 2 048 bytes, `pack_routed` with a floor of 4 096 bytes (inside the authcrypt; the forward is not padded), so the length of a frame between one pair of DIDs tells only the rung.
* `unpack_proven` and `unpack_any` use `PadRequirement::Required`: a frame with a proven sender whose plaintext is off the ladder is `Malformed`, and the `pad` header is removed from the returned message. Frames packed by 2.0.0 or by `pack_encrypted` without `PackEncryptedOptions::pad` are refused, so every packer of a deployment has to move together.
* `PadFloor` and `PadRequirement` are re-exported at the crate root.

### ♻️ Compatibility

* `pack_direct` and `pack_routed` return `IllegalArgument` for a message that has a `pad` header.
* The length of a frame also depends on the lengths of the DIDs and the routing key in it: one rung gives one length between DIDs minted by `generate_did` with one URI and routing key.

## 2.0.0 (2026-11-25)

### ⚠ BREAKING CHANGES

* New wire API on `DidcommMessaging`, built on navia-didcomm 2.0.0:
  * `pack_direct(msg, to, from) -> String`: authcrypt, no forward, no signature.
  * `pack_routed(msg, to, from) -> Packed { frame, ack_id, service_endpoint }`: `anoncrypt(authcrypt)` in an anoncrypted `routing/2.0/forward` through the routing key of the recipient's DID document, via navia-didcomm's own routing path. `ack_id` is the id of the forward, `service_endpoint` the recipient's service uri. A recipient without a routing key is `NotRoutable`, one with more than one is `Unsupported`.
  * `unpack_proven(frame)` (sender required) and `unpack_any(frame)` (sender optional, forward not unwrapped, for the mediator).
  * Both pack functions set `created_time` to now and `expires_time` to now + the new public `FRAME_TTL_SECS` (2 592 000, 30 days) where the message has none, and return `IllegalArgument` for a message that every receiver would refuse as expired or created more than the default 24 hours ahead.
* Removed: `pack_message`, `pack_message_no_forward`, `pack_message_with_routing`, `unpack_message` (use `unpack_proven`), the routing-multi forward builders, and every signature: the `sign_by` parameter of `pack_encrypted` is gone, no Nyx frame is signed.
* `unpack` and `pack_encrypted` follow navia-didcomm 2.0.0: `UnpackMetadata::authenticated` and `non_repudiation` are replaced by `sender_proven`, and `UnpackOptions` has the new fields `sender`, `now` and `future_skew_secs`.
* `ErrorKind` has four new variants: `SenderNotProven`, `Expired` and `NotYetValid` (navia-didcomm's, passed through: `Expired` is permanent, `NotYetValid` is a `created_time` beyond the skew and clears with the receiver's clock) and `NotRoutable` (raised by `pack_routed`). Code that matches `ErrorKind` exhaustively has to place them.
* `ErrorKind`, `Error`, `Packed`, `UnpackMetadata` and `SenderRequirement` are re-exported at the crate root.

### ♻️ Compatibility

* `navia`, the mediator and the organisation gateway use this crate and have to adapt: call `unpack_proven` where they unpack a peer's frame and `unpack_any` for the mediator's forwards, `pack_direct` for frames to the mediator and `pack_routed` for frames to peers, and read `sender_proven` where they read `authenticated`.
* A 2.0 peer refuses what a 1.x peer packed: those frames have no time fields.
