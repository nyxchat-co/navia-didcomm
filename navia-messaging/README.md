# navia-messaging

DIDComm messaging over navia-didcomm: the Nyx wire (`pack_direct`, `pack_routed`, `unpack_proven`,
`unpack_any`) and the Askar store (SQLite or PostgreSQL) that holds the DID secrets and the entries
a consumer keeps beside them. It shares its version and its tag with navia-didcomm.

## The wire

A Nyx client puts two kinds of frames on the network. Both are authcrypt (never signed) and carry
`created_time` and `expires_time`: `pack_direct` and `pack_routed` set them to now and now +
`FRAME_TTL_SECS` (30 days) when the message has none, and refuse a message that every receiver
would refuse as expired.

| Function | Frame | Use |
|---|---|---|
| `pack_direct(msg, to, from)` | authcrypt from `from` to `to`, no forward | a party the sender talks to directly, such as its own mediator |
| `pack_routed(msg, to, from)` | `anoncrypt(authcrypt)` in an anoncrypted `routing/2.0/forward` to the routing key of `to`'s DID document | a peer, through the mediator in the peer's DID document |

`pack_routed` returns `Packed { frame, ack_id, service_endpoint }`: `ack_id` is the id of the
forward, which the mediator answers with an ACK or NACK, and `service_endpoint` is the service uri
of the recipient's DID document, the mediator to deliver `frame` to. The recipient's DID document
names exactly one routing key: with none, `pack_routed` fails with `NotRoutable`, with more it
fails with `Unsupported`. The mediator that opens the forward finds no `skid`, no `apu` and no
`from` in it.

| Function | Use |
|---|---|
| `unpack_proven(frame)` | every receiver: returns the message only when its sender is proven (authcrypt, `from` equal to the DID of the sender key, both time fields present and current), so `sender_proven` is always `true` |
| `unpack_any(frame)` | the mediator only: a frame without a proven sender comes back with `from` removed and `sender_proven == false`; a forward is not unwrapped |

Both pack functions pad the message to a rung of navia-didcomm's size ladder (2 048, 4 096, 16 384,
65 536 bytes, then every 32 768) with a `pad` header inside the authcrypt: at least 4 096 bytes in
`pack_routed`, 2 048 in `pack_direct`. The forward is not padded. Between one pair of DIDs, minted
with one URI and routing key, the length of a frame is then a function of the rung alone;
`tests/size_tests.rs` pins the lengths of every rung up to 262 144. `unpack_proven` and `unpack_any`
remove `pad` and refuse a frame with a proven sender whose plaintext is off the ladder with
`Malformed`, so a frame from a packer that did not pad is an error.

`pack_encrypted` and `unpack` stay as the low-level calls: `pack_encrypted` pads only when
`PackEncryptedOptions::pad` is set, and `unpack` checks the ladder only when
`UnpackOptions::pad` is `PadRequirement::Required`.

```rust
let packed = alice.pack_routed(&msg, &bob_did, &alice_did).await?;

// mediator: reads `next` and the attachment, never a sender
let (forward, _) = mediator.unpack_any(&packed.frame).await?;

// recipient: given the attachment of the forward
let (msg, meta) = bob.unpack_proven(&attachment).await?;
assert!(meta.sender_proven);
```

## Example

```shell
cargo run --example basic
```
