//! What a network observer learns from the size of a frame: `pack_direct` and `pack_routed` pad
//! the message to a rung of navia-didcomm's ladder, so between one fixed pair of DIDs the length
//! of a frame is a function of the rung alone. The golden tables pin those lengths.
//!
//! A frame length also depends on the lengths of the DIDs in it (the sender's and the
//! recipient's key ids, the `next` of the forward): the tables hold for DIDs minted with one
//! URI and one routing key, and the last tests pin that such DIDs all have one length.

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use common::{now, remove_db, setup_messaging, URI};
use navia_didcomm::protocols::routing::try_parse_forward;
use navia_messaging::error::ErrorKind;
use navia_messaging::messaging::DidcommMessaging;
use navia_messaging::{Message, PackEncryptedOptions, PadFloor};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

/// What the `pad` member adds to a serialization besides its zeros: `,"pad":""`.
const PAD_OVERHEAD: usize = 9;

/// The messages per table test. Every boundary message is among them; the full sweep behind
/// `#[ignore]` runs `FULL_SWEEP`.
const MESSAGES: usize = 300;

/// The messages of an ignored full sweep.
const FULL_SWEEP: usize = 2_000;

/// The tasks that pack them: debug-build crypto takes about 50 ms a message.
const TASKS: usize = 8;

/// The longest body of a message in the distribution, in bytes of its JSON text.
const MAX_BODY: usize = 200_000;

/// The frame lengths of `pack_routed` between one fixed pair: `(rung, frame, attachment)`, where
/// `frame` is the whole forward the sender uploads and `attachment` the JSON the mediator
/// delivers. The rungs start at the 4 096 floor of a peer frame.
const ROUTED: [(usize, usize, usize); 9] = [
    (4_096, 17_988, 12_198),
    (16_384, 47_116, 34_044),
    (65_536, 163_624, 121_425),
    (98_304, 241_298, 179_680),
    (131_072, 318_968, 237_933),
    (163_840, 396_642, 296_188),
    (196_608, 474_314, 354_442),
    (229_376, 551_986, 412_696),
    (262_144, 629_658, 470_950),
];

/// The frame lengths of `pack_direct` between one fixed pair: `(rung, frame)`. The rungs start at
/// the 2 048 floor of a control frame.
const DIRECT: [(usize, usize); 10] = [
    (2_048, 5_624),
    (4_096, 8_355),
    (16_384, 24_739),
    (65_536, 90_275),
    (98_304, 133_966),
    (131_072, 177_656),
    (163_840, 221_347),
    (196_608, 265_038),
    (229_376, 308_728),
    (262_144, 352_419),
];

/// Alice, Bob and a mediator, each with a store. Alice's and Bob's DIDs name the mediator as
/// their routing key.
struct Pair {
    dbs: [String; 3],
    alice: DidcommMessaging,
    alice_did: String,
    bob: DidcommMessaging,
    bob_did: String,
    mediator: DidcommMessaging,
}

impl Pair {
    async fn setup(name: &str) -> Self {
        let dbs = ["alice", "bob", "mediator"].map(|who| format!("test_size_{name}_{who}.db"));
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
            .generate_did(URI.to_owned(), vec![mediator_did])
            .await
            .expect("Failed to generate Bob's DID");

        Self {
            dbs,
            alice,
            alice_did,
            bob,
            bob_did,
            mediator,
        }
    }

    /// A message from Alice to Bob, with both time fields set so that packing leaves it as it is.
    fn msg(&self, id: &str, type_: &str, body: Value) -> Message {
        let t = now();
        Message::build(id.to_owned(), type_.to_owned(), body)
            .to(self.bob_did.clone())
            .from(self.alice_did.clone())
            .created_time(t)
            .expires_time(t + 3_600)
            .finalize()
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        for db in &self.dbs {
            remove_db(db);
        }
    }
}

/// The next value of a xorshift64* generator: the same sequence on every run, so the
/// distribution cannot flake.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..=max`, spread evenly over the orders of magnitude, so that every rung is
    /// reached and small messages are not drowned by 200 KB ones.
    fn log_uniform(&mut self, max: usize) -> usize {
        let unit = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        let top = (max as f64 + 1.0).ln();
        ((unit * top).exp() - 1.0).floor() as usize
    }
}

/// The ladder: the smallest rung at or above `len` and at least `floor`, written out here so that
/// this test pins the ladder and not only what the library does with it.
fn ladder(len: usize, floor: usize) -> usize {
    let len = len.max(floor);
    [2_048, 4_096, 16_384, 65_536]
        .into_iter()
        .find(|rung| *rung >= len)
        .unwrap_or_else(|| 65_536 + (len - 65_536).div_ceil(32_768) * 32_768)
}

/// The rung that `msg` is padded to under `floor`.
fn rung_of(msg: &Message, floor: usize) -> usize {
    let len = serde_json::to_string(msg)
        .expect("the message serializes")
        .len();
    ladder(len + PAD_OVERHEAD, floor)
}

/// A ratchet-like body, `{v, ct}` with `ct` the base64 of `len` random-looking bytes.
fn ratchet_body(rng: &mut Rng, len: usize) -> Value {
    let bytes: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[3]).collect();
    json!({"v": 1, "ct": STANDARD.encode(bytes)})
}

/// A message whose serialization is exactly `want` bytes: a ratchet-like body made of the
/// filler text, `ct`, whose length is solved for.
fn msg_of_len(pair: &Pair, id: &str, want: usize) -> Message {
    let empty = serde_json::to_string(&pair.msg(id, RATCHET_MSG, json!({"v": 1, "ct": ""})))
        .expect("the message serializes")
        .len();
    let msg = pair.msg(
        id,
        RATCHET_MSG,
        json!({"v": 1, "ct": "A".repeat(want - empty)}),
    );
    assert_eq!(serde_json::to_string(&msg).unwrap().len(), want);
    msg
}

const RATCHET_MSG: &str = "https://didcomm.org/navia/1.0/ratchet";
const INIT: &str = "https://didcomm.org/navia-ratchet/1.0/init";
const OPEN: &str = "https://didcomm.org/navia-whistle/2.0/open";
const PING: &str = "https://didcomm.org/trust-ping/2.0/ping";

/// `count` messages of the shapes a client sends, between `pair`'s DIDs: bodies of 0 to 200 KB
/// with the ratchet's `{v, ct}` shape, `init` for each reason, whistle `open`, and the trust-ping,
/// and for each rung of `rungs` (a floor and above) the longest message that fits it, and for each
/// but the last the shortest that spills to the next. So the distribution ends on the last rung.
fn distribution(pair: &Pair, rungs: &[usize], count: usize) -> Vec<Message> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut msgs = Vec::with_capacity(count);
    let mut id = 0;
    let mut next_id = || {
        id += 1;
        format!("size-{id}")
    };

    for (at, rung) in rungs.iter().enumerate() {
        // `n + PAD_OVERHEAD == rung` fits with an empty pad, one byte more spills to the next rung.
        msgs.push(msg_of_len(pair, &next_id(), rung - PAD_OVERHEAD));
        if at + 1 < rungs.len() {
            msgs.push(msg_of_len(pair, &next_id(), rung - PAD_OVERHEAD + 1));
        }
    }
    msgs.push(msg_of_len(pair, &next_id(), MAX_BODY));

    for reason in ["new", "reset", "rotate", "restore"] {
        msgs.push(pair.msg(&next_id(), INIT, json!({"reason": reason})));
    }
    msgs.push(pair.msg(&next_id(), OPEN, json!({"text": "hello", "v": 2})));
    msgs.push(pair.msg(&next_id(), PING, json!({"response_requested": true})));

    while msgs.len() < count {
        let msg = match msgs.len() % 4 {
            0 | 1 => {
                // A third of the base64 text is not bytes: `ct` stays under `MAX_BODY`.
                let len = rng.log_uniform(MAX_BODY / 4 * 3 - 400);
                pair.msg(&next_id(), RATCHET_MSG, ratchet_body(&mut rng, len))
            }
            2 => {
                let len = rng.log_uniform(600);
                pair.msg(&next_id(), OPEN, ratchet_body(&mut rng, len))
            }
            _ => pair.msg(&next_id(), PING, json!({"response_requested": true})),
        };
        msgs.push(msg);
    }
    msgs
}

/// Runs `work` on every message of `msgs`, on `TASKS` tasks of the multi-threaded runtime, and
/// returns what it returned for each. A panic in `work` fails the test.
async fn run_all<T, F, Fut>(pair: &Arc<Pair>, msgs: Vec<Message>, work: F) -> Vec<T>
where
    T: Send + 'static,
    F: Fn(Arc<Pair>, Message) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let per_task = msgs.len().div_ceil(TASKS);
    let tasks: Vec<_> = msgs
        .chunks(per_task)
        .map(|chunk| {
            let (pair, chunk) = (Arc::clone(pair), chunk.to_vec());
            tokio::spawn(async move {
                let mut out = Vec::with_capacity(chunk.len());
                for msg in chunk {
                    out.push(work(Arc::clone(&pair), msg).await);
                }
                out
            })
        })
        .collect();

    let mut out = Vec::with_capacity(msgs.len());
    for task in tasks {
        out.extend(task.await.expect("a packing task panicked"));
    }
    out
}

/// What one `pack_routed` of `msg` put on the network: `(rung, frame length, delivery length)`.
async fn routed_lengths(pair: Arc<Pair>, msg: Message) -> (usize, usize, usize) {
    let rung = rung_of(&msg, 4_096);

    let packed = pair
        .alice
        .pack_routed(&msg, &pair.bob_did, &pair.alice_did)
        .await
        .expect("Failed to pack");

    // The mediator opens the forward; the attachment is what it delivers.
    let (forward, _) = pair
        .mediator
        .unpack_any(&packed.frame)
        .await
        .expect("The mediator failed to unpack the forward");
    let delivery = serde_json::to_string(
        &try_parse_forward(&forward)
            .expect("the message is a forward")
            .forwarded_msg,
    )
    .expect("the attachment serializes");

    // The recipient reads the message back as it was, without the pad.
    let (unpacked, meta) = pair
        .bob
        .unpack_proven(&delivery)
        .await
        .expect("Bob failed to unpack");
    assert!(meta.sender_proven);
    assert_eq!(unpacked.body, msg.body);
    assert!(!unpacked.extra_headers.contains_key("pad"));

    (rung, packed.frame.len(), delivery.len())
}

/// What one `pack_direct` of `msg` put on the network: `(rung, frame length)`.
async fn direct_lengths(pair: Arc<Pair>, msg: Message) -> (usize, usize) {
    let rung = rung_of(&msg, 2_048);

    let frame = pair
        .alice
        .pack_direct(&msg, &pair.bob_did, &pair.alice_did)
        .await
        .expect("Failed to pack");

    let (unpacked, meta) = pair
        .bob
        .unpack_proven(&frame)
        .await
        .expect("Bob failed to unpack");
    assert!(meta.sender_proven);
    assert_eq!(unpacked.body, msg.body);
    assert!(!unpacked.extra_headers.contains_key("pad"));

    (rung, frame.len())
}

async fn check_routed_lengths(name: &str, count: usize) {
    let pair = Arc::new(Pair::setup(name).await);
    let rungs: Vec<usize> = ROUTED.iter().map(|(rung, ..)| *rung).collect();

    let msgs = distribution(&pair, &rungs, count);
    assert_eq!(msgs.len(), count);

    let mut frames: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut deliveries: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (rung, frame, delivery) in run_all(&pair, msgs, routed_lengths).await {
        frames.entry(rung).or_default().insert(frame);
        deliveries.entry(rung).or_default().insert(delivery);
    }

    for (rung, lengths) in frames.iter().chain(deliveries.iter()) {
        assert_eq!(lengths.len(), 1, "rung {rung}: {lengths:?}");
    }
    let observed: Vec<(usize, usize, usize)> = frames
        .iter()
        .map(|(rung, frame)| {
            (
                *rung,
                *frame.first().unwrap(),
                *deliveries[rung].first().unwrap(),
            )
        })
        .collect();
    assert_eq!(observed, ROUTED.to_vec());
}

async fn check_direct_lengths(name: &str, count: usize) {
    let pair = Arc::new(Pair::setup(name).await);
    let rungs: Vec<usize> = DIRECT.iter().map(|(rung, _)| *rung).collect();

    let msgs = distribution(&pair, &rungs, count);
    assert_eq!(msgs.len(), count);

    let mut frames: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (rung, frame) in run_all(&pair, msgs, direct_lengths).await {
        frames.entry(rung).or_default().insert(frame);
    }

    for (rung, lengths) in &frames {
        assert_eq!(lengths.len(), 1, "rung {rung}: {lengths:?}");
    }
    let observed: Vec<(usize, usize)> = frames
        .iter()
        .map(|(rung, frame)| (*rung, *frame.first().unwrap()))
        .collect();
    assert_eq!(observed, DIRECT.to_vec());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pack_routed_has_one_frame_length_per_rung() {
    check_routed_lengths("routed", MESSAGES).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: FULL_SWEEP messages in a debug build"]
async fn pack_routed_has_one_frame_length_per_rung_full_sweep() {
    check_routed_lengths("routed_full", FULL_SWEEP).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pack_direct_has_one_frame_length_per_rung() {
    check_direct_lengths("direct", MESSAGES).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow: FULL_SWEEP messages in a debug build"]
async fn pack_direct_has_one_frame_length_per_rung_full_sweep() {
    check_direct_lengths("direct_full", FULL_SWEEP).await;
}

#[tokio::test]
async fn pairs_minted_the_same_way_have_the_golden_lengths() {
    let first = Pair::setup("pair_a").await;
    let second = Pair::setup("pair_b").await;
    assert_ne!(first.alice_did, second.alice_did);
    assert_ne!(first.bob_did, second.bob_did);

    for (rung, golden, _) in ROUTED {
        for (pair, name) in [(&first, "first"), (&second, "second")] {
            let msg = msg_of_len(pair, "same", rung - PAD_OVERHEAD);
            let packed = pair
                .alice
                .pack_routed(&msg, &pair.bob_did, &pair.alice_did)
                .await
                .expect("Failed to pack");
            assert_eq!(packed.frame.len(), golden, "rung {rung}, {name} pair");
        }
    }
}

#[tokio::test]
async fn dids_minted_with_one_uri_and_routing_key_have_one_length() {
    let db = "test_size_dids.db";
    let messaging = setup_messaging(db).await;
    let routing_key = messaging
        .generate_did(URI.to_owned(), vec![])
        .await
        .expect("Failed to generate the routing DID");

    let mut lengths = BTreeSet::new();
    let mut dids = BTreeSet::new();
    for _ in 0..100 {
        let did = messaging
            .generate_did(URI.to_owned(), vec![routing_key.clone()])
            .await
            .expect("Failed to generate a DID");
        lengths.insert(did.len());
        dids.insert(did);
    }
    remove_db(db);

    assert_eq!(dids.len(), 100, "every DID is fresh");
    assert_eq!(lengths.len(), 1, "{lengths:?}");
}

#[tokio::test]
async fn a_frame_packed_without_padding_is_refused_by_both_unpackers() {
    let pair = Pair::setup("unpadded").await;
    let msg = pair.msg("unpadded", PING, json!({"response_requested": true}));

    let pack = |pad: Option<PadFloor>| {
        let pair = &pair;
        let msg = &msg;
        async move {
            pair.alice
                .pack_encrypted(
                    msg,
                    &[&pair.bob_did],
                    Some(&pair.alice_did),
                    &PackEncryptedOptions {
                        pad,
                        ..PackEncryptedOptions::no_forward()
                    },
                )
                .await
                .expect("Failed to pack")
                .remove(0)
                .0
        }
    };

    let unpadded = pack(None).await;
    for result in [
        pair.bob.unpack_proven(&unpadded).await,
        pair.bob.unpack_any(&unpadded).await,
    ] {
        let err = result.expect_err("an unpadded frame was accepted");
        assert_eq!(err.kind(), ErrorKind::Malformed, "{err}");
    }

    let padded = pack(Some(PadFloor::Control)).await;
    pair.bob.unpack_proven(&padded).await.expect("padded");
    pair.bob.unpack_any(&padded).await.expect("padded");
}

#[tokio::test]
async fn pack_refuses_a_message_that_has_a_pad_header() {
    let pair = Pair::setup("pad_header").await;
    let mut msg = pair.msg("pad-header", PING, json!({"response_requested": true}));
    msg.extra_headers.insert("pad".to_owned(), json!("0"));

    let err = pair
        .alice
        .pack_direct(&msg, &pair.bob_did, &pair.alice_did)
        .await
        .expect_err("pack_direct packed a message with a pad header");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");

    let err = pair
        .alice
        .pack_routed(&msg, &pair.bob_did, &pair.alice_did)
        .await
        .expect_err("pack_routed packed a message with a pad header");
    assert_eq!(err.kind(), ErrorKind::IllegalArgument, "{err}");
}
