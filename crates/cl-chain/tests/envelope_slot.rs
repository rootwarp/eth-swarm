//! Envelope import at the slot boundary. The chain core waits for cl-verify only until the next
//! slot start of its wall clock, and it does not wait for the EL on its own thread. A newPayload
//! call that can still be sent before the next slot start runs off the core, and its verdict
//! comes back to the core as a later turn, fail closed. A call that cannot be sent in time is not
//! made: its envelope is IGNORE and can come again.
//!
//! The EL here is a scripted newPayload call: the test answers each call by hand, or never. A
//! test on the paused clock holds the Tokio clock still (`freeze`), moves it by hand, bounds each
//! wait in wall-clock time, and gives the core a clock that moves with it (`tokio_clock`). The
//! other tests run in real time, on the fixture clock, which leaves the core the whole slot.
//! Slots are 6 s long (the minimal config), so the 8 s engine wait outlasts a whole slot.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender, Head, Outcome, Served};
use cl_chain::engine::client::{FcuOutcome, NewPayload, NewPayloadFuture};
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink, PayloadStatus, CUSTODY_COLUMN_BYTES};
use cl_chain::engine::verdict::{map_json, ElVerdict, ExecutionStatus, Reason};
use consensus_types::gloas::{Checkpoint, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Hash32;
use consensus_types::Minimal;
use el::{
    commit_all, empty_child, freeze, full_child, hash, payload_block, root, within_wall, Block,
    Data, Envelope, State, WALL_LIMIT,
};
use fork_choice::{is_payload_verified, DataAvailability};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{
    envelope_of, fixture, slot_start, tokio_clock, Answer, FakeVerify, Fixture, SetClock, QUEUE,
};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

/// Wall-clock time for an answer that must come at once: well under the 8 s engine wait, so a
/// core that still waits for the EL on its own thread does not give it.
const SOON: Duration = Duration::from_secs(3);

/// Wall-clock time a test waits to see that an answer does not come.
const QUIET: Duration = Duration::from_millis(300);

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

// ---------------------------------------------------------------------------------------------
// The scripted EL and a running core.

/// A newPayload call that reached the scripted EL: its payload hash, and where its verdict goes.
struct Call {
    hash: Hash32,
    verdict: oneshot::Sender<ElVerdict>,
}

impl Call {
    /// Answers the call with `verdict`.
    fn answer(self, verdict: ElVerdict) {
        let _ = self.verdict.send(verdict);
    }
}

/// An EL that the test answers by hand. Each call goes to the test. A call whose answer the test
/// drops never answers.
struct Scripted(mpsc::UnboundedSender<Call>);

impl NewPayload<Minimal> for Scripted {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        let (verdict, answer) = oneshot::channel();
        let _ = self.0.send(Call {
            hash: envelope.payload.block_hash,
            verdict,
        });
        Box::pin(async move {
            match answer.await {
                Ok(verdict) => verdict,
                Err(_) => std::future::pending().await,
            }
        })
    }
}

/// A running core whose queues the test keeps, and the calls of its scripted EL.
struct Live {
    sender: CoreSender<Minimal>,
    writer: std::thread::JoinHandle<ChainCore<Minimal>>,
    calls: mpsc::UnboundedReceiver<Call>,
}

impl Live {
    /// Spawns `core` with available data and the scripted EL, its default engine wait (8 s),
    /// and `verify` as cl-verify.
    fn start(core: ChainCore<Minimal>, verify: &Arc<FakeVerify>) -> Self {
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let writer = core
            .with_data_availability(Data(DataAvailability::Available))
            .with_engine(Scripted(calls_tx))
            .spawn(queue, Arc::clone(verify), Handle::current())
            .unwrap();
        Self {
            sender,
            writer,
            calls,
        }
    }

    fn envelope(&self, envelope: Envelope) -> oneshot::Receiver<Served> {
        self.sender
            .envelope(envelope)
            .expect("the envelope queue must have room")
    }

    fn block(&self, block: &Block) -> oneshot::Receiver<Served> {
        self.sender
            .import(block.clone())
            .expect("the import queue must have room")
    }

    fn gossip(&self) -> oneshot::Receiver<Served> {
        self.sender
            .gossip()
            .expect("the gossip queue must have room")
    }

    /// The next newPayload call, which must reach the EL soon.
    async fn call(&mut self) -> Call {
        within_wall(self.calls.recv(), SOON)
            .await
            .flatten()
            .expect("a newPayload call must reach the EL soon: the core still waits")
    }

    /// No newPayload call reached the EL since the last one the test took.
    fn no_call(&mut self) {
        assert!(
            self.calls.try_recv().is_err(),
            "no newPayload call may reach the EL"
        );
    }

    /// Drops the queues and joins the writer, which returns once no call is out.
    async fn stop(self) -> ChainCore<Minimal> {
        let Self {
            sender,
            writer,
            calls,
        } = self;
        drop(sender);
        let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
        let core = within_wall(join, WALL_LIMIT)
            .await
            .expect("the writer must stop once no call is out")
            .unwrap();
        drop(calls);
        core
    }
}

/// The outcome on `answer` within `limit` of wall-clock time, or `None`.
async fn outcome(answer: &mut oneshot::Receiver<Served>, limit: Duration) -> Option<Outcome> {
    within_wall(answer, limit)
        .await
        .map(|served| served.expect("the core answers").outcome)
}

/// The outcome on `answer`, which must come soon.
async fn soon(answer: &mut oneshot::Receiver<Served>, what: &str) -> Outcome {
    outcome(answer, SOON)
        .await
        .unwrap_or_else(|| panic!("{what}: no answer soon: the core still waits"))
}

/// The outcome on `answer`, which is due: it must come within [`WALL_LIMIT`].
async fn due(answer: &mut oneshot::Receiver<Served>, what: &str) -> Outcome {
    outcome(answer, WALL_LIMIT)
        .await
        .unwrap_or_else(|| panic!("{what}: no answer"))
}

/// No answer on `answer` yet.
async fn pending(answer: &mut oneshot::Receiver<Served>, what: &str) {
    if let Some(outcome) = outcome(answer, QUIET).await {
        panic!("{what}: answered too early: {outcome:?}");
    }
}

/// Lets the runtime run until `done`, without a Tokio timer: on the frozen clock a sleep never
/// ends.
async fn until(what: &str, done: impl Fn() -> bool) {
    let wall = std::time::Instant::now();
    while !done() {
        assert!(wall.elapsed() < WALL_LIMIT, "{what}");
        tokio::task::yield_now().await;
    }
}

fn ignored(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Ignored(_))
}

fn committed(block: &Block) -> Outcome {
    Outcome::Committed {
        block_root: root(block),
        state_root: block.message.state_root,
    }
}

fn verified(block: &Block) -> Outcome {
    Outcome::PayloadVerified {
        block_root: root(block),
    }
}

/// INVALID with `post.latest_block_hash` as `latestValidHash`: the execution parent of the
/// payload of the envelope of a block whose post-state is `post`.
fn invalid_on(post: &State) -> ElVerdict {
    ElVerdict::Invalid {
        latest_valid_hash: Some(post.latest_block_hash),
    }
}

/// A forkchoiceUpdated sink that keeps the arguments the core sends.
#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<ForkchoiceArgs>>>);

impl Sent {
    /// The head hash of the last arguments sent.
    fn last_head(&self) -> Option<Hash32> {
        self.0
            .lock()
            .unwrap()
            .last()
            .map(|args| args.head_block_hash)
    }
}

impl ForkchoiceSink for Sent {
    fn send(&self, args: ForkchoiceArgs) {
        self.0.lock().unwrap().push(args);
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        None
    }

    fn halt(&self) {}
}

/// The `data.index` of an attestation to `head` from a later slot (Gloas): 1 for the FULL node
/// of its block, else 0.
fn attestation_index(head: &Head) -> u64 {
    u64::from(head.payload_status == PayloadStatus::Full)
}

// ---------------------------------------------------------------------------------------------
// The core is free at the next slot start.

/// An envelope 3 s into slot 1, and an EL that never answers. Its newPayload call is out, and
/// the core is free: at the start of slot 2 it takes a block of slot 2 at once. Fork choice has
/// ticked to slot 2, so the boost of the slot 1 block is gone and the timely slot 2 block has it.
/// The envelope is answered only when the call's 8 s wait is over, 5 s into slot 2: IGNORE, with
/// nothing recorded and nothing verified.
#[tokio::test(start_paused = true)]
async fn the_core_is_free_at_the_next_slot_start_under_a_stuck_el() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd1, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xd2);
    let (slot_1, slot_2) = (slot_start(&f, 1), slot_start(&f, 2));
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &verify).await;
    assert_eq!(
        core.fork_choice().proposer_boost_root(),
        root(&p),
        "the slot 1 block is timely"
    );

    let _frozen = freeze();
    tokio::time::advance(secs(2)).await;
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd1));

    tokio::time::advance(secs(3)).await;
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    pending(&mut answer, "the envelope").await;

    // The call's 8 s wait ends 5 s into slot 2.
    tokio::time::advance(secs(5) - ms(1)).await;
    pending(&mut answer, "the envelope 1 ms before the end of the wait").await;
    tokio::time::advance(ms(1)).await;
    let outcome = due(&mut answer, "the envelope").await;
    assert!(ignored(&outcome), "{outcome:?}");
    drop(call);
    let core = live.stop().await;
    let store = core.fork_choice();
    assert!(
        u128::from(store.time_ms()) >= slot_2,
        "fork choice ticked to slot 2"
    );
    assert_ne!(
        store.proposer_boost_root(),
        root(&p),
        "the slot 1 boost is clear"
    );
    assert_eq!(store.proposer_boost_root(), root(&c));
    assert!(!is_payload_verified(store, root(&p)));
    assert_eq!(core.execution_statuses().status(&hash(0xd1)), None);
}

/// cl-verify never answers. The signature check of an envelope 4 s into slot 1 has until the
/// start of slot 2, 2 s, not its 4 s: then the envelope is IGNORE, with no newPayload call, and
/// the core takes a slot 2 block at once. The import of another slot 2 block 4 s into slot 2 has
/// the start of slot 3 as its VerifyBls deadline too.
#[tokio::test(start_paused = true)]
async fn the_signature_checks_end_at_the_next_slot_start() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd3, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xd4);
    let (d, _) = empty_child(&f.config, &p, &post, 2, 0xd5);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let valid = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(tokio_clock(slot_1 + 1000)), &[&p], &valid).await;

    let frozen = freeze();
    tokio::time::advance(secs(3)).await;
    let verify = FakeVerify::answers(vec![Answer::Never, Answer::Valid]);
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    until("the envelope signature goes to cl-verify", || {
        verify.called().len() == 1
    })
    .await;
    let called = verify.called()[0];
    assert_eq!(
        called.deadline - called.at,
        secs(2),
        "the envelope signature has until the start of slot 2"
    );
    tokio::time::advance(secs(2) - ms(1)).await;
    pending(&mut answer, "the envelope").await;
    tokio::time::advance(ms(1)).await;
    let outcome = soon(&mut answer, "the envelope at the start of slot 2").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    let core = live.stop().await;
    drop(frozen);

    let frozen = freeze();
    tokio::time::advance(secs(4)).await;
    let never = FakeVerify::new(Answer::Never);
    let live = Live::start(core, &never);
    let mut late = live.block(&d);
    until("the proposer signature goes to cl-verify", || {
        never.called().len() == 1
    })
    .await;
    let called = never.called()[0];
    assert_eq!(
        called.deadline - called.at,
        secs(2),
        "the block import has until the start of slot 3"
    );
    tokio::time::advance(secs(2)).await;
    let outcome = soon(&mut late, "the second slot 2 block").await;
    assert!(ignored(&outcome), "{outcome:?}");
    let core = live.stop().await;
    drop(frozen);
    assert!(!core.payload_verified(&root(&p)));
    assert!(!core.is_committed(&root(&d)));
}

/// Send-by is the start of the call plus 1.5 s: the client's 8 s wait, less the EL's 6 s and
/// cl-engine's 0.5 s margin. An envelope whose send-by is before the next slot start is sent. One
/// whose send-by is at the next slot start is IGNORE at once, with no newPayload call: TIMEOUT
/// unsent. It is not imported and records nothing. It can come again: sent in slot 2, it imports.
#[tokio::test(start_paused = true)]
async fn an_envelope_too_late_to_send_before_the_next_slot_is_ignored_unsent() {
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0xd6, 1);
    let (q, q_post) = payload_block(&f, 0xd7, 2);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(
        core.with_clock(tokio_clock(slot_1 + 1000)),
        &[&p, &q],
        &verify,
    )
    .await;

    // 4.499 s into slot 1: send-by 5.999 s.
    let _frozen = freeze();
    tokio::time::advance(ms(3_499)).await;
    let mut live = Live::start(core, &verify);
    let mut sent = live.envelope(envelope_of(&p, &p_post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd6), "send-by 1 ms before the next slot");
    call.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut sent, "the envelope sent in time").await,
        verified(&p)
    );

    // 4.5 s into slot 1: send-by 6 s, the start of slot 2.
    tokio::time::advance(ms(1)).await;
    let mut unsent = live.envelope(envelope_of(&q, &q_post, &config));
    let outcome = soon(&mut unsent, "the envelope with send-by at the next slot").await;
    assert!(ignored(&outcome), "{outcome:?}");
    live.no_call();

    // 0.5 s into slot 2.
    tokio::time::advance(secs(2)).await;
    let mut again = live.envelope(envelope_of(&q, &q_post, &config));
    let call = live.call().await;
    assert_eq!(call.hash, hash(0xd7));
    call.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut again, "the envelope in slot 2").await,
        verified(&q)
    );
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p)));
    assert!(core.payload_verified(&root(&q)));
}

// ---------------------------------------------------------------------------------------------
// Calls in flight.

/// While the newPayload call of an envelope is out, the same envelope again, and the envelope of
/// a sibling block with the same payload hash, are IGNORE at once: no second VerifyBls call and
/// no second newPayload. Once the first imports, the envelope again is IGNORE because the payload
/// is verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_envelope_while_its_call_is_out_starts_no_second_call() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd8, 1);
    let (sibling, sibling_post) = payload_block(&f, 0xd8, 2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p, &sibling], &verify).await;
    let mut live = Live::start(core, &verify);
    let envelope = envelope_of(&p, &post, &config);
    let mut first = live.envelope(envelope.clone());
    let call = live.call().await;
    let calls = verify.calls().len();
    let again = [
        ("the same envelope", envelope.clone()),
        (
            "a sibling with the same payload",
            envelope_of(&sibling, &sibling_post, &config),
        ),
    ];
    for (what, envelope) in again {
        let mut answer = live.envelope(envelope);
        let outcome = soon(&mut answer, what).await;
        assert!(ignored(&outcome), "{what}: {outcome:?}");
    }
    assert_eq!(verify.calls().len(), calls, "no second VerifyBls call");
    live.no_call();
    pending(&mut first, "the first envelope").await;

    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut first, "the first envelope").await, verified(&p));
    let mut retry = live.envelope(envelope);
    let outcome = soon(&mut retry, "the envelope after the import").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    live.no_call();
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p)));
    assert!(!core.payload_verified(&root(&sibling)));
    assert_eq!(
        core.execution_statuses().status(&hash(0xd8)),
        Some(ExecutionStatus::Valid)
    );
}

// ---------------------------------------------------------------------------------------------
// Late verdicts, fail closed.

/// A late INVALID that comes before the EL contradiction is recorded and rejects its envelope.
/// Then the EL calls a VALID payload INVALID, through the late answer to the envelope of a
/// sibling: the latch. The latch stays. The verdicts of the calls still out (VALID, SYNCING,
/// INVALID and a timeout) are each IGNORE and record nothing. A later envelope or block is
/// IGNORE, with no VerifyBls call and no newPayload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_verdicts_fail_closed_and_the_latch_stays() {
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0xe1, 1);
    let (second, second_post) = payload_block(&f, 0xe1, 2);
    let (bad, bad_post) = payload_block(&f, 0xe2, 3);
    let out: Vec<(Block, State)> = (4..=7).map(|g| payload_block(&f, 0xe0 + g, g)).collect();
    let (child, _) = full_child(&f, &first, &first_post, 0xe8);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let mut blocks = vec![&first, &second, &bad];
    blocks.extend(out.iter().map(|(block, _)| block));
    let core = commit_all(core, &blocks, &verify).await;
    let mut live = Live::start(core, &verify);

    let mut answer = live.envelope(envelope_of(&first, &first_post, &config));
    live.call().await.answer(ElVerdict::Valid);
    assert_eq!(
        due(&mut answer, "the first envelope").await,
        verified(&first)
    );

    let mut bad_answer = live.envelope(envelope_of(&bad, &bad_post, &config));
    let bad_call = live.call().await;
    let mut gossip = live.gossip();
    let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
    assert!(ignored(&outcome), "{outcome:?}");
    bad_call.answer(invalid_on(&bad_post));
    let outcome = due(&mut bad_answer, "the late INVALID").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );

    let mut answers = Vec::new();
    let mut calls = Vec::new();
    for (block, post) in &out {
        answers.push(live.envelope(envelope_of(block, post, &config)));
        calls.push(live.call().await);
    }
    let mut latch = live.envelope(envelope_of(&second, &second_post, &config));
    live.call().await.answer(invalid_on(&second_post));
    let outcome = due(&mut latch, "the answer that sets the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let verdicts = [
        ElVerdict::Valid,
        ElVerdict::Optimistic,
        invalid_on(&out[2].1),
        ElVerdict::NotVerified(Reason::Timeout),
    ];
    for ((call, mut answer), verdict) in calls.into_iter().zip(answers).zip(verdicts) {
        call.answer(verdict);
        let outcome = due(&mut answer, "a verdict after the latch").await;
        assert!(ignored(&outcome), "{verdict:?}: {outcome:?}");
    }
    let calls = verify.calls().len();
    let (block, post) = &out[0];
    let mut answer = live.envelope(envelope_of(block, post, &config));
    let outcome = soon(&mut answer, "an envelope after the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");
    let mut answer = live.block(&child);
    let outcome = soon(&mut answer, "a block after the latch").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    live.no_call();

    let core = live.stop().await;
    let statuses = core.execution_statuses();
    assert!(statuses.el_contradiction());
    assert_eq!(statuses.status(&hash(0xe1)), Some(ExecutionStatus::Valid));
    assert_eq!(statuses.status(&hash(0xe2)), Some(ExecutionStatus::Invalid));
    for (block, _) in &out {
        let hash = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        assert_eq!(statuses.status(&hash), None, "{hash}: nothing recorded");
        assert!(!core.payload_verified(&root(block)), "{hash}");
    }
    assert!(!core.payload_verified(&root(&second)));
    assert!(!core.payload_verified(&root(&bad)));
    assert!(!core.is_committed(&root(&child)));
}

/// The turn that applies a late VALID moves the head before it answers the envelope. When the
/// answer comes, the core has already sent the forkchoiceUpdated of the FULL node of the block:
/// its head hash is the bid `block_hash`, where the EMPTY node gave the bid `parent_block_hash`.
/// An attestation to that head now votes FULL (index 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_head_follows_a_late_verdict_before_its_envelope_is_answered() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xd9, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let sent = Sent::default();
    let core = core.with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p], &verify).await;
    let empty = Head {
        block_root: root(&p),
        slot: p.message.slot,
        state_root: p.message.state_root,
        payload_status: PayloadStatus::Empty,
    };
    assert_eq!(core.head(), empty);
    assert_eq!(attestation_index(&core.head()), 0);
    let bid = &p.message.body.signed_execution_payload_bid.message;
    assert_ne!(bid.parent_block_hash, hash(0xd9));
    assert_eq!(sent.last_head(), Some(bid.parent_block_hash));

    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    let call = live.call().await;
    let mut gossip = live.gossip();
    let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
    assert!(ignored(&outcome), "{outcome:?}");
    assert_eq!(
        sent.last_head(),
        Some(bid.parent_block_hash),
        "the head stays EMPTY while the call is out"
    );
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(
        sent.last_head(),
        Some(hash(0xd9)),
        "the forkchoiceUpdated of the FULL head went out before the answer"
    );
    let core = live.stop().await;
    assert_eq!(
        core.head(),
        Head {
            payload_status: PayloadStatus::Full,
            ..empty
        }
    );
    assert_eq!(attestation_index(&core.head()), 1);
}

/// A block whose bid builds on the FULL payload of a parent whose newPayload call is out waits
/// for that call: it is held as parent payload unknown, neither answered nor refused, while the
/// core serves other items. After VALID or SYNCING it is tried again, and commits. After INVALID
/// or a timeout it is IGNORE, never REJECT. A block on a parent payload that is not verified and
/// has no call out is IGNORE at once, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_on_a_payload_in_flight_waits_for_its_verdict() {
    let f = fixture();
    let parents: Vec<(Block, State)> = (1..=4).map(|g| payload_block(&f, 0xf0 + g, g)).collect();
    let children: Vec<Block> = parents
        .iter()
        .zip(0xf5..)
        .map(|((parent, post), n)| full_child(&f, parent, post, n).0)
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let blocks: Vec<&Block> = parents.iter().map(|(block, _)| block).collect();
    let core = commit_all(core, &blocks, &verify).await;
    let mut live = Live::start(core, &verify);

    let mut early = live.block(&children[0]);
    let outcome = soon(&mut early, "a child with no call out").await;
    assert!(ignored(&outcome), "{outcome:?}");

    let cases = [
        (ElVerdict::Valid, true),
        (ElVerdict::Optimistic, true),
        (invalid_on(&parents[2].1), false),
        (ElVerdict::NotVerified(Reason::Timeout), false),
    ];
    for (((parent, post), child), (verdict, commits)) in parents.iter().zip(&children).zip(cases) {
        let mut envelope = live.envelope(envelope_of(parent, post, &config));
        let call = live.call().await;
        let mut held = live.block(child);
        let mut gossip = live.gossip();
        let outcome = soon(&mut gossip, "a gossip item while the child waits").await;
        assert!(ignored(&outcome), "{verdict:?}: {outcome:?}");
        pending(&mut held, "the child").await;
        call.answer(verdict);
        let envelope = due(&mut envelope, "the envelope").await;
        let held = due(&mut held, "the child").await;
        if commits {
            assert_eq!(envelope, verified(parent), "{verdict:?}");
            assert_eq!(held, committed(child), "{verdict:?}");
        } else {
            assert!(
                matches!(envelope, Outcome::Ignored(_) | Outcome::InvalidEnvelope(_)),
                "{verdict:?}: {envelope:?}"
            );
            assert!(ignored(&held), "{verdict:?}: never REJECT: {held:?}");
        }
    }
    let core = live.stop().await;
    for (i, child) in children.iter().enumerate() {
        assert_eq!(core.is_committed(&root(child)), i < 2, "child {i}");
        assert!(!core.is_refused(&root(child)), "child {i}");
    }
}

/// A late INVALID is recorded, and its `latestValidHash` reaches back. `p` is verified on
/// SYNCING and `c` builds on it. While the call of the envelope of `c` is out, `c2`, a sibling of
/// `c`, imports with its own SYNCING payload. Then the call of `c` answers INVALID with the
/// execution parent of the payload of `p` as `latestValidHash`. The payloads of `p`, `c` and
/// `c2` become `Invalid`, those of `p` and `c2` leave fork choice, and the head goes back to the
/// EMPTY node of `p`. No EL contradiction: they were optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_invalid_invalidates_the_optimistic_payloads_after_its_latest_valid_hash() {
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0x11, 1);
    let (c, c_post) = full_child(&f, &p, &p_post, 0x12);
    let (c2, c2_post) = full_child(&f, &p, &p_post, 0x13);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&p], &verify).await;
    let mut live = Live::start(core, &verify);

    let mut answer = live.envelope(envelope_of(&p, &p_post, &config));
    live.call().await.answer(ElVerdict::Optimistic);
    assert_eq!(due(&mut answer, "the envelope of p").await, verified(&p));
    let mut answer = live.block(&c);
    assert_eq!(soon(&mut answer, "c").await, committed(&c));

    let mut c_answer = live.envelope(envelope_of(&c, &c_post, &config));
    let c_call = live.call().await;
    let mut answer = live.block(&c2);
    assert_eq!(
        soon(&mut answer, "c2 while the call of c is out").await,
        committed(&c2)
    );
    let mut answer = live.envelope(envelope_of(&c2, &c2_post, &config));
    live.call().await.answer(ElVerdict::Optimistic);
    assert_eq!(due(&mut answer, "the envelope of c2").await, verified(&c2));

    c_call.answer(invalid_on(&p_post));
    let outcome = due(&mut c_answer, "the envelope of c").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    let core = live.stop().await;
    let statuses = core.execution_statuses();
    for n in [0x11, 0x12, 0x13] {
        assert_eq!(
            statuses.status(&hash(n)),
            Some(ExecutionStatus::Invalid),
            "{n:#x}"
        );
    }
    assert!(!statuses.el_contradiction());
    let store = core.fork_choice();
    assert!(!is_payload_verified(store, root(&p)));
    assert!(!is_payload_verified(store, root(&c2)));
    assert_eq!(core.head().block_root, root(&p));
    assert_eq!(core.head().payload_status, PayloadStatus::Empty);
}

/// A late SYNCING or ACCEPTED is applied as the optimistic answer of a synchronous call was: the
/// payload is verified, the table has it `Optimistic`, and a block on its FULL payload commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_syncing_or_accepted_imports_the_payload_optimistically() {
    let f = fixture();
    let parents = [payload_block(&f, 0x21, 1), payload_block(&f, 0x22, 2)];
    let children: Vec<Block> = parents
        .iter()
        .zip([0x23, 0x24])
        .map(|((parent, post), n)| full_child(&f, parent, post, n).0)
        .collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&parents[0].0, &parents[1].0], &verify).await;
    let mut live = Live::start(core, &verify);
    for ((parent, post), status) in parents.iter().zip(["SYNCING", "ACCEPTED"]) {
        let mut answer = live.envelope(envelope_of(parent, post, &config));
        let call = live.call().await;
        let mut gossip = live.gossip();
        let outcome = soon(&mut gossip, "a gossip item while the call is out").await;
        assert!(ignored(&outcome), "{status}: {outcome:?}");
        let json =
            format!(r#"{{"status":"{status}","latestValidHash":null,"validationError":null}}"#);
        let verdict = map_json(json.as_bytes(), call.hash);
        assert_eq!(verdict, ElVerdict::Optimistic, "{status}");
        call.answer(verdict);
        assert_eq!(due(&mut answer, status).await, verified(parent), "{status}");
    }
    for child in &children {
        let mut answer = live.block(child);
        assert_eq!(soon(&mut answer, "a child").await, committed(child));
    }
    let core = live.stop().await;
    for (parent, _) in &parents {
        let hash = parent
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        assert_eq!(
            core.execution_statuses().status(&hash),
            Some(ExecutionStatus::Optimistic)
        );
        assert!(core.payload_verified(&root(parent)));
    }
}

/// A late verdict for a block that left fork choice inserts nothing. The calls of two slot 1
/// blocks are out when the finalized checkpoint moves to their sibling `q` (a test seam stands
/// for a finalizing chain): the tick of a slot 9 block on `q` prunes them. Then the EL answers.
/// VALID leaves its payload unverified. INVALID is still recorded, and rejects its envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_verdict_for_a_block_that_left_fork_choice_inserts_nothing() {
    let f = fixture();
    let (q, q_post) = payload_block(&f, 0x31, 1);
    let (v, v_post) = payload_block(&f, 0x32, 2);
    let (i, i_post) = payload_block(&f, 0x33, 3);
    let (r, _) = empty_child(&f.config, &q, &q_post, 9, 0x34);
    let clock = SetClock::at(slot_start(&f, 1) + 1000);
    let slot_9 = slot_start(&f, 9);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core.with_clock(clock.clock()), &[&q, &v, &i], &verify).await;
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&q),
    };
    let core = core.with_fork_choice(|store| {
        fork_choice::testing::set_unrealized_justified_checkpoint(store, finalized.clone());
        fork_choice::testing::set_unrealized_finalized_checkpoint(store, finalized.clone());
    });
    let mut live = Live::start(core, &verify);
    let mut v_answer = live.envelope(envelope_of(&v, &v_post, &config));
    let v_call = live.call().await;
    let mut i_answer = live.envelope(envelope_of(&i, &i_post, &config));
    let i_call = live.call().await;

    clock.set(slot_9);
    let mut answer = live.block(&r);
    assert_eq!(soon(&mut answer, "the slot 9 block").await, committed(&r));
    v_call.answer(ElVerdict::Valid);
    let outcome = due(&mut v_answer, "VALID for a pruned block").await;
    assert!(ignored(&outcome), "{outcome:?}");
    i_call.answer(invalid_on(&i_post));
    let outcome = due(&mut i_answer, "INVALID for a pruned block").await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );

    let core = live.stop().await;
    let store = core.fork_choice();
    assert_eq!(*store.finalized_checkpoint(), finalized);
    for block in [&v, &i] {
        assert!(store.block(root(block)).is_none(), "the prune dropped it");
        assert!(!is_payload_verified(store, root(block)));
    }
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0x33)), Some(ExecutionStatus::Invalid));
    assert!(!statuses.el_contradiction());
}

/// The slot cap and send-by together. An envelope 1 s into slot 1 whose signature check takes
/// 3 s: send-by is then 5.5 s, before the next slot start, so its call goes out at 4 s and the
/// core is free. 3.5 s into slot 2, too late for the proposer boost, a block of slot 2 on the
/// EMPTY node of `p` commits and is the head. Then a late VALID 5 s into slot 2, inside the
/// call's 8 s: in the turn that applies it the head moves to the FULL node of `p`, and an
/// attestation to it votes FULL.
#[tokio::test(start_paused = true)]
async fn a_late_valid_after_the_next_slot_block_turns_the_head_full() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0xda, 1);
    let (c, _) = empty_child(&f.config, &p, &post, 2, 0xdb);
    let slot_1 = slot_start(&f, 1);
    let Fixture { core, config, .. } = f;
    let sent = Sent::default();
    let core = core
        .with_clock(tokio_clock(slot_1 + 1000))
        .with_forkchoice_sink(sent.clone(), [0; CUSTODY_COLUMN_BYTES]);
    let core = commit_all(core, &[&p], &FakeVerify::new(Answer::Valid)).await;

    let _frozen = freeze();
    let verify = FakeVerify::answers(vec![Answer::ValidAfter(secs(3)), Answer::Valid]);
    let mut live = Live::start(core, &verify);
    let mut answer = live.envelope(envelope_of(&p, &post, &config));
    until("the envelope signature goes to cl-verify", || {
        verify.called().len() == 1
    })
    .await;
    tokio::time::advance(secs(3)).await;
    let call = live.call().await;

    tokio::time::advance(ms(5_500)).await;
    let mut next = live.block(&c);
    assert_eq!(soon(&mut next, "the slot 2 block").await, committed(&c));
    pending(&mut answer, "the envelope").await;
    tokio::time::advance(ms(1_500)).await;
    call.answer(ElVerdict::Valid);
    assert_eq!(due(&mut answer, "the envelope").await, verified(&p));
    assert_eq!(sent.last_head(), Some(hash(0xda)), "the FULL head of p");
    let core = live.stop().await;
    assert!(core.is_committed(&root(&c)));
    assert_eq!(core.head().block_root, root(&p));
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    assert_eq!(attestation_index(&core.head()), 1);
}
