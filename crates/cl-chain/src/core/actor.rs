//! The chain core: the single writer of the chain state.
//!
//! [`ChainCore`] holds the fork choice store and the head (see [Fork choice](#fork-choice)), the
//! pre-states ([`Snapshots`]), the states of its walks over empty slots ([`Advanced`]) and the
//! EL's verdicts ([`ExecutionStatuses`]). [`ChainCore::spawn`] moves
//! it onto one dedicated OS thread, the only mutator of that state. The thread serves the
//! queues of [`queue`] until each sender is gone, and then returns the core. Each queue is
//! bounded: an item for a full queue is refused at once ([`SubmitError::Full`]), and the caller
//! IGNOREs it. When more than one queue holds an item, the thread serves block import first,
//! then envelope, then gossip commit.
//!
//! A block import first takes its deadline: the time of [`ChainCore::with_verify_timeout`]
//! ([`DEFAULT_VERIFY_TIMEOUT`] if not set) from the start of the import. Then the core checks
//! the block before any state processing, because the slot loop of the transition costs one
//! `process_slot` for each slot and the queue senders have no clock and no pre-states. A check
//! marked *kept* keeps its refusal of the block root (see [Seen roots](#seen-roots)):
//!
//! - the EL contradicted itself: IGNORE (see [Envelope import](#envelope-import));
//! - the table records the bid's `block_hash` or `parent_block_hash` `Invalid`: IGNORE;
//! - no [`PayloadImportGate`] is set: IGNORE. [`ChainCore::from_anchor`] sets none, so a core
//!   that misses [`ChainCore::with_payload_gate`] commits nothing
//!   ([`PermitAll`](crate::import::block::PermitAll) is an explicit opt-in);
//! - the block slot is more than [`MAX_FUTURE_SLOTS`] ahead of the slot of the wall clock
//!   ([`ChainCore::with_clock`], the system clock if not set), or after the current slot of the
//!   fork choice store at that clock (`on_tick` never goes back), which `on_block` refuses, or
//!   the wall clock is before genesis: IGNORE;
//! - the core committed the block, or it is the anchor: IGNORE;
//! - the core refused the block before and kept the refusal: the same answer again;
//! - the parent has no pre-state, in the LRU or else in the fork choice store (see
//!   [Seen roots](#seen-roots)): IGNORE;
//! - the block builds on the FULL payload of its parent (`get_parent_payload_status`: the bid's
//!   `parent_block_hash` is the `block_hash` of the bid of the parent pre-state) and the fork
//!   choice store has not verified that payload (`is_payload_verified`): IGNORE;
//! - the block slot is more than [`PRE_STATE_EPOCHS`] epochs of slots after the slot of the
//!   parent pre-state: the far-parent path below, in place of the checks that follow here;
//! - `proposer_index` is past the registry of the pre-state: INVALID, kept;
//! - the caller of the import dropped the receiver of the answer: IGNORE. The core checks this
//!   here, again at the end of the VerifyBls call of the proposer set, and at the end of
//!   [`import_block`]. A drop before a check stops the import at that check: no later VerifyBls
//!   call, no commit, and no kept refusal, also of an INVALID verdict;
//! - the proposer signature ([`check_proposer_signature`]), with the key and the domain of the
//!   pre-state: INVALID on an INVALID verdict (kept for that signature only), IGNORE on no
//!   verdict.
//!
//! The far-parent path first walks the empty slots between the parent pre-state and the block
//! on a copy, to the slot before the block ([`advance`](super::advance)). The wall-clock bound
//! does not stop a block at the slot of the wall clock on an old pre-state (the anchor stays
//! for good), so the walk has its own bounds, and a block that its proposer did not sign must
//! not cost a walk. In order:
//!
//! - a start more than [`MAX_ADVANCE_EPOCHS`](super::advance::MAX_ADVANCE_EPOCHS) epochs of
//!   slots before the block: IGNORE, with no VerifyBls call;
//! - `proposer_index` is past the registry of the parent pre-state: IGNORE, with no VerifyBls
//!   call. The walk can add an index, so this is no proof;
//! - the parent pre-state shows `proposer_index` slashed, or exited or withdrawable at the
//!   epoch of the block: IGNORE, with no VerifyBls call. The walk cannot change that, but it is
//!   no proof about the block. A validator that is not active yet goes on: the walk can
//!   activate it;
//! - the network schedule has no fork at the epoch of the block, or `get_domain` on the parent
//!   pre-state does not give the proposer domain of that fork for that epoch: IGNORE, with no
//!   VerifyBls call;
//! - the caller stopped waiting, before and at the end of the VerifyBls call of the proposer
//!   set: IGNORE, with no kept refusal;
//! - the proposer signature ([`check_proposer_signature_in`]), with the key of the parent
//!   pre-state and the proposer domain of the fork that the network schedule gives for the
//!   epoch of the block ([`schedule_proposer_domain`]): INVALID on an INVALID verdict (kept for
//!   that signature only), IGNORE on no verdict;
//! - the slot checks again, after that VerifyBls call, at the wall clock then: IGNORE;
//! - the walk does not fit in the admission budget of that slot of the wall clock
//!   ([`AdvanceBudget`]): at most
//!   [`MAX_ADVANCE_EPOCHS_PER_SLOT`](super::advance::MAX_ADVANCE_EPOCHS_PER_SLOT) epochs of walk
//!   in each slot for all proposers, and one walk in each slot for the proposer of the block.
//!   Charged to both in full before the walk: IGNORE, with no walk and no charge;
//! - the walk: the deadline, a caller that stopped waiting, no deposit verdict, or an error in
//!   the walk is IGNORE;
//! - the caller stopped waiting: IGNORE;
//! - `proposer_index` is not the proposer of the block slot in the lookahead of the advanced
//!   state: INVALID [`StfError::WrongProposer`], kept; a lookahead without that entry is
//!   IGNORE;
//! - `get_domain` on the advanced state does not give the proposer domain of the signature
//!   check for the epoch of the block: IGNORE, with no second VerifyBls call and no kept
//!   refusal;
//! - the key of `proposer_index` on the advanced state is not the one of the signature check:
//!   the proposer set goes to cl-verify again with it, with the same answers as above. Else the
//!   verdict holds, and there is no second VerifyBls call for it.
//!
//! Then it runs [`import_block`] on the pre-state: the pre-state of the parent, or the advanced
//! state. The core sends the signature sets to cl-verify through a [`BlsVerifier`], on the
//! Tokio runtime of the caller, with the deadline of the import: the proposer set in a first
//! VerifyBls call, the block sets in a later one during the transition. The deposit sets of
//! a walk go in calls between them. Each VerifyBls call of one import gets the same deadline,
//! and no verdict by then is IGNORE. The core commits only on a VALID verdict, a post-state
//! root equal to `block.state_root`, a gate that permits the payload and a fork choice store
//! that takes the block: it makes the parent pre-state the most recently used (a parent
//! pre-state that the store served stays out of the LRU), keeps the post-state as a pre-state,
//! and drops the kept walk states of each block whose pre-state is not in the LRU. There is no
//! prune of pre-states at finality yet; when one comes, it must also drop the kept walk states
//! of the parents that it prunes. On any other outcome the head and the pre-states do not
//! change, their order of use included. An INVALID outcome of the transition is kept.
//!
//! # Fork choice
//!
//! The core owns a fork choice store, built from the anchor (`get_forkchoice_store`), and is
//! its only writer. The store keeps the post-state of each block until finality prunes it, on
//! top of the pre-states. A block that passed each check above goes to the store first:
//! `on_tick` with the wall clock (never back), then `on_block`, whose state transition gives the
//! post-state the core computed (no second transition, no second VerifyBls call). A refusal of
//! the store is IGNORE and not kept: the core commits nothing (a tick stays, as time passed).
//! Since no attestation reaches the store yet, the core keeps the state of the justified
//! checkpoint that `get_head` reads (`store_target_checkpoint_state`, with the real
//! `process_slots`).
//!
//! After a commit, an envelope import, or a refusal of the store after the tick of an import (the
//! tick can move the checkpoints or the head), the head is `get_head` of the store. A new finalized
//! checkpoint prunes the EL's verdicts at the bid `parent_block_hash` of the finalized block, the
//! `finalizedBlockHash` of a forkchoiceUpdated ([`ExecutionStatuses::prune_finalized`]; nothing
//! if the store has no such block). With a sink ([`ChainCore::with_forkchoice_sink`]) the core
//! sends the forkchoiceUpdated arguments of the head ([`forkchoice_args`]) when they differ from
//! the last ones it sent. If `get_head` fails, the head stays and no forkchoiceUpdated is sent,
//! also when the safe or the finalized checkpoint moved: the old head with the new safe or
//! finalized hash is no fork choice of the store. The last arguments sent stay as they were. The
//! prune at finality still runs, as it reads only the finalized checkpoint.
//!
//! **A later INVALID.** A newPayload verdict, or an INVALID with a `latestValidHash` that the
//! EL answers to a forkchoiceUpdated (the core takes one answer of the sink at the start of each
//! turn, [`ForkchoiceSink::take_outcome`]: an unread INVALID first, else the latest), can make
//! payloads `Invalid` that the store has verified. They leave the store (`invalidate_payloads`),
//! so `get_head` offers no FULL node of their blocks and `get_weight` no vote or boost on them,
//! and the head moves at once, with its forkchoiceUpdated. A verdict that makes no payload
//! `Invalid`, such as an INVALID for payloads that are `Invalid` already, does not scan the store.
//! [`ChainCore::payload_verified`] is `true` while the store has the payload and the LRU holds
//! the pre-state of its block; the checks of an import read the store alone
//! (`is_payload_verified`).
//!
//! **Fail closed.** While the EL contradiction is set, no block and no envelope reaches the
//! store (`on_tick`, `on_block` and `on_execution_payload_envelope` are not called), `get_head`
//! does not run and no forkchoiceUpdated is sent: the head and the last arguments sent stay as
//! they were. The answer that sets it (newPayload or forkchoiceUpdated) moves nothing, and halts
//! the sink ([`ForkchoiceSink::halt`]): queued arguments and the retries of a lost call never
//! reach the EL, and a later answer is not read. An INVALID for the finalized payload, or with a
//! `latestValidHash` strictly below it or zero, is such a contradiction; a `latestValidHash`
//! equal to it is not ([`ExecutionStatuses`]). So is a late one that answers a forkchoiceUpdated
//! whose head a prune at finality already dropped, at or below the finalized payload
//! ([`ExecutionStatuses::record_head`]). Such an INVALID, with a non-null `latestValidHash`
//! for a payload at or below finality, latches the contradiction and records nothing also when
//! that hash has been recorded in the table again since the prune: `record_head` checks
//! finality before the table. So is INVALID_BLOCK_HASH as the answer to a
//! forkchoiceUpdated, a newPayload status: a protocol fault, which records nothing. So is a
//! verdict that makes `Invalid` a payload that the justified block builds on, down to the
//! finalized block (`is_justified_on_invalid_payload`): `get_head` starts at the justified
//! block. The core sets the contradiction before such a payload leaves the store. So is an
//! `on_tick` or `on_block` of an import that moves the justified checkpoint onto a block that
//! builds on such a payload, also one that left the store already: that import commits nothing,
//! and after such an `on_tick`, `on_block` does not run. Such a walk goes down to the finalized
//! block before that step, as the step can move the finalized checkpoint too, and after
//! `on_tick` it runs before the prune of the tick (`on_tick_unpruned`, then `prune_after_tick`),
//! which can drop a block below the new finalized block. An `Invalid` payload of the justified
//! block itself is not one: the head can move to its EMPTY node.
//!
//! # Seen roots
//!
//! The core keeps the root of each block it committed, and of the anchor, apart from the
//! pre-states: a committed block sent again is still IGNORE, also once its pre-state left the
//! LRU. `get_head` reads the fork choice store, not the LRU, so such a block can still be the
//! head. Where the LRU no longer holds the pre-state of a block, the core reads it from the fork
//! choice store ([`Store::block_state`]), which holds the post-state of each block until
//! finality prunes it: such a head can still import its envelope and a child. These roots are
//! not bounded until a prune at finality exists: 32 bytes for each committed block, and the
//! overhead of the set.
//!
//! It also keeps the refusals marked *kept*, at most [`MAX_REFUSED_ROOTS`], the first refused
//! going first. Such a refusal does not change when the block comes again: it depends only on
//! the block and on the pre-state of its parent. A refusal for the proposer signature holds
//! only for that signature, as the block root does not commit to it. The core does not keep no
//! verdict (the block can come again and get a verdict in time), a parent without a pre-state
//! (it can come), a refused payload, a refusal from the EL's verdicts, the slot checks (the
//! same block passes them once its slot comes, and they cost no slot loop and no VerifyBls
//! call), a caller that stopped waiting, a far-parent proposer past the registry of
//! the parent pre-state or one that it shows slashed, exited or withdrawable, a fork of the
//! parent pre-state or of the advanced state that is not the schedule fork, the admission
//! budget, or a refusal of the walk: a later walk can start from a nearer state, or have more
//! time or budget.
//!
//! # Envelope import
//!
//! An envelope verifies the payload of a committed block (`on_execution_payload_envelope` of
//! the store). In order:
//!
//! - the EL contradicted itself: IGNORE;
//! - the fork choice store has verified the payload of `beacon_block_root`
//!   (`is_payload_verified`), an optimistic one (SYNCING or ACCEPTED) included, or that block is
//!   not committed, or it has no pre-state in the LRU or else in the fork choice store: IGNORE.
//!   Its envelope sent again does not check that payload again: its status changes only through
//!   a later verdict on a descendant or a later fork-choice update;
//! - no data availability check ([`ChainCore::with_data_availability`]) or no engine
//!   ([`ChainCore::with_engine`]) is set: IGNORE;
//! - the store does not hold the block, or its data is not available: IGNORE;
//! - `verify_execution_payload_envelope` on the post-state of the block. The signature goes to
//!   cl-verify with the deadline of a block import; a failed check is REJECT, no verdict IGNORE.
//!   Last, the newPayload call runs on the runtime of the core, which waits up to
//!   [`ChainCore::with_engine_timeout`] ([`DEFAULT_ENGINE_TIMEOUT`], 8 s) for the whole call:
//!   a call with no verdict by then is dropped, and the core goes on. The core records the
//!   verdict in its [`ExecutionStatuses`], the only writer of it. If the EL has now contradicted
//!   itself, the envelope is IGNORE. Else only the table's permit
//!   ([`ExecutionStatuses::permits_payload_import`]) imports it: INVALID is REJECT, and another
//!   refusal or no verdict is IGNORE.
//!
//! An imported envelope makes its block's payload verified (VALID, or SYNCING or ACCEPTED: the
//! table keeps which). A refused one changes nothing but the record of a verdict the EL gave,
//! and the verified payloads that this record makes `Invalid` (see
//! [A later INVALID](#fork-choice)). INVALID with a `null` `latestValidHash` says that this payload does not hash to the
//! `block_hash` it claims, so it records nothing: it refuses that envelope only, and the honest
//! envelope of the block can still import.
//!
//! An EL contradiction (a VALID payload called INVALID, or the other way round) stays: the spec
//! asks for manual intervention. From the answer that sets it, that envelope included, each
//! envelope and block import is IGNORE before any state processing, VerifyBls or newPayload call.
//!
//! Gossip commit is a queue kind only: the core answers each item IGNORE and changes nothing.

use super::advance::{
    advance, block_proposer, walk_slots, AdvanceBudget, Advanced, MAX_ADVANCED_STATES,
};
use super::envelope::EnvelopeHooks;
use super::seen::Refused;
use super::snapshot::{max_pre_states, Snapshots, PRE_STATE_EPOCHS};
use crate::engine::client::{NewPayload, NEW_PAYLOAD_CALL_TIMEOUT};
use crate::engine::fcu::{
    forkchoice_args, Bid, ForkchoiceArgs, ForkchoiceSink, ForkchoiceView, PayloadStatus,
    CUSTODY_COLUMN_BYTES,
};
use crate::engine::verdict::{map_proto, ElVerdict, ExecutionStatus, ExecutionStatuses, Reason};
use crate::import::block::{
    check_proposer_signature, check_proposer_signature_in, import_block, process_empty_slots,
    schedule_proposer_domain, NotImported, PayloadImportGate,
};
use crate::verify::client::{BlsOutcome, BlsVerifier, UnixClock};
use consensus_types::gloas::{
    BeaconState, Checkpoint, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{BLSPubkey, Epoch, Hash32, Root, Slot, ValidatorIndex};
use consensus_types::signing::DOMAIN_BEACON_PROPOSER;
use ethswarm_proto::verify::BlsSet;
use fork_choice::{
    get_current_slot, get_forkchoice_store, get_head, invalidate_payloads,
    is_justified_on_invalid_payload, is_payload_verified, on_block, on_execution_payload_envelope,
    on_tick_unpruned, prune_after_tick, store_target_checkpoint_state, DataAvailabilityCheck,
    EnvelopeError, StateProvider, Store,
};
use network_config::ChainConfig;
use state_transition::accessors::get_domain;
use state_transition::{state_root, BackendError, Preset, StfError};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tree_hash::TreeHash;

/// The time a block import has for its VerifyBls verdicts, from the start of the import
/// \[est\]: well inside a slot, so a block that has no verdict by then is IGNOREd and can come
/// again.
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

/// The time an envelope import gives the EL's newPayload verdict, from the start of the call:
/// the wait of [`NewPayloadClient`](crate::engine::client::NewPayloadClient) for one call, 8 s.
/// That is the EL's 6 s, cl-engine's 0.5 s margin, and 1.5 s of queue wait. A shorter wait here
/// would cut off a call that cl-engine sent in time. The core thread waits for it, and no
/// longer: it is one wait around the whole call, a connection to cl-engine included. The worst
/// case is a stuck EL. With the engine wait only, an envelope that comes 6 s into its slot
/// holds the core until 14 s, 2 s past the next slot's proposal. The signature check comes
/// before that wait and can take up to about 4 s ([`DEFAULT_VERIFY_TIMEOUT`]). With it, that
/// envelope can hold the core until about 18 s. That is past the next slot's attestation
/// deadline (3 s into it). Late or re-sent envelopes add more.
pub const DEFAULT_ENGINE_TIMEOUT: Duration = NEW_PAYLOAD_CALL_TIMEOUT;

/// The most slots a block can be ahead of the slot of the wall clock: one slot of clock skew
/// between the core and the proposer. The gossip rule (`MAXIMUM_GOSSIP_CLOCK_DISPARITY`) is
/// tighter, but it is for gossip validation, and no code reads that config value yet. A block
/// after the current slot of fork choice is IGNORE too, so this bound counts only while the
/// time of the store is ahead of the wall clock.
pub const MAX_FUTURE_SLOTS: u64 = 1;

/// The most roots of refused blocks that the core keeps \[est\]. Past it, the root refused
/// first goes.
pub const MAX_REFUSED_ROOTS: usize = 1024;

/// The head of the core: the node of `get_head` of its fork choice store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// `hash_tree_root(block.message)`.
    pub block_root: Root,
    /// `block.slot`.
    pub slot: Slot,
    /// `block.state_root`, equal to the root of the post-state the core holds.
    pub state_root: Root,
    /// The payload status of the head node.
    pub payload_status: PayloadStatus,
}

/// What the core did with an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The block is committed: its post-state is a pre-state of the core, and it is the head.
    Committed {
        /// `hash_tree_root(block.message)`.
        block_root: Root,
        /// The root of the post-state, equal to `block.state_root`.
        state_root: Root,
    },
    /// The payload of the envelope's block is verified: VALID, or SYNCING or ACCEPTED
    /// (optimistic).
    PayloadVerified {
        /// `envelope.beacon_block_root`.
        block_root: Root,
    },
    /// A proven invalid block (REJECT); see [`NotImported::Invalid`]. Nothing is committed.
    Invalid(StfError),
    /// A proven invalid envelope (REJECT): a failed check of `verify_execution_payload_envelope`,
    /// or an EL verdict of INVALID. Why, for the log. Nothing is verified.
    InvalidEnvelope(String),
    /// No verdict and no proof (IGNORE): why, for the log. Nothing is committed.
    Ignored(String),
}

/// The answer to an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// The place of the item in the order the core served its items, from 1.
    pub turn: u64,
    /// What the core did.
    pub outcome: Outcome,
}

/// Why the core did not take an item. The caller IGNOREs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// The queue of the item is full.
    #[error("the chain core queue is full")]
    Full,
    /// The core stopped.
    #[error("the chain core stopped")]
    Stopped,
}

/// Why an anchor did not install: the state root cannot be computed, or it is not
/// `block.state_root` ([`StfError::StateRootMismatch`]), or the network config lacks a value
/// that the transition reads.
#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    /// The anchor state does not hash, or not to `block.state_root`.
    #[error("anchor state: {0}")]
    State(StfError),
    /// The network config lacks `CAPELLA_FORK_VERSION`.
    #[error("network config: {0}")]
    Config(String),
    /// `get_forkchoice_store` refused the anchor.
    #[error("fork choice store: {0}")]
    Store(fork_choice::Error),
}

/// The answer channel of an item.
type Reply = oneshot::Sender<Served>;

/// A hook that the core thread runs in a walk over empty slots, with the slot of the walk state
/// ([`ChainCore::with_walk_hook`]).
#[cfg(feature = "test-hooks")]
type WalkHook = Box<dyn Fn(Slot) + Send + Sync>;

/// The test hooks of a [`ChainCore`]: none in a build without the `test-hooks` feature.
#[derive(Default)]
struct Hooks {
    #[cfg(feature = "test-hooks")]
    walk: Option<WalkHook>,
}

impl Hooks {
    /// Runs the walk hook, if one is set.
    fn walk(&self, _slot: Slot) {
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = &self.walk {
            hook(_slot);
        }
    }
}

/// A block to import, and where its answer goes.
struct ImportItem<E: Preset> {
    block: Box<SignedBeaconBlock<E>>,
    reply: Reply,
}

/// An envelope to import, and where its answer goes.
struct EnvelopeItem<E: Preset> {
    envelope: Box<SignedExecutionPayloadEnvelope<E>>,
    reply: Reply,
}

/// The sending side of the queues of the core.
#[derive(Clone)]
pub struct CoreSender<E: Preset> {
    import: mpsc::Sender<ImportItem<E>>,
    envelope: mpsc::Sender<EnvelopeItem<E>>,
    gossip: mpsc::Sender<Reply>,
}

/// The receiving side of the queues of the core, for [`ChainCore::spawn`].
pub struct CoreQueue<E: Preset> {
    import: mpsc::Receiver<ImportItem<E>>,
    envelope: mpsc::Receiver<EnvelopeItem<E>>,
    gossip: mpsc::Receiver<Reply>,
}

/// The queues of the core, each with room for `capacity` items (at least 1).
pub fn queue<E: Preset>(capacity: usize) -> (CoreSender<E>, CoreQueue<E>) {
    let capacity = capacity.max(1);
    let (import, import_rx) = mpsc::channel(capacity);
    let (envelope, envelope_rx) = mpsc::channel(capacity);
    let (gossip, gossip_rx) = mpsc::channel(capacity);
    (
        CoreSender {
            import,
            envelope,
            gossip,
        },
        CoreQueue {
            import: import_rx,
            envelope: envelope_rx,
            gossip: gossip_rx,
        },
    )
}

impl<E: Preset> CoreSender<E> {
    /// Queues `block` for import. The answer comes on the receiver; a receiver that closes
    /// without one means the core stopped (IGNORE). The core checks the slot of the block
    /// against the wall clock and fork choice before the slot loop (see the module docs). If
    /// the caller drops the receiver, the core stops the import at its next check of the caller
    /// (IGNORE).
    pub fn import(
        &self,
        block: SignedBeaconBlock<E>,
    ) -> Result<oneshot::Receiver<Served>, SubmitError> {
        submit(&self.import, |reply| ImportItem {
            block: Box::new(block),
            reply,
        })
    }

    /// Queues `envelope` for import (see the module docs). The answer comes on the receiver; a
    /// receiver that closes without one means the core stopped (IGNORE).
    pub fn envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope<E>,
    ) -> Result<oneshot::Receiver<Served>, SubmitError> {
        submit(&self.envelope, |reply| EnvelopeItem {
            envelope: Box::new(envelope),
            reply,
        })
    }

    /// Queues a gossip commit item. Gossip commit is not implemented: the answer is IGNORE.
    pub fn gossip(&self) -> Result<oneshot::Receiver<Served>, SubmitError> {
        submit(&self.gossip, |reply| reply)
    }
}

/// Puts the item that `item` makes for its reply channel into `queue`, without a wait.
fn submit<T>(
    queue: &mpsc::Sender<T>,
    item: impl FnOnce(Reply) -> T,
) -> Result<oneshot::Receiver<Served>, SubmitError> {
    let (reply, answer) = oneshot::channel();
    queue.try_send(item(reply)).map_err(|e| match e {
        TrySendError::Full(_) => SubmitError::Full,
        TrySendError::Closed(_) => SubmitError::Stopped,
    })?;
    Ok(answer)
}

/// An item of one of the queues.
enum Item<E: Preset> {
    Import(ImportItem<E>),
    Envelope(EnvelopeItem<E>),
    Gossip(Reply),
}

impl<E: Preset> CoreQueue<E> {
    /// The next item: import first, then envelope, then gossip. `None` once each queue is
    /// closed and empty.
    async fn next(&mut self) -> Option<Item<E>> {
        tokio::select! {
            biased;
            Some(item) = self.import.recv() => Some(Item::Import(item)),
            Some(item) = self.envelope.recv() => Some(Item::Envelope(item)),
            Some(reply) = self.gossip.recv() => Some(Item::Gossip(reply)),
            else => None,
        }
    }
}

/// The single writer of the chain state (see the module docs).
pub struct ChainCore<E: Preset> {
    config: ChainConfig,
    /// `genesis_time` of the anchor state, Unix seconds: the start of slot 0.
    genesis_time: u64,
    snapshots: Snapshots<BeaconState<E>>,
    /// The states of the walks over empty slots (see [`advance`](super::advance)).
    advanced: Advanced<BeaconState<E>>,
    /// The admission budget of those walks, on the slots of `clock`.
    budget: AdvanceBudget,
    /// The root of each block the core committed, and of the anchor (see the module docs).
    committed: HashSet<Root>,
    /// The kept refusals, by block root (see the module docs).
    refused: Refused<Outcome>,
    /// The EL's verdicts on the payloads of the imported envelopes (see the module docs).
    statuses: ExecutionStatuses,
    head: Head,
    /// The fork choice store (see [Fork choice](#fork-choice)).
    store: Store<E>,
    /// The finalized checkpoint of the store at the last prune of `statuses`.
    finalized: Checkpoint,
    /// `None` until [`Self::with_forkchoice_sink`]: no forkchoiceUpdated without it.
    sink: Option<Box<dyn ForkchoiceSink>>,
    /// The custody columns of each forkchoiceUpdated.
    custody: [u8; CUSTODY_COLUMN_BYTES],
    /// The arguments of the last forkchoiceUpdated the core sent.
    sent: Option<ForkchoiceArgs>,
    verify_timeout: Duration,
    engine_timeout: Duration,
    /// `None` until [`Self::with_payload_gate`]: no block commits without a gate.
    gate: Option<Box<dyn PayloadImportGate>>,
    /// `None` until [`Self::with_data_availability`]: no envelope imports without it.
    data: Option<Box<dyn DataAvailabilityCheck + Send>>,
    /// `None` until [`Self::with_engine`]: no envelope imports without it.
    engine: Option<Box<dyn NewPayload<E>>>,
    clock: UnixClock,
    turns: u64,
    hooks: Hooks,
}

impl<E: Preset> ChainCore<E> {
    /// A core on the anchor `state` and `block` of `config`'s network. The roots are computed
    /// again here: the state must have the root `block.state_root`. This is not the Bootstrap
    /// RPC; the caller checks where the anchor comes from.
    ///
    /// The core has no payload gate: it IGNOREs each block until [`Self::with_payload_gate`]
    /// sets one.
    pub fn from_anchor(
        mut state: BeaconState<E>,
        block: SignedBeaconBlock<E>,
        config: ChainConfig,
    ) -> Result<Self, AnchorError> {
        config
            .capella_fork_version()
            .map_err(|e| AnchorError::Config(e.to_string()))?;
        let Some(slot_ms) = NonZeroU64::new(config.slot_duration_ms()) else {
            return Err(AnchorError::Config("SLOT_DURATION_MS is 0".into()));
        };
        let computed = state_root(&mut state).map_err(AnchorError::State)?;
        if computed != block.message.state_root {
            return Err(AnchorError::State(StfError::StateRootMismatch {
                block: block.message.state_root,
                computed,
            }));
        }
        let store = get_forkchoice_store(state.clone(), block.message.clone(), slot_ms)
            .map_err(AnchorError::Store)?;
        let head = store_head(&store).map_err(AnchorError::Store)?;
        // The finalized payload of the anchor, for the contradiction check of the table.
        let mut statuses = ExecutionStatuses::new();
        if let Some(bid) = bid_of(&store, &store.finalized_checkpoint().root) {
            statuses.prune_finalized(&bid.parent_block_hash);
        }
        Ok(Self {
            config,
            genesis_time: state.genesis_time,
            snapshots: Snapshots::new(head.block_root, state, max_pre_states::<E>()),
            advanced: Advanced::new(MAX_ADVANCED_STATES),
            budget: AdvanceBudget::new(),
            committed: HashSet::from([head.block_root]),
            refused: Refused::new(MAX_REFUSED_ROOTS),
            statuses,
            head,
            finalized: store.finalized_checkpoint().clone(),
            store,
            sink: None,
            custody: [0; CUSTODY_COLUMN_BYTES],
            sent: None,
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            engine_timeout: DEFAULT_ENGINE_TIMEOUT,
            gate: None,
            data: None,
            engine: None,
            clock: Arc::new(system_clock),
            turns: 0,
            hooks: Hooks::default(),
        })
    }

    /// The same core where each import has `timeout` for its VerifyBls verdicts: one deadline,
    /// taken at the start of the import, for each VerifyBls call of that import.
    #[must_use]
    pub fn with_verify_timeout(mut self, timeout: Duration) -> Self {
        self.verify_timeout = timeout;
        self
    }

    /// The same core with `gate` as the payload gate of each import.
    #[must_use]
    pub fn with_payload_gate(mut self, gate: impl PayloadImportGate + 'static) -> Self {
        self.gate = Some(Box::new(gate));
        self
    }

    /// The same core with `check` as the data availability check of each envelope import.
    #[must_use]
    pub fn with_data_availability(
        mut self,
        check: impl DataAvailabilityCheck + Send + 'static,
    ) -> Self {
        self.data = Some(Box::new(check));
        self
    }

    /// The same core with `engine` as the newPayload call of each envelope import.
    #[must_use]
    pub fn with_engine(mut self, engine: impl NewPayload<E> + 'static) -> Self {
        self.engine = Some(Box::new(engine));
        self
    }

    /// The same core where each newPayload call has `timeout` for the EL's verdict.
    #[must_use]
    pub fn with_engine_timeout(mut self, timeout: Duration) -> Self {
        self.engine_timeout = timeout;
        self
    }

    /// The same core with `edit` applied to its fork choice store. A test seam that stands for
    /// the handlers of the store (`fork_choice::testing`), for example for an anchor whose
    /// envelope cannot verify. The head follows at the next commit or envelope import.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_fork_choice(mut self, edit: impl FnOnce(&mut Store<E>)) -> Self {
        edit(&mut self.store);
        self
    }

    /// The same core that sends each forkchoiceUpdated to `sink`, with `custody_columns` (the
    /// SSZ `CustodyColumnBits`).
    #[must_use]
    pub fn with_forkchoice_sink(
        mut self,
        sink: impl ForkchoiceSink + 'static,
        custody_columns: [u8; CUSTODY_COLUMN_BYTES],
    ) -> Self {
        self.sink = Some(Box::new(sink));
        self.custody = custody_columns;
        self
    }

    /// The same core with `clock` (Unix milliseconds) as its wall clock, in place of the system
    /// clock.
    #[must_use]
    pub fn with_clock(mut self, clock: UnixClock) -> Self {
        self.clock = clock;
        self
    }

    /// The same core with `hook` as its walk hook, in place of an earlier one. A test seam: in
    /// a walk over empty slots (see [`advance`](super::advance)), the core thread runs `hook`
    /// with the slot of the walk state before each check of the deadline and of the caller,
    /// and once after the walk. So it runs before the walk, at each epoch boundary after the
    /// walk keeps its state, and before the check of the proposer.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_walk_hook(mut self, hook: impl Fn(Slot) + Send + Sync + 'static) -> Self {
        self.hooks.walk = Some(Box::new(hook));
        self
    }

    /// The same core that keeps `state` as the state of a walk from the parent `parent_root` at
    /// the last slot of epoch `epoch - 1` (see [`advance`](super::advance)), in place of an
    /// earlier one. A test seam: a later walk from that parent can start from `state`, as from a
    /// state that a walk kept.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_advanced_state(
        mut self,
        parent_root: Root,
        epoch: Epoch,
        state: BeaconState<E>,
    ) -> Self {
        self.advanced.insert(parent_root, epoch, state);
        self
    }

    /// The head (see [Fork choice](#fork-choice)).
    pub fn head(&self) -> Head {
        self.head
    }

    /// The fork choice store.
    pub fn fork_choice(&self) -> &Store<E> {
        &self.store
    }

    /// The arguments of the last forkchoiceUpdated the core sent.
    pub fn forkchoice_sent(&self) -> Option<ForkchoiceArgs> {
        self.sent
    }

    /// The post-state of block `block_root`, if the LRU of the core holds it as a pre-state. The
    /// fork choice store can hold it too (see [Seen roots](#seen-roots)).
    pub fn state(&self, block_root: &Root) -> Option<&BeaconState<E>> {
        self.snapshots.peek(block_root)
    }

    /// The number of pre-states the core holds, the anchor included.
    pub fn pre_states(&self) -> usize {
        self.snapshots.len()
    }

    /// `true` if the core keeps a refusal of block `block_root`, for one signature or for each
    /// (see [Seen roots](#seen-roots)).
    pub fn is_refused(&self, block_root: &Root) -> bool {
        self.refused.contains(block_root)
    }

    /// `true` if the core committed block `block_root`, or it is the anchor.
    pub fn is_committed(&self, block_root: &Root) -> bool {
        self.committed.contains(block_root)
    }

    /// `true` if the payload of block `block_root` is verified and the LRU holds the pre-state of
    /// that block (see [Fork choice](#fork-choice)).
    pub fn payload_verified(&self, block_root: &Root) -> bool {
        self.snapshots.contains(block_root) && is_payload_verified(&self.store, *block_root)
    }

    /// The EL's verdicts that the core recorded, and whether the EL contradicted itself.
    pub fn execution_statuses(&self) -> &ExecutionStatuses {
        &self.statuses
    }

    /// The post-state of block `parent_root` advanced to the last slot of epoch `epoch - 1`, if
    /// the core keeps it (see [`advance`](super::advance)).
    pub fn advanced_state(&self, parent_root: &Root, epoch: Epoch) -> Option<&BeaconState<E>> {
        self.advanced.peek(parent_root, epoch)
    }

    /// Moves the core onto a new OS thread that serves `queue` (see the module docs). Each
    /// VerifyBls call runs on `runtime`, and the core thread waits for it: the runtime must
    /// keep running (a current-thread runtime must not block its own thread on the core). The
    /// thread returns the core once each sender of `queue` is gone and the queues are empty.
    pub fn spawn<V: BlsVerifier + 'static>(
        self,
        queue: CoreQueue<E>,
        verifier: Arc<V>,
        runtime: Handle,
    ) -> std::io::Result<JoinHandle<Self>> {
        std::thread::Builder::new()
            .name("chain-core".into())
            .spawn(move || self.run(queue, &verifier, &runtime))
    }

    fn run<V: BlsVerifier + 'static>(
        mut self,
        mut queue: CoreQueue<E>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Self {
        while let Some(item) = runtime.block_on(queue.next()) {
            self.turns += 1;
            let turn = self.turns;
            // Before the item: the finalized payload of the table, then an answer of the EL to a
            // forkchoiceUpdated.
            self.note_finality();
            self.fcu_answer();
            let (outcome, reply) = match item {
                Item::Import(item) => (
                    self.import(&item.block, &item.reply, verifier, runtime),
                    item.reply,
                ),
                Item::Envelope(item) => (
                    self.import_envelope(&item.envelope, verifier, runtime),
                    item.reply,
                ),
                Item::Gossip(reply) => (Outcome::Ignored("no gossip commit yet".into()), reply),
            };
            // A caller that stopped waiting has nothing to answer.
            let _ = reply.send(Served { turn, outcome });
        }
        self
    }

    /// Imports `block` and commits it only if it imports (see the module docs). `reply` is the
    /// answer channel of the import: once it is closed, the import stops at the next check.
    fn import<V: BlsVerifier + 'static>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        reply: &Reply,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Outcome {
        let deadline = self.deadline(runtime);
        if self.statuses.el_contradiction() {
            return Outcome::Ignored(EL_CONTRADICTION.into());
        }
        let bid = &block.message.body.signed_execution_payload_bid.message;
        for hash in [bid.block_hash, bid.parent_block_hash] {
            if self.statuses.status(&hash) == Some(ExecutionStatus::Invalid) {
                return Outcome::Ignored(format!("the EL found payload {hash} of the bid INVALID"));
            }
        }
        let Some(gate) = self.gate.as_deref() else {
            return Outcome::Ignored("no payload gate is set".into());
        };
        if let Err(why) = self.check_slot(block.message.slot) {
            return Outcome::Ignored(why);
        }
        let block_root = block.message.tree_hash_root();
        if self.committed.contains(&block_root) {
            return Outcome::Ignored(format!("block {block_root} is already committed"));
        }
        if let Some(refused) = self.refused.get(&block_root, &block.signature) {
            return refused.clone();
        }
        let parent = block.message.parent_root;
        // A peek: the parent becomes the most recently used only if its child commits, so a
        // failed import does not change the order of use. A parent that the LRU dropped, such
        // as a head, gets its pre-state from the fork choice store.
        let Some(parent_state) = pre_state(&self.snapshots, &self.store, &parent) else {
            return Outcome::Ignored(format!("no pre-state for the parent {parent}"));
        };
        // The store alone: `payload_verified` is `false` for a parent that the LRU dropped.
        if bid.parent_block_hash == parent_state.latest_execution_payload_bid.block_hash
            && !is_payload_verified(&self.store, parent)
        {
            return Outcome::Ignored(format!(
                "the payload of the parent {parent} is not verified"
            ));
        }
        let verdict = |sets: Vec<BlsSet>| verify(runtime, verifier, sets, deadline);
        let slot = block.message.slot;
        let proposer = block.message.proposer_index;
        let window = PRE_STATE_EPOCHS * E::slots_per_epoch();
        let advanced;
        let pre = if slot.saturating_sub(parent_state.slot) <= window {
            // The slot loop can add a validator, but not an active one: its activation waits
            // for the finality of a later epoch than the one that added it, and the loop has no
            // new attestations to finalize that epoch. So an index past the registry of the
            // pre-state is never the proposer, and `process_block_header` refuses it after the
            // slot loop. Refused here, it costs no slot loop.
            if !in_registry(parent_state, proposer) {
                let invalid = Outcome::Invalid(StfError::UnknownValidator(proposer));
                return self.refused.refuse(block_root, None, invalid);
            }
            // A caller that stopped waiting gets no answer: no VerifyBls call and no commit for
            // it. This is no proof about the block, so the refusal is not kept.
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            // The gossip order: the signature of the proposer before the slot loop, so that a
            // block that its proposer did not sign costs one VerifyBls call and no slot loop.
            let checked = check_proposer_signature(parent_state, block, &verdict);
            if let Some(stop) = signature_stop(&mut self.refused, block_root, block, reply, checked)
            {
                return stop;
            }
            parent_state
        } else {
            // A block far after its parent: the checks before the walk cost no `process_slots`.
            let gap = match walk_slots(&self.advanced, parent, parent_state, slot) {
                Ok(gap) => gap,
                // Past the cap: no proof about the block, so the refusal is not kept.
                Err(why) => return Outcome::Ignored(why),
            };
            // The walk can add an index to the registry, so an index past the registry of the
            // parent state is no proof here. It is not kept, and it costs no VerifyBls call.
            if !in_registry(parent_state, proposer) {
                return Outcome::Ignored(format!(
                    "proposer {proposer} is past the registry of the state of the parent {parent}"
                ));
            }
            // The walk does not unslash a validator, or move a set exit or withdrawable epoch
            // later, so such a proposer cannot propose at the block epoch. The walk can activate
            // a validator, so one that is not active yet goes on. No proof: it is not kept.
            let epoch = E::epoch_at_slot(slot);
            if let Some(why) = cannot_propose(parent_state, proposer, epoch) {
                return Outcome::Ignored(format!(
                    "proposer {proposer} {why} in the state of the parent {parent}"
                ));
            }
            // The domain of the network schedule at the block epoch. `get_domain` on the parent
            // state must give it too: else an INVALID verdict with it is no proof. The walk has
            // no fork upgrade yet, so a block that needs one can come again when it has.
            let gvr = parent_state.genesis_validators_root;
            let Some(domain) = schedule_proposer_domain(&self.config, epoch, gvr) else {
                return Outcome::Ignored(format!("the network schedule has no fork at {epoch}"));
            };
            if get_domain(parent_state, DOMAIN_BEACON_PROPOSER, Some(epoch)) != domain {
                return Outcome::Ignored(format!(
                    "the fork of the state of the parent {parent} at epoch {epoch} is not the \
                     fork of the network schedule"
                ));
            }
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            // A validator key does not change, so the key of the parent state is the key of
            // the block slot. A block that its proposer did not sign costs no walk.
            let checked = check_proposer_signature_in(parent_state, block, domain, &verdict);
            if let Some(stop) = signature_stop(&mut self.refused, block_root, block, reply, checked)
            {
                return stop;
            }
            // The VerifyBls call can take up to the deadline: the slot of the walk is the slot of
            // the clock after it, so the block slot is checked again against that slot.
            let wall_slot = match self.check_slot(slot) {
                Ok(wall_slot) => wall_slot,
                Err(why) => return Outcome::Ignored(why),
            };
            // The walk is charged in full before it starts, to the budget of all proposers and
            // to the budget of its proposer, and gives nothing back if it stops early. A block
            // over the budget can come again in a later slot, or from a nearer kept state.
            let epochs = gap.div_ceil(E::slots_per_epoch());
            if !self.budget.take(wall_slot, proposer, epochs) {
                return Outcome::Ignored(format!(
                    "the walk of {epochs} epochs of proposer {proposer} is over the admission \
                     budget of slot {wall_slot}"
                ));
            }
            let hooks = &self.hooks;
            // On the clock of the runtime, as the deadline.
            let stop = |at: Slot| {
                hooks.walk(at);
                let _context = runtime.enter();
                if Instant::now() >= deadline {
                    Some("no time left")
                } else if reply.is_closed() {
                    Some(CALLER_GONE)
                } else {
                    None
                }
            };
            let config = &self.config;
            let walk = |state: &mut BeaconState<E>, to: Slot| {
                process_empty_slots(state, to, parent_state, config, &verdict)
            };
            let walked = advance(&mut self.advanced, parent, parent_state, slot, &stop, &walk);
            advanced = match walked {
                Ok(state) => state,
                // No proof about the block, so the refusal is not kept.
                Err(why) => return Outcome::Ignored(why),
            };
            self.hooks.walk(advanced.slot);
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            let expected = match block_proposer(&advanced, slot) {
                Ok(expected) => expected,
                // The lookahead of the state is at fault, not the block.
                Err(why) => return Outcome::Ignored(why),
            };
            // This check comes before the domain check below, so a block that fails both is
            // refused here and kept INVALID: `process_block_header` refuses another proposer on
            // the advanced state, and that check reads no domain.
            if proposer != expected {
                // The signature is valid, so the refusal holds for the message.
                let invalid = Outcome::Invalid(StfError::WrongProposer {
                    block: proposer,
                    expected,
                });
                return self.refused.refuse(block_root, None, invalid);
            }
            // The verdict holds for the domain that it checked. A walk with a fork upgrade can
            // give the advanced state another fork at the block epoch: no proof about the block,
            // so no second VerifyBls call and no kept refusal.
            if get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch)) != domain {
                return Outcome::Ignored(format!(
                    "the fork of the advanced state of the parent {parent} at epoch {epoch} is \
                     not the fork of the network schedule"
                ));
            }
            // The verdict holds for the key that it checked. If the advanced state gives
            // another one, the signature goes to cl-verify again with it.
            if registry_key(&advanced, proposer) != registry_key(parent_state, proposer) {
                let checked = check_proposer_signature_in(&advanced, block, domain, &verdict);
                if let Some(stop) =
                    signature_stop(&mut self.refused, block_root, block, reply, checked)
                {
                    return stop;
                }
            }
            &advanced
        };
        let imported = import_block(pre, block, &self.config, &verdict, gate);
        // The same for the VerifyBls call of the block sets, before any change of the core: no
        // commit and no kept refusal.
        if reply.is_closed() {
            return Outcome::Ignored(CALLER_GONE.into());
        }
        match imported {
            Ok(imported) => {
                // Fork choice first: a block that the store refuses commits nothing.
                if let Err(why) = self.store_block(block, &imported.post, &verdict) {
                    // Its tick can have moved the store: the head and the forkchoiceUpdated
                    // follow it. Nothing after a latch (`refresh`).
                    self.refresh();
                    return Outcome::Ignored(why);
                }
                self.snapshots.promote(&parent);
                self.snapshots.insert(imported.block_root, imported.post);
                // The insert can drop the pre-state of a parent, and a parent that the store
                // served is not in the LRU. Their kept walk states go: a later child of such a
                // parent walks again from the post-state that the store serves.
                let snapshots = &self.snapshots;
                self.advanced.retain(|parent| snapshots.contains(parent));
                self.committed.insert(imported.block_root);
                self.refresh();
                Outcome::Committed {
                    block_root: imported.block_root,
                    state_root: imported.state_root,
                }
            }
            // The proposer signature is valid, so the refusal holds for the message.
            Err(NotImported::Invalid(e)) => {
                self.refused.refuse(block_root, None, Outcome::Invalid(e))
            }
            Err(NotImported::Ignored(why)) => Outcome::Ignored(why),
        }
    }

    /// Imports `signed` and verifies its block's payload only if it imports (see the module
    /// docs).
    fn import_envelope<V: BlsVerifier + 'static>(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope<E>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Outcome {
        let deadline = self.deadline(runtime);
        if self.statuses.el_contradiction() {
            return Outcome::Ignored(EL_CONTRADICTION.into());
        }
        let root = signed.message.beacon_block_root;
        // An optimistic payload too: its envelope sent again does not check it again. The store
        // alone: `payload_verified` is `false` for a block that the LRU dropped.
        if is_payload_verified(&self.store, root) {
            return Outcome::Ignored(format!("the payload of block {root} is already verified"));
        }
        let committed = self.committed.contains(&root);
        let state = pre_state(&self.snapshots, &self.store, &root).filter(|_| committed);
        let Some(state) = state else {
            return Outcome::Ignored(format!("block {root} is not committed with a pre-state"));
        };
        // A copy: the state can be the store's, which the envelope check below changes.
        let bid = state.latest_execution_payload_bid.clone();
        let Some(data) = self.data.as_deref() else {
            return Outcome::Ignored("no data availability check is set".into());
        };
        let Some(engine) = self.engine.as_deref() else {
            return Outcome::Ignored("no newPayload engine is set".into());
        };
        let verdict = |sets: Vec<BlsSet>| verify(runtime, verifier, sets, deadline);
        let hooks = EnvelopeHooks {
            verdict: &verdict,
            engine,
            data,
            runtime,
            timeout: self.engine_timeout,
            envelope: &signed.message,
            bid: &bid,
            statuses: RefCell::new(&mut self.statuses),
            el: Cell::new(None),
        };
        let checked = on_execution_payload_envelope(&mut self.store, &hooks, signed);
        let el = hooks.el.get();
        // The answer that set it is refused too: the hooks refused the payload, so the store did
        // not change. Else a payload this verdict made `Invalid` leaves the store.
        if el.is_some() && self.reconcile() {
            return Outcome::Ignored(EL_CONTRADICTION.into());
        }
        match checked {
            Ok(()) => {
                self.refresh();
                Outcome::PayloadVerified { block_root: root }
            }
            // A block that fork choice no longer holds: no proof about the envelope.
            Err(fork_choice::Error::InvalidEnvelope(EnvelopeError::UnknownBeaconBlock(_))) => {
                Outcome::Ignored(format!("fork choice does not hold block {root}"))
            }
            Err(fork_choice::Error::InvalidEnvelope(e)) => Outcome::InvalidEnvelope(e.to_string()),
            Err(e) if matches!(el, Some(ElVerdict::Invalid { .. })) => {
                Outcome::InvalidEnvelope(format!("the EL answered INVALID: {e}"))
            }
            Err(e) => Outcome::Ignored(e.to_string()),
        }
    }

    /// Fork choice of `block`, which passed each check of the core, with its post-state `post`:
    /// `on_tick` with the wall clock, then `on_block` (see [Fork choice](#fork-choice)). `Err`
    /// is why the import is IGNORE: a refusal of the store, or the EL contradiction if either
    /// moved the justified checkpoint onto an invalid payload ([`check_justified`]).
    fn store_block(
        &mut self,
        block: &SignedBeaconBlock<E>,
        post: &BeaconState<E>,
        verdict: &dyn Fn(Vec<BlsSet>) -> BlsOutcome,
    ) -> Result<(), String> {
        let provider = Provider {
            post,
            config: &self.config,
            verdict,
        };
        let refused = |e: fork_choice::Error| format!("fork choice: {e}");
        // The time of the store never goes back.
        let now = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
        let now = now.max(self.store.time_ms());
        let justified = self.store.justified_checkpoint().clone();
        let finalized = self.store.finalized_checkpoint().root;
        on_tick_unpruned(&mut self.store, now).map_err(refused)?;
        let sink = self.sink.as_deref();
        // Before the prune of the tick, which can drop a block below the new finalized block.
        check_justified(&self.store, &mut self.statuses, sink, &justified, finalized)?;
        prune_after_tick(&mut self.store);
        keep_justified_state(&mut self.store, &provider);
        let justified = self.store.justified_checkpoint().clone();
        let finalized = self.store.finalized_checkpoint().root;
        on_block(&mut self.store, &provider, block).map_err(refused)?;
        check_justified(&self.store, &mut self.statuses, sink, &justified, finalized)?;
        keep_justified_state(&mut self.store, &provider);
        Ok(())
    }

    /// After a commit, an envelope import, a payload that left the store or an import that the
    /// store refused after its tick: the prune at finality, the head and the forkchoiceUpdated
    /// (see [Fork choice](#fork-choice)). Nothing while the EL contradiction is set, and no new
    /// head and no forkchoiceUpdated while `get_head` fails.
    fn refresh(&mut self) {
        if self.statuses.el_contradiction() {
            return;
        }
        // It reads only the finalized checkpoint, so it does not wait for a head.
        self.note_finality();
        match store_head(&self.store) {
            Ok(head) => self.head = head,
            // The old head with the safe and finalized hashes of the store now is no fork choice
            // of the store: the EL gets nothing.
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "fork choice gave no head: the head stays, no forkchoiceUpdated"
                );
                return;
            }
        }
        let Some(sink) = self.sink.as_deref() else {
            return;
        };
        let view = View {
            store: &self.store,
            head: (self.head.block_root, self.head.payload_status),
        };
        if let Some(args) = forkchoice_args(&view, self.custody) {
            if self.sent != Some(args) {
                sink.send(args);
                self.sent = Some(args);
            }
        }
    }

    /// A new finalized checkpoint of the store prunes the EL's verdicts at the bid
    /// `parent_block_hash` of its block, which the table keeps as the finalized payload.
    fn note_finality(&mut self) {
        let finalized = self.store.finalized_checkpoint();
        if *finalized != self.finalized {
            if let Some(bid) = bid_of(&self.store, &finalized.root) {
                self.statuses.prune_finalized(&bid.parent_block_hash);
            }
            self.finalized = finalized.clone();
        }
    }

    /// The sink's next answer to a forkchoiceUpdated, once (see [Fork choice](#fork-choice)).
    /// Only INVALID with a `latestValidHash` for the head hash sent counts, and
    /// INVALID_BLOCK_HASH, a protocol fault that sets the EL contradiction
    /// ([`ExecutionStatuses::record_head`]). Nothing while the EL contradiction is set: a call
    /// already on its way when the sink halted moves nothing.
    fn fcu_answer(&mut self) {
        if self.statuses.el_contradiction() {
            return;
        }
        let Some(outcome) = self.sink.as_deref().and_then(|sink| sink.take_outcome()) else {
            return;
        };
        let head = outcome.args.head_block_hash;
        let (Some(status), None) = (&outcome.response.status, &outcome.response.error) else {
            return;
        };
        let verdict = map_proto(status, head);
        if let ElVerdict::Invalid {
            latest_valid_hash: Some(_),
        }
        | ElVerdict::NotVerified(Reason::InvalidBlockHash) = verdict
        {
            self.statuses.record_head(head, &verdict);
            self.reconcile();
        }
    }

    /// After a verdict in the table: `true` on an EL contradiction, and the sink halts. Else, if
    /// a payload became `Invalid`, each verified payload that the table now has `Invalid` leaves
    /// the fork choice store, and the head follows if one did. A verdict that made no payload
    /// `Invalid` cannot invalidate a verified payload, so the store is not scanned. If the
    /// justified block builds on a payload that would leave (or left) the store, that is a
    /// contradiction too: the store and the head stay as they were (see
    /// [Fork choice](#fork-choice)).
    fn reconcile(&mut self) -> bool {
        let finalized = self.store.finalized_checkpoint().root;
        if !self.statuses.el_contradiction()
            && self.statuses.take_invalidated()
            && !latch_justified(&self.store, finalized, &mut self.statuses)
        {
            let statuses = &self.statuses;
            let invalid = |hash: &Hash32| statuses.status(hash) == Some(ExecutionStatus::Invalid);
            if invalidate_payloads(&mut self.store, invalid) {
                self.refresh();
            }
        }
        if self.statuses.el_contradiction() {
            if let Some(sink) = self.sink.as_deref() {
                sink.halt();
            }
            return true;
        }
        false
    }

    /// The deadline of the VerifyBls calls of an import that starts now: on the clock of the
    /// timers of `runtime`. A timeout past the range of `Instant` gives no time at all.
    fn deadline(&self, runtime: &Handle) -> Instant {
        let _context = runtime.enter();
        let now = Instant::now();
        now.checked_add(self.verify_timeout).unwrap_or(now)
    }

    /// The slot of the wall clock. `Err` (why, for the log) if `slot` is more than
    /// [`MAX_FUTURE_SLOTS`] ahead of it or after the current slot of the fork choice store at
    /// that clock (`on_tick` never goes back), or if the wall clock is before genesis.
    fn check_slot(&self, slot: Slot) -> Result<Slot, String> {
        let now_ms = (self.clock)();
        let wall_slot = now_ms
            .checked_sub(u128::from(self.genesis_time) * 1000)
            .and_then(|since| since.checked_div(u128::from(self.config.slot_duration_ms())))
            .ok_or_else(|| format!("the wall clock {now_ms} ms is before genesis"))?;
        if u128::from(slot) > wall_slot + u128::from(MAX_FUTURE_SLOTS) {
            return Err(format!(
                "block slot {slot} is more than {MAX_FUTURE_SLOTS} slot ahead of the wall-clock \
                 slot {wall_slot}"
            ));
        }
        let wall_slot = Slot::try_from(wall_slot).unwrap_or(Slot::MAX);
        let current = get_current_slot(&self.store).max(wall_slot);
        if slot > current {
            return Err(format!(
                "block slot {slot} is after the current slot {current} of fork choice"
            ));
        }
        Ok(wall_slot)
    }
}

/// The state transition of fork choice for one block: the post-state that the core computed
/// for it, and `process_slots` with the VerifyBls calls of the import.
struct Provider<'a, E: Preset> {
    post: &'a BeaconState<E>,
    config: &'a ChainConfig,
    verdict: &'a dyn Fn(Vec<BlsSet>) -> BlsOutcome,
}

impl<E: Preset> StateProvider<E> for Provider<'_, E> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        _: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.clone_from(self.post);
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        let keys = state.clone();
        process_empty_slots(state, slot, &keys, self.config, self.verdict)
            .map_err(|e| StfError::SignatureBackend(BackendError(e)))
    }
}

/// Keeps the state of the justified checkpoint of `store`, which `get_head` reads. In the spec
/// `on_attestation` keeps it, and no attestation reaches the store yet. Without it, `get_head`
/// fails.
fn keep_justified_state<E: Preset>(store: &mut Store<E>, provider: &Provider<'_, E>) {
    let justified = store.justified_checkpoint().clone();
    if let Err(e) = store_target_checkpoint_state(store, provider, &justified) {
        tracing::warn!(error = %e, "no state of the justified checkpoint");
    }
}

/// Sets the EL contradiction if the justified block of `store` builds on a payload that left
/// `store.payloads` or that `statuses` has `Invalid`, down to the block `finalized`
/// (`is_justified_on_invalid_payload`), and returns whether it did (see
/// [Fork choice](#fork-choice)).
fn latch_justified<E: Preset>(
    store: &Store<E>,
    finalized: Root,
    statuses: &mut ExecutionStatuses,
) -> bool {
    let invalid = |hash: &Hash32| statuses.status(hash) == Some(ExecutionStatus::Invalid);
    if !is_justified_on_invalid_payload(store, finalized, invalid) {
        return false;
    }
    tracing::error!(
        justified = %store.justified_checkpoint().root,
        "the justified checkpoint builds on a payload the EL found INVALID: halting"
    );
    statuses.set_contradiction();
    true
}

/// After `on_tick` (before its prune) or `on_block` of an import: if the justified checkpoint of
/// `store` moved from `justified` and [`latch_justified`] sets the EL contradiction down to
/// `finalized`, the finalized root before that step, `sink` halts and the import is IGNORE. The
/// step can move the finalized checkpoint too. A justified checkpoint that did not move was
/// checked when it moved or when a payload became `Invalid` (`reconcile`).
fn check_justified<E: Preset>(
    store: &Store<E>,
    statuses: &mut ExecutionStatuses,
    sink: Option<&dyn ForkchoiceSink>,
    justified: &Checkpoint,
    finalized: Root,
) -> Result<(), String> {
    if store.justified_checkpoint() == justified || !latch_justified(store, finalized, statuses) {
        return Ok(());
    }
    if let Some(sink) = sink {
        sink.halt();
    }
    Err(EL_CONTRADICTION.into())
}

/// The post-state of block `root` as a pre-state: the one of the LRU, else the one of the fork
/// choice store, which holds the post-state of each block until finality prunes it (see
/// [Seen roots](#seen-roots)). A peek: the order of use of the LRU does not change.
fn pre_state<'a, E: Preset>(
    snapshots: &'a Snapshots<BeaconState<E>>,
    store: &'a Store<E>,
    root: &Root,
) -> Option<&'a BeaconState<E>> {
    snapshots.peek(root).or_else(|| store.block_state(*root))
}

/// `get_head` of `store`, with the slot and the state root of its block.
fn store_head<E: Preset>(store: &Store<E>) -> Result<Head, fork_choice::Error> {
    let node = get_head(store)?;
    let block = store
        .block(node.root)
        .ok_or(fork_choice::Error::UnknownBlock(node.root))?;
    let payload_status = match node.payload_status {
        fork_choice::PayloadStatus::Empty => PayloadStatus::Empty,
        fork_choice::PayloadStatus::Full => PayloadStatus::Full,
        fork_choice::PayloadStatus::Pending => PayloadStatus::Pending,
    };
    Ok(Head {
        block_root: node.root,
        slot: block.slot,
        state_root: block.state_root,
        payload_status,
    })
}

/// The bid of block `root` of `store`, which holds Gloas blocks only.
fn bid_of<E: Preset>(store: &Store<E>, root: &Root) -> Option<Bid> {
    let bid = &store
        .block(*root)?
        .body
        .signed_execution_payload_bid
        .message;
    Some(Bid {
        block_hash: bid.block_hash,
        parent_block_hash: bid.parent_block_hash,
    })
}

/// The fork choice store as the view of the forkchoiceUpdated arguments, with its head.
struct View<'a, E: Preset> {
    store: &'a Store<E>,
    head: (Root, PayloadStatus),
}

impl<E: Preset> ForkchoiceView for View<'_, E> {
    fn head(&self) -> (Root, PayloadStatus) {
        self.head
    }

    fn bid_of(&self, root: &Root) -> Option<Bid> {
        bid_of(self.store, root)
    }

    fn finalized_root(&self) -> Root {
        self.store.finalized_checkpoint().root
    }

    fn justified_root(&self) -> Root {
        self.store.justified_checkpoint().root
    }
}

/// `true` if validator `index` is in the registry of `state`.
fn in_registry<E: Preset>(state: &BeaconState<E>, index: ValidatorIndex) -> bool {
    registry_key(state, index).is_some()
}

/// Why validator `index` of `state` cannot propose a block at `epoch`, a later epoch than the
/// state, or `None`: it is slashed, or exited or withdrawable at `epoch`. Slots without a block
/// do not unslash a validator, or move a set exit or withdrawable epoch later. `None` for a
/// validator that is not active yet, and for an index past the registry.
fn cannot_propose<E: Preset>(
    state: &BeaconState<E>,
    index: ValidatorIndex,
    epoch: Epoch,
) -> Option<String> {
    let validator = state.validators.get(usize::try_from(index).ok()?)?;
    if validator.slashed {
        Some("is slashed".into())
    } else if validator.exit_epoch <= epoch {
        Some(format!(
            "exits at epoch {}, not after the block epoch {epoch}",
            validator.exit_epoch
        ))
    } else if validator.withdrawable_epoch <= epoch {
        Some(format!(
            "is withdrawable at epoch {}, not after the block epoch {epoch}",
            validator.withdrawable_epoch
        ))
    } else {
        None
    }
}

/// The registry key of validator `index` in `state`.
fn registry_key<E: Preset>(state: &BeaconState<E>, index: ValidatorIndex) -> Option<BLSPubkey> {
    let index = usize::try_from(index).ok()?;
    state
        .validators
        .get(index)
        .map(|validator| validator.pubkey)
}

/// The answer to an import after the VerifyBls call of its proposer set gave `checked`, or
/// `None` if the import goes on. A caller that stopped waiting during the call gets IGNORE, and
/// the core keeps no refusal, also of an INVALID verdict. An INVALID verdict is kept in
/// `refused` for that signature only, as the block root does not commit to it. No verdict is
/// IGNORE.
fn signature_stop<E: Preset>(
    refused: &mut Refused<Outcome>,
    block_root: Root,
    block: &SignedBeaconBlock<E>,
    reply: &Reply,
    checked: Result<(), NotImported>,
) -> Option<Outcome> {
    if reply.is_closed() {
        return Some(Outcome::Ignored(CALLER_GONE.into()));
    }
    match checked {
        Ok(()) => None,
        Err(NotImported::Invalid(e)) => {
            Some(refused.refuse(block_root, Some(block.signature), Outcome::Invalid(e)))
        }
        Err(NotImported::Ignored(why)) => Some(Outcome::Ignored(why)),
    }
}

/// The system clock in Unix milliseconds, 0 before 1970 (before any genesis).
fn system_clock() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

/// The verdict of `verifier` on `sets`, or none by `deadline`. The call runs on `runtime`; the
/// core thread waits for it. A deadline that passed sends nothing, and a verdict that comes at
/// or after the deadline is no verdict: a late VALID never commits.
fn verify<V: BlsVerifier + 'static>(
    runtime: &Handle,
    verifier: &Arc<V>,
    sets: Vec<BlsSet>,
    deadline: Instant,
) -> BlsOutcome {
    let verifier = Arc::clone(verifier);
    let call = runtime.spawn(async move {
        if Instant::now() >= deadline {
            return BlsOutcome::NoVerdict(format!("{NO_VERDICT_IN_TIME}: no time left"));
        }
        // The deadline of the verifier, not a second timer: it stops only a verifier that does
        // not keep its deadline. `BlsClient` closes its stream when a call that sent its
        // request is dropped, so this cannot leave a request in its window.
        let outcome = tokio::time::timeout_at(deadline, verifier.verify_sets(sets, deadline))
            .await
            .unwrap_or_else(|_| BlsOutcome::NoVerdict(NO_VERDICT_IN_TIME.into()));
        // `timeout_at` polls the call before its timer, so a verdict that is ready at the
        // deadline gets through it.
        match outcome {
            BlsOutcome::Valid | BlsOutcome::Invalid if Instant::now() >= deadline => {
                BlsOutcome::NoVerdict(format!("{NO_VERDICT_IN_TIME}: the verdict came at it"))
            }
            outcome => outcome,
        }
    });
    runtime
        .block_on(call)
        .unwrap_or_else(|e| BlsOutcome::NoVerdict(format!("the VerifyBls call failed: {e}")))
}

/// The no-verdict reason of a VerifyBls call without a verdict before its deadline.
const NO_VERDICT_IN_TIME: &str = "no verdict by the deadline";

/// The IGNORE reason of each import once the EL contradicted itself.
const EL_CONTRADICTION: &str = "the EL contradicted itself: no import until manual intervention";

/// The IGNORE reason of an import whose caller dropped the receiver of the answer.
const CALLER_GONE: &str = "the caller stopped waiting for the answer";
