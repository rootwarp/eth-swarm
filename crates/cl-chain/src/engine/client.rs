//! cl-chain's clients of cl-engine (`ethswarm.engine.v1`): [`FcuSender`] for
//! `ForkchoiceUpdated` (below), and [`NewPayloadClient`] for `NewPayload` (see its docs), whose
//! answers become an [`ElVerdict`]. Both take `seq` from the process's one [`EngineSeq`].
//!
//! The `ForkchoiceUpdated` sender:
//!
//! - **Latest wins.** One task sends; [`FcuSender::send`] only puts the arguments in a
//!   one-value slot. A value that is replaced before the task took it is never sent, and is
//!   counted in `chain_fcu_coalesced_total`. So after a stall (a slow EL, cl-engine away) only
//!   the latest arguments go out.
//! - **`seq`.** Every call takes the next value of the process's one [`EngineSeq`], which
//!   cl-engine's queue orders calls by. It never resets in the process, a reconnect included,
//!   and a retry takes a new one.
//! - **The wait.** The request asks for no raised wait (`timeout_ms` 0), so cl-engine gives the
//!   EL the spec's 8 s ([`FORKCHOICE_UPDATED_TIMEOUT`]) and answers by its end: with the EL's
//!   status, or `EngineError` `TIMEOUT`. The sender waits longer for that answer,
//!   [`FCU_CALL_TIMEOUT`] (10 s), and sends that wait as the request's `grpc-timeout`: cl-engine
//!   sends a call held in its queue to the EL only while the EL's answer can still come back
//!   inside it, else answers `TIMEOUT` unsent (retried below; nothing reached the EL). So an
//!   answer the EL gives, an `INVALID` included, reaches the caller and is not lost and retried.
//!   Only a call still running at 10 s (a stuck cl-engine) is lost.
//! - **Retries.** A failure on the way to the EL is retried with the latest arguments (the
//!   failed ones, unless newer ones came), after a backoff that doubles from [`BACKOFF_MIN`] to
//!   [`BACKOFF_MAX`] and resets after an answer. Those failures are: no connection to
//!   cl-engine's socket within [`CALL_TIMEOUT`], or a server that is not the expected user; the
//!   call fails in transport (`UNAVAILABLE`, `CANCELLED`, `UNKNOWN`, `DEADLINE_EXCEEDED`, or no
//!   answer within [`FCU_CALL_TIMEOUT`]), after which the connection is opened again; or
//!   cl-engine answers that the EL is unreachable or timed out. Any other gRPC status (a
//!   contract violation) is not retried: the same arguments would be refused again.
//! - **Answers.** The response, `PayloadStatus` included, goes to the caller as it is
//!   ([`FcuSender::outcomes`], and once each through [`ForkchoiceSink::take_outcome`]), an
//!   `EngineError` other than the retried ones too. This module reads no verdict from it. It
//!   reads the status only to keep an unread `INVALID` or `INVALID_BLOCK_HASH` (with no
//!   `EngineError`) for `take_outcome`: a later answer does not replace it.
//! - **Halt** ([`ForkchoiceSink::halt`]). The arguments not taken yet go, a lost call is not put
//!   back, no later call is sent, and the task ends. The halt is not atomic with a send: a call
//!   already on its way, or taken just before the halt, can still go out and be answered. The
//!   chain core halts it when the EL contradicts itself.
//! - **Metrics.** `chain_fcu_sent_total` (calls sent), `chain_fcu_coalesced_total`, and
//!   `chain_fcu_errors_total{kind}` ([`FcuErrorKind`]).

use super::fcu::{ForkchoiceArgs, ForkchoiceSink};
use super::verdict::{self, ElVerdict, Reason};
use consensus_types::gloas::{ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::EthSpec;
use engine_api::new_payload_v5_params;
use ethswarm_proto::engine as pb;
use pb::engine_service_client::EngineServiceClient;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tonic::transport::Channel;
use tonic::Code;

/// The first pause before a retry.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// The longest pause before a retry.
pub const BACKOFF_MAX: Duration = Duration::from_secs(8);
/// How long a connection to cl-engine, or one newPayload call on it, may take before it counts
/// as lost in transport: the Engine API's wait for `engine_newPayloadV5`
/// ([`NEW_PAYLOAD_V5_TIMEOUT`]), and no longer, so a stalled cl-engine holds the chain core's
/// writer no longer than the EL may take
/// ([`DEFAULT_ENGINE_TIMEOUT`](crate::core::DEFAULT_ENGINE_TIMEOUT)). It is under cl-engine's
/// 10 s newPayload request deadline, so a newPayload answer that cl-engine gives later is lost to
/// the caller: the call has no verdict. [`FcuSender`] connects within it too, but waits
/// [`FCU_CALL_TIMEOUT`] for a forkchoiceUpdated answer.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(6);

/// `engine_forkchoiceUpdated`'s timeout (execution-apis `paris.md`, kept by later forks): the
/// wait cl-engine gives the EL (its own `FORKCHOICE_UPDATED_TIMEOUT`, the same 8 s) before it
/// answers `EngineError` `TIMEOUT`. The request asks for no other (`timeout_ms` 0, which never
/// shortens it).
pub const FORKCHOICE_UPDATED_TIMEOUT: Duration = Duration::from_secs(8);

/// How long [`FcuSender`] waits for cl-engine's answer to one forkchoiceUpdated call, from the
/// send, before the call counts as lost in transport. It is sent as the request's
/// `grpc-timeout`, and is longer than cl-engine's wait for the EL
/// ([`FORKCHOICE_UPDATED_TIMEOUT`]): cl-engine sends a queued call only while that wait (and a
/// margin for the trip back) still ends inside this one, else it answers `TIMEOUT` unsent. So
/// cl-engine answers first: the EL's status, an `INVALID` included, or its own `TIMEOUT`. Only a
/// call still running at 10 s, held by a stuck cl-engine, is lost here: retried with the latest
/// arguments, and the EL may still have applied it. With this header, tonic ends the call 10 s
/// after cl-engine reads it. A call sent to the EL ends by about 9.5 s, unless cl-engine is
/// stuck. cl-engine's 12 s forkchoiceUpdated request deadline bounds only callers that send no
/// header.
pub const FCU_CALL_TIMEOUT: Duration = Duration::from_secs(10);

// cl-engine's wait for the EL on forkchoiceUpdated ends before the sender's: its answer, the
// EL's status or its TIMEOUT, comes first. cl-engine is not a dependency of this crate, so
// tests/fcu_order.rs pins this copy to cl-engine's own. It also pins the EL wait and
// cl-engine's margin inside the sender's wait.
const _: () = assert!(FORKCHOICE_UPDATED_TIMEOUT.as_millis() < FCU_CALL_TIMEOUT.as_millis());

/// The `seq` of cl-chain's engine.v1 calls: one counter per process, shared by every caller,
/// from 1 and strictly increasing.
#[derive(Clone, Debug)]
pub struct EngineSeq(Arc<AtomicU64>);

impl EngineSeq {
    /// A counter whose first `seq` is 1.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(1)))
    }

    /// The next `seq`.
    #[must_use]
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

impl Default for EngineSeq {
    fn default() -> Self {
        Self::new()
    }
}

/// The `kind` of `chain_fcu_errors_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FcuErrorKind {
    /// cl-engine's socket refused the connection, or its server is not the expected user.
    Connect,
    /// The call failed with a gRPC status or timed out.
    Rpc,
    /// cl-engine answered with an `EngineError`.
    Engine,
}

impl FcuErrorKind {
    const ALL: [Self; 3] = [Self::Connect, Self::Rpc, Self::Engine];

    /// The `kind` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Rpc => "rpc",
            Self::Engine => "engine",
        }
    }
}

type KindLabel = [(&'static str, &'static str); 1];

/// `chain_fcu_sent_total`, `chain_fcu_coalesced_total` and `chain_fcu_errors_total{kind}`.
#[derive(Clone, Debug, Default)]
pub struct FcuMetrics {
    sent: Counter,
    coalesced: Counter,
    errors: Family<KindLabel, Counter>,
}

impl FcuMetrics {
    /// Registers the counters in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_fcu_sent",
            "forkchoiceUpdated calls sent to cl-engine",
            metrics.sent.clone(),
        );
        registry.register(
            "chain_fcu_coalesced",
            "forkchoiceUpdated arguments replaced by newer ones before they were sent",
            metrics.coalesced.clone(),
        );
        registry.register(
            "chain_fcu_errors",
            "forkchoiceUpdated calls that failed, by kind",
            metrics.errors.clone(),
        );
        // Every kind is there from the start, at 0.
        for kind in FcuErrorKind::ALL {
            drop(metrics.errors.get_or_create(&[("kind", kind.label())]));
        }
        metrics
    }

    /// Calls sent so far.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.sent.get()
    }

    /// Arguments replaced before they were sent, so far.
    #[must_use]
    pub fn coalesced(&self) -> u64 {
        self.coalesced.get()
    }

    /// Errors of `kind` so far.
    #[must_use]
    pub fn errors(&self, kind: FcuErrorKind) -> u64 {
        self.errors.get_or_create(&[("kind", kind.label())]).get()
    }

    fn error(&self, kind: FcuErrorKind) {
        self.errors.get_or_create(&[("kind", kind.label())]).inc();
    }
}

/// One answered call.
#[derive(Clone, Debug, PartialEq)]
pub struct FcuOutcome {
    /// The call's `seq`.
    pub seq: u64,
    /// What was sent.
    pub args: ForkchoiceArgs,
    /// cl-engine's response, as it is.
    pub response: pb::ForkchoiceUpdatedResponse,
}

/// The one-value slot between [`FcuSender::send`] and the task. Once halted, it is empty for
/// good; `halted` changes only under the lock of `latest`.
#[derive(Default)]
struct Slot {
    latest: Mutex<Option<ForkchoiceArgs>>,
    ready: Notify,
    halted: AtomicBool,
}

impl Slot {
    /// Puts `args` in the slot: true if they replaced arguments not taken yet.
    fn put(&self, args: ForkchoiceArgs) -> bool {
        let replaced = {
            let mut latest = self.lock();
            if self.halted() {
                return false;
            }
            latest.replace(args).is_some()
        };
        self.ready.notify_one();
        replaced
    }

    /// Puts back `args` whose call failed, unless newer ones came meanwhile or it is halted.
    fn put_back(&self, args: ForkchoiceArgs) {
        let mut latest = self.lock();
        if !self.halted() {
            latest.get_or_insert(args);
        }
    }

    /// Takes the latest arguments, waiting until there are some: `None` once halted.
    async fn take(&self) -> Option<ForkchoiceArgs> {
        loop {
            {
                let mut latest = self.lock();
                if self.halted() {
                    return None;
                }
                if let Some(args) = latest.take() {
                    return Some(args);
                }
            }
            self.ready.notified().await;
        }
    }

    /// Empties the slot for good, and wakes the task so that it ends.
    fn halt(&self) {
        let mut latest = self.lock();
        self.halted.store(true, Ordering::SeqCst);
        *latest = None;
        drop(latest);
        self.ready.notify_one();
    }

    fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, Option<ForkchoiceArgs>> {
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The answers [`ForkchoiceSink::take_outcome`] has not given yet.
#[derive(Default)]
struct Unread {
    /// The latest answer.
    latest: Option<FcuOutcome>,
    /// The first `INVALID` or `INVALID_BLOCK_HASH` answer: a later answer does not replace it.
    invalid: Option<FcuOutcome>,
}

impl Unread {
    /// Keeps `outcome`, the newest answer.
    fn put(&mut self, outcome: FcuOutcome) {
        if self.invalid.is_none() && is_invalid(&outcome.response) {
            self.invalid = Some(outcome.clone());
        }
        self.latest = Some(outcome);
    }

    /// The unread `INVALID` or `INVALID_BLOCK_HASH` answer first, else the latest: each once.
    fn take(&mut self) -> Option<FcuOutcome> {
        let Some(invalid) = self.invalid.take() else {
            return self.latest.take();
        };
        if self.latest.as_ref().is_some_and(|l| l.seq == invalid.seq) {
            self.latest = None;
        }
        Some(invalid)
    }
}

/// A status of `INVALID` or `INVALID_BLOCK_HASH`, with no `EngineError`.
fn is_invalid(response: &pb::ForkchoiceUpdatedResponse) -> bool {
    use pb::PayloadStatusKind as Kind;
    response.error.is_none()
        && response.status.as_ref().is_some_and(|status| {
            matches!(
                Kind::try_from(status.status),
                Ok(Kind::Invalid | Kind::InvalidBlockHash)
            )
        })
}

/// Why a call has no outcome for the caller.
enum Failed {
    /// Lost on the way to the EL: retried after the backoff.
    Lost,
    /// Refused by cl-engine: not retried.
    Refused,
}

/// The sending task.
struct Task {
    socket: PathBuf,
    expected_uid: u32,
    seq: EngineSeq,
    slot: Arc<Slot>,
    metrics: FcuMetrics,
    outcomes: watch::Sender<Option<FcuOutcome>>,
    unread: Arc<Mutex<Unread>>,
    client: Option<EngineServiceClient<Channel>>,
}

impl Task {
    async fn run(mut self) {
        let mut backoff = BACKOFF_MIN;
        while let Some(args) = self.slot.take().await {
            match self.call(args).await {
                Ok(outcome) => {
                    backoff = BACKOFF_MIN;
                    lock_unread(&self.unread).put(outcome.clone());
                    self.outcomes.send_replace(Some(outcome));
                }
                Err(Failed::Refused) => backoff = BACKOFF_MIN,
                Err(Failed::Lost) => {
                    self.slot.put_back(args);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }

    /// One call with `args` and the next `seq`, on the open connection or a new one. A
    /// connection whose call was lost is dropped.
    async fn call(&mut self, args: ForkchoiceArgs) -> Result<FcuOutcome, Failed> {
        let mut client = match self.client.take() {
            Some(client) => client,
            None => {
                let connect = ipc::uds::connect_path(&self.socket, self.expected_uid);
                match tokio::time::timeout(CALL_TIMEOUT, connect).await {
                    Ok(Ok(channel)) => EngineServiceClient::new(channel),
                    failed => {
                        self.metrics.error(FcuErrorKind::Connect);
                        let error = match failed {
                            Ok(Err(err)) => err.to_string(),
                            _ => "timed out".to_owned(),
                        };
                        tracing::warn!(
                            socket = %self.socket.display(),
                            error,
                            "forkchoiceUpdated: cl-engine did not accept"
                        );
                        return Err(Failed::Lost);
                    }
                }
            }
        };
        // Halted while it connected: the call does not go out. A halt after this check does not
        // stop it.
        if self.slot.halted() {
            return Err(Failed::Refused);
        }
        let seq = self.seq.next();
        self.metrics.sent.inc();
        let mut request = tonic::Request::new(args.request(seq));
        // cl-engine sends the call to the EL only while its answer can still come back in time.
        request.set_timeout(FCU_CALL_TIMEOUT);
        let call = client.forkchoice_updated(request);
        let response = match tokio::time::timeout(FCU_CALL_TIMEOUT, call).await {
            Ok(Ok(response)) => response.into_inner(),
            Ok(Err(status)) => {
                self.metrics.error(FcuErrorKind::Rpc);
                let lost = lost_in_transport(status.code());
                tracing::warn!(seq, code = ?status.code(), retry = lost, "forkchoiceUpdated failed");
                if lost {
                    return Err(Failed::Lost);
                }
                self.client = Some(client);
                return Err(Failed::Refused);
            }
            Err(_) => {
                self.metrics.error(FcuErrorKind::Rpc);
                tracing::warn!(seq, "forkchoiceUpdated: no answer from cl-engine in time");
                return Err(Failed::Lost);
            }
        };
        self.client = Some(client);
        if let Some(error) = &response.error {
            self.metrics.error(FcuErrorKind::Engine);
            let lost = matches!(
                pb::EngineErrorKind::try_from(error.kind),
                Ok(pb::EngineErrorKind::ElUnreachable | pb::EngineErrorKind::Timeout)
            );
            tracing::warn!(
                seq,
                kind = error.kind,
                rpc_code = error.rpc_code,
                retry = lost,
                "forkchoiceUpdated: cl-engine answered an error"
            );
            if lost {
                return Err(Failed::Lost);
            }
        }
        Ok(FcuOutcome {
            seq,
            args,
            response,
        })
    }
}

/// The `ForkchoiceUpdated` sender (see the module docs). Dropping it stops its task.
pub struct FcuSender {
    slot: Arc<Slot>,
    metrics: FcuMetrics,
    outcomes: watch::Receiver<Option<FcuOutcome>>,
    unread: Arc<Mutex<Unread>>,
    task: JoinHandle<()>,
}

impl FcuSender {
    /// Starts the task that sends to cl-engine's socket at `socket`, served by `expected_uid`,
    /// with `seq` from `seq`. It connects at the first send. Must be called within a Tokio
    /// runtime.
    #[must_use]
    pub fn spawn(
        socket: impl Into<PathBuf>,
        expected_uid: u32,
        seq: EngineSeq,
        metrics: FcuMetrics,
    ) -> Self {
        let slot = Arc::new(Slot::default());
        let (outcomes_tx, outcomes) = watch::channel(None);
        let unread = Arc::default();
        let task = Task {
            socket: socket.into(),
            expected_uid,
            seq,
            slot: Arc::clone(&slot),
            metrics: metrics.clone(),
            outcomes: outcomes_tx,
            unread: Arc::clone(&unread),
            client: None,
        };
        Self {
            slot,
            metrics,
            outcomes,
            unread,
            task: tokio::spawn(task.run()),
        }
    }

    /// Makes `args` the next arguments to send, in place of any not sent yet.
    pub fn send(&self, args: ForkchoiceArgs) {
        if self.slot.put(args) {
            self.metrics.coalesced.inc();
        }
    }

    /// The latest answered call, `None` before the first. Unlike
    /// [`ForkchoiceSink::take_outcome`], it does not keep an unread `INVALID`.
    #[must_use]
    pub fn outcomes(&self) -> watch::Receiver<Option<FcuOutcome>> {
        self.outcomes.clone()
    }
}

impl ForkchoiceSink for FcuSender {
    fn send(&self, args: ForkchoiceArgs) {
        Self::send(self, args);
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        lock_unread(&self.unread).take()
    }

    fn halt(&self) {
        self.slot.halt();
    }
}

impl Drop for FcuSender {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `engine_newPayloadV5`'s timeout (execution-apis `amsterdam.md`): the wait cl-engine gives
/// the EL before it answers `EngineError` `TIMEOUT`. The request asks for no other
/// (`timeout_ms` 0, which never shortens it), and [`NewPayloadClient`] waits [`CALL_TIMEOUT`],
/// the same 6 s, for cl-engine's answer: cl-engine's `TIMEOUT` and the end of the client's wait
/// can come together, and either is no verdict.
pub const NEW_PAYLOAD_V5_TIMEOUT: Duration = Duration::from_secs(6);

// The client never gives up before cl-engine's wait for the EL is over. It gives up when it is
// over: the two are equal (pinned by the client tests).
const _: () = assert!(CALL_TIMEOUT.as_millis() >= NEW_PAYLOAD_V5_TIMEOUT.as_millis());

/// The largest JSON params body cl-chain builds or sends: engine.proto caps JSON `data` at
/// 32 MiB (33554432 bytes).
pub const MAX_NEW_PAYLOAD_JSON_BYTES: usize = 33_554_432;

/// The `engine_newPayloadV5` params of `envelope`, whose committed bid is `bid`, as JSON (the
/// `data` of a `NewPayloadRequest`), or `None` if they would be larger than
/// [`MAX_NEW_PAYLOAD_JSON_BYTES`]. A payload whose transactions, block access list and
/// `extra_data` are past the cap as hex alone is refused before the params are built. Otherwise
/// the encoder stops at the first byte past the cap, so the body never grows past it.
#[must_use]
pub fn new_payload_json<E: EthSpec>(
    envelope: &ExecutionPayloadEnvelope<E>,
    bid: &ExecutionPayloadBid<E>,
) -> Option<Vec<u8>> {
    if hex_floor(&envelope.payload) > MAX_NEW_PAYLOAD_JSON_BYTES {
        return None;
    }
    json_within(
        &new_payload_v5_params(envelope, bid),
        MAX_NEW_PAYLOAD_JSON_BYTES,
    )
}

/// A lower bound on the JSON size of `payload`'s params: every byte of a transaction, of the
/// block access list and of `extra_data` is two hex digits.
fn hex_floor<E: EthSpec>(payload: &ExecutionPayload<E>) -> usize {
    payload
        .transactions
        .iter()
        .map(|transaction| transaction.len())
        .chain([payload.block_access_list.len(), payload.extra_data.len()])
        .fold(0, usize::saturating_add)
        .saturating_mul(2)
}

/// `value` as JSON if it takes at most `cap` bytes; `None` if it takes more or does not encode.
fn json_within<T: serde::Serialize>(value: &T, cap: usize) -> Option<Vec<u8>> {
    /// Takes bytes up to `cap`, and fails the write that would pass it.
    struct Capped {
        out: Vec<u8>,
        cap: usize,
    }
    impl std::io::Write for Capped {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.cap - self.out.len() {
                return Err(std::io::Error::other("past the JSON cap"));
            }
            self.out.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut capped = Capped {
        out: Vec::new(),
        cap,
    };
    serde_json::to_writer(&mut capped, value).ok()?;
    Some(capped.out)
}

/// `chain_new_payload_verdicts_total{verdict}`, by [`ElVerdict::label`].
#[derive(Clone, Debug, Default)]
pub struct NewPayloadMetrics {
    verdicts: Family<KindLabel, Counter>,
}

impl NewPayloadMetrics {
    /// Registers the counter in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_new_payload_verdicts",
            "newPayload calls, by the verdict they gave",
            metrics.verdicts.clone(),
        );
        // Every verdict is there from the start, at 0.
        for verdict in ElVerdict::LABELS {
            drop(metrics.verdicts.get_or_create(&[("verdict", verdict)]));
        }
        metrics
    }

    /// Verdicts labelled `verdict` so far: 0 for a label that is not one of
    /// [`ElVerdict::LABELS`].
    #[must_use]
    pub fn verdicts(&self, verdict: &str) -> u64 {
        ElVerdict::LABELS
            .into_iter()
            .find(|label| *label == verdict)
            .map_or(0, |label| {
                self.verdicts.get_or_create(&[("verdict", label)]).get()
            })
    }

    fn count(&self, verdict: &ElVerdict) {
        self.verdicts
            .get_or_create(&[("verdict", verdict.label())])
            .inc();
    }
}

/// cl-chain's `NewPayload` client of cl-engine: one `engine_newPayloadV5` call per envelope,
/// whose answer is an [`ElVerdict`].
///
/// - **One call, no retry.** Each call takes the next `seq` of the process's [`EngineSeq`], the
///   one the [`FcuSender`] uses, once it has a connection. A failed call is
///   [`ElVerdict::NotVerified`]; calling again is the caller's choice.
/// - **The wait.** `timeout_ms` is 0, so cl-engine gives the EL the spec's 6 s
///   ([`NEW_PAYLOAD_V5_TIMEOUT`]) and answers `EngineError` `TIMEOUT` after it. The client gives
///   cl-engine [`CALL_TIMEOUT`], the same 6 s, to connect and as much to answer; no answer by
///   then is [`Reason::Timeout`]. Each of those waits is [`CALL_TIMEOUT`] on its own, so one
///   call can take longer in all. The chain core bounds the whole call with one wait of its own
///   ([`DEFAULT_ENGINE_TIMEOUT`](crate::core::DEFAULT_ENGINE_TIMEOUT) by default, the same 6 s),
///   so a slow call holds its writer no longer than that wait.
/// - **Fail closed.** Only a status, read by [`verdict::map_proto`] for the envelope's
///   `block_hash`, gives a verdict. An `EngineError` (also beside a status), a failed call, an
///   answer for another `seq`, no status, a `VALID` whose `latestValidHash` is not the
///   payload's `block_hash`, no connection and a timeout are `NotVerified`, never `Valid`.
/// - **Size.** Params that would be past [`MAX_NEW_PAYLOAD_JSON_BYTES`] of JSON
///   ([`new_payload_json`]) are [`Reason::Malformed`] before a connection is taken or opened,
///   and are never sent.
/// - **Connection.** One, opened at the first call and shared by concurrent calls. A call
///   lost in transport (a timeout, `UNAVAILABLE`, `CANCELLED`, `UNKNOWN`, `DEADLINE_EXCEEDED`)
///   drops it, and the next call opens another.
/// - **Metrics.** `chain_new_payload_verdicts_total{verdict}` ([`NewPayloadMetrics`]).
pub struct NewPayloadClient {
    socket: PathBuf,
    expected_uid: u32,
    seq: EngineSeq,
    metrics: NewPayloadMetrics,
    shared: Mutex<Shared>,
    /// Held by the one call that is opening the connection, and only while it does.
    opening: tokio::sync::Mutex<()>,
}

/// The connection [`NewPayloadClient`]'s calls share.
#[derive(Default)]
struct Shared {
    /// The open connection, if any.
    client: Option<EngineServiceClient<Channel>>,
    /// Attempts to open one that failed, so far.
    failed: u64,
}

impl NewPayloadClient {
    /// A client of cl-engine's socket at `socket`, served by `expected_uid`, with `seq` from
    /// `seq`. It connects at the first call.
    #[must_use]
    pub fn new(
        socket: impl Into<PathBuf>,
        expected_uid: u32,
        seq: EngineSeq,
        metrics: NewPayloadMetrics,
    ) -> Self {
        Self {
            socket: socket.into(),
            expected_uid,
            seq,
            metrics,
            shared: Mutex::default(),
            opening: tokio::sync::Mutex::new(()),
        }
    }

    /// Sends `envelope`, whose committed bid is `bid`, to the EL, and gives its verdict (see
    /// the type docs). Must be called within a Tokio runtime.
    pub async fn new_payload<E: EthSpec>(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        bid: &ExecutionPayloadBid<E>,
    ) -> ElVerdict {
        let verdict = self.call(envelope, bid).await;
        self.metrics.count(&verdict);
        if let ElVerdict::NotVerified(reason) = verdict {
            tracing::warn!(
                block_hash = %envelope.payload.block_hash,
                ?reason,
                "newPayload: no verdict"
            );
        }
        verdict
    }

    async fn call<E: EthSpec>(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        bid: &ExecutionPayloadBid<E>,
    ) -> ElVerdict {
        let not_verified = ElVerdict::NotVerified;
        let block_hash = envelope.payload.block_hash;
        let Some(data) = new_payload_json(envelope, bid) else {
            return not_verified(Reason::Malformed);
        };
        let Some(mut client) = self.connection().await else {
            return not_verified(Reason::Connect);
        };
        let seq = self.seq.next();
        let request = pb::NewPayloadRequest {
            seq,
            params: Some(pb::VersionedData {
                version: pb::EngineMethodVersion::GloasAmsterdam as i32,
                encoding: pb::PayloadEncoding::Json as i32,
                data,
            }),
            timeout_ms: 0,
        };
        let response = match tokio::time::timeout(CALL_TIMEOUT, client.new_payload(request)).await {
            Ok(Ok(response)) => response.into_inner(),
            Ok(Err(status)) => {
                if lost_in_transport(status.code()) {
                    self.disconnect();
                }
                return not_verified(Reason::Rpc(status.code()));
            }
            Err(_) => {
                self.disconnect();
                return not_verified(Reason::Timeout);
            }
        };
        if response.seq != seq {
            return not_verified(Reason::Malformed);
        }
        if let Some(error) = &response.error {
            return not_verified(Reason::Engine(error.kind));
        }
        response
            .status
            .as_ref()
            .map_or(not_verified(Reason::Malformed), |status| {
                verdict::map_proto(status, block_hash)
            })
    }

    /// The open connection, or a new one. One call at a time opens it: a call that finds none
    /// waits for the attempt under way, if any, and takes its outcome (its connection, or none
    /// if it failed) rather than open one of its own. The wait ends with that attempt, so no
    /// call's RPC runs under it.
    async fn connection(&self) -> Option<EngineServiceClient<Channel>> {
        let failed_before = {
            let shared = self.lock();
            if let Some(open) = &shared.client {
                return Some(open.clone());
            }
            shared.failed
        };
        let _opening = self.opening.lock().await;
        {
            let shared = self.lock();
            if let Some(open) = &shared.client {
                return Some(open.clone());
            }
            if shared.failed != failed_before {
                // The attempt this call waited for failed.
                return None;
            }
        }
        let connect = ipc::uds::connect_path(&self.socket, self.expected_uid);
        match tokio::time::timeout(CALL_TIMEOUT, connect).await {
            Ok(Ok(channel)) => {
                let client = EngineServiceClient::new(channel);
                self.lock().client = Some(client.clone());
                Some(client)
            }
            failed => {
                self.lock().failed += 1;
                let error = match failed {
                    Ok(Err(err)) => err.to_string(),
                    _ => "timed out".to_owned(),
                };
                tracing::warn!(
                    socket = %self.socket.display(),
                    error,
                    "newPayload: cl-engine did not accept"
                );
                None
            }
        }
    }

    fn disconnect(&self) {
        self.lock().client = None;
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The future of a [`NewPayload`] call.
pub type NewPayloadFuture<'a> = Pin<Box<dyn Future<Output = ElVerdict> + Send + 'a>>;

/// The newPayload call the chain core takes: `engine_newPayloadV5` for an envelope and the bid
/// it commits to, and the EL's verdict. [`NewPayloadClient`] is the one over engine.v1; the
/// core is tied to no transport.
pub trait NewPayload<E: EthSpec>: Send {
    /// The EL's verdict on `envelope`, whose committed bid is `bid`.
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<E>,
        bid: &'a ExecutionPayloadBid<E>,
    ) -> NewPayloadFuture<'a>;
}

impl<E: EthSpec> NewPayload<E> for NewPayloadClient {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<E>,
        bid: &'a ExecutionPayloadBid<E>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(Self::new_payload(self, envelope, bid))
    }
}

fn lock_unread(unread: &Mutex<Unread>) -> MutexGuard<'_, Unread> {
    unread.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A gRPC status of a call lost on the way, after which the connection is opened again.
fn lost_in_transport(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable | Code::Cancelled | Code::Unknown | Code::DeadlineExceeded
    )
}
