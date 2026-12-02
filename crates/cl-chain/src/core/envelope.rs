//! The hooks of `on_execution_payload_envelope` in an envelope import of the chain core
//! ([`EnvelopeHooks`]): the core's data availability check, the envelope signature to
//! cl-verify, and the payload to the EL through the core's [`NewPayload`] call. The core's
//! [`ExecutionStatuses`] records the verdict.

use crate::engine::client::NewPayload;
use crate::engine::verdict::{ElVerdict, ExecutionStatuses, Reason};
use crate::import::block::verify_sets;
use crate::verify::client::BlsOutcome;
use consensus_types::gloas::{BeaconState, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Root;
use ethswarm_proto::verify::BlsSet;
use fork_choice::{
    DataAvailability, DataAvailabilityCheck, ExecutionEngine, NewPayloadRequestRef, PayloadImport,
    SignatureVerifier,
};
use state_transition::{BackendError, Preset, SignatureSet};
use std::cell::{Cell, RefCell};
use std::time::Duration;
use tokio::runtime::Handle;

/// The hooks of one envelope import.
pub(super) struct EnvelopeHooks<'a, E: Preset> {
    /// One VerifyBls call, with the deadline of the import.
    pub(super) verdict: &'a dyn Fn(Vec<BlsSet>) -> BlsOutcome,
    pub(super) engine: &'a dyn NewPayload<E>,
    pub(super) data: &'a dyn DataAvailabilityCheck,
    /// The runtime of the core: the newPayload call runs on it, and the core thread waits.
    pub(super) runtime: &'a Handle,
    /// The wait for the EL's verdict, from the start of the call.
    pub(super) timeout: Duration,
    pub(super) envelope: &'a ExecutionPayloadEnvelope<E>,
    /// The committed bid: `latest_execution_payload_bid` of the post-state of the block.
    pub(super) bid: &'a ExecutionPayloadBid<E>,
    pub(super) statuses: RefCell<&'a mut ExecutionStatuses>,
    /// The EL's verdict, once the call is made.
    pub(super) el: Cell<Option<ElVerdict>>,
}

impl<E: Preset> DataAvailabilityCheck for EnvelopeHooks<'_, E> {
    fn is_data_available(&self, beacon_block_root: Root) -> DataAvailability {
        self.data.is_data_available(beacon_block_root)
    }
}

impl<E: Preset> SignatureVerifier<E> for EnvelopeHooks<'_, E> {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        verify_sets(state, sets, self.verdict)
    }
}

impl<E: Preset> ExecutionEngine<E> for EnvelopeHooks<'_, E> {
    /// Sends the envelope and its bid (the request is built from them again), records the
    /// verdict, and permits the import only if the EL has not contradicted itself and the table
    /// permits it. The wait covers the whole call, a connection to cl-engine included: no
    /// answer within it is [`Reason::Timeout`], and the call is dropped. `INVALID` with a `null`
    /// `latestValidHash` refuses this envelope and records nothing for its `block_hash`
    /// ([`ExecutionStatuses::record`]): this payload does not hash to it, and the honest one can.
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequestRef<'_, E>) -> PayloadImport {
        let call = self.engine.new_payload(self.envelope, self.bid);
        let verdict = self.runtime.block_on(async {
            tokio::time::timeout(self.timeout, call)
                .await
                .unwrap_or(ElVerdict::NotVerified(Reason::Timeout))
        });
        self.el.set(Some(verdict));
        let payload = &self.envelope.payload;
        let (hash, parent) = (payload.block_hash, payload.parent_hash);
        let mut statuses = self.statuses.borrow_mut();
        statuses.record(hash, parent, &verdict);
        if statuses.el_contradiction() || !statuses.permits_payload_import(&hash, &parent, &verdict)
        {
            PayloadImport::Refused
        } else if verdict == ElVerdict::Valid {
            PayloadImport::Valid
        } else {
            PayloadImport::Optimistic
        }
    }
}

#[cfg(test)]
mod tests {
    //! The hook alone. The core checks the EL contradiction before an envelope import and after
    //! it, but the store takes the hook's answer in between. So the hook's own check is the one
    //! that keeps a payload out of the store once the latch is set.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::engine::client::NewPayloadFuture;
    use crate::engine::verdict::ExecutionStatus;
    use consensus_types::gloas::{ExecutionPayload, ExecutionRequests};
    use consensus_types::primitives::{Address, Hash32, B256, U256};
    use consensus_types::Minimal;
    use fork_choice::DataAvailability;
    use ssz_types::typenum::Unsigned;
    use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};

    type E = Minimal;

    fn hash(n: u8) -> Hash32 {
        Hash32::repeat_byte(n)
    }

    fn empty<T, N: Unsigned>() -> ProgressiveVariableList<T, N> {
        ProgressiveVariableList::new(vec![]).unwrap()
    }

    /// An envelope whose payload is `hash(n)` on the payload `hash(parent)`, and its bid.
    fn envelope(n: u8, parent: u8) -> (ExecutionPayloadEnvelope<E>, ExecutionPayloadBid<E>) {
        let payload = ExecutionPayload::<E> {
            parent_hash: hash(parent),
            fee_recipient: Address::ZERO,
            state_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: FixedVector::from_elem(0),
            prev_randao: B256::ZERO,
            block_number: u64::from(n),
            gas_limit: 30_000_000,
            gas_used: 0,
            timestamp: u64::from(n),
            extra_data: VariableList::new(vec![]).unwrap(),
            base_fee_per_gas: U256::from(7u64),
            block_hash: hash(n),
            transactions: empty(),
            withdrawals: empty(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: empty(),
            slot_number: u64::from(n),
        };
        let bid = ExecutionPayloadBid {
            parent_block_hash: payload.parent_hash,
            parent_block_root: B256::ZERO,
            block_hash: payload.block_hash,
            prev_randao: payload.prev_randao,
            fee_recipient: payload.fee_recipient,
            gas_limit: payload.gas_limit,
            builder_index: 0,
            slot: payload.slot_number,
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: empty(),
            execution_requests_root: B256::ZERO,
        };
        let envelope = ExecutionPayloadEnvelope {
            payload,
            execution_requests: ExecutionRequests {
                deposits: empty(),
                withdrawals: empty(),
                consolidations: empty(),
                builder_deposits: empty(),
                builder_exits: empty(),
            },
            builder_index: 0,
            beacon_block_root: B256::repeat_byte(n),
            parent_beacon_block_root: B256::ZERO,
        };
        (envelope, bid)
    }

    /// An EL that answers every call with one verdict.
    struct Answers(ElVerdict);

    impl NewPayload<E> for Answers {
        fn new_payload<'a>(
            &'a self,
            _: &'a ExecutionPayloadEnvelope<E>,
            _: &'a ExecutionPayloadBid<E>,
        ) -> NewPayloadFuture<'a> {
            let verdict = self.0;
            Box::pin(async move { verdict })
        }
    }

    struct Available;

    impl DataAvailabilityCheck for Available {
        fn is_data_available(&self, _: Root) -> DataAvailability {
            DataAvailability::Available
        }
    }

    /// What the hook permits for the payload `hash(n)` on `hash(parent)` when the EL answers
    /// `verdict`, with `statuses` as the core's table.
    fn hook(
        statuses: &mut ExecutionStatuses,
        n: u8,
        parent: u8,
        verdict: ElVerdict,
    ) -> PayloadImport {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (envelope, bid) = envelope(n, parent);
        let no_signature = |_: Vec<BlsSet>| BlsOutcome::NoVerdict("not asked".into());
        let engine = Answers(verdict);
        let hooks = EnvelopeHooks {
            verdict: &no_signature,
            engine: &engine,
            data: &Available,
            runtime: runtime.handle(),
            timeout: Duration::from_secs(8),
            envelope: &envelope,
            bid: &bid,
            statuses: RefCell::new(statuses),
            el: Cell::new(None),
        };
        let request = NewPayloadRequestRef {
            execution_payload: &envelope.payload,
            versioned_hashes: &[],
            parent_beacon_block_root: envelope.parent_beacon_block_root,
            execution_requests: &envelope.execution_requests,
        };
        let import = hooks.verify_and_notify_new_payload(&request);
        assert_eq!(hooks.el.get(), Some(verdict), "the hook keeps the verdict");
        import
    }

    /// A table whose EL has contradicted itself: it called the VALID payload `hash(1)` INVALID.
    fn contradicted() -> ExecutionStatuses {
        let mut statuses = ExecutionStatuses::new();
        statuses.record(hash(1), hash(0), &ElVerdict::Valid);
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(0)),
        };
        statuses.record(hash(1), hash(0), &invalid);
        assert!(statuses.el_contradiction());
        statuses
    }

    /// The latch is set while the newPayload call is out (here, before the hook runs, which the
    /// core's own check would stop). A VALID or SYNCING answer that comes after it is refused,
    /// although the table's gate alone would permit it: the payload and its parent are not
    /// `Invalid`.
    #[test]
    fn a_late_valid_or_syncing_answer_after_the_latch_is_refused() {
        for verdict in [ElVerdict::Valid, ElVerdict::Optimistic] {
            let mut statuses = contradicted();
            assert!(statuses.permits_payload_import(&hash(5), &hash(4), &verdict));
            assert_eq!(
                hook(&mut statuses, 5, 4, verdict),
                PayloadImport::Refused,
                "{verdict:?}"
            );
            assert!(statuses.el_contradiction());
        }
    }

    /// A late INVALID after the latch is refused too, and the latch stays.
    #[test]
    fn a_late_invalid_answer_after_the_latch_is_refused() {
        let mut statuses = contradicted();
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(4)),
        };
        assert_eq!(hook(&mut statuses, 5, 4, invalid), PayloadImport::Refused);
        assert!(statuses.el_contradiction());
    }

    /// The answer itself sets the latch, and the table's gate would still permit it. The EL
    /// first answered INVALID for `hash(3)` with the `latestValidHash` `hash(1)`. The walk up
    /// from `hash(3)` stopped at `hash(2)`, which the table did not have, and waits for it. Now
    /// the EL answers VALID for `hash(2)` on `hash(1)`. Recording it applies the waiting walk,
    /// which makes `hash(2)` the first invalid payload: a VALID payload called INVALID. The
    /// payload `hash(2)` stays `Valid` and its parent has no status, so only the latch refuses
    /// it.
    #[test]
    fn a_valid_answer_that_sets_the_latch_is_refused() {
        let mut statuses = ExecutionStatuses::new();
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(1)),
        };
        statuses.record(hash(3), hash(2), &invalid);
        assert!(!statuses.el_contradiction());
        assert_eq!(
            hook(&mut statuses, 2, 1, ElVerdict::Valid),
            PayloadImport::Refused
        );
        assert!(statuses.el_contradiction(), "the VALID set the latch");
        assert_eq!(statuses.status(&hash(2)), Some(ExecutionStatus::Valid));
        assert!(statuses.permits_payload_import(&hash(2), &hash(1), &ElVerdict::Valid));
    }
}
