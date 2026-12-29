use core::{
    cell::OnceCell,
    cmp::Ordering::{Equal, Greater, Less},
    ops::{Bound, RangeInclusive},
    time::Duration,
};
use std::{
    backtrace::Backtrace,
    collections::{
        BTreeMap, HashMap as StdHashMap, HashSet as StdHashSet,
        binary_heap::{BinaryHeap, PeekMut},
    },
    sync::{Arc, OnceLock},
};

use bitvec::vec::BitVec;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use arithmetic::NonZeroExt as _;
use clock::Tick;
use eip_7594::{
    verify_data_column_sidecar, verify_data_column_sidecar_shape, verify_kzg_proofs,
    verify_sidecar_inclusion_proof,
};
use execution_engine::{ExecutionEngine, compute_block_hash};
use features::Feature;
use hash_hasher::HashedMap;
use helper_functions::{
    accessors, electra,
    error::SignatureKind,
    gloas, izar, misc, phase0, predicates,
    signing::SignForSingleFork as _,
    slot_report::NullSlotReport,
    verifier::{NullVerifier, SingleVerifier, Verifier, VerifierOption},
};
use im::{HashSet, OrdMap, Vector, hashmap, hashmap::HashMap, ordmap, vector};
use itertools::{Either, EitherOrBoth, Itertools as _, izip};
use logging::{debug_with_peers, error_with_peers, info_with_peers, warn_with_peers};
use parking_lot::Mutex;
use prometheus_metrics::Metrics;
use pubkey_cache::PubkeyCache;
use scc::HashMap as SccHashMap;
use ssz::{BitVector, ContiguousList, ProgressiveList, SszHash as _, SszList};
use std_ext::ArcExt as _;
use tap::Pipe as _;
use tracing::{debug_span, instrument};
use transition_functions::{
    combined,
    unphased::{self, ProcessSlots, StateRootPolicy},
};
use typenum::Unsigned as _;
use types::{
    bellatrix::primitives::Gas,
    combined::{
        Attestation, AttesterSlashing, BeaconState, DataColumnSidecar, EnvelopeExecutionRequests,
        SignatureRef, SignedAggregateAndProof, SignedBeaconBlock, SignedExecutionPayloadBid,
        SignedExecutionPayloadEnvelope, SignedProposerPreferences,
    },
    config::Config as ChainConfig,
    deneb::{
        containers::{BlobIdentifier, BlobSidecar},
        primitives::{BlobIndex, KzgCommitment},
    },
    electra::{
        containers::IndexedAttestation as ElectraIndexedAttestation,
        error::AttestationConversionError,
    },
    fulu::{containers::DataColumnIdentifier, primitives::ColumnIndex},
    gloas::{
        consts::{
            BUILDER_INDEX_SELF_BUILD, DATA_AVAILABILITY_THRESHOLD_DENOMINATOR,
            PAYLOAD_BUILDER_VERSION, PAYLOAD_STATUS_EMPTY, PAYLOAD_STATUS_FULL,
            PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR,
        },
        containers::{
            Builder, BuilderExitRequest, CombinedPayloadAttestation, ExecutionPayloadBid,
        },
        primitives::{BuilderIndex, PayloadStatus as ExecutionPayloadStatus},
    },
    nonstandard::{
        BlobSidecarWithId, DataColumnSidecarWithId, ForkInfo, PayloadStatus, Phase, StorageMode,
        WithStatus,
    },
    phase0::{
        consts::{
            ATTESTATION_PROPAGATION_SLOT_RANGE, DOMAIN_BEACON_PROPOSER, GENESIS_EPOCH, GENESIS_SLOT,
        },
        containers::{AttestationData, Checkpoint},
        primitives::{Epoch, ExecutionBlockHash, Gwei, H256, Slot, ValidatorIndex},
    },
    preset::Preset,
    traits::{
        self, BeaconBlock as _, BeaconState as _, BlockBodyWithPayloadBid, PostGloasBeaconState,
        SignedBeaconBlock as _, SszValidatorList,
    },
};
use unwrap_none::UnwrapNone as _;

use crate::{
    BlockItem, PayloadAttestationOrigin,
    blob_cache::BlobCache,
    builder_circuit_breaker::{ATTESTED_PERCENT, BuilderCircuitBreaker, PayloadOutcome, Trip},
    data_column_cache::DataColumnCache,
    error::Error,
    execution_payload_envelope_cache::ExecutionPayloadEnvelopeCache,
    fast_confirmation::FastConfirmationStore,
    misc::{
        AggregateAndProofAction, AggregateAndProofOrigin, ApplyBlockChanges, ApplyTickChanges,
        AttestationAction, AttestationItem, AttestationOrigin, AttestationValidationError,
        AttesterSlashingOrigin, AttestingBalances, BlobSidecarAction, BlobSidecarOrigin,
        BlockAction, BlockBalances, BlockTimeliness, BranchPoint, ChainLink,
        DataAvailabilityPolicy, DataColumnSidecarAction, DataColumnSidecarOrigin, Difference,
        DifferenceAtLocation, Differences, DissolvedDifference, ExecutionPayloadBidAction,
        ExecutionPayloadBidOrigin, ExecutionPayloadBidOutcome, ExecutionPayloadEnvelopeAction,
        ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus, LatestMessage,
        Location, PartialAttestationAction, PartialBlockAction, PayloadAction,
        PayloadAttestationAction, PayloadAttestationItem, PayloadAttestationValidationError,
        PayloadPresence, ProposerPreferencesAction, ProposerPreferencesOrigin, Score, SegmentId,
        Storage, UnfinalizedBlock, ValidAttestation, ValidPayloadAttestation,
    },
    segment::{Position, Segment},
    state_cache_processor::StateCacheProcessor,
    store_config::StoreConfig,
    supersets::MultiPhaseAggregateAndProofSets as AggregateAndProofSupersets,
    validations::validate_merge_block,
};

// Parent root and parent payload presence of the first block of each segment.
type BranchChildren = StdHashSet<(H256, PayloadPresence)>;

const BID_LIMIT_REACHED: &str = "the builder has reached its bid limit for this slot and parent";

const BID_NOT_HIGHEST_VALUE: &str =
    "the bid is not the highest value bid seen for the slot and parent";

/// Bids accepted from one builder for a slot and parent.
#[derive(Clone)]
struct BuilderBids<P: Preset> {
    /// The number of bids counted against the builder's bid limit.
    count: u64,
    /// The highest-value bid counted against the bid limit. Gossip validation compares new bids
    /// with these. `None` if no bid from the builder has been counted.
    counted: Option<Arc<SignedExecutionPayloadBid<P>>>,
    /// The highest-value bid from the builder, including bids past its bid limit.
    /// The proposer chooses from these.
    best: Arc<SignedExecutionPayloadBid<P>>,
}

#[derive(Default)]
struct SeenGossipAttestations {
    attesters: BTreeMap<Epoch, BitVec>,
    aggregators: BTreeMap<Epoch, StdHashSet<ValidatorIndex>>,
    payload_attesters: BTreeMap<Slot, StdHashSet<ValidatorIndex>>,
}

/// [`Store`] from the Fork Choice specification.
///
/// [`Store`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#store
#[expect(clippy::type_complexity)]
#[derive(Clone)]
pub struct Store<P: Preset, S: Storage<P>> {
    chain_config: Arc<ChainConfig>,
    pubkey_cache: Arc<PubkeyCache>,
    store_config: StoreConfig,
    // The fork choice rule does not need a precise timestamp.
    tick: Tick,
    justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    unrealized_justified_checkpoint: Checkpoint,
    unrealized_finalized_checkpoint: Checkpoint,
    // It would be more idiomatic to make `Store.proposer_boost_root` an `Option<H256>`, but that
    // only gets in the way. `consensus-spec-tests` expects `proposer_boost_root` to be retained
    // even when the corresponding block is pruned. This forces `Store::score` to check whether the
    // block is still present in the store, which is slightly more difficult with an `Option`.
    // Using `None` to represent an unset root would also be a deviation from `consensus-specs`,
    // though it would only matter in an extremely unlikely edge case that `consensus-specs` assumes
    // won't happen.
    proposer_boost_root: H256,
    // Updated by the Fast Confirmation Rule, which is not part of the fork choice rule itself.
    // See `Store::update_fast_confirmation_variables` and `Store::set_fast_confirmed_root`.
    fast_confirmation: FastConfirmationStore,
    equivocating_indices: HashSet<ValidatorIndex>,
    // This contains blocks starting with the anchor and ending with the last finalized block.
    finalized: Vector<ChainLink<P>>,
    // If `Store.unfinalized` has any elements, the number of them indicates the number of forks.
    // Some of the forks may be non-viable. If the anchor is not the genesis block, all of them may
    // be non-viable.
    //
    // If `Store.unfinalized` is empty, there is only one fork stored entirely in `Store.finalized`
    // and it is considered viable. Currently this fork is assumed to consist of a single block, but
    // that may no longer be true when persistence is implemented.
    unfinalized: OrdMap<SegmentId, Segment<P>>,
    // In Gloas, it is necessary to track the last finalized block's balances for
    // its empty and full payload states so fork choice could select successor unfinalized block
    // (whether it is a child of finalized block with or without payload).
    finalized_attesting_balances: BTreeMap<Slot, AttestingBalances>,
    finalized_indices: HashMap<H256, usize>,
    unfinalized_locations: HashMap<H256, Location>,
    // `Store.head_segment_id` holds the ID of the segment in `Store.unfinalized` whose last block
    // is the head. A `None` in `Store.head_segment_id` indicates that there are no viable forks in
    // `Store.unfinalized`.
    head_segment_id: Option<SegmentId>,
    // `Store.justified_active_balances` is a cache used to speed up validator balance lookups.
    // Repeatedly looking them up in `BeaconState.validators` is costly because `PersistentList` is
    // implemented as a tree.
    justified_active_balances: Arc<[Gwei]>,
    // Cached total active balance derived from `Store.justified_active_balances`.
    total_active_balance: OnceLock<Gwei>,
    // Long-lived forks can theoretically have different validator registries.
    // That makes validator indices ambiguous, but the fork choice store is unaffected.
    // The fork choice store only deals with active validator indices, which cannot diverge.
    // Validators can only become eligible for activation after they are finalized.
    latest_messages: Vector<Option<Arc<LatestMessage>>>,
    // Tracks which validators have had a valid gossip singular attestation accepted per target
    // epoch, implementing the spec rule:
    // [IGNORE] No other valid attestation seen for this validator and target epoch.
    // Indexed by target epoch -> BitVec where bit i = validator i has been observed.
    // And
    // Tracks which validators have produced a valid gossip aggregate and proof per target epoch,
    // implementing the spec rule:
    // [IGNORE] This is the first valid aggregate for this aggregator in this epoch.
    // And
    // Tracks which validators have had a valid payload attestation message accepted per slot,
    // implementing the spec rule:
    // [IGNORE] This is the first valid payload attestation from this validator index
    seen_gossip_attestations: Arc<Mutex<SeenGossipAttestations>>,
    block_timeliness: HashMap<H256, BlockTimeliness>,
    // `consensus-specs` doesn't explicitly state it, but `Store.checkpoint_states` is effectively a
    // cache, as its contents can be recomputed at any time using data from other fields.
    //
    // The fork choice rule only uses a few fields from `BeaconState`, so keeping states around in
    // their entirety isn't necessary. We don't bother optimizing this for two reasons:
    // - Most helper functions require an entire `BeaconState` as a parameter. This can be worked
    //   around in several ways (by adding traits exposing the required fields, by duplicating the
    //   logic, or by creating fictitious `BeaconState`s).
    // - Due to structural sharing in our SSZ collections, omitting the fields saves barely any
    //   memory at all (~10 MB out of ~3.74 GB when processing tens of thousands of blocks, and even
    //   that might be random fluctuation).
    //
    // There is another potential optimization: committees can be computed 1 epoch ahead, so the
    // checkpoint states don't even have to be in the right epoch. This suffers from the helper
    // function problem described above as well as additional ones:
    // - The optimization only applies if the first slot in the epoch as attested to was empty.
    // - Obtaining active balances from the justified state requires it to be in the right epoch.
    checkpoint_states: HashMap<Checkpoint, Arc<BeaconState<P>>>,
    payloads: HashSet<H256>,
    timely_payloads: HashSet<H256>,
    // This field is used to track which PTC members have cast a valid vote for a given block root.
    payload_vote: HashMap<H256, BitVector<P::PtcSize>>,
    payload_timeliness_vote: HashMap<H256, BitVector<P::PtcSize>>,
    payload_data_availability_vote: HashMap<H256, BitVector<P::PtcSize>>,
    // TODO(Grandine Team): Process current slot attestations incrementally to speed up
    //                      `Store::apply_tick`. Update the comment to match the new design.
    //
    //                      # Design #1: Precompute balance differences
    //
    //                      Replace `Store.current_slot_attestations` with:
    //                      ```
    //                      current_slot_messages: Vector<Option<Arc<LatestMessage>>>,
    //                      current_slot_differences: HashMap<H256, Difference>,
    //                      ```
    //
    //                      Apply precomputed differences in `Store::apply_tick`:
    //                      ```
    //                      self.latest_messages = self.current_slot_messages.clone();
    //
    //                      let current_slot_differences = core::mem::take(&mut self.current_slot_differences);
    //
    //                      self.apply_balance_differences(current_slot_differences)?;
    //                      ```
    //
    //                      `Store::attestation_balance_differences` should check if a later vote is
    //                      already present in `Store.current_slot_messages` when processing a past
    //                      attestation and modify `Store.current_slot_differences` to account for it.
    //
    //                      `Store::update_balances_after_justification` and
    //                      `Store.apply_attester_slashing` should also update
    //                      `Store.current_slot_differences`.
    //
    //                      # Design #2: Precompute attesting balances
    //
    //                      Generalize `Segment` to store arbitrary elements:
    //                      ```
    //                      struct Segment<T> {
    //                          elements: Vector<T>,
    //                          first_position: Position,
    //                      }
    //
    //                      type Forest<T> = OrdMap<SegmentId, Segment<T>>;
    //                      ```
    //
    //                      Store attesting balances separately from blocks:
    //                      ```
    //                      struct Store {
    //                          …
    //                          unfinalized: Forest<ChainLink<P>>,
    //                          latest_messages: Vector<Option<Arc<LatestMessage>>>,
    //                          attesting_balances: Forest<Gwei>,
    //                          current_slot_messages: Vector<Option<Arc<LatestMessage>>>,
    //                          current_slot_attesting_balances: Forest<Gwei>,
    //                          …
    //                      }
    //                      ```
    //
    //                      Update attesting balances in `Store::apply_tick`:
    //                      ```
    //                      self.latest_messages = self.current_slot_messages.clone();
    //                      self.attesting_balances = self.current_slot_attesting_balances.clone();
    //                      ```
    //
    // Attestations cannot affect fork choice until their slots have passed.
    // This field is used to store them in the meantime.
    current_slot_attestations: Vector<ValidAttestation>,
    execution_payload_locations: HashMap<ExecutionBlockHash, Location>,
    aggregate_and_proof_supersets: Arc<AggregateAndProofSupersets<P>>,
    accepted_blob_sidecars:
        HashMap<(Slot, ValidatorIndex, BlobIndex), HashMap<H256, KzgCommitment>>,
    accepted_data_column_sidecars: HashMap<
        (Slot, ValidatorIndex, ColumnIndex),
        HashMap<H256, ContiguousList<KzgCommitment, P::MaxBlobCommitmentsPerBlock>>,
    >,
    accepted_gloas_data_column_sidecars: HashMap<(H256, ColumnIndex), Slot>,
    accepted_payload_bids: HashMap<Slot, BidsAtSlot<P>>,
    accepted_execution_payload_envelopes: HashSet<(Slot, H256, BuilderIndex)>,
    accepted_proposer_preferences:
        HashMap<(H256, Slot, ValidatorIndex), Arc<SignedProposerPreferences>>,
    builder_circuit_breaker: BuilderCircuitBreaker,
    blob_cache: BlobCache<P>,
    state_cache: Arc<StateCacheProcessor<P>>,
    storage: Arc<S>,
    data_column_cache: DataColumnCache<P>,
    execution_payload_envelope_cache: ExecutionPayloadEnvelopeCache<P>,
    rejected_envelopes: HashMap<H256, Slot>,
    rejected_block_roots: HashSet<H256>,
    finished_initial_forward_sync: bool,
    finished_back_sync: bool,
    blacklisted_blocks: StdHashSet<H256>,
    sampling_columns: StdHashSet<ColumnIndex>,
    sidecars_construction_started: Arc<SccHashMap<H256, Slot>>,
    delayed_block_at_slot: HashMap<Slot, H256>,
    requested_blobs_from_el: HashMap<H256, Slot>,
    current_slot_blocks_in_processing: Arc<SccHashMap<H256, Slot>>,
}

impl<P: Preset, S: Storage<P>> Store<P, S> {
    /// [`get_forkchoice_store`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_forkchoice_store)
    #[expect(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        store_config: StoreConfig,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        storage: Arc<S>,
        finished_initial_forward_sync: bool,
        finished_back_sync: bool,
        mut blacklisted_blocks: StdHashSet<H256>,
        sidecars_construction_started: Arc<SccHashMap<H256, Slot>>,
    ) -> Self {
        let block_root = anchor_block.message().hash_tree_root();
        let state_root = anchor_state.hash_tree_root();

        assert!(misc::is_epoch_start::<P>(anchor_block.message().slot()));
        assert_eq!(anchor_block.message().state_root(), state_root);
        assert_eq!(accessors::latest_block_root(&anchor_state), block_root);

        let epoch = accessors::get_current_epoch(&anchor_state);

        // Note that if `anchor_state` is the genesis state, this checkpoint will not be equal to
        // any checkpoints in it, because all checkpoints in a genesis state have their `root` set
        // to 0x00…00.
        let checkpoint = Checkpoint {
            epoch,
            root: block_root,
        };

        let anchor = ChainLink {
            block_root,
            block: anchor_block,
            state: Some(anchor_state.clone_arc()),
            current_justified_checkpoint: checkpoint,
            finalized_checkpoint: checkpoint,
            unrealized_justified_checkpoint: checkpoint,
            unrealized_finalized_checkpoint: checkpoint,
            payload_status: Self::initial_payload_status(
                &anchor_state,
                None,
                PayloadPresence::default(),
                false,
                PayloadStatus::Valid,
            ),
            parent_payload_presence: PayloadPresence::default(),
        };

        let anchor_slot = anchor_state.slot();
        let validator_count = anchor_state.validators().len_usize();
        let latest_messages = core::iter::repeat_n(None, validator_count).collect();

        blacklisted_blocks.extend(chain_config.blacklisted_blocks.iter());

        Self {
            chain_config,
            pubkey_cache,
            store_config,
            tick: Tick::start_of_slot(anchor_state.slot()),
            justified_checkpoint: checkpoint,
            finalized_checkpoint: checkpoint,
            unrealized_justified_checkpoint: checkpoint,
            unrealized_finalized_checkpoint: checkpoint,
            proposer_boost_root: H256::zero(),
            fast_confirmation: FastConfirmationStore::new(checkpoint),
            equivocating_indices: HashSet::new(),
            finalized: Vector::unit(anchor),
            unfinalized: ordmap! {},
            finalized_indices: HashMap::unit(block_root, 0),
            finalized_attesting_balances: BTreeMap::new(),
            unfinalized_locations: hashmap! {},
            head_segment_id: None,
            justified_active_balances: Self::active_balances(&anchor_state),
            total_active_balance: OnceLock::new(),
            latest_messages,
            seen_gossip_attestations: Arc::default(),
            block_timeliness: hashmap! { block_root => BlockTimeliness {
                before_attestation_due: true,
                before_payload_attestation_due: true,
            } },
            checkpoint_states: HashMap::unit(checkpoint, anchor_state),
            payloads: HashSet::new(),
            timely_payloads: HashSet::new(),
            payload_vote: HashMap::new(),
            payload_timeliness_vote: HashMap::new(),
            payload_data_availability_vote: HashMap::new(),
            current_slot_attestations: vector![],
            execution_payload_locations: hashmap! {},
            aggregate_and_proof_supersets: Arc::new(AggregateAndProofSupersets::new()),
            accepted_blob_sidecars: HashMap::default(),
            accepted_data_column_sidecars: HashMap::default(),
            accepted_gloas_data_column_sidecars: HashMap::default(),
            accepted_payload_bids: HashMap::default(),
            accepted_execution_payload_envelopes: HashSet::default(),
            accepted_proposer_preferences: HashMap::default(),
            builder_circuit_breaker: BuilderCircuitBreaker::new(
                store_config.builder_circuit_breaker,
                anchor_slot,
            ),
            blob_cache: BlobCache::default(),
            state_cache: Arc::new(StateCacheProcessor::new(
                store_config.state_cache_lock_timeout,
            )),
            storage,
            data_column_cache: DataColumnCache::default(),
            execution_payload_envelope_cache: ExecutionPayloadEnvelopeCache::default(),
            rejected_envelopes: HashMap::default(),
            rejected_block_roots: HashSet::default(),
            finished_initial_forward_sync,
            finished_back_sync,
            blacklisted_blocks,
            sampling_columns: StdHashSet::default(),
            sidecars_construction_started,
            delayed_block_at_slot: HashMap::default(),
            requested_blobs_from_el: HashMap::default(),
            current_slot_blocks_in_processing: Arc::default(),
        }
    }

    #[must_use]
    pub fn chain_config(&self) -> &ChainConfig {
        &self.chain_config
    }

    #[must_use]
    pub fn owned_chain_config(&self) -> Arc<ChainConfig> {
        self.chain_config.clone_arc()
    }

    #[must_use]
    pub const fn store_config(&self) -> StoreConfig {
        self.store_config
    }

    #[must_use]
    pub const fn tick(&self) -> Tick {
        self.tick
    }

    /// [`get_current_slot`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_current_slot)
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.tick.slot
    }

    #[must_use]
    pub fn phase(&self) -> Phase {
        self.chain_config.phase_at_slot::<P>(self.slot())
    }

    #[must_use]
    pub fn previous_epoch(&self) -> Epoch {
        misc::previous_epoch(self.current_epoch())
    }

    #[must_use]
    pub fn current_epoch(&self) -> Epoch {
        Self::epoch_at_slot(self.slot())
    }

    #[must_use]
    pub fn anchor_epoch(&self) -> Epoch {
        Self::epoch_at_slot(self.anchor().slot())
    }

    #[must_use]
    pub fn cached_blob_sidecar_by_id(
        &self,
        blob_id: BlobIdentifier,
    ) -> Option<Arc<BlobSidecar<P>>> {
        self.blob_cache.get(blob_id)
    }

    #[must_use]
    pub fn cached_data_column_sidecar_by_id(
        &self,
        data_column_id: DataColumnIdentifier,
    ) -> Option<Arc<DataColumnSidecar<P>>> {
        self.data_column_cache.get(data_column_id)
    }

    #[must_use]
    pub fn accepted_payload_bids_at_slot(&self, slot: Slot) -> Vec<SignedExecutionPayloadBid<P>> {
        self.accepted_payload_bids
            .get(&slot)
            .map(|bids| {
                bids.values()
                    .map(|builder_bids| builder_bids.best.as_ref().clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn accepted_proposer_preferences(
        &self,
    ) -> impl Iterator<Item = &Arc<SignedProposerPreferences>> {
        self.accepted_proposer_preferences.values()
    }

    fn builder_bids_for_parent(
        &self,
        slot: Slot,
        parent_block_hash: ExecutionBlockHash,
        parent_block_root: H256,
    ) -> impl Iterator<Item = &BuilderBids<P>> {
        self.accepted_payload_bids
            .get(&slot)
            .into_iter()
            .flat_map(move |bids| {
                builder_bids_for_parent(bids, parent_block_hash, parent_block_root)
            })
    }

    pub fn selectable_payload_bids<'a>(
        &'a self,
        state: &'a (impl PostGloasBeaconState<P> + ?Sized),
        slot: Slot,
        parent_block_hash: ExecutionBlockHash,
        parent_block_root: H256,
    ) -> impl Iterator<Item = &'a SignedExecutionPayloadBid<P>> {
        let parent_execution_requests = (parent_block_hash
            == state.latest_execution_payload_bid().block_hash)
            .then(|| self.cached_execution_payload_envelope_by_root(parent_block_root))
            .flatten()
            .map(|envelope| envelope.message().execution_requests());

        self.builder_bids_for_parent(slot, parent_block_hash, parent_block_root)
            .map(|builder_bids| builder_bids.best.as_ref())
            .filter(move |bid| {
                // filtering out those bids whose builder is exiting or has exited, those bids may have
                // been accepted if the bid arrived before its parent payload envelope was accepted in
                // the store.
                parent_execution_requests.is_none_or(|execution_requests| {
                    state
                        .builders()
                        .get(bid.message().builder_index)
                        .is_ok_and(|builder| !is_builder_exiting(builder, execution_requests))
                })
            })
    }

    #[must_use]
    pub const fn builder_circuit_breaker_tripped(&self) -> bool {
        self.builder_circuit_breaker.is_tripped(self.slot())
    }

    #[must_use]
    pub fn cached_execution_payload_envelope_by_root(
        &self,
        block_root: H256,
    ) -> Option<&Arc<SignedExecutionPayloadEnvelope<P>>> {
        self.execution_payload_envelope_cache.get(block_root)
    }

    #[must_use]
    pub const fn justified_checkpoint(&self) -> Checkpoint {
        self.justified_checkpoint
    }

    #[must_use]
    pub const fn finalized_checkpoint(&self) -> Checkpoint {
        self.finalized_checkpoint
    }

    pub const fn override_finalized_checkpoint(&mut self, checkpoint: Checkpoint) {
        self.finalized_checkpoint = checkpoint;
        self.unrealized_finalized_checkpoint = checkpoint;
    }

    #[must_use]
    pub const fn unrealized_justified_checkpoint(&self) -> Checkpoint {
        self.unrealized_justified_checkpoint
    }

    #[must_use]
    pub const fn justified_epoch(&self) -> Epoch {
        self.justified_checkpoint.epoch
    }

    #[must_use]
    pub const fn finalized_epoch(&self) -> Epoch {
        self.finalized_checkpoint.epoch
    }

    #[must_use]
    pub const fn finalized_root(&self) -> H256 {
        self.finalized_checkpoint.root
    }

    #[must_use]
    pub const fn finalized_slot(&self) -> Slot {
        Self::start_of_epoch(self.finalized_epoch())
    }

    #[must_use]
    pub const fn proposer_boost_root(&self) -> H256 {
        self.proposer_boost_root
    }

    #[must_use]
    pub const fn fast_confirmation(&self) -> &FastConfirmationStore {
        &self.fast_confirmation
    }

    /// [`update_fast_confirmation_variables`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#update_fast_confirmation_variables)
    ///
    /// First part of [`on_fast_confirmation`]. The rest is [`Store::latest_fast_confirmed_root`]
    /// followed by [`Store::set_fast_confirmed_root`], which may happen later in the slot using a
    /// snapshot of the store.
    ///
    /// Must be called once per slot, after attestations from past slots have been applied and
    /// before attestations for the current slot are due.
    ///
    /// [`on_fast_confirmation`]: https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#on_fast_confirmation
    pub fn update_fast_confirmation_variables(&mut self) {
        let mut fast_confirmation = self.fast_confirmation;
        fast_confirmation.update_variables(self);
        self.fast_confirmation = fast_confirmation;
    }

    /// [`get_latest_confirmed`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#get_latest_confirmed)
    ///
    /// This is expensive enough that it should not be called in the mutator thread.
    #[must_use]
    pub fn latest_fast_confirmed_root(&self) -> H256 {
        // Failures can only be caused by bugs or by blocks missing from the store.
        // Falling back to the finalized block is always safe.
        self.fast_confirmation
            .latest_confirmed(self)
            .unwrap_or_else(|error| {
                warn_with_peers!("fast confirmation rule failed: {error:?}");
                self.finalized_checkpoint.root
            })
    }

    pub const fn set_fast_confirmed_root(&mut self, confirmed_root: H256) {
        self.fast_confirmation.confirmed_root = confirmed_root;
    }

    /// Reverts the confirmed block to the finalized block if it is too old or no longer canonical,
    /// as [`get_latest_confirmed`] would, without running the Fast Confirmation Rule.
    ///
    /// Used while the node is not synced and the rule is not run.
    ///
    /// [`get_latest_confirmed`]: https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#get_latest_confirmed
    pub fn revert_outdated_fast_confirmed_root(&mut self) {
        let revert = self
            .fast_confirmation
            .is_confirmed_root_outdated(self)
            .unwrap_or_else(|error| {
                warn_with_peers!("failed to check fast confirmed block: {error:?}");
                true
            });

        if revert {
            self.fast_confirmation.confirmed_root = self.finalized_checkpoint.root;
        }
    }

    /// Restores the block confirmed before a restart if it is still safe to consider it confirmed.
    ///
    /// Corresponds to [`get_restart_resilient_confirmed_root`]. Must be called once, after the
    /// result of the Fast Confirmation Rule for the current slot has been applied and both
    /// [`Store::finished_initial_forward_sync`] and [`Store::is_forward_synced`] hold.
    ///
    /// [`get_restart_resilient_confirmed_root`]: https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#get_restart_resilient_confirmed_root
    pub fn restore_fast_confirmed_root(&mut self, root_before_restart: H256) {
        match self
            .fast_confirmation
            .restart_resilient_confirmed_root(self, root_before_restart)
        {
            Ok(confirmed_root) => self.fast_confirmation.confirmed_root = confirmed_root,
            Err(error) => {
                warn_with_peers!("failed to restore fast confirmed block: {error:?}");
            }
        }
    }

    pub(crate) const fn latest_messages(&self) -> &Vector<Option<Arc<LatestMessage>>> {
        &self.latest_messages
    }

    pub(crate) const fn equivocating_indices(&self) -> &HashSet<ValidatorIndex> {
        &self.equivocating_indices
    }

    pub(crate) const fn justified_active_balances(&self) -> &Arc<[Gwei]> {
        &self.justified_active_balances
    }

    pub(crate) fn pubkey_cache(&self) -> &PubkeyCache {
        &self.pubkey_cache
    }

    #[must_use]
    pub const fn finalized(&self) -> &Vector<ChainLink<P>> {
        &self.finalized
    }

    #[must_use]
    pub const fn unfinalized(&self) -> &OrdMap<SegmentId, Segment<P>> {
        &self.unfinalized
    }

    fn lowest_unused_segment_id(&self) -> Result<SegmentId> {
        // A block cannot finalize itself, so once a child of the anchor is added to the store, the
        // number of unfinalized blocks cannot go down to zero. As a result of this, segment IDs
        // will never be reused.
        self.unfinalized
            .keys()
            .next_back()
            .copied()
            .map(SegmentId::next)
            .unwrap_or(Ok(SegmentId::FIRST))
    }

    #[must_use]
    pub fn chain_link(&self, block_root: H256) -> Option<&ChainLink<P>> {
        if let Some(location) = self.unfinalized_locations.get(&block_root) {
            let Location {
                segment_id,
                position,
            } = location;

            return Some(&self.unfinalized[segment_id][*position].chain_link);
        }

        let index = self.finalized_indices.get(&block_root)?;

        Some(&self.finalized[*index])
    }

    #[must_use]
    pub fn block(&self, block_root: H256) -> Option<WithStatus<&Arc<SignedBeaconBlock<P>>>> {
        let chain_link = self.chain_link(block_root)?;

        Some(WithStatus {
            value: &chain_link.block,
            status: self.reported_payload_status(chain_link),
            finalized: self.is_slot_finalized(chain_link.slot()),
        })
    }

    #[must_use]
    pub fn contains_block(&self, block_root: H256) -> bool {
        self.contains_unfinalized_block(block_root)
            || self.finalized_indices.contains_key(&block_root)
    }

    // Pre-Gloas: once block imported into fork choice, data is also available,
    // Post-Gloas: block can be imported without data, an additional data availability check is required
    #[must_use]
    pub fn contains_block_and_data_available(&self, block_root: H256) -> bool {
        let Some(chain_link) = self.chain_link(block_root) else {
            return false;
        };

        if !chain_link.is_post_gloas() {
            return true;
        }

        self.indices_of_missing_data_columns(&chain_link.block)
            .is_empty()
    }

    // Post-Gloas a block is imported before its data is available, so the head can advance past a
    // slot that is still missing data columns. Sync must not treat such a slot as done.
    #[must_use]
    pub fn earliest_data_unavailable_slot(&self) -> Option<Slot> {
        self.unfinalized_canonical_chain()
            .filter(|chain_link| !self.contains_block_and_data_available(chain_link.block_root))
            .map(ChainLink::slot)
            .min()
    }

    fn contains_unfinalized_block(&self, block_root: H256) -> bool {
        self.unfinalized_locations.contains_key(&block_root)
    }

    #[must_use]
    pub fn exhibits_equivocation_on_blobs(
        &self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        block_root: H256,
    ) -> bool {
        let phase = self.chain_config().phase_at_slot::<P>(slot);
        if phase.is_peerdas_activated() {
            self.data_column_cache.exhibits_equivocation(
                slot,
                (phase < Phase::Gloas).then_some(proposer_index),
                block_root,
            )
        } else {
            self.blob_cache
                .exhibits_equivocation(slot, proposer_index, block_root)
        }
    }

    #[must_use]
    pub fn exhibits_equivocation_on_blocks(
        &self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        block_root: H256,
        predicate: impl Fn(&ChainLink<P>) -> bool,
    ) -> bool {
        self.unfinalized_locations.values().any(|location| {
            let Location {
                segment_id,
                position,
            } = location;

            let chain_link = &self.unfinalized[segment_id][*position].chain_link;

            chain_link.block.message().slot() == slot
                && chain_link.block.message().proposer_index() == proposer_index
                && chain_link.block_root != block_root
                && predicate(chain_link)
        })
    }

    #[must_use]
    pub fn state_by_state_root(&self, state_root: H256) -> Option<WithStatus<Arc<BeaconState<P>>>> {
        self.chain_link_by_state_root(state_root)
            .map(|chain_link| WithStatus {
                value: chain_link.state(self),
                status: self.reported_payload_status(chain_link),
                finalized: self.is_slot_finalized(chain_link.slot()),
            })
    }

    #[must_use]
    pub fn chain_link_by_state_root(&self, state_root: H256) -> Option<&ChainLink<P>> {
        self.canonical_chain()
            .find(|chain_link| chain_link.block.message().state_root() == state_root)
    }

    pub fn state_by_block_root(&self, block_root: H256) -> Option<Arc<BeaconState<P>>> {
        self.chain_link(block_root)
            .map(|chain_link| chain_link.state(self))
    }

    #[must_use]
    pub fn anchor(&self) -> &ChainLink<P> {
        self.finalized
            .front()
            .expect("the store always contains at least one finalized block")
    }

    #[must_use]
    pub fn last_finalized(&self) -> &ChainLink<P> {
        self.finalized
            .back()
            .expect("the store always contains at least one finalized block")
    }

    #[must_use]
    pub fn last_finalized_attesting_balances(&self) -> AttestingBalances {
        let last_finalized_slot = self.last_finalized().slot();

        self.finalized_attesting_balances
            .get(&last_finalized_slot)
            .copied()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn last_finalized_attesting_balances_mut(&mut self) -> &mut AttestingBalances {
        let last_finalized_slot = self.last_finalized().slot();

        self.finalized_attesting_balances
            .entry(last_finalized_slot)
            .or_default()
    }

    #[must_use]
    pub fn justified_chain_link(&self) -> Option<&ChainLink<P>> {
        self.chain_link(self.justified_checkpoint.root)
    }

    #[must_use]
    pub fn chain_link_before_or_at(&self, slot: Slot) -> Option<&ChainLink<P>> {
        self.unfinalized_before_or_at(slot)
            .or_else(|| self.finalized_before_or_at(slot))
    }

    #[must_use]
    pub fn finalized_before_or_at(&self, slot: Slot) -> Option<&ChainLink<P>> {
        let index = match self.finalized.binary_search_by_key(&slot, ChainLink::slot) {
            Ok(index) => index,
            Err(0) => return None,
            Err(nonzero) => nonzero.saturating_sub(1),
        };

        Some(&self.finalized[index])
    }

    fn unfinalized_before_or_at(&self, slot: Slot) -> Option<&ChainLink<P>> {
        self.unfinalized_block_before_or_at(slot)
            .map(|unfinalized_block| &unfinalized_block.chain_link)
    }

    fn unfinalized_block_before_or_at(&self, slot: Slot) -> Option<&UnfinalizedBlock<P>> {
        self.canonical_chain_segments()
            .find_map(|(segment, position)| {
                segment
                    .block_before_or_at(slot, position)
                    .filter(|block| block.non_invalid() || block.is_post_gloas())
            })
    }

    #[must_use]
    pub fn unfinalized_chain_link_by_execution_block_hash(
        &self,
        block_hash: ExecutionBlockHash,
    ) -> Option<&ChainLink<P>> {
        let Location {
            segment_id,
            position,
        } = self.execution_payload_locations.get(&block_hash)?;

        Some(&self.unfinalized[segment_id][*position].chain_link)
    }

    #[must_use]
    pub fn unfinalized_chain_link_mut(&mut self, block_root: H256) -> Option<&mut ChainLink<P>> {
        let Location {
            segment_id,
            position,
        } = self.unfinalized_locations.get(&block_root)?;

        Some(&mut self.unfinalized[segment_id][*position].chain_link)
    }

    pub fn unfinalized_fork_tips(&self) -> impl Iterator<Item = &ChainLink<P>> {
        self.unfinalized()
            .values()
            .filter_map(Segment::last_non_invalid_block)
            .map(|unfinalized_block| &unfinalized_block.chain_link)
    }

    // TODO(Grandine Team): The Optimistic Sync specification says that a node whose forks are all
    //                      non-viable due to invalid payloads should be considered optimistic, but
    //                      it's not clear if that means Eth Beacon Node API responses should have
    //                      `execution_optimistic` set to `true`. Even if all forks are non-viable,
    //                      the block that is returned as fallback may have `PayloadStatus::Valid`.
    //
    //                      Consider making `head` return `WithStatus<&ChainLink<P>>` and combining
    //                      the two `WithStatus.optimistic` fields in `fork_choice_control::queries`.
    /// Returns the head of the canonical chain, which may be optimistic.
    ///
    /// Corresponds to [`get_head`] from the Fork Choice specification.
    ///
    /// Other [`Store`] methods should only call this when the [`Store`] is in a consistent state.
    /// The assertions about segment viability inside the method may fail otherwise.
    /// See `handles_blocks_after_non_genesis_anchor_and_remains_without_viable_forks_for_1_epoch`
    /// in `fork_choice_control::extra_tests`.
    ///
    /// [`get_head`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_head
    #[must_use]
    pub fn head(&self) -> &ChainLink<P> {
        if let Some(unfinalized_block) = self.unfinalized_head() {
            return &unfinalized_block.chain_link;
        }

        // In Gloas, finalized block with one payload status may be more voted-for
        // than any of the unfinalized segments descended from the finalized block with different payload status
        if self.phase() < Phase::Gloas {
            let no_viable_segments = !self
                .unfinalized
                .values()
                .any(|segment| self.is_segment_viable(segment));

            assert!(no_viable_segments);
        }

        if self.unfinalized.is_empty() {
            // This assertion may become incorrect if full persistence is ever implemented.
            assert_eq!(self.finalized.len(), 1);
        }

        if !self.unfinalized.is_empty()
            && self.anchor_epoch() == GENESIS_EPOCH
            && self.phase() < Phase::Gloas
        {
            // There are multiple reasons why a fork choice store may have no viable forks:
            // - There may be no blocks past the anchor.
            // - The anchor may be a non-genesis block.
            // - The fork choice store may be poisoned.
            // The condition above eliminates the first two.
            //
            // See the Optimistic Sync specification for more information:
            // - [Definition of an optimistic node].
            // - [Fork choice poisoning].
            //
            // [Definition of an optimistic node]: https://github.com/ethereum/consensus-specs/blob/9839ed49346a85f95af4f8b0cb9c4d98b2308af8/sync/optimistic.md#helpers
            // [Fork choice poisoning]:            https://github.com/ethereum/consensus-specs/blob/9839ed49346a85f95af4f8b0cb9c4d98b2308af8/sync/optimistic.md#fork-choice-poisoning
            assert!(self.is_poisoned());
        }

        if let Some(justified_chain_link) = self.justified_chain_link() {
            // The fork choice rule starts from the justified block.
            // It is returned as fallback if no viable forks exist.
            //
            // Without optimistic sync this would be equivalent to returning the anchor.
            // This would only be reached when the anchor is the justified block.
            return justified_chain_link;
        }

        // This should only be reached if the justified block gets pruned.
        // See `survives_and_recovers_from_justified_block_being_pruned` in
        // `fork_choice_control::extra_tests`.
        //
        // A fully compliant implementation should return an orphaned block as the head.
        // Our implementation cannot do so because it prunes orphaned blocks as soon as possible.
        // The last finalized block would be more recent and potentially more useful,
        // but the anchor is closer to what's specified and potentially safer.
        self.anchor()
    }

    #[must_use]
    pub fn head_with_payload_status(&self) -> (&ChainLink<P>, ExecutionPayloadStatus) {
        if let Some(head) = self.unfinalized_head() {
            let attesting_balances = head.attesting_balances;
            let payload_status =
                self.chain_link_payload_status(&head.chain_link, attesting_balances);

            (&head.chain_link, payload_status)
        } else {
            let chain_link = if let Some(justified_chain_link) = self.justified_chain_link() {
                justified_chain_link
            } else {
                self.anchor()
            };

            let finalized_payload_status =
                if chain_link.block_root == self.last_finalized().block_root {
                    let attesting_balances = self.last_finalized_attesting_balances();

                    self.chain_link_payload_status(chain_link, attesting_balances)
                } else {
                    PAYLOAD_STATUS_EMPTY
                };

            (chain_link, finalized_payload_status)
        }
    }

    // Before Gloas the execution payload is embedded in the block, so it is always full.
    // The phase of the head block decides, not the current slot.
    // A pre-Gloas head stays full after the clock enters Gloas.
    #[must_use]
    pub fn head_payload_status(&self) -> ExecutionPayloadStatus {
        let (head, payload_status) = self.head_with_payload_status();

        if head.block.phase() < Phase::Gloas {
            return PAYLOAD_STATUS_FULL;
        }

        payload_status
    }

    // Status of the payload the head rests on.
    // That is its own payload if fork choice resolves the head to its full node,
    // and the payload under its empty node otherwise.
    // Pre-Gloas it is the head's own status.
    #[must_use]
    pub fn head_node_payload_status(&self) -> PayloadStatus {
        let (head_root, payload_status) = self.head_root_with_payload_status();

        self.node_payload_status(head_root, payload_status == PAYLOAD_STATUS_FULL)
            .unwrap_or_else(|| self.head().payload_status)
    }

    // Status the Beacon API reports for a block, whether asked by `head`, slot, root or state root.
    // The head reports the payload it rests on, like `head_node_payload_status`.
    // Any other block reports its own payload.
    #[must_use]
    pub fn reported_payload_status(&self, chain_link: &ChainLink<P>) -> PayloadStatus {
        if chain_link.block_root == self.head().block_root {
            return self.head_node_payload_status();
        }

        chain_link.payload_status
    }

    /// The payload status of the head, together with the root it applies to.
    #[must_use]
    pub fn head_root_with_payload_status(&self) -> (H256, ExecutionPayloadStatus) {
        if self.phase() < Phase::Gloas {
            return (self.head().block_root, PAYLOAD_STATUS_FULL);
        }

        let (chain_link, payload_status) = self.head_with_payload_status();

        (chain_link.block_root, payload_status)
    }

    fn chain_link_payload_status(
        &self,
        chain_link: &ChainLink<P>,
        attesting_balances: AttestingBalances,
    ) -> u8 {
        let block_root = chain_link.block_root;

        if chain_link.slot().saturating_add(1) == self.slot() {
            if self.should_extend_payload(block_root) {
                PAYLOAD_STATUS_FULL
            } else {
                PAYLOAD_STATUS_EMPTY
            }
        } else if self.is_payload_verified(block_root)
            && !chain_link.is_invalid()
            && attesting_balances.full >= attesting_balances.empty
        {
            PAYLOAD_STATUS_FULL
        } else {
            PAYLOAD_STATUS_EMPTY
        }
    }

    // > Return whether the proposer should build on the parent's full payload (as
    // > opposed to its empty variant). The relevant ``head`` is ``get_head(store)``,
    // > i.e. the parent block the proposer is building on, so we resolve it here.
    //
    // A proposer re-org does not build on `get_head(store)`.
    // Proposals use `Store::should_build_on_full_for` with the block they actually build on.
    pub fn should_build_on_full(&self, slot: Slot) -> bool {
        let (head, payload_status) = self.head_with_payload_status();

        // For a head from an earlier slot the empty/full node was already resolved
        // by weight in `get_head`; only the previous-slot head still consults the
        // (possibly stale) PTC data-availability view.
        // See <https://github.com/ethereum/consensus-specs/pull/5309>.
        if head.slot().saturating_add(1) != slot {
            return payload_status == PAYLOAD_STATUS_FULL;
        }

        // EMPTY was resolved by weight / tiebreaker: build on the empty variant.
        if payload_status == PAYLOAD_STATUS_EMPTY {
            return false;
        }

        // Force a reorg of the payload if the PTC voted the blob data unavailable
        // or late payload.
        // See <https://github.com/ethereum/consensus-specs/pull/5210>.
        !self.payload_timeliness(head.block_root, false)
            && !self.payload_data_availability(head.block_root, false)
    }

    // Like `Store::should_build_on_full`, but for a proposal building on `parent_root`.
    // A proposer re-org builds on the parent of the head.
    // > preserve the payload status of the parent node when a proposer re-org is selected
    #[must_use]
    pub fn should_build_on_full_for(&self, parent_root: H256, slot: Slot) -> bool {
        let head = self.head();

        if parent_root != head.block_root && parent_root == head.parent_root() {
            // A pre-Gloas parent has no empty node. Its payload is part of the block.
            return head.parent_payload_presence != PayloadPresence::Empty;
        }

        self.should_build_on_full(slot)
    }

    /// [`get_proposer_head`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fork-choice.md#get_proposer_head)
    ///
    /// Returns the root of the block a proposal for `slot` should build on.
    /// That is the parent of the head if the head is weak enough to be re-orged by proposer boost.
    ///
    /// Only valid once the store has reached `slot`. Called earlier, it returns the head.
    ///
    /// `time` is the time of the proposal, measured from the Unix epoch.
    #[must_use]
    pub fn proposer_head(&self, slot: Slot, time: Duration) -> H256 {
        let head = self.head();

        if self.slot() == slot && self.should_reorg_head(head, slot, Some(time)) {
            head.parent_root()
        } else {
            head.block_root
        }
    }

    /// Anticipates [`Store::proposer_head`] for the next slot.
    ///
    /// Used to prepare the execution payload for the next slot on the block it may extend.
    /// The weights of the head and its parent are not known until the slot ends,
    /// so this may return the parent even if [`Store::proposer_head`] will return the head.
    /// It returns the parent whenever [`Store::proposer_head`] can, other than for
    /// equivocations seen only after this is called.
    #[must_use]
    pub fn predicted_proposer_head(&self) -> H256 {
        let head = self.head();
        let slot = self.slot().saturating_add(1);

        if self.should_reorg_head(head, slot, None) {
            head.parent_root()
        } else {
            head.block_root
        }
    }

    /// [`is_bid_compatible_with_head`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-is_bid_compatible_with_head)
    pub fn is_bid_compatible_with_head(&self, bid: &ExecutionPayloadBid<P>) -> bool {
        let head = self.head();
        let head_block = head.block.message();

        // The head is the last pre-Gloas block, so there is no empty/full variant to
        // pick between. Fall back to only requiring that the parent block is known.
        let Some(head_bid) = head_block.payload_bid() else {
            return self.contains_block(bid.parent_block_root);
        };

        let builds_on_parent_block = bid.parent_block_root == head_block.parent_root();
        let builds_on_parent_payload = bid.parent_block_hash == head_bid.parent_block_hash;

        if builds_on_parent_block && builds_on_parent_payload {
            // > A proposer only builds on the head's parent to re-org the head
            let bid_slot_ok = head.slot().saturating_add(1) == bid.slot;

            return bid_slot_ok
                && (self.is_head_late(head.block_root) || self.is_proposer_equivocation(head));
        }

        if bid.parent_block_root != head.block_root {
            return false;
        }

        if self.should_build_on_full(bid.slot) {
            return bid.parent_block_hash == head_bid.block_hash;
        }

        builds_on_parent_payload
    }

    pub fn should_extend_payload(&self, block_root: H256) -> bool {
        // A payload the execution engine rejected is not something to build on.
        if self.is_payload_invalid(block_root) {
            return false;
        }

        if !self.is_payload_verified(block_root) {
            return false;
        }

        let proposer_root = self.proposer_boost_root;

        if proposer_root.is_zero()
            || (self.payload_timeliness(block_root, true)
                && self.payload_data_availability(block_root, true)
                && self.has_payload_vote_margins(block_root))
        {
            return true;
        }

        if let Some(boosted_block) = self.chain_link(proposer_root) {
            if boosted_block.parent_root() != block_root {
                return true;
            }

            if let Some(parent) = self.chain_link(boosted_block.parent_root())
                && PayloadPresence::of_parent(boosted_block.block.message(), parent.block.message())
                    .is_full()
            {
                return true;
            }
        }

        false
    }

    // > Return whether the execution payload envelope for the beacon block with
    // > root ``root`` has been locally delivered and verified via
    // > ``on_execution_payload_envelope``.
    pub fn is_payload_verified(&self, block_root: H256) -> bool {
        self.payloads.contains(&block_root)
    }

    // > Return whether the execution payload envelope for the beacon block with
    // > root ``root`` was rejected by execution engine
    pub fn is_payload_invalid(&self, block_root: H256) -> bool {
        self.chain_link(block_root)
            .is_some_and(ChainLink::is_invalid)
    }

    // Whether the block itself is dead, not just its payload.
    //
    // Post-Gloas invalid payload status covers two cases:
    // - the block's own payload was rejected. The block is fine.
    // - the block descends from a rejected payload. The block is dead.
    fn is_block_invalid(&self, block_root: H256) -> bool {
        let Some(location) = self.unfinalized_locations.get(&block_root) else {
            return false;
        };

        let segment = &self.unfinalized[&location.segment_id];

        self.unfinalized_chain_ending_with(segment, location.position)
            .tuple_windows()
            .take_while(|(child, _)| child.is_invalid())
            .any(|(child, parent)| !child.parent_payload_presence.is_empty() && parent.is_invalid())
    }

    // > Return whether the execution payload envelope for the beacon block with
    // > root ``root`` was seen before the ``PAYLOAD_DUE_BPS`` deadline.
    pub fn is_payload_present_timely(&self, block_root: H256) -> bool {
        self.timely_payloads.contains(&block_root)
    }

    #[must_use]
    pub fn payload_vote(&self, block_root: H256) -> Option<&BitVector<P::PtcSize>> {
        self.payload_vote.get(&block_root)
    }

    #[must_use]
    pub fn payload_timeliness_vote(&self, block_root: H256) -> Option<&BitVector<P::PtcSize>> {
        self.payload_timeliness_vote.get(&block_root)
    }

    #[must_use]
    pub fn payload_data_availability_vote(
        &self,
        block_root: H256,
    ) -> Option<&BitVector<P::PtcSize>> {
        self.payload_data_availability_vote.get(&block_root)
    }

    // `PTC_SIZE_IZAR` for PQ blocks, `PTC_SIZE` otherwise.
    #[must_use]
    pub fn ptc_size(&self, block_root: H256) -> u64 {
        if self
            .chain_link(block_root)
            .is_some_and(|chain_link| chain_link.block.phase() >= Phase::Izar)
        {
            P::PtcSizeIzar::U64
        } else {
            P::PtcSize::U64
        }
    }

    // > Blocks no longer carry PTC votes, so a PTC member can equivocate to
    // > overrule a proposer that built on the empty payload. The PTC view therefore
    // > overrules the proposer only with a margin, see `has_payload_vote_margin`.
    //
    // Always true before PQ.
    fn has_payload_vote_margins(&self, block_root: H256) -> bool {
        if self
            .chain_link(block_root)
            .is_none_or(|chain_link| chain_link.block.phase() < Phase::Izar)
        {
            return true;
        }

        let voted = self.ptc_vote_count(block_root);

        // > score > len(votes) * PROPOSER_SCORE_BOOST // 100
        let margin =
            P::PtcSizeIzar::U64.saturating_mul(self.chain_config.proposer_score_boost) / 100;

        [
            &self.payload_timeliness_vote,
            &self.payload_data_availability_vote,
        ]
        .into_iter()
        .all(|votes| {
            let yes: u64 = votes
                .get(&block_root)
                .map(BitVector::count_ones)
                .unwrap_or_default()
                .try_into()
                .expect("PTC vote count should fit into u64");

            yes > voted.saturating_sub(yes).saturating_add(margin)
        })
    }

    // Number of PTC members that have actually cast a payload attestation for `block_root`.
    fn ptc_vote_count(&self, block_root: H256) -> u64 {
        self.payload_vote
            .get(&block_root)
            .map(BitVector::count_ones)
            .unwrap_or_default()
            .try_into()
            .expect("PTC vote count should fit into u64")
    }

    // > Return whether the execution payload for the beacon block with root ``root``
    // > is considered ``timely`` (or not, when ``timely`` is ``False``), taking into
    // > consideration local availability and PTC votes.
    fn payload_timeliness(&self, block_root: H256, timely: bool) -> bool {
        // If the payload is not locally available, the payload
        // is not considered available regardless of the PTC vote.
        if !self.is_payload_verified(block_root) {
            return !timely;
        }

        let present: u64 = self
            .payload_timeliness_vote
            .get(&block_root)
            .map(BitVector::count_ones)
            .unwrap_or_default()
            .try_into()
            .expect("payload timeliness vote count should fit into u64");

        // PTC members that never voted are `None` in the spec and count for neither
        // side, so the NAY count is the complement of the present votes over the
        // validators that actually voted, not the whole PTC.
        let vote_count = if timely {
            present
        } else {
            self.ptc_vote_count(block_root).saturating_sub(present)
        };

        vote_count > self.ptc_size(block_root) / PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR
    }

    // > Return whether the blob data for the beacon block with root ``root`` is
    // > considered ``available`` (or not, when ``available`` is ``False``), taking into
    // > consideration local availability and PTC votes.
    fn payload_data_availability(&self, block_root: H256, available: bool) -> bool {
        // If the payload is not locally available, the blob data
        // is not considered available regardless of the PTC vote.
        if !self.is_payload_verified(block_root) {
            return !available;
        }

        let present: u64 = self
            .payload_data_availability_vote
            .get(&block_root)
            .map(BitVector::count_ones)
            .unwrap_or_default()
            .try_into()
            .expect("payload data availability vote count should fit into u64");

        // PTC members that never voted are `None` in the spec and count for neither
        // side, so the NAY count is the complement of the available votes over the
        // validators that actually voted, not the whole PTC.
        let vote_count = if available {
            present
        } else {
            self.ptc_vote_count(block_root).saturating_sub(present)
        };

        vote_count > self.ptc_size(block_root) / DATA_AVAILABILITY_THRESHOLD_DENOMINATOR
    }

    #[must_use]
    pub fn unfinalized_head(&self) -> Option<&UnfinalizedBlock<P>> {
        let head_segment = self.head_segment()?;
        let segment_head = head_segment.head();

        // If head position is not set (i.e. pre-Gloas phase), segment head is first block of the segment
        if segment_head.is_post_gloas() {
            return Some(segment_head);
        }

        head_segment.last_non_invalid_block()
    }

    fn head_segment(&self) -> Option<&Segment<P>> {
        let segment_id = self.head_segment_id?;
        Some(&self.unfinalized[&segment_id])
    }

    pub fn canonical_chain(&self) -> impl Iterator<Item = &ChainLink<P>> {
        self.unfinalized_canonical_chain()
            .chain(self.finalized.iter().rev())
    }

    pub fn unfinalized_canonical_chain(&self) -> impl Iterator<Item = &ChainLink<P>> {
        self.canonical_chain_segments()
            .flat_map(|(segment, position)| segment.chain_ending_at(position))
            .skip_while(|chain_link| chain_link.is_invalid() && !chain_link.is_post_gloas())
    }

    pub fn canonical_chain_segments(&self) -> impl Iterator<Item = (&Segment<P>, Position)> {
        self.head_segment_id
            .into_iter()
            .flat_map(move |head_segment_id| {
                let head_segment = &self.unfinalized[&head_segment_id];
                self.segments_ending_with(head_segment, head_segment.head_position())
            })
    }

    pub fn chain_ending_with(&self, block_root: H256) -> impl Iterator<Item = &ChainLink<P>> {
        if let Some(location) = self.unfinalized_locations.get(&block_root).copied() {
            let segment = &self.unfinalized[&location.segment_id];

            return self
                .unfinalized_chain_ending_with(segment, location.position)
                .chain(self.finalized.iter().rev())
                .pipe(Either::Left);
        }

        let length = self
            .finalized_indices
            .get(&block_root)
            .map(|index| index.saturating_add(1))
            .unwrap_or_default();

        self.finalized.iter().take(length).rev().pipe(Either::Right)
    }

    fn unfinalized_chain_ending_with<'store>(
        &'store self,
        segment: &'store Segment<P>,
        last_included: Position,
    ) -> impl Iterator<Item = &'store ChainLink<P>> {
        self.segments_ending_with(segment, last_included)
            .flat_map(|(segment, position)| segment.chain_ending_at(position))
    }

    fn segments_ending_with<'store>(
        &'store self,
        segment: &'store Segment<P>,
        last_included: Position,
    ) -> impl Iterator<Item = (&'store Segment<P>, Position)> {
        core::iter::successors(Some((segment, last_included)), move |(segment, _)| {
            let parent_location = self.parent_location(segment)?;
            let parent = &self.unfinalized[&parent_location.segment_id];
            Some((parent, parent_location.position))
        })
    }

    fn is_root(&self, segment: &Segment<P>) -> bool {
        segment
            .first_block()
            .chain_link
            .block
            .message()
            .parent_root()
            == self.last_finalized().block_root
    }

    fn parent_location(&self, segment: &Segment<P>) -> Option<Location> {
        let parent_root = segment
            .first_block()
            .chain_link
            .block
            .message()
            .parent_root();
        self.unfinalized_locations.get(&parent_root).copied()
    }

    // Finality of a block or state can be determined by comparing its slot with the finalized slot.
    // That should be correct because our implementation prunes orphans as soon as possible.
    #[must_use]
    pub const fn is_slot_finalized(&self, slot: Slot) -> bool {
        slot <= self.finalized_slot()
    }

    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        if self.unfinalized.is_empty() {
            return false;
        }

        self.unfinalized
            .values()
            .map(Segment::last_block)
            .filter(|block| self.is_block_viable(block))
            .all(|block| block.is_invalid() && !block.is_post_gloas())
    }

    #[must_use]
    pub fn is_segment_viable(&self, segment: &Segment<P>) -> bool {
        let first_block = segment.first_block();
        let parent_root = first_block.chain_link.parent_root();

        if self.phase() >= Phase::Gloas && parent_root == self.last_finalized().block_root {
            let parent_payload_presence = first_block.parent_payload_presence();
            let last_finalized = self.last_finalized();

            // The segment starts by extending a payload the execution engine rejected.
            if parent_payload_presence.is_full() && self.is_payload_invalid(parent_root) {
                return false;
            }

            if self
                .is_previous_slot_payload_decision(last_finalized.slot(), parent_payload_presence)
            {
                let should_extend = self.should_extend_payload(parent_root);

                match parent_payload_presence {
                    PayloadPresence::Full if !should_extend => return false,
                    PayloadPresence::Empty if should_extend => return false,
                    _ => {}
                }
            }
        }

        // Pre-Gloas a rejected payload takes the whole block out of contention.
        // Post-Gloas it does not, so the segment head is whatever the in-segment walk settled on.
        let last_usable_block = if segment.head().is_post_gloas() {
            Some(segment.head())
        } else {
            segment.last_non_invalid_block()
        };

        last_usable_block.is_some_and(|block| self.is_block_viable(block))
    }

    // If the anchor is a non-genesis block, no blocks will be viable for at least 2/3 of an epoch.
    // The anchor feature is underdeveloped and poorly specified, so this might not be intended.
    fn is_block_viable(&self, unfinalized_block: &UnfinalizedBlock<P>) -> bool {
        let block_root = unfinalized_block.block_root();
        let voting_source = self.voting_source(&unfinalized_block.chain_link);

        // > The voting source should be at the same height as the store's justified checkpoint or
        // > not more than two epochs ago
        let correct_justified = self.justified_epoch() == GENESIS_EPOCH
            || voting_source.epoch == self.justified_checkpoint.epoch
            || voting_source.epoch.saturating_add(2) >= self.current_epoch();

        // `correct_finalized` should always be true because our implementation prunes orphans as
        // soon as possible. We check it anyway to be safe.
        //
        // A note in the tests for `consensus-specs` implies `correct_finalized` can never be false:
        // <https://github.com/ethereum/consensus-specs/blob/v1.3.0/tests/core/pyspec/eth2spec/test/phase0/fork_choice/test_get_head.py#L628-L636>
        // That is because `filter_block_tree` is only ever called with the justified block or its
        // descendants, which is documented as a precondition in the Fork Choice specification:
        // <https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#filter_block_tree>
        // However, that relies on the invariant that the justified block is always a descendant of
        // the finalized block, which we know to be broken.
        let correct_finalized = 'block: {
            if self.finalized_epoch() == GENESIS_EPOCH {
                break 'block true;
            }

            let ancestor_at_finalized_slot =
                self.ancestor(block_root, self.finalized_slot()).expect(
                    "every block in the store should have an ancestor at the last finalized slot",
                );

            ancestor_at_finalized_slot == self.finalized_checkpoint.root
        };

        let descends_from_justified = 'block: {
            if self.justified_epoch() == GENESIS_EPOCH {
                break 'block true;
            }

            let Some(justified_chain_link) = self.justified_chain_link() else {
                break 'block true;
            };

            self.ancestor(block_root, justified_chain_link.slot())
                == Some(self.justified_checkpoint.root)
        };

        correct_justified && correct_finalized && descends_from_justified
    }

    /// [`get_voting_source`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_voting_source)
    pub(crate) fn voting_source(&self, chain_link: &ChainLink<P>) -> Checkpoint {
        if self.current_epoch() > chain_link.epoch() {
            // > The block is from a prior epoch, the voting source will be pulled-up
            chain_link.unrealized_justified_checkpoint
        } else {
            // > The block is not from a prior epoch, therefore the voting source is not pulled up
            chain_link.current_justified_checkpoint
        }
    }

    fn calculate_committee_fraction(&self, committee_percent: u64) -> Gwei {
        let total_active_balance = *self
            .total_active_balance
            .get_or_init(|| self.justified_active_balances.iter().sum::<Gwei>());

        Self::committee_fraction(total_active_balance, committee_percent)
    }

    pub(crate) fn committee_fraction(total_balance: Gwei, committee_percent: u64) -> Gwei {
        let committee_weight = total_balance / P::SlotsPerEpoch::non_zero();

        committee_weight.saturating_mul(committee_percent) / 100
    }

    fn attestation_score(&self, block_root: H256) -> Result<(&ChainLink<P>, Gwei)> {
        let Some(block_with_score) = self.stored_attestation_score(block_root) else {
            bail!(Error::<P>::BlockNotFound { block_root })
        };

        Ok(block_with_score)
    }

    // The block with its `get_attestation_score` for its pending node, weighted by
    // `Store.justified_active_balances`.
    // Only unfinalized blocks and the last finalized block have attestation scores.
    pub(crate) fn stored_attestation_score(
        &self,
        block_root: H256,
    ) -> Option<(&ChainLink<P>, Gwei)> {
        if let Some(location) = self.unfinalized_locations.get(&block_root) {
            let Location {
                segment_id,
                position,
            } = location;

            let block = &self.unfinalized[segment_id][*position];

            return Some((&block.chain_link, block.attesting_balances.pending));
        }

        (self.last_finalized().block_root == block_root)
            .then(|| self.finalized_indices.get(&block_root))
            .flatten()
            .map(|index| {
                (
                    &self.finalized[*index],
                    self.last_finalized_attesting_balances().pending,
                )
            })
    }

    // The conditions of `get_proposer_head` for building on the parent of `head` at `slot`.
    // They are checked from least to most expensive, as the specification allows.
    //
    // `proposal_time` is `None` when anticipating the decision during the slot of the head.
    // The attestations from that slot are only applied once it ends, so the weights are not known.
    // Like `should_override_forkchoice_update` in earlier specifications, the head is then assumed
    // weak and the parent strong. Whether the proposal will be on time is not known either.
    fn should_reorg_head(
        &self,
        head: &ChainLink<P>,
        slot: Slot,
        proposal_time: Option<Duration>,
    ) -> bool {
        if self.store_config.disable_proposer_reorgs {
            return false;
        }

        let head_root = head.block_root;
        let parent_root = head.parent_root();

        // > Only re-org a single slot at most.
        let current_time_ok = head.slot().saturating_add(1) == slot;

        // > ensure boost has worn off
        //
        // When anticipating the decision, the boost of the head is still there but will be gone.
        if !current_time_ok || proposal_time.is_some() && self.proposer_boost_root == head_root {
            return false;
        }

        let Some(parent) = self.chain_link(parent_root) else {
            return false;
        };

        // The tick of a new epoch pulls up finalization before a proposal in it can be made.
        let finalized_epoch = if proposal_time.is_none() && misc::is_epoch_start::<P>(slot) {
            self.finalized_epoch()
                .max(self.unrealized_finalized_checkpoint.epoch)
        } else {
            self.finalized_epoch()
        };

        let is_reorg_allowed = self.is_head_late(head_root)
            && Self::is_shuffling_stable(self.chain_config.phase_at_slot::<P>(slot), slot)
            && Self::is_ffg_competitive(head, parent)
            && self.is_finalization_ok(slot, finalized_epoch)
            && proposal_time.is_none_or(|time| self.is_proposing_on_time(slot, time))
            && parent.slot().saturating_add(1) == head.slot();

        // > Re-org more aggressively if there is a proposer equivocation in the previous slot.
        // The scan is only needed if the other conditions fail or the parent is not strong.
        let is_proposer_equivocation = || self.is_proposer_equivocation(head);

        if !is_reorg_allowed && !is_proposer_equivocation() {
            return false;
        }

        if proposal_time.is_none() {
            return true;
        }

        // > Check that the head has few enough votes to be overpowered by our proposer boost.
        match self.is_head_weak(head_root) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(error) => {
                warn_with_peers!("proposer re-org check failed: {error:?}");
                return false;
            }
        }

        if !is_reorg_allowed {
            return true;
        }

        // > Check that the missing votes are assigned to the parent and not being hoarded.
        match self.is_parent_strong(parent_root) {
            Ok(is_parent_strong) => is_parent_strong || is_proposer_equivocation(),
            Err(error) => {
                warn_with_peers!("proposer re-org check failed: {error:?}");
                false
            }
        }
    }

    /// [`is_proposer_equivocation`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/phase0/fork-choice.md#is_proposer_equivocation)
    fn is_proposer_equivocation(&self, chain_link: &ChainLink<P>) -> bool {
        self.exhibits_equivocation_on_blocks(
            chain_link.slot(),
            chain_link.block.message().proposer_index(),
            chain_link.block_root,
            |_| true,
        )
    }

    // > Only re-org the head block if it arrived later than the attestation deadline.
    //
    // Blocks without a record, like the anchor, are treated as timely.
    fn is_head_late(&self, head_root: H256) -> bool {
        self.block_timeliness
            .get(&head_root)
            .is_some_and(|timeliness| !timeliness.before_attestation_due)
    }

    // > Do not re-org on an epoch boundary where the proposer shuffling could change.
    //
    // Fulu no longer checks this. The proposer lookahead fixes proposers an epoch in advance.
    fn is_shuffling_stable(phase: Phase, slot: Slot) -> bool {
        phase >= Phase::Fulu || !misc::is_epoch_start::<P>(slot)
    }

    // > Ensure that the FFG information of the new head will be competitive with the current head.
    fn is_ffg_competitive(head: &ChainLink<P>, parent: &ChainLink<P>) -> bool {
        head.unrealized_justified_checkpoint == parent.unrealized_justified_checkpoint
    }

    // > Do not re-org if the chain is not finalizing with acceptable frequency.
    fn is_finalization_ok(&self, slot: Slot, finalized_epoch: Epoch) -> bool {
        let epochs_since_finalization = Self::epoch_at_slot(slot).saturating_sub(finalized_epoch);

        epochs_since_finalization <= self.chain_config.reorg_max_epochs_since_finalization
    }

    // > Only re-org if we are proposing on-time.
    //
    // `PROPOSER_REORG_CUTOFF_BPS` is not an interval start, so ticks cannot place it exactly.
    // No tick emitted by default even ends before it, as `Propose` lasts until `ProposeFourth`.
    fn is_proposing_on_time(&self, slot: Slot, time: Duration) -> bool {
        clock::is_at_or_before_due_bps_in_slot(
            &self.chain_config,
            self.last_finalized().state(self).genesis_time(),
            slot,
            self.chain_config.proposer_reorg_cutoff_bps,
            time,
        )
    }

    fn is_parent_strong(&self, parent_root: H256) -> Result<bool> {
        let parent_threshold =
            self.calculate_committee_fraction(self.chain_config.reorg_parent_weight_threshold);

        let (_, parent_weight) = self.attestation_score(parent_root)?;

        Ok(parent_weight > parent_threshold)
    }

    fn is_head_weak(&self, head_root: H256) -> Result<bool> {
        let reorg_threshold =
            self.calculate_committee_fraction(self.chain_config.reorg_head_weight_threshold);

        let (head, mut head_weight) = self.attestation_score(head_root)?;

        if !self.equivocating_indices.is_empty() {
            let head_state = head.state(self);

            // > justified_state.validators[index].effective_balance
            // > for index in committee
            // > if index in store.equivocating_indices
            //
            // Unlike vote weights, this counts equivocators slashed or inactive in the justified state.
            // `Store.justified_active_balances` would count them as 0.
            let justified_state = self.justified_state();

            let equivocators = accessors::beacon_committees(&head_state, head.slot())?
                .flatten()
                .filter(|validator_index| self.equivocating_indices.contains(validator_index))
                .collect_vec();

            // > voters = get_fork_choice_indices(justified_state)
            let voters = (!equivocators.is_empty() && justified_state.is_post_izar())
                .then(|| izar::get_fork_choice_indices(justified_state))
                .transpose()?;

            head_weight = head_weight.saturating_add(
                equivocators
                    .into_iter()
                    .filter(|validator_index| {
                        voters
                            .as_ref()
                            .is_none_or(|voters| voters.contains(validator_index))
                    })
                    .map(|validator_index| {
                        justified_state
                            .validators()
                            .effective_balance(validator_index)
                            .unwrap_or_default()
                    })
                    .sum::<Gwei>(),
            );
        }

        Ok(head_weight < reorg_threshold)
    }

    fn update_builder_circuit_breaker(&mut self) {
        let current_slot = self.slot();

        let config = self.builder_circuit_breaker.config();

        if config.disabled || self.chain_config.phase_at_slot::<P>(current_slot) < Phase::Gloas {
            return;
        }

        if !self.is_forward_synced() {
            self.builder_circuit_breaker.skip_to(current_slot);
            return;
        }

        // Payload delivery can be decided in the next slot after its block was proposed
        let Some(last_slot) = current_slot.checked_sub(1) else {
            return;
        };

        let earliest_slot = last_slot.saturating_sub(P::SlotsPerEpoch::U64);

        if self.builder_circuit_breaker.evaluated_slot() < earliest_slot {
            self.builder_circuit_breaker.skip_to(earliest_slot);
        }

        let first_slot = self
            .builder_circuit_breaker
            .evaluated_slot()
            .saturating_add(1);

        if first_slot <= last_slot {
            self.evaluate_canonical_payloads_in(first_slot..=last_slot);
            self.builder_circuit_breaker.set_evaluated_slot(last_slot);
        }
    }

    /// Judges the canonical block of every slot in `slots`.
    ///
    /// A run of failures is only meaningful along a single chain, so blocks that lost the head race
    /// are not counted.
    fn evaluate_canonical_payloads_in(&mut self, slots: RangeInclusive<Slot>) {
        let attested_threshold = self.calculate_committee_fraction(ATTESTED_PERCENT);
        let current_slot = self.slot();

        for slot in slots {
            let outcome = self.canonical_payload_outcome(slot, attested_threshold);

            match self.builder_circuit_breaker.record_canonical_outcome::<P>(
                slot,
                outcome,
                current_slot,
            ) {
                Some(Trip::ConsecutiveWithheld(withheld_payloads)) => warn_with_peers!(
                    "builders withheld {withheld_payloads} payloads in a row, \
                     building payloads locally"
                ),
                Some(Trip::WithheldInEpoch(withheld_payloads)) => warn_with_peers!(
                    "builders withheld {withheld_payloads} payloads in the last epoch, \
                     building payloads locally"
                ),
                None => {}
            }
        }
    }

    /// Whether the builder that won the auction for the canonical block of `slot` revealed its
    /// payload in time.
    fn canonical_payload_outcome(&self, slot: Slot, attested_threshold: Gwei) -> PayloadOutcome {
        let Some(unfinalized_block) = self
            .unfinalized_block_before_or_at(slot)
            .filter(|unfinalized_block| unfinalized_block.slot() == slot)
        else {
            return PayloadOutcome::Unknown;
        };

        let chain_link = &unfinalized_block.chain_link;

        let Some(payload_bid) = chain_link.block.message().payload_bid() else {
            return PayloadOutcome::Unknown;
        };

        if payload_bid.builder_index == BUILDER_INDEX_SELF_BUILD {
            return PayloadOutcome::Unknown;
        }

        // A PTC majority voting the payload timely stands in for this node's own view: the reveal
        // was on time and this node was slow to see it.
        if self.is_payload_present_timely(chain_link.block_root)
            || self.payload_timeliness(chain_link.block_root, true)
        {
            return PayloadOutcome::Delivered;
        }

        // The network has attested the block, so we can blame the builder for not revealing it in time.
        if unfinalized_block.attesting_balances.pending >= attested_threshold {
            return PayloadOutcome::Withheld;
        }

        PayloadOutcome::Unknown
    }

    fn should_apply_proposer_boost(&self) -> bool {
        let Some(chain_link) = self.chain_link(self.proposer_boost_root) else {
            return false;
        };

        let parent_root = chain_link.parent_root();

        let Some(parent) = self.chain_link(parent_root) else {
            return false;
        };

        if parent.slot().saturating_add(1) < chain_link.slot() {
            return true;
        }

        let is_head_weak = match self.is_head_weak(parent_root) {
            Ok(is_head_weak) => is_head_weak,
            Err(error) => {
                warn_with_peers!("should apply proposer boost check failed: {error:?}");
                return false;
            }
        };

        if !is_head_weak {
            return true;
        }

        !self.exhibits_equivocation_on_blocks(
            chain_link.slot().saturating_sub(1),
            parent.block.message().proposer_index(),
            parent_root,
            |chain_link| {
                self.block_timeliness
                    .get(&chain_link.block_root)
                    .is_some_and(|timeliness| timeliness.before_payload_attestation_due)
            },
        )
    }

    fn is_valid_dependent_root(&self, chain_link: &ChainLink<P>, start_slot: Slot) -> bool {
        let root = chain_link.block_root;

        let has_child_in_epoch = self
            .unfinalized
            .values()
            .flatten()
            .any(|block| block.slot() >= start_slot && block.chain_link.parent_root() == root);

        has_child_in_epoch || root == self.head().block_root
    }

    fn should_wait_for_justified_state(&self, checkpoint: Checkpoint) -> bool {
        // The comparison with `self.anchor_epoch()` is needed for two reasons:
        // - All checkpoints in a genesis state have their `root` set to 0x00…00. In contrast, the
        //   fork choice store uses the root of the anchor block to construct the first justified
        //   checkpoint. The latter will almost never equal 0x00…00, but the anchor state should
        //   already be present in `Store.checkpoint_states`.
        // - If the anchor state is not a genesis state, all checkpoints in it are from epochs prior
        //   to the anchor epoch. The corresponding states cannot be computed because that would
        //   require data predating the anchor.
        checkpoint.epoch > self.anchor_epoch() && !self.contains_checkpoint_state(checkpoint)
    }

    fn is_block_from_prior_epoch(&self, chain_link: &ChainLink<P>) -> bool {
        chain_link.epoch() < self.current_epoch()
    }

    const fn is_previous_slot_payload_decision(
        &self,
        slot: Slot,
        payload_presence: PayloadPresence,
    ) -> bool {
        let is_previous_slot = slot.saturating_add(1) == self.slot();
        let is_payload_decision = matches!(
            payload_presence,
            PayloadPresence::Empty | PayloadPresence::Full
        );

        is_previous_slot && is_payload_decision
    }

    fn is_ancestor_of_boosted_block(&self, block: &UnfinalizedBlock<P>) -> bool {
        // > Boost is applied if ``root`` is an ancestor of ``proposer_boost_root``
        //
        // The call to `Store::contains_unfinalized_block` is needed because `consensus-spec-tests`
        // expects `proposer_boost_root` to be retained even when the corresponding block is pruned.
        //
        // The "unfinalized block" in the `expect` message refers to the boosted block,
        // not the `unfinalized_block` parameter.

        if self.contains_unfinalized_block(self.proposer_boost_root) {
            let ancestor = self
                .ancestor(self.proposer_boost_root, block.slot())
                .expect("every unfinalized block has an ancestor at every unfinalized slot");

            ancestor == block.block_root()
        } else {
            false
        }
    }

    /// Like [`get_weight`], but returns the full [`Score`] of a block including the tiebreaker.
    ///
    /// [`get_weight`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_weight
    fn score(
        &self,
        unfinalized_block: &UnfinalizedBlock<P>,
        parent: Option<BlockBalances>,
        proposer_boost: Gwei,
    ) -> Score {
        let parent_payload_presence = unfinalized_block.parent_payload_presence();

        // Since Gloas, when comparing two competing blocks,
        // first Score parameter is their parents' empty/full node score.
        // I.e. if parent with an empty payload has higher score than with full,
        // it does not matter if full node has a child with high score.
        // Remember, this is only used to choose one of two competing segments
        // by comparing two first blocks in those competing segments.
        // In-segment best block is selected in `unfinalized_head` method.
        let parent_attestation_score = if let Some(parent) = parent {
            if self.is_previous_slot_payload_decision(parent.slot, parent_payload_presence) {
                let should_extend = self.should_extend_payload(parent.block_root);

                match parent_payload_presence {
                    PayloadPresence::Full if should_extend => Gwei::MAX,
                    PayloadPresence::Empty if !should_extend => Gwei::MAX,
                    _ => 0,
                }
            } else {
                let parent_payload_verified = self.is_payload_verified(parent.block_root)
                    && !self.is_payload_invalid(parent.block_root);

                match parent_payload_presence {
                    PayloadPresence::Empty => {
                        let (parent_empty, _) = self.payload_weights(parent, proposer_boost);
                        parent_empty
                    }
                    PayloadPresence::Full if parent_payload_verified => {
                        let (_, parent_full) = self.payload_weights(parent, proposer_boost);
                        parent_full
                    }
                    PayloadPresence::Full | PayloadPresence::Pending => 0,
                }
            }
        } else {
            0
        };

        let attesting_balances = unfinalized_block.attesting_balances;
        let attestation_score = attesting_balances.pending;

        let proposer_score = if self.is_ancestor_of_boosted_block(unfinalized_block) {
            // > Boost proposer score if ``proposer_boost_root`` is set
            proposer_boost
        } else {
            // > Return only attestation score if ``proposer_boost_root`` is not set
            0
        };

        // > Ties broken by favoring block with lexicographically higher root
        let tiebreaker = unfinalized_block.block_root();

        (
            parent_attestation_score,
            attestation_score.saturating_add(proposer_score),
            tiebreaker,
        )
    }

    pub(crate) fn timely_proposer_score(&self) -> Gwei {
        self.calculate_committee_fraction(self.chain_config.proposer_score_boost)
    }

    /// [`get_ancestor`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#get_ancestor)
    ///
    /// This should never return `None` in normal operation, but the reasons for that are slightly
    /// different at each call site, so we call `Option::expect` every time we use this instead of
    /// changing the type.
    pub(crate) fn ancestor(&self, descendant_root: H256, ancestor_slot: Slot) -> Option<H256> {
        if let Some(location) = self.unfinalized_locations.get(&descendant_root).copied() {
            let descendant_segment = &self.unfinalized[&location.segment_id];

            let chain_link = self
                .segments_ending_with(descendant_segment, location.position)
                .find_map(|(segment, position)| segment.block_before_or_at(ancestor_slot, position))
                .map(|unfinalized_block| &unfinalized_block.chain_link)
                .or_else(|| self.finalized_before_or_at(ancestor_slot))?;

            return Some(chain_link.block_root);
        }

        assert!(
            self.finalized_indices.contains_key(&descendant_root),
            "Store::ancestor should only be called with roots of blocks known to be in the store",
        );

        self.finalized_before_or_at(ancestor_slot)
            .map(|chain_link| chain_link.block_root)
    }

    /// Roughly corresponds to [`get_shuffling_dependent_root`] from the Fork Choice specification.
    ///
    /// Computes the shuffling dependent root for `epoch` from the block tree (not from a
    /// post-state). Used to decide whether to apply the proposer score boost and to look up
    /// the accepted `SignedProposerPreferences` during execution payload bid validation.
    ///
    /// [`get_shuffling_dependent_root`]: https://github.com/ethereum/consensus-specs/pull/5374
    pub fn shuffling_dependent_root(&self, root: H256, epoch: Epoch) -> Option<H256> {
        self.ancestor(root, misc::compute_shuffling_dependent_slot::<P>(epoch))
    }

    #[must_use]
    pub fn proposer_preferences(
        &self,
        parent_block_root: H256,
        slot: Slot,
        proposer_index: ValidatorIndex,
    ) -> Option<&Arc<SignedProposerPreferences>> {
        let epoch = misc::compute_epoch_at_slot::<P>(slot);
        let dependent_root = self.shuffling_dependent_root(parent_block_root, epoch)?;

        self.accepted_proposer_preferences
            .get(&(dependent_root, slot, proposer_index))
    }

    #[must_use]
    pub fn common_ancestor(&self, a_root: H256, b_root: H256) -> Option<&ChainLink<P>> {
        itertools::merge_join_by(
            self.chain_ending_with(a_root),
            self.chain_ending_with(b_root),
            |a, b| a.slot().cmp(&b.slot()).reverse(),
        )
        .find_map(|either_or_both| match either_or_both {
            EitherOrBoth::Both(a, b) => core::ptr::eq(a, b).then_some(a),
            _ => None,
        })
    }

    fn justified_state(&self) -> &BeaconState<P> {
        self.checkpoint_states
            .get(&self.justified_checkpoint)
            .expect(
                "the waiting mechanism in the mutator combined with the checks in \
                 Store::validate_block should ensure that the justified state exists",
            )
    }

    pub fn contains_checkpoint_state(&self, checkpoint: Checkpoint) -> bool {
        self.checkpoint_states.contains_key(&checkpoint)
    }

    pub fn checkpoint_state(&self, checkpoint: Checkpoint) -> Option<&Arc<BeaconState<P>>> {
        self.checkpoint_states.get(&checkpoint)
    }

    pub fn insert_checkpoint_state(&mut self, checkpoint: Checkpoint, state: Arc<BeaconState<P>>) {
        self.checkpoint_states
            .insert(checkpoint, state)
            .expect_none(
                "the state corresponding to a particular checkpoint should only be inserted once; \
                 the mutator should only spawn one CheckpointStateTask per checkpoint",
            )
    }

    /// [`get_safe_execution_payload_hash`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/fork_choice/safe-block.md#get_safe_execution_payload_hash)
    ///
    /// Uses the block confirmed by the Fast Confirmation Rule if it is enabled.
    #[must_use]
    pub fn safe_execution_payload_hash(&self) -> ExecutionBlockHash {
        if self.store_config.fast_confirmation {
            return self.fast_confirmed_execution_payload_hash();
        }

        self.justified_chain_link()
            .map(Self::checkpoint_execution_payload_hash)
            .unwrap_or_default()
    }

    /// [`get_safe_execution_block_hash`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/gloas/fast-confirmation.md#modified-get_safe_execution_block_hash)
    /// from the Fast Confirmation Rule.
    ///
    /// Falls back to the finalized block if, since [`get_latest_confirmed`] last ran, the confirmed
    /// block has been pruned, finality has advanced past it, or the head has moved to a chain that
    /// does not contain it. `get_latest_confirmed` would revert to the finalized block in all of
    /// those cases. Until then, reporting the confirmed block would make the safe block older than
    /// the finalized one or put it outside the chain of the head. Execution clients reject such
    /// forkchoice states.
    ///
    /// [`get_latest_confirmed`]: https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.4/specs/phase0/fast-confirmation.md#get_latest_confirmed
    #[must_use]
    pub fn fast_confirmed_execution_payload_hash(&self) -> ExecutionBlockHash {
        let finalized = self.last_finalized();
        let confirmed_root = self.fast_confirmation.confirmed_root;

        let safe_block = self
            .chain_link(confirmed_root)
            .filter(|confirmed| {
                confirmed.slot() >= finalized.slot()
                    && self.ancestor(self.head().block_root, confirmed.slot())
                        == Some(confirmed_root)
            })
            .unwrap_or(finalized);

        Self::checkpoint_execution_payload_hash(safe_block)
    }

    // In Post-Gloas phases, block being finalized does not guarantee that the block hash in payload bid
    // corresponds to valid execution block hash. Block may have empty payload status.
    #[must_use]
    pub fn finalized_execution_payload_hash(&self) -> ExecutionBlockHash {
        Self::checkpoint_execution_payload_hash(self.last_finalized())
    }

    #[must_use]
    fn checkpoint_execution_payload_hash(chain_link: &ChainLink<P>) -> ExecutionBlockHash {
        let block = chain_link.block.message();

        if let Some(body_with_payload_bid) = block.body().with_payload_bid() {
            return body_with_payload_bid
                .execution_payload_bid()
                .parent_block_hash;
        }

        block
            .body()
            .with_execution_payload()
            .map(|body| body.execution_payload().block_hash())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn finalized_validators(&self) -> Box<dyn SszValidatorList> {
        self.last_finalized().state(self).validators().clone_boxed()
    }

    pub fn validate_block(
        &self,
        block: &Arc<SignedBeaconBlock<P>>,
        state_root_policy: StateRootPolicy,
        data_availability_policy: DataAvailabilityPolicy,
        execution_engine: impl ExecutionEngine<P> + Send,
        mut verifier: impl Verifier + Send,
    ) -> Result<BlockAction<P>> {
        let cached = OnceCell::new();

        let state_fn = || {
            cached
                .get_or_init(|| {
                    self.state_cache.before_or_at_slot(
                        self,
                        block.message().parent_root(),
                        block.message().slot(),
                    )
                })
                .clone()
        };

        self.validate_block_with_custom_state_transition(BlockItem::unverified(block.clone_arc()), data_availability_policy, state_fn, |block, parent| {
            // > Make a copy of the state to avoid mutability issues
            let mut state = state_fn()
                .unwrap_or_else(|| {
                    if Feature::WarnOnStateCacheSlotProcessing.is_enabled() && self.is_forward_synced()
                    {
                        let block_root = block.item.message().hash_tree_root();

                        // `Backtrace::force_capture` can be costly and a warning may be excessive,
                        // but this is controlled by a `Feature` that should be disabled by default.
                        warn_with_peers!(
                            "processing slots for beacon state not found in state cache before state transition \
                            (block root: {block_root:?}, parent block root: {:?}, from slot {} to {})\n{}",
                            parent.block_root,
                            parent.slot(),
                            block.item.message().slot(),
                            Backtrace::force_capture(),
                        );
                    }

                    parent.state(self)
                });

            // This validation was removed from Capella in `consensus-specs` v1.4.0-alpha.0.
            // See <https://github.com/ethereum/consensus-specs/pull/3232>.
            // It is unclear when modifications to fork choice logic should come into effect.
            // We check the phase of the block rather than the current slot.
            if block.item.phase() < Phase::Capella {
                // > [New in Bellatrix]
                //
                // The Fork Choice specification does this after the state transition.
                // We don't because that would require keeping around a clone of the pre-state.
                if let Some(body) = block
                    .item
                    .message()
                    .body()
                    .with_execution_payload()
                    .filter(|body| predicates::is_merge_transition_block(&state, *body))
                {
                    match validate_merge_block(&self.chain_config, &block.item, body, &execution_engine)?
                    {
                        PartialBlockAction::Accept => {}
                        PartialBlockAction::Ignore => return Ok((state, Some(BlockAction::Ignore(false)))),
                    }
                }
            }

            if block.base_signature_status.is_verified() {
                verifier.set_option(VerifierOption::SkipBlockRootSignature);
            }

            // > Check the block is valid and compute the post-state
            combined::custom_state_transition(
                &self.chain_config,
                &self.pubkey_cache,
                state.make_mut(),
                &block.item,
                ProcessSlots::IfNeeded,
                state_root_policy,
                execution_engine,
                verifier,
                NullSlotReport,
            )?;

            Ok((state, None))
        })
    }

    #[instrument(level = "debug", skip_all)]
    #[expect(clippy::too_many_lines)]
    fn validate_gossip_rules(
        &self,
        mut block: BlockItem<P>,
        block_root: H256,
        state_for_signature: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
    ) -> Result<Either<BlockItem<P>, BlockAction<P>>> {
        // Skip blocks that are already known.
        if self.contains_block(block_root) {
            return Ok(Either::Right(BlockAction::Ignore(true)));
        }

        // > Blocks cannot be in the future.
        // > If they are, their consideration must be delayed until the are in the past.
        if block.item.message().slot()
            > self
                .slot()
                .saturating_add(self.chain_config.max_gossip_future_slots())
        {
            return Ok(Either::Right(BlockAction::Ignore(false)));
        }

        if self.slot() < block.item.message().slot() {
            return Ok(Either::Right(BlockAction::DelayUntilSlot(block)));
        }

        // > Check that block is later than the finalized epoch slot
        //
        // This is redundant but may be faster than loading the parent block.
        if block.item.message().slot() <= self.finalized_slot() {
            return Ok(Either::Right(BlockAction::Ignore(false)));
        }

        if let SignedBeaconBlock::Izar(izar_block) = block.item.as_ref() {
            let body = &izar_block.message.body;

            // > [REJECT] The block's signature counts are within the limits
            ensure!(
                izar::has_valid_signature_counts(body),
                Error::<P>::BlockWithInvalidSignatureCounts { block_root },
            );

            // > [REJECT] Each attestation has one signature for each set aggregation bit
            ensure!(
                IntoIterator::into_iter(&body.attestations).all(|attestation| {
                    attestation.signature.len() == attestation.aggregation_bits.count_ones()
                }),
                Error::<P>::BlockAttestationWithWrongSignatureCount { block_root },
            );

            // > [REJECT] Each attester slashing has one signature for each attesting index
            ensure!(
                IntoIterator::into_iter(&body.attester_slashings).all(|attester_slashing| {
                    [
                        &attester_slashing.attestation_1,
                        &attester_slashing.attestation_2,
                    ]
                    .into_iter()
                    .all(|attestation| {
                        attestation.signature.len() == attestation.attesting_indices.len()
                    })
                }),
                Error::<P>::BlockAttesterSlashingWithWrongSignatureCount { block_root },
            );
        }

        if !block.base_signature_status.is_verified() {
            let state = state_for_signature().unwrap_or_else(|| self.head().state(self));
            let proposer_index = block.item.message().proposer_index();

            // # [REJECT] The proposer signature is valid
            // Slots are not preprocessed here, so manual signing_root calculation is required
            // to correctly handle hard-forks
            let epoch = misc::compute_epoch_at_slot::<P>(block.item.message().slot());
            let fork_version = self.chain_config.version_at_epoch(epoch);

            let domain = misc::compute_domain(
                &self.chain_config,
                DOMAIN_BEACON_PROPOSER,
                Some(fork_version),
                Some(state.genesis_validators_root()),
            );

            if let SignedBeaconBlock::Izar(izar_block) = block.item.as_ref() {
                match izar::validator_pubkey(&*state, proposer_index) {
                    Ok(pubkey) => {
                        izar::verify_signature(
                            &pubkey,
                            &izar::compute_signing_root(&izar_block.message, domain),
                            &izar_block.signature,
                            SignatureKind::Block,
                        )
                        .context(Error::<P>::BlockWithoutValidProposerSignature { block_root })?;

                        block = block.into_base_verified();
                    }
                    Err(error) => debug_with_peers!(
                        "unable to verify block {block_root:?} signature for gossip validation: {error:?}"
                    ),
                }
            } else {
                let pubkey = accessors::public_key(&state, proposer_index)
                    .inspect_err(|error| {
                        debug_with_peers!(
                            "unable to verify block {block_root:?} signature for gossip validation: {error:?}"
                        )
                    })
                    .ok()
                    .and_then(|pubkey| self.pubkey_cache.get(pubkey));

                if let Some(pubkey) = pubkey {
                    let signing_root = misc::compute_signing_root(block.item.message(), domain);

                    SingleVerifier
                        .verify_singular(
                            signing_root,
                            block.item.signature(),
                            pubkey,
                            SignatureKind::Block,
                        )
                        .context(Error::<P>::BlockWithoutValidProposerSignature { block_root })?;

                    block = block.into_base_verified();
                } else {
                    debug_with_peers!(
                        "unable to verify block {block_root:?} signature for gossip validation: pubkey not found in cache"
                    );
                }
            }
        }

        // > Parent block must be known
        let parent_root = block.item.message().parent_root();

        let Some(parent) = self.chain_link(parent_root) else {
            // # [REJECT] The block's parent passes validation
            ensure!(
                !self.rejected_block_roots.contains(&parent_root),
                Error::<P>::BlockParentRejectedBlock {
                    block: block.item.clone_arc()
                },
            );

            return Ok(Either::Right(BlockAction::DelayUntilParent(block)));
        };

        // > Check block is a descendant of the finalized block at the checkpoint finalized slot
        //
        // # [REJECT] The current finalized_checkpoint is an ancestor of block
        // -- i.e. get_checkpoint_block(store, block.parent_root, store.finalized_checkpoint.epoch) == store.finalized_checkpoint.root.
        //
        // A parent at or after the finalized slot descends from the finalized block,
        // because orphans are pruned as soon as possible.
        // A parent before the finalized slot is its own ancestor at that slot,
        // so it must be the finalized block itself.
        ensure!(
            parent.slot() >= self.finalized_slot() || parent_root == self.finalized_checkpoint.root,
            Error::<P>::BlockNotADescendantOfFinalized {
                block: block.item.clone_arc(),
            },
        );

        // > [New in Gloas:EIP8560]
        // # [REJECT] The block contains no attester slashings
        ensure!(
            block.item.phase().allows_attester_slashings()
                || block
                    .item
                    .message()
                    .body()
                    .combined_attester_slashings()
                    .next()
                    .is_none(),
            Error::<P>::BlockWithAttesterSlashings {
                block: block.item.clone_arc(),
            },
        );

        Ok(Either::Left(block))
    }

    pub fn validate_block_for_gossip(
        &self,
        block: BlockItem<P>,
        state_for_signature: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
        state_transition_for_gossip: impl FnOnce(&ChainLink<P>) -> Result<Option<BlockAction<P>>>,
    ) -> Result<Option<BlockAction<P>>> {
        let block_root = block.item.message().hash_tree_root();

        if self.blacklisted_blocks.contains(&block_root) {
            bail!("blacklisted beacon block: (block root: {block_root:?})");
        }

        let block_or_action = self.validate_gossip_rules(block, block_root, state_for_signature)?;

        let block = match block_or_action {
            Either::Left(block_item) => block_item,
            Either::Right(action) => return Ok(Some(action)),
        };

        // > Parent block must be known
        let Some(parent) = self.chain_link(block.item.message().parent_root()) else {
            return Ok(Some(BlockAction::DelayUntilParent(block)));
        };

        // > Check the block is valid and compute the post-state
        state_transition_for_gossip(parent)
    }

    #[instrument(level = "debug", skip_all)]
    #[expect(clippy::too_many_lines)]
    pub fn validate_block_with_custom_state_transition(
        &self,
        block: BlockItem<P>,
        data_availability_policy: DataAvailabilityPolicy,
        state_for_signature: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
        state_transition: impl FnOnce(
            &BlockItem<P>,
            &ChainLink<P>,
        ) -> Result<(Arc<BeaconState<P>>, Option<BlockAction<P>>)>,
    ) -> Result<BlockAction<P>> {
        let block_root = block.item.message().hash_tree_root();
        let parent_root = block.item.message().parent_root();

        if self.blacklisted_blocks.contains(&block_root) {
            bail!("blacklisted beacon block: (block root: {block_root:?})");
        }

        let block_or_action = self.validate_gossip_rules(block, block_root, state_for_signature)?;

        let block = match block_or_action {
            Either::Left(block_item) => block_item,
            Either::Right(action) => return Ok(action),
        };

        // > Parent block must be known
        let Some(parent) = self.chain_link(parent_root) else {
            return Ok(BlockAction::DelayUntilParent(block));
        };

        let parent_payload_presence =
            PayloadPresence::of_parent(block.item.message(), parent.block.message());

        // > If this block builds on the parent's full payload, that payload must
        // > have been verified by on_execution_payload_envelope
        if parent_payload_presence.is_full() && !self.is_payload_verified(parent_root) {
            return Ok(BlockAction::DelayUntilPayload(block));
        }

        if block.item.message().slot() == self.slot() {
            self.mark_current_slot_block_in_processing(block_root, block.item.message().slot());
        }

        let started_at = std::time::Instant::now();

        // > Check the block is valid and compute the post-state
        //
        // Without a verified proposer signature the failure may lie in the signature alone.
        let base_signature_verified = block.base_signature_status.is_verified();

        let (state, block_action) = state_transition(&block, parent).map_err(|error| {
            if base_signature_verified {
                error
            } else {
                error.context(Error::<P>::BlockWithoutValidProposerSignature { block_root })
            }
        })?;

        features::log!(
            LogBlockProcessingTime,
            "block {block_root:?} state transition performed in {:?} ms",
            started_at.elapsed().as_millis(),
        );

        if let Some(action) = block_action {
            return Ok(action);
        }

        // Start from Gloas, block can be imported without data availability check
        if self.should_check_data_availability_at_slot(block.item.message().slot())
            && !state.is_post_gloas()
            && data_availability_policy.check()
        {
            let _span = debug_span!("validate_block_data_availability_check");

            if state.phase().is_peerdas_activated() {
                let missing_indices = self.indices_of_missing_data_columns(&block.item);

                if !missing_indices.is_empty() {
                    let available_columns_count = self
                        .sampling_columns_count()
                        .saturating_sub(missing_indices.len());

                    let can_import_with_reconstruction_promise = self.is_forward_synced() &&
                        available_columns_count.saturating_mul(2) >= P::NumberOfColumns::USIZE &&
                        // avoid importing blocks without triggering reconstruction
                        self.is_sidecars_construction_started(&block_root);

                    debug_with_peers!(
                        "can import with reconstruction promise: {can_import_with_reconstruction_promise} \
                        for {block_root:?}, available_columns: {available_columns_count}, \
                        is_sidecars_reconstruction_started: {}, is_forward_synced: {}",
                        self.is_sidecars_construction_started(&block_root),
                        self.is_forward_synced(),
                    );

                    if !can_import_with_reconstruction_promise {
                        return Ok(BlockAction::DelayUntilBlobs(block, state));
                    }
                }
            } else if !self.indices_of_missing_blobs(&block.item).is_empty() {
                return Ok(BlockAction::DelayUntilBlobs(block, state));
            }
        }

        let slashings_span = debug_span!("validate_block_validate_attester_slashing");

        let attester_slashing_results = block
            .item
            .message()
            .body()
            .combined_attester_slashings()
            .map(|attester_slashing| {
                self.validate_attester_slashing(&attester_slashing, AttesterSlashingOrigin::Block)
            })
            .collect();

        drop(slashings_span);

        let justified_checkpoint = state.current_justified_checkpoint();
        let finalized_checkpoint = state.finalized_checkpoint();

        // TODO(Grandine Team): Optimize computation of unrealized checkpoints.
        //                      Unrealized checkpoints must be computed for every block,
        //                      but `process_justification_and_finalization` is slow.
        //                      Lighthouse has a check that avoids calling it 1/3 of the time.
        //                      Calculating balances incrementally is probably a better way to do it,
        //                      as it would make `process_justification_and_finalization` nearly free.
        //                      Specializing the `statistics` functions might help too.
        // > Eagerly compute unrealized justification and finality
        let (unrealized_justified_checkpoint, unrealized_finalized_checkpoint) = {
            let _span = debug_span!("validate_block_process_justification_and_finalization");
            let mut state = state.clone_arc();

            // > Pull up the post-state of the block to the next epoch boundary
            combined::process_justification_and_finalization(state.make_mut())?;

            let justified = state.current_justified_checkpoint();
            let finalized = state.finalized_checkpoint();

            (justified, finalized)
        };

        let payload_status = Self::initial_payload_status(
            &state,
            Some(parent),
            parent_payload_presence,
            self.is_block_invalid(parent.block_root),
            self.empty_node_payload_status(parent.block_root),
        );

        let chain_link = ChainLink {
            block_root,
            block: block.item.clone_arc(),
            state: Some(state),
            current_justified_checkpoint: justified_checkpoint,
            finalized_checkpoint,
            unrealized_justified_checkpoint,
            unrealized_finalized_checkpoint,
            payload_status,
            parent_payload_presence,
        };

        // Ensure that the new justified state is present in the store when
        // `Store::update_balances_after_justification` is executed. This prevents the problem
        // described in <https://github.com/ethereum/consensus-specs/issues/1887>.
        if self.should_wait_for_justified_state(justified_checkpoint) {
            return Ok(BlockAction::WaitForJustifiedState(
                chain_link,
                attester_slashing_results,
                justified_checkpoint,
            ));
        }

        // > If the block is from a prior epoch, apply the realized values
        if self.is_block_from_prior_epoch(&chain_link)
            && self.should_wait_for_justified_state(unrealized_justified_checkpoint)
        {
            return Ok(BlockAction::WaitForJustifiedState(
                chain_link,
                attester_slashing_results,
                unrealized_justified_checkpoint,
            ));
        }

        // > Add new block to the store
        //
        // > Add new state for this block to the store
        Ok(BlockAction::Accept(chain_link, attester_slashing_results))
    }

    #[expect(clippy::too_many_lines)]
    pub fn validate_execution_payload_bid(
        &self,
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        origin: &ExecutionPayloadBidOrigin,
        received_before_payload_attestation_deadline: bool,
    ) -> Result<ExecutionPayloadBidAction<P>> {
        let bid = payload_bid.message();
        let builder_index = bid.builder_index;

        // Deviation from the spec: a self-build bid is included in a block by the proposer that
        // built the payload and is never broadcast, so one arriving here is unsigned, forgeable and
        // of no use to anyone.
        ensure!(
            builder_index != BUILDER_INDEX_SELF_BUILD,
            Error::<P>::ExecutionPayloadBidSelfBuild { payload_bid }
        );

        // > off-protocol payment is disallowed to gossip via p2p and API, the `bid.execution_payment` MUST be zero
        ensure!(
            bid.execution_payment == 0,
            Error::<P>::ExecutionPayloadBidOffProtocolPaymentDisallowed { payload_bid }
        );

        // > The bid's block hash is not equal to its parent block hash
        ensure!(
            bid.block_hash != bid.parent_block_hash,
            Error::<P>::ExecutionPayloadBidBlockHashEqualsParent { payload_bid }
        );

        // > the `bid.slot` is the current slot or the next slot
        if bid.slot < self.slot() || bid.slot > self.slot().saturating_add(1) {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "`bid.slot` is neither the current slot nor the next slot",
            ));
        }

        // > [IGNORE] The bid is received after the payload attestation deadline of the previous slot
        //
        // The arrival time decides, not the store tick.
        // Pre-Gloas slots have no tick at `PAYLOAD_ATTESTATION_DUE_BPS`.
        if received_before_payload_attestation_deadline {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "the bid is received before the payload attestation deadline of the previous slot",
            ));
        }

        // > Verify commitments are under limit
        let bid_epoch = misc::compute_epoch_at_slot::<P>(bid.slot);
        let in_bid = bid.blob_kzg_commitments.len();
        let maximum = self
            .chain_config
            .get_blob_schedule_entry(bid_epoch)
            .max_blobs_per_block;
        ensure!(
            in_bid <= maximum,
            Error::<P>::TooManyBlobKzgCommitments { maximum, in_bid }
        );

        // > [IGNORE] This is the highest value bid seen for the slot and parent
        //
        // Repeated in `Store::apply_execution_payload_bid`.
        if self.is_bid_value_not_highest(bid) {
            return Ok(ExecutionPayloadBidAction::Ignore(BID_NOT_HIGHEST_VALUE));
        }

        let Some(parent) = self.chain_link(bid.parent_block_root) else {
            return Ok(ExecutionPayloadBidAction::Ignore(
                "`bid.parent_block_root` is not the root of a known beacon block in fork choice",
            ));
        };

        // > The bid is for a higher slot than its parent block -- i.e. validate that `bid.slot`
        // is greater than the slot of the block with root `bid.parent_block_root`.
        let parent_slot = parent.slot();
        ensure!(
            bid.slot > parent_slot,
            Error::<P>::ExecutionPayloadBidSlotNotGreaterThanParent {
                bid_slot: bid.slot,
                parent_slot,
            }
        );

        // > The bid is compatible with the current head branch, i.e. `is_bid_compatible_with_head(store, bid)` returns `True`.
        //
        // Checked before the parent state is loaded, unlike in the spec, because it needs no state.
        if !self.is_bid_compatible_with_head(bid) {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "the bid is not compatible with the current head branch",
            ));
        }

        let parent_state = parent.state(self);

        // > The bid's slot is within the parent's proposer lookahead
        if bid_epoch
            > accessors::get_current_epoch(&parent_state).saturating_add(P::MinSeedLookahead::U64)
        {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "the bid's slot is outside the parent's proposer lookahead",
            ));
        }

        // > the `SignedProposerPreferences` where `preferences.proposal_slot` is equal to `bid.slot` has been seen.
        let Some(dependent_root) = self.shuffling_dependent_root(bid.parent_block_root, bid_epoch)
        else {
            return Ok(ExecutionPayloadBidAction::Ignore(
                "shuffling dependent root unavailable for bid validation",
            ));
        };
        let proposer_index = accessors::get_beacon_proposer_index_at_slot(
            &self.chain_config,
            &parent_state,
            bid.slot,
        )?;

        let Some(proposer_preference) =
            self.accepted_proposer_preferences
                .get(&(dependent_root, bid.slot, proposer_index))
        else {
            return Ok(ExecutionPayloadBidAction::Ignore(
                "no `SignedProposerPreferences` for `bid.slot` has been seen",
            ));
        };

        // > `bid.fee_recipient` matches the `fee_recipient` from the proposer's `SignedProposerPreferences` associated with `bid.slot`.
        if bid.fee_recipient != proposer_preference.message().fee_recipient {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "`bid.fee_recipient` does not match the `fee_recipient` from the proposer's `SignedProposerPreferences` associated with `bid.slot`",
            ));
        }

        // > the `bid.parent_block_hash` is the block hash of a known execution payload in fork choice
        let Some(parent_gas_limit) = self
            .unfinalized_chain_link_by_execution_block_hash(bid.parent_block_hash)
            .and_then(|chain_link| chain_link.block.execution_gas_limit())
        else {
            return Ok(ExecutionPayloadBidAction::Ignore(
                "`bid.parent_block_hash` is not the block hash of a known execution payload in fork choice",
            ));
        };

        // > Check `is_gas_limit_target_compatible(parent_gas_limit, bid.gas_limit, target_gas_limit)` is True.
        //
        // `parent_gas_limit` is the `gas_limit` of the execution payload identified by
        // `bid.parent_block_hash`, which is committed to by the bid of the block that carries it
        // (envelopes must match their bid's `gas_limit`). This is not necessarily the payload of
        // `bid.parent_block_root`: a bid may build on the parent's parent payload when the parent
        // block's payload was withheld. Pre-Gloas blocks carry the payload itself.
        if !predicates::is_gas_limit_target_compatible(
            parent_gas_limit,
            bid.gas_limit,
            proposer_preference.message().target_gas_limit,
        ) {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "bid gas_limit is not compatible with target_gas_limit",
            ));
        }

        // > `bid.prev_randao` is the correct RANDAO mix - i.e. validate that
        // `bid.prev_randao == get_randao_mix(parent_state, get_current_epoch(parent_state))`.
        let epoch = accessors::get_current_epoch(&parent_state);
        let prev_randao = accessors::get_randao_mix(&parent_state, epoch);
        ensure!(
            bid.prev_randao == prev_randao,
            Error::<P>::ExecutionPayloadBidPrevRandaoIncorrect {
                bid_prev_randao: Box::new(bid.prev_randao),
                prev_randao: Box::new(prev_randao),
            }
        );

        let Ok(state) = self.state_cache.state_at_slot(
            &self.pubkey_cache,
            self,
            bid.parent_block_root,
            bid.slot,
        ) else {
            return Ok(ExecutionPayloadBidAction::Ignore(
                "fail to preprocess beacon state for bid validation",
            ));
        };

        let Some(post_gloas_state) = state.post_gloas() else {
            return Ok(ExecutionPayloadBidAction::Unusable("state pre-gloas"));
        };

        let builder = post_gloas_state.builders().get(builder_index)?;

        // > The builder version is `PAYLOAD_BUILDER_VERSION`
        ensure!(
            builder.version == PAYLOAD_BUILDER_VERSION,
            Error::ExecutionPayloadBidBuilderVersionMismatch {
                payload_bid,
                builder_version: builder.version,
                expected: PAYLOAD_BUILDER_VERSION,
            }
        );

        // > the `bid.builder_index` is a valid/active builder index
        let current_epoch = accessors::get_current_epoch(&state);
        ensure!(
            predicates::is_active_builder(builder, state.finalized_checkpoint().epoch),
            Error::ExecutionPayloadBidBuilderInactive {
                payload_bid,
                epoch: current_epoch
            }
        );

        // > [IGNORE] The builder has not reached its bid limit for this slot and parent
        //
        // Repeated in `Store::apply_execution_payload_bid`, which also decides what to do with bids
        // past the limit. Bid counts only grow, so a bid past the limit here will be past it there.
        //
        // > *Note*: The proposer for `bid.slot` SHOULD consider higher-value bids from a
        // > builder for its block regardless of how many bids it has already seen from that
        // > builder for the same slot and parent.
        //
        // The bid is ignored here only if it would not be kept for the proposer either.
        // The node does not know whether it serves the proposer, so it keeps such bids regardless.
        let builder_bids = self.builder_bids(bid);
        let bid_limit = accessors::get_builder_bid_limit(post_gloas_state, builder_index)?;
        let bid_count = builder_bids.map_or(0, |builder_bids| builder_bids.count);
        let is_past_bid_limit = bid_count >= bid_limit;

        if is_past_bid_limit
            && builder_bids
                .is_some_and(|builder_bids| bid.value <= builder_bids.best.message().value)
        {
            return Ok(ExecutionPayloadBidAction::Ignore(BID_LIMIT_REACHED));
        }

        // > the `bid.value` is less or equal than the builder's excess balance
        if !predicates::can_builder_cover_bid(post_gloas_state, builder_index, bid.value)? {
            return Ok(ExecutionPayloadBidAction::Unusable(
                "`bid.value` exceeds the builder's excess balance",
            ));
        }

        // > The parent's payload does not try to exit the builder
        if bid.parent_block_hash == post_gloas_state.latest_execution_payload_bid().block_hash {
            let parent_payload_exits_builder = self
                .cached_execution_payload_envelope_by_root(bid.parent_block_root)
                .is_some_and(|envelope| {
                    is_builder_exiting(builder, envelope.message().execution_requests())
                });

            if parent_payload_exits_builder {
                return Ok(ExecutionPayloadBidAction::Unusable("builder may exit"));
            }
        }

        // BLS verification would decompress the padded XMSS keys of a PQ state as BLS keys.
        ensure!(
            (payload_bid.phase() == Phase::Izar) == state.is_post_izar(),
            Error::<P>::InvalidExecutionPayloadBidSignature { payload_bid },
        );

        if origin.verify_signatures() {
            // > `signed_execution_payload_bid.signature` is valid builder's signature
            let result = match payload_bid.signature() {
                SignatureRef::Bls(signature) => {
                    let pubkey = self.pubkey_cache.get_or_insert(builder.pubkey)?;

                    bid.verify(&self.chain_config, &state, signature, pubkey)
                }
                SignatureRef::Xmss(signature) => {
                    izar::builder_pubkey(post_gloas_state, builder_index).and_then(|public_key| {
                        bid.verify_xmss(&self.chain_config, &state, signature, &public_key)
                    })
                }
            };

            if let Err(error) = result {
                // Deviation from the spec: a bid past the limit with an invalid signature is
                // rejected, not ignored. `consensus-specs` checks the limit before the signature,
                // but the signature is verified here to keep bids past the limit for the proposer.
                // Ignoring them would let peers force signature checks without being penalized.
                bail!(
                    error.context(Error::<P>::InvalidExecutionPayloadBidSignature { payload_bid })
                );
            }
        }

        Ok(ExecutionPayloadBidAction::Accept {
            payload_bid,
            bid_limit,
        })
    }

    fn builder_bids(&self, bid: &ExecutionPayloadBid<P>) -> Option<&BuilderBids<P>> {
        self.accepted_payload_bids.get(&bid.slot)?.get(&(
            bid.builder_index,
            bid.parent_block_hash,
            bid.parent_block_root,
        ))
    }

    fn is_bid_value_not_highest(&self, bid: &ExecutionPayloadBid<P>) -> bool {
        self.accepted_payload_bids
            .get(&bid.slot)
            .is_some_and(|bids| is_bid_value_not_highest(bids, bid))
    }

    pub fn validate_proposer_preferences(
        &self,
        signed_preferences: Arc<SignedProposerPreferences>,
        origin: &ProposerPreferencesOrigin,
    ) -> Result<ProposerPreferencesAction> {
        let preferences = signed_preferences.message();
        let validator_index = preferences.validator_index;
        let proposal_slot = preferences.proposal_slot;
        let dependent_root = preferences.dependent_root;

        // [IGNORE] proposal_slot is within the proposer lookahead
        let current_epoch = misc::compute_epoch_at_slot::<P>(self.slot());
        let proposal_epoch = misc::compute_epoch_at_slot::<P>(proposal_slot);

        if proposal_epoch < current_epoch
            || proposal_epoch > current_epoch.saturating_add(P::MinSeedLookahead::U64)
        {
            return Ok(ProposerPreferencesAction::Ignore(false));
        }

        // [IGNORE] The proposal epoch is after the Gloas upgrade
        if proposal_epoch < self.chain_config.gloas_fork_epoch {
            return Ok(ProposerPreferencesAction::Ignore(false));
        }

        // > [New in PQ:EIP8558]
        // > [IGNORE] The proposal epoch is not the upgrade epoch, whose proposers the
        // > upgrade draws again from the state at its start
        if proposal_epoch == self.chain_config.izar_fork_epoch && proposal_epoch != GENESIS_EPOCH {
            return Ok(ProposerPreferencesAction::Ignore(false));
        }

        // [IGNORE] proposal_slot has not already passed
        if proposal_slot <= self.slot() {
            return Ok(ProposerPreferencesAction::Ignore(false));
        }

        // [IGNORE] The block with root preferences.dependent_root has been seen
        let Some(dependent_chain_link) = self.chain_link(dependent_root) else {
            return Ok(ProposerPreferencesAction::DelayUntilBlock(
                signed_preferences,
            ));
        };

        let lookahead_epoch = proposal_epoch.saturating_sub(P::MinSeedLookahead::U64);
        let lookahead_start_slot = misc::compute_start_slot_at_epoch::<P>(lookahead_epoch);

        // [REJECT] The dependent block's slot is not after the shuffling dependent slot
        ensure!(
            dependent_chain_link.slot()
                <= misc::compute_shuffling_dependent_slot::<P>(proposal_epoch),
            Error::<P>::InvalidProposerPreferencesDependentRoot { signed_preferences },
        );

        // _[IGNORE]_ `is_valid_dependent_root(store, preferences.dependent_root, epoch)` returns
        // `True`, where `epoch` is `compute_epoch_at_slot(preferences.proposal_slot) - MIN_SEED_LOOKAHEAD`.
        if !self.is_valid_dependent_root(dependent_chain_link, lookahead_start_slot) {
            return Ok(ProposerPreferencesAction::Ignore(false));
        }

        // _[REJECT]_ `is_valid_proposal_slot(state, preferences)` returns `True`, where
        // `state` is the checkpoint state at the epoch
        // `compute_epoch_at_slot(preferences.proposal_slot) - MIN_SEED_LOOKAHEAD` and the root
        // `preferences.dependent_root`.
        let Ok(state) = self.state_cache.state_at_slot(
            &self.pubkey_cache,
            self,
            dependent_root,
            lookahead_start_slot,
        ) else {
            return Ok(ProposerPreferencesAction::Ignore(false));
        };

        ensure!(
            accessors::is_valid_proposal_slot::<P>(&state, preferences),
            Error::<P>::InvalidProposerPreferencesProposalSlot { signed_preferences }
        );

        //  _[IGNORE]_ The `signed_proposer_preferences` is the first valid message seen
        // for the tuple `(preferences.dependent_root, preferences.proposal_slot, preferences.validator_index)`
        if let Some(accepted) = self.accepted_proposer_preferences.get(&(
            dependent_root,
            proposal_slot,
            validator_index,
        )) {
            return Ok(ProposerPreferencesAction::Ignore(
                accepted.message() == preferences,
            ));
        }

        // [REJECT] signed_proposer_preferences.signature is valid with respect to the validator's public key
        // BLS verification would decompress the padded XMSS keys of a PQ state as BLS keys.
        ensure!(
            (signed_preferences.phase() == Phase::Izar) == state.is_post_izar(),
            Error::<P>::InvalidProposerPreferencesSignature { signed_preferences },
        );

        if origin.verify_signatures() {
            let result = match signed_preferences.signature() {
                SignatureRef::Bls(signature) => {
                    let validator = state.validators().get(validator_index)?;
                    let pubkey = self.pubkey_cache.get_or_insert(validator.pubkey)?;

                    preferences.verify(&self.chain_config, &state, signature, pubkey)
                }
                SignatureRef::Xmss(signature) => izar::validator_pubkey(&state, validator_index)
                    .and_then(|public_key| {
                        preferences.verify_xmss(&self.chain_config, &state, signature, &public_key)
                    }),
            };

            if let Err(error) = result {
                bail!(
                    error.context(Error::<P>::InvalidProposerPreferencesSignature {
                        signed_preferences
                    })
                );
            }
        }

        Ok(ProposerPreferencesAction::Accept(signed_preferences))
    }

    #[expect(clippy::too_many_lines)]
    pub fn validate_aggregate_and_proof<I>(
        &self,
        aggregate_and_proof: Arc<SignedAggregateAndProof<P>>,
        origin: &AggregateAndProofOrigin<I>,
        signature_validated: bool,
    ) -> Result<AggregateAndProofAction<P>> {
        let signature = aggregate_and_proof.signature();
        let message = aggregate_and_proof.message();
        let aggregator_index = message.aggregator_index();
        let selection_proof = message.selection_proof();
        let aggregate = Arc::new(message.aggregate());

        self.ensure_single_committee(&aggregate)?;

        match self.validate_attestation_internal(&aggregate, false)? {
            PartialAttestationAction::Accept => {}
            PartialAttestationAction::Ignore => {
                return Ok(AggregateAndProofAction::Ignore);
            }
            PartialAttestationAction::DelayUntilBlock(block_root) => {
                return Ok(AggregateAndProofAction::DelayUntilBlock(
                    aggregate_and_proof,
                    block_root,
                ));
            }
            PartialAttestationAction::DelayUntilPayload(block_root) => {
                return Ok(AggregateAndProofAction::DelayUntilPayload(
                    aggregate_and_proof,
                    block_root,
                ));
            }
            PartialAttestationAction::DelayUntilSlot => {
                return Ok(AggregateAndProofAction::DelayUntilSlot(aggregate_and_proof));
            }
        }

        let AttestationData { slot, target, .. } = aggregate.data();

        let index = misc::committee_index(&aggregate);

        // TODO(feature/deneb): Figure out why this validation is split over 2 methods.
        // TODO(feature/deneb): This appears to be unfinished.
        //                      Deneb replaces the old validation with 2 new ones.
        //                      One of them is in `Store::validate_attestation_internal`.
        if self.phase() < Phase::Deneb {
            // > `aggregate.data.slot` is within the last `ATTESTATION_PROPAGATION_SLOT_RANGE` slots
            //
            // The other half of this validation is performed in
            // `Store::validate_attestation_internal`.
            //
            // `ATTESTATION_PROPAGATION_SLOT_RANGE` happens to be equal to `SLOTS_PER_EPOCH` in the
            // mainnet preset, but `ATTESTATION_PROPAGATION_SLOT_RANGE` is not configurable, so this
            // is not a full replacement for the `target.epoch` validation in
            // `Store::validate_attestation_internal`.
            if slot.saturating_add(ATTESTATION_PROPAGATION_SLOT_RANGE) < self.slot() {
                return Ok(AggregateAndProofAction::Ignore);
            }
        }

        // > The attestation has participants
        ensure!(
            aggregate.count_aggregation_bits() > 0,
            Error::AggregateAttestationHasNoAggregationBitsSet {
                aggregate_and_proof,
            }
        );

        // > A valid aggregate attestation defined by `hash_tree_root(aggregate.data)` whose
        // > `aggregation_bits` is a non-strict superset has _not_ already been seen.
        if origin.gossip_id_ref().is_some() && self.is_gossip_aggregate_subset_known(&aggregate) {
            return Ok(AggregateAndProofAction::Ignore);
        }

        // > Get state at the `target` to fully validate attestation
        //
        // This should only be done after `Store::validate_attestation_internal` to ensure that the
        // block corresponding to the FFG vote target is present in the store.
        //
        // Computing the target state is potentially resource intensive, so validations that don't
        // need it should be performed first.
        let target_state = if Feature::CacheTargetStates.is_enabled() {
            let Some(state) = self.checkpoint_states.get(&target) else {
                return Ok(AggregateAndProofAction::WaitForTargetState(
                    aggregate_and_proof,
                ));
            };

            state.clone_arc()
        } else {
            let Some(state) = self.state_before_or_at_slot(
                target.root,
                misc::compute_start_slot_at_epoch::<P>(target.epoch),
            ) else {
                return Ok(AggregateAndProofAction::DelayUntilBlock(
                    aggregate_and_proof,
                    target.root,
                ));
            };

            state
        };

        if accessors::relative_epoch(&target_state, target.epoch).is_err() {
            return Ok(AggregateAndProofAction::Ignore);
        }

        // > `aggregate_and_proof.selection_proof` selects the validator as an aggregator for the
        // > slot
        ensure!(
            predicates::is_aggregator(&target_state, slot, index, selection_proof)?,
            Error::ValidatorNotAggregator {
                aggregate_and_proof,
            },
        );

        let index = aggregate
            .committee_bits()
            .and_then(|bits| misc::get_committee_indices::<P>(bits).next())
            .unwrap_or(index);

        let committee = accessors::beacon_committee(&target_state, slot, index)?;

        // > The aggregator's validator index is within the committee
        ensure!(
            committee.into_iter().contains(&aggregator_index),
            Error::AggregatorNotInCommittee {
                aggregate_and_proof,
                committee: committee.into_iter().collect(),
            },
        );

        let public_key = target_state.validators().pubkey(aggregator_index)?;

        if !signature_validated && origin.verify_signatures() {
            let chain_config = &self.chain_config;
            let pubkey = self.pubkey_cache.get_or_insert(*public_key)?;

            // > The `aggregate_and_proof.selection_proof` is a valid signature of the
            // > `aggregate.data.slot` by the validator with index
            // > `aggregate_and_proof.aggregator_index`.
            if let Err(error) = slot.verify(
                chain_config,
                &target_state,
                selection_proof,
                pubkey.clone_arc(),
            ) {
                bail!(error.context(Error::InvalidSelectionProof {
                    aggregate_and_proof,
                }));
            }

            // > The aggregator signature, `signed_aggregate_and_proof.signature`, is valid.
            if let Err(error) = message.verify(chain_config, &target_state, signature, pubkey) {
                bail!(error.context(Error::InvalidAggregateAndProofSignature {
                    aggregate_and_proof,
                }));
            }
        }

        let attesting_indices = self.attesting_indices(
            &target_state,
            &aggregate,
            !signature_validated && origin.verify_signatures(),
        )?;

        // > This is the first valid aggregate for this aggregator in this epoch
        if self.is_gossip_aggregator_known(aggregator_index, target.epoch) {
            return Ok(AggregateAndProofAction::Ignore);
        }

        Ok(AggregateAndProofAction::Accept {
            aggregate_and_proof,
            attesting_indices,
        })
    }

    #[expect(clippy::too_many_lines)]
    pub fn validate_attestation<I>(
        &self,
        attestation: AttestationItem<P, I>,
        skip_signatures_verification: bool,
    ) -> Result<AttestationAction<P, I>, AttestationValidationError<P, I>> {
        if attestation.origin.must_be_singular()
            && let Err(source) = self.ensure_single_committee(&attestation.item)
        {
            return Err(AttestationValidationError::Other {
                attestation: Box::new(attestation),
                source,
            });
        }

        match self
            .validate_attestation_internal(&attestation.item, attestation.origin.is_from_block())
        {
            Ok(PartialAttestationAction::Accept) => {}
            Ok(PartialAttestationAction::Ignore) => {
                return Ok(AttestationAction::Ignore(attestation));
            }
            Ok(PartialAttestationAction::DelayUntilBlock(block_root)) => {
                return Ok(AttestationAction::DelayUntilBlock(attestation, block_root));
            }
            Ok(PartialAttestationAction::DelayUntilPayload(block_root)) => {
                return Ok(AttestationAction::DelayUntilPayload(
                    attestation,
                    block_root,
                ));
            }
            Ok(PartialAttestationAction::DelayUntilSlot) => {
                return Ok(AttestationAction::DelayUntilSlot(attestation));
            }
            Err(source) => {
                return Err(AttestationValidationError::Other {
                    attestation: Box::new(attestation),
                    source,
                });
            }
        }

        let index = misc::committee_index(&attestation.item);

        let AttestationData { slot, target, .. } = attestation.data();

        // TODO(feature/deneb): Figure out why this validation is split over 2 methods.
        // TODO(feature/deneb): This appears to be unfinished.
        //                      Deneb replaces the old validation with 2 new ones.
        //                      One of them is in `Store::validate_attestation_internal`.
        if self.phase() < Phase::Deneb && attestation.origin.validate_as_gossip() {
            // > `aggregate.data.slot` is within the last `ATTESTATION_PROPAGATION_SLOT_RANGE` slots
            //
            // The other half of this validation is performed in
            // `Store::validate_attestation_internal`.
            //
            // `ATTESTATION_PROPAGATION_SLOT_RANGE` happens to be equal to `SLOTS_PER_EPOCH` in the
            // mainnet preset, but `ATTESTATION_PROPAGATION_SLOT_RANGE` is not configurable, so this
            // is not a full replacement for the `target.epoch` validation in
            // `Store::validate_attestation_internal`.
            if slot.saturating_add(ATTESTATION_PROPAGATION_SLOT_RANGE) < self.slot() {
                return Ok(AttestationAction::Ignore(attestation));
            }
        }

        if attestation.origin.must_be_singular() {
            // > The attestation is unaggregated
            if attestation.item.count_aggregation_bits() != 1 {
                return Err(
                    AttestationValidationError::SingularAttestationHasMultipleAggregationBitsSet {
                        attestation: Box::new(attestation),
                    },
                );
            }

            // > [IGNORE] No other valid attestation seen for this validator and target epoch
            //
            // For `SingleAttestation` (Electra+) the attester index is available directly,
            // so the check can be done early before the expensive target state resolution.
            // For Phase0 the index requires committee resolution; the check is deferred and
            // done after `attesting_indices` is resolved below.
            let attester_index = match attestation.item.as_ref() {
                Attestation::Single(single) => Some(single.attester_index),
                Attestation::IzarSingle(single) => Some(single.attester_index),
                _ => None,
            };

            if let Some(attester_index) = attester_index
                && self.is_gossip_attester_known(attester_index, target.epoch)
            {
                return Ok(AttestationAction::Ignore(attestation));
            }
        }

        // > Get state at the `target` to fully validate attestation
        //
        // This should only be done after `Store::validate_attestation_internal` to ensure that the
        // block corresponding to the FFG vote target is present in the store.
        //
        // Computing the target state is potentially resource intensive, so validations that don't
        // need it should be performed first.
        let target_state = if Feature::CacheTargetStates.is_enabled() {
            let Some(state) = self.checkpoint_states.get(&target) else {
                return Ok(AttestationAction::WaitForTargetState(attestation));
            };

            state.clone_arc()
        } else {
            let mut target_state = self
                .state_cache
                .before_or_at_slot_in_cache_only(target.root, slot);

            if let AttestationOrigin::Block(block_root) = attestation.origin
                && target_state.is_none()
            {
                // During state transition, all block attestations are validated against block state.
                // Same logic applies here.
                target_state = self
                    .chain_link(block_root)
                    .map(|chain_link| chain_link.state(self));
            }

            let Some(state) = target_state.or_else(|| {
                self.state_before_or_at_slot(
                    target.root,
                    misc::compute_start_slot_at_epoch::<P>(target.epoch),
                )
            }) else {
                return Ok(AttestationAction::DelayUntilBlock(attestation, target.root));
            };

            state
        };

        let Ok(relative_epoch) = accessors::relative_epoch(&target_state, target.epoch) else {
            return Ok(AttestationAction::Ignore(attestation));
        };

        if let Some(actual) = attestation.origin.subnet_id() {
            let committees_per_slot =
                match accessors::get_committee_count_per_slot(&target_state, relative_epoch) {
                    Ok(subnet) => subnet,
                    Err(source) => {
                        return Err(AttestationValidationError::Other {
                            attestation: Box::new(attestation),
                            source,
                        });
                    }
                };

            let expected = match misc::compute_subnet_for_attestation::<P>(
                &self.chain_config,
                committees_per_slot,
                slot,
                index,
            ) {
                Ok(subnet) => subnet,
                Err(source) => {
                    return Err(AttestationValidationError::Other {
                        attestation: Box::new(attestation),
                        source,
                    });
                }
            };

            // > The attestation is for the correct subnet
            if actual != expected {
                return Err(
                    AttestationValidationError::SingularAttestationOnIncorrectSubnet {
                        attestation: Box::new(attestation),
                        expected,
                        actual,
                    },
                );
            }
        }

        let attesting_indices = match self.attesting_indices(
            &target_state,
            &attestation.item,
            !skip_signatures_verification && attestation.origin.verify_signatures(),
        ) {
            Ok(indices) => indices,
            Err(source) => {
                return Err(AttestationValidationError::Other {
                    source,
                    attestation: Box::new(attestation),
                });
            }
        };

        // > [IGNORE] No other valid attestation seen for this validator and target epoch
        //
        // Deferred check for Phase0 attestations where the attester index was not yet
        // available at the earlier check above.

        if attestation.origin.must_be_singular()
            && let Attestation::Phase0(_) = attestation.item.as_ref()
            && let Some(&validator_index) = attesting_indices.iter().next()
            && self.is_gossip_attester_known(validator_index, target.epoch)
        {
            return Ok(AttestationAction::Ignore(attestation));
        }

        Ok(AttestationAction::Accept {
            attestation,
            attesting_indices,
        })
    }

    /// Gossip validation for attestations in Electra and Fulu.
    ///
    /// This must run before [`Store::validate_attestation_internal`]. The networking specification
    /// lists this `REJECT` before the conditions that ignore or delay an attestation.
    ///
    /// This is not part of [`Store::validate_attestation_internal`] because the Fork Choice
    /// specification does not limit the number of committees. `fast_confirmation` test cases in
    /// `consensus-spec-tests` contain bare aggregates spanning multiple committees.
    fn ensure_single_committee(&self, attestation: &Arc<Attestation<P>>) -> Result<()> {
        if (Phase::Electra..Phase::Gloas).contains(&self.phase())
            && let Attestation::Electra(electra_attestation) = attestation.as_ref()
        {
            let committee_indices =
                misc::get_committee_indices::<P>(electra_attestation.committee_bits);

            ensure!(
                committee_indices.count() == 1,
                Error::AttestationFromMultipleCommittees {
                    attestation: attestation.clone_arc()
                }
            );
        }

        Ok(())
    }

    /// Performs validations needed for both singular attestations and aggregates.
    ///
    /// Roughly corresponds to [`validate_on_attestation`] from the Fork Choice specification.
    ///
    /// [`validate_on_attestation`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#validate_on_attestation
    #[expect(clippy::too_many_lines)]
    fn validate_attestation_internal(
        &self,
        attestation: &Arc<Attestation<P>>,
        is_from_block: bool,
    ) -> Result<PartialAttestationAction> {
        let AttestationData {
            slot,
            beacon_block_root,
            target,
            index,
            ..
        } = attestation.data();

        // > Attestations with a target before the upgrade are not considered
        if self.phase() >= Phase::Izar && target.epoch < self.chain_config.izar_fork_epoch {
            return Ok(PartialAttestationAction::Ignore);
        }

        // > If the given attestation is not from a beacon block message,
        // > we have to check the target epoch scope.
        //
        // The finalization atomicity bugfix in `consensus-specs` version 1.1.6 sneakily added the
        // flag `is_from_block` to the function `validate_on_attestation`. The release documentation
        // mentions the flag being added and states that its use is under consideration.
        // The Fork Choice specification still doesn't make it clear if `is_from_block` is supposed
        // to be used in normal operation, but optimistic sync test cases in `consensus-spec-tests`
        // fail without it starting with version 1.3.0-rc.0.
        if !is_from_block {
            // TODO(feature/deneb): Figure this out.
            //                      This validation appears to do the same as the one below.
            if self.phase() >= Phase::Deneb {
                let epoch = Self::epoch_at_slot(slot);

                // The `ATTESTATION_PROPAGATION_SLOT_RANGE` check is loosened in Deneb.
                if self.previous_epoch() != epoch && self.current_epoch() != epoch {
                    return Ok(PartialAttestationAction::Ignore);
                }
            }

            if self.phase() >= Phase::Gloas {
            } else if self.phase() >= Phase::Electra {
                ensure!(
                    index == 0,
                    Error::AttestationDataIndexNotZero {
                        attestation: attestation.clone_arc()
                    }
                );
            }

            // > Attestations must be from the current or previous epoch
            if target.epoch < self.previous_epoch() {
                return Ok(PartialAttestationAction::Ignore);
            }

            // [IGNORE] The attestation is not from a future slot (with a MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance)
            if slot
                > self
                    .slot()
                    .saturating_add(self.chain_config.max_gossip_future_slots())
            {
                return Ok(PartialAttestationAction::Ignore);
            }

            // TODO(feature/deneb): `IGNORE`ing appears to be specified behavior for aggregates
            //                      starting with Deneb. See the Deneb Networking specification.
            // > If attestation target is from a future epoch,
            // > delay consideration until the epoch arrives
            if self.slot() < slot {
                if Feature::IgnoreFutureAttestations.is_enabled() {
                    return Ok(PartialAttestationAction::Ignore);
                }

                return Ok(PartialAttestationAction::DelayUntilSlot);
            }
        }

        // > Check that the epoch number and slot number are matching
        //
        // This validation is redundant for attestations in blocks because it's already performed in
        // the state transition, but it's cheap and still required for gossiped attestations.
        ensure!(
            target.epoch == Self::epoch_at_slot(slot),
            Error::AttestationTargetsWrongEpoch {
                attestation: attestation.clone_arc(),
            },
        );

        // > Attestations must be for a known block.
        // > If block is unknown, delay consideration until the block is found
        let Some(ghost_vote_block) = self.block(beacon_block_root).map(WithStatus::value) else {
            // [REJECT] The block being voted for passes validation
            ensure!(
                !self.rejected_block_roots.contains(&beacon_block_root),
                Error::AttestationForRejectedBlock {
                    attestation: attestation.clone_arc()
                },
            );

            if Feature::IgnoreAttestationsForUnknownBlocks.is_enabled() {
                return Ok(PartialAttestationAction::Ignore);
            }

            return Ok(PartialAttestationAction::DelayUntilBlock(beacon_block_root));
        };

        if self.phase() >= Phase::Gloas {
            ensure!(
                index < 2,
                Error::AttestationDataInvalidPayloadStatus {
                    attestation: attestation.clone_arc()
                }
            );

            if ghost_vote_block.message().slot() == slot {
                ensure!(
                    index == 0,
                    Error::AttestationDataPayloadPresenceForCurrentSlot {
                        attestation: attestation.clone_arc()
                    }
                );
            }

            // [REJECT] The attested execution payload is processed and invalid.
            // Gossip only. Fork choice has no such check for attestations in blocks.
            ensure!(
                is_from_block || index == 0 || !self.is_payload_invalid(beacon_block_root),
                Error::AttestationForInvalidPayload {
                    attestation: attestation.clone_arc(),
                },
            );

            if index == 1 && !self.is_payload_verified(beacon_block_root) {
                // A pre-Gloas block never gets an envelope.
                // Waiting for one would hold the vote and request the envelope for nothing.
                // Lodestar and Prysm still vote `index = 1` for it.
                // See <https://github.com/ethereum/consensus-specs/issues/5800>.
                if ghost_vote_block.phase() < Phase::Gloas {
                    return Ok(PartialAttestationAction::Ignore);
                }

                if is_from_block {
                    // TODO(gloas): the block should be delayed in this place.
                    //              Pre-Gloas roots are excluded above.
                    //              Delaying for them would stall the block forever.

                    // bail!(Error::AttestationDataInvalidPayloadStatus {
                    //     attestation: attestation.clone_arc()
                    // });
                }

                return Ok(PartialAttestationAction::DelayUntilPayload(
                    beacon_block_root,
                ));
            }
        }

        // > Attestations must not be for blocks in the future.
        // > If not, the attestation should not be considered
        //
        // This validation is present in the fork choice rule but not the Networking specification.
        ensure!(
            ghost_vote_block.message().slot() <= slot,
            Error::AttestationForFutureBlock {
                attestation: attestation.clone_arc(),
                block: ghost_vote_block.clone_arc(),
            },
        );

        let ancestor_at_target_epoch_start = self
            .ancestor(beacon_block_root, Self::start_of_epoch(target.epoch))
            .expect(
                "the validation for attestation.data.beacon_block_root above ensures \
                 that the block corresponding to LMD GHOST vote is present in the store",
            );

        // > LMD vote must be consistent with FFG vote target
        //
        // This [REJECT] check is performed before the [IGNORE] check for unknown target block
        // below because it does not require target.root to be in the store — the ancestor is
        // computed by traversing backwards from beacon_block_root. Ordering it first ensures
        // that an attestation with an inconsistent target is rejected rather than ignored even
        // when the target root happens to be unknown.
        ensure!(
            target.root == ancestor_at_target_epoch_start,
            Error::LmdGhostInconsistentWithFfgTarget {
                attestation: attestation.clone_arc(),
            },
        );

        // > Attestation target must be for a known block.
        // > If target block is unknown, delay consideration until block is found
        if !self.contains_block(target.root) {
            if Feature::IgnoreAttestationsForUnknownBlocks.is_enabled() {
                return Ok(PartialAttestationAction::Ignore);
            }

            return Ok(PartialAttestationAction::DelayUntilBlock(target.root));
        }

        Ok(PartialAttestationAction::Accept)
    }

    fn attesting_indices(
        &self,
        target_state: &BeaconState<P>,
        attestation: &Attestation<P>,
        validate_indexed: bool,
    ) -> Result<ProgressiveList<ValidatorIndex>> {
        match attestation {
            Attestation::Phase0(attestation) => {
                let indexed_attestation =
                    phase0::get_indexed_attestation(target_state, attestation)?;

                if validate_indexed {
                    predicates::validate_constructed_indexed_attestation(
                        &self.chain_config,
                        &self.pubkey_cache,
                        target_state,
                        &indexed_attestation,
                        SingleVerifier,
                    )?;
                }

                Ok(indexed_attestation.attesting_indices.into())
            }
            Attestation::Electra(attestation) => {
                let indexed_attestation =
                    electra::get_indexed_attestation(target_state, attestation)?;

                if validate_indexed {
                    predicates::validate_constructed_indexed_attestation(
                        &self.chain_config,
                        &self.pubkey_cache,
                        target_state,
                        &indexed_attestation,
                        SingleVerifier,
                    )?;
                }

                Ok(indexed_attestation.attesting_indices.into())
            }
            Attestation::Gloas(attestation) => {
                let indexed_attestation =
                    gloas::get_indexed_attestation(target_state, attestation)?;

                if validate_indexed {
                    predicates::validate_constructed_indexed_attestation(
                        &self.chain_config,
                        &self.pubkey_cache,
                        target_state,
                        &indexed_attestation,
                        SingleVerifier,
                    )?;
                }

                Ok(indexed_attestation.attesting_indices.into_inner().into())
            }
            Attestation::Single(attestation) => {
                let committee = accessors::beacon_committee(
                    target_state,
                    attestation.data.slot,
                    attestation.committee_index,
                )?;

                // > The attester is a member of the committee -- i.e.
                // > attestation.attester_index in
                // > get_beacon_committee(state, attestation.data.slot, index)
                ensure!(
                    committee.into_iter().contains(&attestation.attester_index),
                    AttestationConversionError::AttesterNotInCommittee {
                        attester_index: attestation.attester_index,
                        committee_index: attestation.committee_index,
                        attestation_data: attestation.data,
                        committee: committee.into_iter().collect(),
                    },
                );

                let indexed_attestation: ElectraIndexedAttestation<P> =
                    (*attestation).try_into()?;

                if validate_indexed {
                    predicates::validate_constructed_indexed_attestation(
                        &self.chain_config,
                        &self.pubkey_cache,
                        target_state,
                        &indexed_attestation,
                        SingleVerifier,
                    )?;
                }

                Ok(indexed_attestation.attesting_indices.into())
            }
            Attestation::Izar(attestation) => Ok(izar::validate_attestation(
                &self.chain_config,
                target_state,
                attestation,
                validate_indexed,
            )?
            .try_into()?),
            Attestation::IzarSingle(attestation) => {
                let committee = accessors::beacon_committee(
                    target_state,
                    attestation.data.slot,
                    attestation.committee_index,
                )?;

                ensure!(
                    committee.into_iter().contains(&attestation.attester_index),
                    AttestationConversionError::AttesterNotInCommittee {
                        attester_index: attestation.attester_index,
                        committee_index: attestation.committee_index,
                        attestation_data: attestation.data,
                        committee: committee.into_iter().collect(),
                    },
                );

                if validate_indexed {
                    izar::verify_single_attestation(&self.chain_config, target_state, attestation)?;
                }

                Ok([attestation.attester_index].try_into()?)
            }
        }
    }

    pub fn validate_attester_slashing(
        &self,
        attester_slashing: &AttesterSlashing<P>,
        origin: AttesterSlashingOrigin,
    ) -> Result<Vec<ValidatorIndex>> {
        match attester_slashing {
            AttesterSlashing::Phase0(attester_slashing) => {
                if origin.verify_signatures() {
                    unphased::validate_attester_slashing(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                    )
                } else {
                    unphased::validate_attester_slashing_with_verifier(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                        NullVerifier,
                    )
                }
            }
            AttesterSlashing::Electra(attester_slashing) => {
                if origin.verify_signatures() {
                    unphased::validate_attester_slashing(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                    )
                } else {
                    unphased::validate_attester_slashing_with_verifier(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                        NullVerifier,
                    )
                }
            }
            AttesterSlashing::Gloas(attester_slashing) => {
                if origin.verify_signatures() {
                    unphased::validate_attester_slashing(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                    )
                } else {
                    unphased::validate_attester_slashing_with_verifier(
                        &self.chain_config,
                        &self.pubkey_cache,
                        self.justified_state(),
                        attester_slashing,
                        NullVerifier,
                    )
                }
            }
            AttesterSlashing::Izar(attester_slashing) => {
                transition_functions::izar::validate_attester_slashing(
                    &self.chain_config,
                    self.justified_state(),
                    attester_slashing,
                    origin.verify_signatures(),
                )
            }
        }
    }

    // TODO(feature/deneb): Format quotes and log message like everything else.
    #[expect(clippy::too_many_lines)]
    pub fn validate_blob_sidecar_with_state(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        block_seen: bool,
        origin: &BlobSidecarOrigin,
        parent_info: impl FnOnce() -> Option<(Slot, PayloadStatus)>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
    ) -> Result<BlobSidecarAction<P>> {
        let block_header = blob_sidecar.signed_block_header.message;
        let block_root = block_header.hash_tree_root();

        // No need to validate and import blob sidecars for blocks that are already in fork choice,
        // i.e. already have all the blobs validated
        if self.contains_block(block_root) {
            return Ok(BlobSidecarAction::Ignore(false));
        }

        // [REJECT] The sidecar's index is consistent with MAX_BLOBS_PER_BLOCK -- i.e. blob_sidecar.index < MAX_BLOBS_PER_BLOCK.
        let max_blobs_per_block = self
            .chain_config()
            .max_blobs_per_block(Self::epoch_at_slot(block_header.slot));

        ensure!(
            blob_sidecar.index < max_blobs_per_block,
            Error::BlobSidecarInvalidIndex { blob_sidecar },
        );

        // [REJECT] The sidecar is for the correct subnet -- i.e. compute_subnet_for_blob_sidecar(blob_sidecar.index) == subnet_id.
        if let Some(actual) = origin.subnet_id() {
            let expected = misc::compute_subnet_for_blob_sidecar(&self.chain_config, &blob_sidecar);

            ensure!(
                actual == expected,
                Error::BlobSidecarOnIncorrectSubnet {
                    blob_sidecar,
                    expected,
                    actual,
                },
            );
        }

        // [IGNORE] The sidecar is not from a future slot (with a MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance) -- i.e. validate that block_header.slot <= current_slot
        // (a client MAY queue future sidecars for processing at the appropriate slot).
        if block_header.slot
            > self
                .slot()
                .saturating_add(self.chain_config.max_gossip_future_slots())
        {
            return Ok(BlobSidecarAction::Ignore(false));
        }

        if self.slot() < block_header.slot {
            return Ok(BlobSidecarAction::DelayUntilSlot(blob_sidecar));
        }

        // [IGNORE] The sidecar is from a slot greater than the latest finalized slot -- i.e. validate that block_header.slot > compute_start_slot_at_epoch(state.finalized_checkpoint.epoch)
        if !origin.is_from_back_sync() && block_header.slot <= self.finalized_slot() {
            return Ok(BlobSidecarAction::Ignore(false));
        }

        // [IGNORE] The sidecar is the first sidecar for the tuple (block_header.slot, block_header.proposer_index, blob_sidecar.index) with valid header signature, sidecar inclusion proof, and kzg proof.
        // Adjustment: Ignore blob sidecars for unseen blocks only
        if self.accepted_blob_sidecars.contains_key(&(
            block_header.slot,
            block_header.proposer_index,
            blob_sidecar.index,
        )) && !block_seen
        {
            return Ok(BlobSidecarAction::Ignore(true));
        }

        let Some(state) = state_fn() else {
            // Delay blob validations until the state is available.
            // Alternatively, we could allow slot processing to obtain states for blob sidecar validations,
            // however, that introduces opportunity for DoS attacks with fake blob sidecars.
            return Ok(BlobSidecarAction::DelayUntilState(blob_sidecar, block_root));
        };

        // [REJECT] The proposer signature of blob_sidecar.signed_block_header, is valid with respect to the block_header.proposer_index pubkey.
        //
        // Back sync checks with the head state. PQ states no longer hold BLS keys.
        if !(origin.is_from_back_sync() && state.is_post_izar()) {
            SingleVerifier.verify_singular(
                blob_sidecar
                    .signed_block_header
                    .message
                    .signing_root(&self.chain_config, &state),
                blob_sidecar.signed_block_header.signature,
                self.pubkey_cache
                    .get_or_insert(*accessors::public_key(&state, block_header.proposer_index)?)?,
                SignatureKind::BlockInBlobSidecar,
            )?;
        }

        // [REJECT] The sidecar's block's parent (defined by block_header.parent_root) passes validation.
        // Part 1/2:
        // Since our fork choice store's implementation doesn't preserve invalid blocks,
        // it needs to check this before sidecar's block's parent's presence check
        ensure!(
            !self
                .rejected_block_roots
                .contains(&block_header.parent_root),
            Error::BlobSidecarInvalidParentOfBlock { blob_sidecar },
        );

        // [IGNORE] The sidecar's block's parent (defined by block_header.parent_root) has been seen (via both gossip and non-gossip sources)
        // (a client MAY queue sidecars for processing once the parent block is retrieved).
        let Some((parent_slot, parent_payload_status)) = parent_info() else {
            return Ok(BlobSidecarAction::DelayUntilParent(blob_sidecar));
        };

        // [REJECT] The sidecar's block's parent (defined by block_header.parent_root) passes validation.
        // Part 2/2:
        ensure!(
            !parent_payload_status.is_invalid(),
            Error::BlobSidecarInvalidParentOfBlock { blob_sidecar },
        );

        // [REJECT] The sidecar is from a higher slot than the sidecar's block's parent (defined by block_header.parent_root).
        ensure!(
            block_header.slot > parent_slot,
            Error::BlobSidecarNotNewerThanBlockParent {
                blob_sidecar,
                parent_slot,
            }
        );

        if !origin.is_from_back_sync() {
            // [REJECT] The current finalized_checkpoint is an ancestor of the sidecar's block
            // -- i.e. get_checkpoint_block(store, block_header.parent_root, store.finalized_checkpoint.epoch) == store.finalized_checkpoint.root.
            let ancestor_at_finalized_slot = self
                .ancestor(block_header.parent_root, self.finalized_slot())
                .expect(
                    "every block in the store should have an ancestor at the last finalized slot",
                );

            ensure!(
                ancestor_at_finalized_slot == self.finalized_checkpoint.root,
                Error::BlobSidecarBlockNotADescendantOfFinalized { blob_sidecar },
            );
        }

        // > _[REJECT]_ The sidecar's inclusion proof is valid as
        // > verified by `verify_blob_sidecar_inclusion_proof(blob_sidecar)`.
        ensure!(
            predicates::is_valid_blob_sidecar_inclusion_proof(&blob_sidecar)?,
            Error::BlobSidecarInvalidInclusionProof { blob_sidecar },
        );

        // [REJECT] The sidecar's blob is valid as verified by verify_blob_kzg_proof(blob_sidecar.blob, blob_sidecar.kzg_commitment, blob_sidecar.kzg_proof).
        ensure!(
            kzg_utils::eip_4844::verify_blob_kzg_proof::<P>(
                &blob_sidecar.blob,
                blob_sidecar.kzg_commitment,
                blob_sidecar.kzg_proof,
                self.store_config.kzg_backend,
            )
            .unwrap_or(false),
            Error::BlobSidecarInvalid { blob_sidecar }
        );

        if !origin.is_from_back_sync() {
            // [REJECT] The sidecar is proposed by the expected proposer_index for the block's slot in the context of the current shuffling
            // (defined by block_header.parent_root/block_header.slot).
            // If the proposer_index cannot immediately be verified against the expected shuffling,
            // the sidecar MAY be queued for later processing while proposers for the block's branch are calculated --
            // in such a case do not REJECT, instead IGNORE this message.
            let computed = accessors::get_beacon_proposer_index(&self.chain_config, &state)?;

            ensure!(
                block_header.proposer_index == computed,
                Error::BlobSidecarProposerIndexMismatch {
                    blob_sidecar,
                    computed,
                }
            );
        }

        Ok(BlobSidecarAction::Accept(blob_sidecar))
    }

    pub fn validate_blob_sidecar(
        &self,
        blob_sidecar: Arc<BlobSidecar<P>>,
        state: Option<Arc<BeaconState<P>>>,
        block_seen: bool,
        origin: &BlobSidecarOrigin,
    ) -> Result<BlobSidecarAction<P>> {
        let block_header = blob_sidecar.signed_block_header.message;

        let parent_info = || {
            self.chain_link(block_header.parent_root)
                .map(|chain_link| (chain_link.slot(), chain_link.payload_status))
        };

        if let Some(state) = state {
            self.validate_blob_sidecar_with_state(
                blob_sidecar,
                block_seen,
                origin,
                parent_info,
                || Some(state),
            )
        } else {
            self.validate_blob_sidecar_with_state(
                blob_sidecar,
                block_seen,
                origin,
                parent_info,
                || {
                    self.state_cache.existing_state_at_slot(
                        self,
                        block_header.parent_root,
                        block_header.slot,
                    )
                },
            )
        }
    }

    #[expect(clippy::too_many_arguments)]
    #[expect(clippy::too_many_lines)]
    #[instrument(level = "debug", skip_all)]
    pub fn validate_data_column_sidecar_with_state<'block>(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        block_seen: bool,
        origin: &DataColumnSidecarOrigin,
        validate_block_presence: bool,
        block_info: impl FnOnce() -> Option<&'block SignedBeaconBlock<P>>,
        parent_info: impl FnOnce() -> Option<(Slot, PayloadStatus)>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
        metrics: Option<&Arc<Metrics>>,
    ) -> Result<DataColumnSidecarAction<P>> {
        let column_index = data_column_sidecar.index();
        let slot = data_column_sidecar.slot();
        let block_root = data_column_sidecar.beacon_block_root();

        // No need to validate and import data column sidecars for blocks that are already in fork choice,
        // i.e. already have all the data columns validated
        // The exception to this is data column sidecars from custody group column backfill,
        // where additional columns are being downloaded for blocks already in fork choice.
        if validate_block_presence && self.contains_block_and_data_available(block_root) {
            return Ok(DataColumnSidecarAction::Ignore(false));
        }

        // Validate data column sidecars submitted via beacon API even
        // if they are not part of the sampling group.
        // This ensures that correct data columns are published to the network.
        let mut is_non_sampled_with_full_validation = false;

        // Ignore non-sampling data column sidecars unless they are submitted to beacon API
        // for publishing after proposal
        if !self.sampling_columns.contains(&column_index) {
            if origin.is_from_api() {
                is_non_sampled_with_full_validation = true;
            } else {
                return Ok(DataColumnSidecarAction::Ignore(false));
            }
        }

        // Structural checks come first, so malformed sidecars are rejected, never queued.
        // Pre-Gloas sidecars carry their commitments: this is the full check, in spec order.
        // Gloas commitments come from the block, so only the shape is checked here.
        // [REJECT] The sidecar is valid as verified by verify_data_column_sidecar(sidecar)
        let well_formed = match data_column_sidecar.pre_gloas() {
            Some(sidecar) => verify_data_column_sidecar(
                &self.chain_config,
                &data_column_sidecar,
                &sidecar.kzg_commitments,
            ),
            None => verify_data_column_sidecar_shape(&self.chain_config, &data_column_sidecar),
        };

        ensure!(
            well_formed,
            Error::DataColumnSidecarInvalid {
                data_column_sidecar
            },
        );

        // [REJECT] The sidecar is for the correct subnet -- i.e. compute_subnet_for_data_column_sidecar(sidecar.index) == subnet_id.
        if let Some(actual) = origin.subnet_id() {
            let expected =
                misc::compute_subnet_for_data_column_sidecar(&self.chain_config, column_index);
            ensure!(
                actual == expected,
                Error::DataColumnSidecarOnIncorrectSubnet {
                    data_column_sidecar,
                    expected,
                    actual,
                },
            );
        }

        // Gloas dropped the slot checks below; they still bound what gets queued.
        // [IGNORE] The sidecar is not from a future slot (with a MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance) -- i.e. validate that block_header.slot <= current_slot
        // (a client MAY queue future sidecars for processing at the appropriate slot).
        if slot
            > self
                .slot()
                .saturating_add(self.chain_config.max_gossip_future_slots())
        {
            return Ok(DataColumnSidecarAction::IgnoreTooFarInFuture);
        }

        if self.slot() < slot {
            return Ok(DataColumnSidecarAction::DelayUntilSlot(data_column_sidecar));
        }

        // [IGNORE] The sidecar is from a slot greater than the latest finalized slot -- i.e. validate that block_header.slot > compute_start_slot_at_epoch(state.finalized_checkpoint.epoch)
        // Post-Gloas the finalized block's envelope is still accepted, so its columns must be too.
        let finalized = if data_column_sidecar.pre_gloas().is_some() {
            slot <= self.finalized_slot()
        } else {
            slot < self.finalized_slot()
        };

        if !origin.is_from_back_sync() && finalized {
            return Ok(DataColumnSidecarAction::Ignore(false));
        }

        let kzg_commitments: &[_] = if let Some(sidecar) = data_column_sidecar.pre_gloas() {
            &sidecar.kzg_commitments
        } else {
            // [IGNORE] A valid block for the sidecar's `slot` has been seen (via gossip or non-gossip sources).
            // A client MUST queue the sidecar for processing once the block is received or retrieved.
            let Some(block) = block_info() else {
                return Ok(DataColumnSidecarAction::DelayUntilBlock(
                    data_column_sidecar,
                ));
            };

            // [REJECT] The sidecars's `slot` matches the slot of the block with root `beacon_block_root`.
            ensure!(
                slot == block.message().slot(),
                Error::DataColumnSidecarSlotMismatch {
                    data_column_sidecar,
                    block_slot: block.message().slot(),
                }
            );

            let kzg_commitments = block
                .message()
                .body()
                .with_payload_bid()
                .map(|body| &body.execution_payload_bid().blob_kzg_commitments)
                .ok_or_else(|| Error::DataColumnSidecarBlockWithoutPayloadBid {
                    data_column_sidecar: data_column_sidecar.clone_arc(),
                })?;

            // [REJECT] The sidecar is valid as verified by verify_data_column_sidecar(sidecar, bid.blob_kzg_commitments)
            ensure!(
                verify_data_column_sidecar(
                    &self.chain_config,
                    &data_column_sidecar,
                    kzg_commitments,
                ),
                Error::DataColumnSidecarInvalid {
                    data_column_sidecar
                },
            );

            kzg_commitments
        };

        if let Some(signed_block_header) = data_column_sidecar.signed_block_header() {
            let block_header = &signed_block_header.message;

            // [IGNORE] The sidecar is the first sidecar for the tuple (block_header.slot, block_header.proposer_index, sidecar.index) with valid header signature, sidecar inclusion proof, and kzg proof.
            // Adjustment: Ignore data column sidecars for unseen blocks only
            if self
                .accepted_data_column_sidecars
                .get(&(block_header.slot, block_header.proposer_index, column_index))
                .is_some_and(|commitments| commitments.contains_key(&block_root))
                && !block_seen
            {
                return Ok(DataColumnSidecarAction::Ignore(true));
            }

            let Some(state) = state_fn() else {
                // Delay data column validations until the state is available.
                // Alternatively, we could allow slot processing to obtain states for data column sidecar validations,
                // however, that introduces opportunity for DoS attacks with fake data column sidecars.
                return Ok(DataColumnSidecarAction::DelayUntilState(
                    data_column_sidecar,
                    block_root,
                ));
            };

            // [REJECT] The proposer signature of sidecar.signed_block_header, is valid with respect to the block_header.proposer_index pubkey.
            //
            // Back sync checks with the head state. PQ states no longer hold BLS keys.
            if !(origin.is_from_back_sync() && state.is_post_izar()) {
                SingleVerifier.verify_singular(
                    block_header.signing_root(&self.chain_config, &state),
                    signed_block_header.signature,
                    self.pubkey_cache.get_or_insert(*accessors::public_key(
                        &state,
                        block_header.proposer_index,
                    )?)?,
                    SignatureKind::BlockInBlobSidecar,
                )?;
            }

            // [REJECT] The sidecar's block's parent (defined by block_header.parent_root) passes validation.
            // Part 1/2:
            // Since our fork choice store's implementation doesn't preserve invalid blocks,
            // it needs to check this before sidecar's block's parent's presence check
            ensure!(
                !self
                    .rejected_block_roots
                    .contains(&block_header.parent_root),
                Error::DataColumnSidecarInvalidParentOfBlock {
                    data_column_sidecar
                },
            );

            // [IGNORE] The sidecar's block's parent (defined by block_header.parent_root) has been seen (via both gossip and non-gossip sources)
            // (a client MAY queue sidecars for processing once the parent block is retrieved).
            let Some((parent_slot, parent_payload_status)) = parent_info() else {
                return Ok(DataColumnSidecarAction::DelayUntilParent(
                    data_column_sidecar,
                ));
            };

            // [REJECT] The sidecar's block's parent (defined by block_header.parent_root) passes validation.
            // Part 2/2:
            ensure!(
                !parent_payload_status.is_invalid(),
                Error::DataColumnSidecarInvalidParentOfBlock {
                    data_column_sidecar
                }
            );

            // [REJECT] The sidecar is from a higher slot than the sidecar's block's parent (defined by block_header.parent_root).
            ensure!(
                block_header.slot > parent_slot,
                Error::DataColumnSidecarNotNewerThanBlockParent {
                    data_column_sidecar,
                    parent_slot,
                }
            );

            if !origin.is_from_back_sync() {
                // [REJECT] The current finalized_checkpoint is an ancestor of the sidecar's block
                // -- i.e. get_checkpoint_block(store, block_header.parent_root, store.finalized_checkpoint.epoch) == store.finalized_checkpoint.root.
                let ancestor_at_finalized_slot = self
                    .ancestor(block_header.parent_root, self.finalized_slot())
                    .expect(
                        "every block in the store should have an ancestor at the last finalized slot",
                    );

                ensure!(
                    ancestor_at_finalized_slot == self.finalized_checkpoint.root,
                    Error::DataColumnSidecarBlockNotADescendantOfFinalized {
                        data_column_sidecar
                    },
                );

                // [REJECT] The sidecar is proposed by the expected proposer_index for the block's slot in the context of the current shuffling
                // (defined by block_header.parent_root/block_header.slot).
                // If the proposer_index cannot immediately be verified against the expected shuffling,
                // the sidecar MAY be queued for later processing while proposers for the block's branch are calculated --
                // in such a case do not REJECT, instead IGNORE this message.
                let computed = accessors::get_beacon_proposer_index(&self.chain_config, &state)?;

                ensure!(
                    block_header.proposer_index == computed,
                    Error::DataColumnSidecarProposerIndexMismatch {
                        data_column_sidecar,
                        computed,
                    }
                );
            }
        } else {
            // [IGNORE] The sidecar is the first sidecar for the tuple (sidecar.beacon_block_root, sidecar.index) with valid kzg proof
            // Adjustment: Ignore data column sidecars for unseen blocks only
            if self
                .accepted_gloas_data_column_sidecars
                .contains_key(&(block_root, column_index))
                && !block_seen
            {
                return Ok(DataColumnSidecarAction::Ignore(true));
            }
        }

        if !origin.is_from_el() {
            if let Some(fulu_data_column_sidecar) = data_column_sidecar.pre_gloas() {
                // [REJECT] The sidecar's kzg_commitments field inclusion proof is valid as verified by verify_data_column_sidecar_inclusion_proof(sidecar).
                ensure!(
                    verify_sidecar_inclusion_proof(fulu_data_column_sidecar, metrics),
                    Error::DataColumnSidecarInvalidInclusionProof {
                        data_column_sidecar
                    }
                );
            }

            // [REJECT] The sidecar's column data is valid as verified by verify_data_column_sidecar_kzg_proofs(sidecar).
            let verify_result = verify_kzg_proofs(
                &data_column_sidecar,
                kzg_commitments,
                self.store_config.kzg_backend,
                metrics,
            )
            .map_err(|error| Error::DataColumnSidecarInvalidKzgProofs {
                data_column_sidecar: data_column_sidecar.clone_arc(),
                error,
            })?;

            ensure!(
                verify_result,
                Error::DataColumnSidecarInvalidKzgProofs {
                    data_column_sidecar,
                    error: anyhow!("invalid KZG proofs verification result"),
                }
            );
        }

        if is_non_sampled_with_full_validation {
            return Ok(DataColumnSidecarAction::Ignore(true));
        }

        Ok(DataColumnSidecarAction::Accept(data_column_sidecar))
    }

    #[instrument(level = "debug", skip_all)]
    pub fn validate_data_column_sidecar(
        &self,
        data_column_sidecar: Arc<DataColumnSidecar<P>>,
        state: Option<Arc<BeaconState<P>>>,
        block_seen: bool,
        origin: &DataColumnSidecarOrigin,
        validate_block_presence: bool,
        metrics: Option<&Arc<Metrics>>,
    ) -> Result<DataColumnSidecarAction<P>> {
        let block_header_opt = data_column_sidecar
            .signed_block_header()
            .map(|header| header.message);

        let parent_info = || {
            block_header_opt.and_then(|block_header| {
                self.chain_link(block_header.parent_root)
                    .map(|chain_link| (chain_link.slot(), chain_link.payload_status))
            })
        };

        let state_fn = || {
            state.or_else(|| {
                block_header_opt.and_then(|block_header| {
                    self.state_cache.existing_state_at_slot(
                        self,
                        block_header.parent_root,
                        block_header.slot,
                    )
                })
            })
        };

        let block_root = data_column_sidecar.beacon_block_root();
        let block_info = || self.block(block_root).map(|block| block.value.as_ref());

        self.validate_data_column_sidecar_with_state(
            data_column_sidecar,
            block_seen,
            origin,
            validate_block_presence,
            block_info,
            parent_info,
            state_fn,
            metrics,
        )
    }

    #[instrument(level = "debug", skip_all)]
    pub fn validate_execution_payload_envelope<E>(
        &self,
        envelope: &Arc<E>,
        origin: &ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        execution_engine: &(impl ExecutionEngine<P> + Send),
        _verifier: impl Verifier + Send,
    ) -> Result<ExecutionPayloadEnvelopeAction<P, E>>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let block_root = envelope.message().block_root();
        let chain_link = self.chain_link(block_root);

        let block_info = || chain_link.map(|chain_link| chain_link.block.clone_arc());

        let state_fn = || {
            // > Make a copy of the state to avoid mutability issues
            self
                .state_cache
                .before_or_at_slot(self, block_root, envelope.message().slot())
                .or_else(|| {
                    if Feature::WarnOnStateCacheSlotProcessing.is_enabled() && self.is_forward_synced()
                    {
                        // `Backtrace::force_capture` can be costly and a warning may be excessive,
                        // but this is controlled by a `Feature` that should be disabled by default.
                        warn_with_peers!(
                            "processing slots for beacon state not found in state cache before state transition \
                            (block root: {block_root:?} at slot {})\n{}",
                            envelope.message().slot(),
                            Backtrace::force_capture(),
                        );
                    }

                    chain_link.map(|chain_link| chain_link.state(self))
                })
        };

        self.validate_execution_payload_envelope_with_state(
            envelope.clone_arc(),
            origin,
            verification_status,
            block_info,
            state_fn,
            execution_engine,
        )
    }

    fn check_execution_payload_for_quick_ignore<E>(
        &self,
        envelope: &Arc<E>,
    ) -> Option<ExecutionPayloadEnvelopeAction<P, E>>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let slot = envelope.message().slot();
        let beacon_block_root = envelope.message().block_root();
        let builder_index = envelope.message().builder_index();

        if slot
            > self
                .slot()
                .saturating_add(self.chain_config.max_gossip_future_slots())
        {
            return Some(ExecutionPayloadEnvelopeAction::Ignore(false));
        }

        // [IGNORE] The envelope is from a slot greater than or equal to the latest finalized slot
        // Spec: envelope.slot >= compute_start_slot_at_epoch(store.finalized_checkpoint.epoch)
        if slot < self.finalized_slot() {
            return Some(ExecutionPayloadEnvelopeAction::Ignore(false));
        }

        // [IGNORE] The node has not seen another valid SignedExecutionPayloadEnvelope
        // for this block root from this builder (spec line 230-231)
        if self.accepted_execution_payload_envelopes.contains(&(
            slot,
            beacon_block_root,
            builder_index,
        )) {
            return Some(ExecutionPayloadEnvelopeAction::Ignore(true));
        }

        None
    }

    pub fn validate_execution_payload_envelope_with_state<E>(
        &self,
        envelope: Arc<E>,
        origin: &ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        block_info: impl FnOnce() -> Option<Arc<SignedBeaconBlock<P>>>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
        execution_engine: &(impl ExecutionEngine<P> + Send),
    ) -> Result<ExecutionPayloadEnvelopeAction<P, E>>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let slot = envelope.message().slot();
        let beacon_block_root = envelope.message().block_root();

        if let Some(payload_action) = self.check_execution_payload_for_quick_ignore(&envelope) {
            return Ok(payload_action);
        }

        let block = block_info();

        let (block, bid, state) = match self
            .validate_execution_payload_envelope_fields_and_signature(
                &envelope,
                origin,
                verification_status,
                block.as_ref(),
                state_fn,
            )? {
            Either::Left(checked) => checked,
            Either::Right(action) => return Ok(action),
        };

        // > Check if blob data is available
        // > If not, this payload MAY be queued and subsequently considered when blob data becomes available
        //
        // This must come after the checks above. Delayed envelopes are forwarded to other peers and
        // only one is kept for each block, so an unsigned one must never be delayed.
        let data_checked = origin.data_availability_policy().check()
            && self.should_check_data_availability_at_slot(slot);

        if data_checked && !self.indices_of_missing_data_columns(block).is_empty() {
            return Ok(ExecutionPayloadEnvelopeAction::DelayUntilData(
                envelope,
                block.clone_arc(),
            ));
        }

        let stage_source = origin.stage_source();

        if data_checked {
            pq_telemetry::object_data_available(&envelope.message().into(), &stage_source);
        }

        let parent_beacon_block_root = state.latest_block_header().parent_root;

        // A blinded envelope comes from storage, so its payload was already sent to the EL.
        if let Some(payload) = envelope.message().execution_payload() {
            let versioned_hashes = bid
                .blob_kzg_commitments
                .iter()
                .copied()
                .map(misc::kzg_commitment_to_versioned_hash)
                .collect();

            let params = Some(
                envelope
                    .message()
                    .execution_requests()
                    .payload_params(versioned_hashes, parent_beacon_block_root),
            );

            pq_telemetry::object_execution_requested(envelope.message().into(), &stage_source);

            // TODO(Gloas): review envelope validation for HTTP API
            execution_engine.notify_new_payload(
                beacon_block_root,
                payload.clone().into(),
                params,
                None,
            )?;
        }

        Ok(ExecutionPayloadEnvelopeAction::Accept(envelope))
    }

    /// Gossip validation without the data availability and execution checks.
    pub fn validate_execution_payload_envelope_for_gossip<E>(
        &self,
        envelope: &Arc<E>,
        origin: &ExecutionPayloadEnvelopeOrigin,
    ) -> Result<ExecutionPayloadEnvelopeAction<P, E>>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let beacon_block_root = envelope.message().block_root();

        if let Some(payload_action) = self.check_execution_payload_for_quick_ignore(envelope) {
            // Only an identical envelope is safe to publish without validating it again.
            if matches!(payload_action, ExecutionPayloadEnvelopeAction::Ignore(true)) {
                let identical = self
                    .cached_execution_payload_envelope_by_root(beacon_block_root)
                    .is_some_and(|accepted| {
                        accepted.signature() == envelope.signature()
                            && accepted.message().hash_tree_root()
                                == envelope.message().hash_tree_root()
                    });

                return Ok(ExecutionPayloadEnvelopeAction::Ignore(identical));
            }

            return Ok(payload_action);
        }

        let chain_link = self.chain_link(beacon_block_root);

        let checked = self.validate_execution_payload_envelope_fields_and_signature(
            envelope,
            origin,
            ExecutionPayloadEnvelopeVerificationStatus::Unverified,
            chain_link.map(|chain_link| &chain_link.block),
            || chain_link.map(|chain_link| chain_link.state(self)),
        )?;

        Ok(match checked {
            Either::Left(_) => ExecutionPayloadEnvelopeAction::Accept(envelope.clone_arc()),
            Either::Right(action) => action,
        })
    }

    #[expect(clippy::type_complexity)]
    fn validate_execution_payload_envelope_fields_and_signature<'block, E>(
        &self,
        envelope: &Arc<E>,
        origin: &ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        block: Option<&'block Arc<SignedBeaconBlock<P>>>,
        state_fn: impl FnOnce() -> Option<Arc<BeaconState<P>>>,
    ) -> Result<
        Either<
            (
                &'block Arc<SignedBeaconBlock<P>>,
                &'block ExecutionPayloadBid<P>,
                Arc<BeaconState<P>>,
            ),
            ExecutionPayloadEnvelopeAction<P, E>,
        >,
    >
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let beacon_block_root = envelope.message().block_root();

        // [REJECT] block passes validation.
        ensure!(
            !self.rejected_block_roots.contains(&beacon_block_root),
            Error::<P>::PayloadEnvelopeInvalidBlock {
                block_root: beacon_block_root,
            },
        );

        // [IGNORE] The envelope's beacon_block_root has been seen (via gossip or non-gossip sources)
        // (a client MAY queue envelope for processing once the block is retrieved)
        let Some(block) = block else {
            return Ok(Either::Right(
                ExecutionPayloadEnvelopeAction::DelayUntilBeaconBlock(
                    envelope.clone_arc(),
                    beacon_block_root,
                ),
            ));
        };

        let bid = Self::validate_execution_payload_envelope_against_bid(envelope.as_ref(), block)?;

        let Some(state) = state_fn() else {
            return Ok(Either::Right(
                ExecutionPayloadEnvelopeAction::DelayUntilState(
                    envelope.clone_arc(),
                    beacon_block_root,
                ),
            ));
        };

        self.validate_execution_payload_envelope_against_state(
            envelope.as_ref(),
            origin,
            verification_status,
            block,
            bid,
            &state,
        )?;

        Ok(Either::Left((block, bid, state)))
    }

    fn validate_execution_payload_envelope_against_bid<'block, E>(
        envelope: &E,
        block: &'block SignedBeaconBlock<P>,
    ) -> Result<&'block ExecutionPayloadBid<P>>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let slot = envelope.message().slot();
        let beacon_block_root = envelope.message().block_root();
        let builder_index = envelope.message().builder_index();

        let Some(bid) = block
            .message()
            .body()
            .with_payload_bid()
            .map(BlockBodyWithPayloadBid::execution_payload_bid)
        else {
            return Err(Error::<P>::PayloadEnvelopeInvalidBlock {
                block_root: beacon_block_root,
            }
            .into());
        };

        // [REJECT] block.slot == payload.slot_number
        ensure!(
            block.message().slot() == slot,
            Error::<P>::ExecutionPayloadEnvelopeBlockSlotMismatch {
                block_slot: block.message().slot(),
                envelope_slot: slot,
            },
        );

        // The spec decodes an envelope as the type of its fork.
        // Grandine decodes by layout and signature, as Izar envelopes have the Heze message.
        let envelope_phase = envelope.phase();

        ensure!(
            envelope_phase == block.phase(),
            Error::<P>::ExecutionPayloadEnvelopePhaseMismatch {
                block_phase: block.phase(),
                envelope_phase,
            },
        );

        // > [REJECT] The envelope's parent beacon block root matches the block's parent root
        ensure!(
            envelope.message().parent_root() == block.message().parent_root(),
            Error::<P>::ExecutionPayloadParentBeaconBlockRootMismatch {
                expected: Box::new(block.message().parent_root()),
                actual: Box::new(envelope.message().parent_root()),
            },
        );

        // [REJECT] envelope.builder_index == bid.builder_index
        ensure!(
            builder_index == bid.builder_index,
            Error::<P>::BuilderIndexMismatch {
                expected: bid.builder_index,
                actual: builder_index,
            },
        );

        ensure!(
            envelope.message().prev_randao() == bid.prev_randao,
            Error::<P>::ExecutionPayloadPrevRandaoMismatch {
                expected: Box::new(bid.prev_randao),
                actual: Box::new(envelope.message().prev_randao()),
            },
        );

        ensure!(
            envelope.message().gas_limit() == bid.gas_limit,
            Error::<P>::ExecutionPayloadGasLimitMismatch {
                expected: bid.gas_limit,
                actual: envelope.message().gas_limit(),
            },
        );

        // [REJECT] payload.block_hash == bid.block_hash
        ensure!(
            envelope.message().block_hash() == bid.block_hash,
            Error::<P>::ExecutionPayloadBlockHashMismatch {
                expected: Box::new(bid.block_hash),
                actual: Box::new(envelope.message().block_hash()),
            },
        );

        // [REJECT] hash_tree_root(envelope.execution_requests) == bid.execution_requests_root
        let execution_requests_root = envelope.message().execution_requests().hash_tree_root();

        ensure!(
            execution_requests_root == bid.execution_requests_root,
            Error::<P>::ExecutionPayloadRequestsHashMismatch {
                expected: Box::new(bid.execution_requests_root),
                actual: Box::new(execution_requests_root),
            },
        );

        Ok(bid)
    }

    /// [`verify_backfilled_execution_payload_envelope`](https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/gloas/p2p-interface.md#executionpayloadenvelopesbyrange-v1)
    /// and `verify_backfilled_execution_payload_envelope_signature`.
    ///
    /// `next_parent_block_hash` is the `parent_block_hash` in the bid of the next block in the chain.
    /// `state` may be any state at or after `block`.
    pub fn validate_back_synced_execution_payload_envelope(
        &self,
        envelope: &SignedExecutionPayloadEnvelope<P>,
        block: &SignedBeaconBlock<P>,
        next_parent_block_hash: ExecutionBlockHash,
        state: &BeaconState<P>,
    ) -> Result<()> {
        let message = envelope.message();
        let block_hash = message.block_hash();

        // > assert next_bid.parent_block_hash == envelope.payload.block_hash
        ensure!(
            next_parent_block_hash == block_hash,
            Error::<P>::BackSyncedExecutionPayloadNotInChain {
                block_hash: Box::new(block_hash),
                next_parent_block_hash: Box::new(next_parent_block_hash),
            },
        );

        // > assert execution_payload_envelope_matches_block(...)
        let bid = Self::validate_execution_payload_envelope_against_bid(envelope, block)?;

        ensure!(
            message.parent_hash() == bid.parent_block_hash,
            Error::<P>::ExecutionPayloadParentHashMismatch {
                expected: Box::new(bid.parent_block_hash),
                actual: Box::new(message.parent_hash()),
            },
        );

        // > assert execution_engine.is_valid_block_hash(...)
        if let Some(payload) = message.execution_payload() {
            let computed_block_hash =
                compute_block_hash(payload, message.parent_root(), message.execution_requests())?;

            ensure!(
                computed_block_hash == block_hash,
                Error::<P>::ExecutionPayloadBlockHashInvalid {
                    in_envelope: Box::new(block_hash),
                    computed: Box::new(computed_block_hash),
                },
            );
        }

        let Some(post_gloas_state) = state.post_gloas() else {
            return Ok(());
        };

        let slot = block.message().slot();
        let epoch = misc::compute_epoch_at_slot::<P>(slot);
        let builder_index = message.builder_index();
        let proposer_index = block.message().proposer_index();

        // Builder indices are reused, so only a builder that already held its index is known.
        let self_build = builder_index == BUILDER_INDEX_SELF_BUILD;

        if !self_build
            && !post_gloas_state
                .builders()
                .get(builder_index)
                .is_ok_and(|builder| builder.deposit_epoch < epoch)
        {
            return Ok(());
        }

        let fork_info =
            ForkInfo::at_epoch(&self.chain_config, epoch, state.genesis_validators_root());
        let signing_root = message.signing_root_from_fork_info(&self.chain_config, fork_info);

        match envelope.signature() {
            SignatureRef::Bls(signature) => {
                // PQ states no longer hold the BLS keys that signed earlier envelopes.
                if state.is_post_izar() {
                    return Ok(());
                }

                let pubkey = if self_build {
                    *accessors::public_key(state, proposer_index)?
                } else {
                    post_gloas_state.builders().get(builder_index)?.pubkey
                };

                SingleVerifier.verify_singular(
                    signing_root,
                    signature,
                    self.pubkey_cache.get_or_insert(pubkey)?,
                    SignatureKind::ExecutionPayloadEnvelope,
                )
            }
            SignatureRef::Xmss(signature) => {
                let public_key = if self_build {
                    izar::validator_pubkey(state, proposer_index)?
                } else {
                    izar::builder_pubkey(post_gloas_state, builder_index)?
                };

                izar::verify_signature(
                    &public_key,
                    &izar::signing_root_message(signing_root),
                    signature,
                    SignatureKind::ExecutionPayloadEnvelope,
                )
            }
        }
    }

    #[expect(clippy::too_many_lines)]
    fn validate_execution_payload_envelope_against_state<E>(
        &self,
        envelope: &E,
        origin: &ExecutionPayloadEnvelopeOrigin,
        verification_status: ExecutionPayloadEnvelopeVerificationStatus,
        block: &SignedBeaconBlock<P>,
        bid: &ExecutionPayloadBid<P>,
        state: &BeaconState<P>,
    ) -> Result<()>
    where
        E: traits::SignedExecutionPayloadEnvelope<P>,
    {
        let slot = envelope.message().slot();
        let beacon_block_root = envelope.message().block_root();
        let builder_index = envelope.message().builder_index();

        ensure!(
            state.slot() == slot,
            Error::<P>::ExecutionPayloadEnvelopeSlotMismatch {
                expected: state.slot(),
                actual: slot,
            },
        );

        let expected_timestamp =
            misc::compute_timestamp_at_slot(&self.chain_config, state, state.slot())?;

        ensure!(
            envelope.message().timestamp() == expected_timestamp,
            Error::<P>::ExecutionPayloadTimestampMismatch {
                expected: expected_timestamp,
                actual: envelope.message().timestamp(),
            },
        );

        if matches!(origin.state_root_policy(), StateRootPolicy::Verify) {
            let mut header = state.latest_block_header();

            header.state_root = state.hash_tree_root();

            let header_root = header.hash_tree_root();

            ensure!(
                envelope.message().block_root() == header_root,
                Error::<P>::ExecutionPayloadBeaconBlockRootMismatch {
                    expected: Box::new(header_root),
                    actual: Box::new(beacon_block_root),
                },
            );
        }

        let parent_beacon_block_root = state.latest_block_header().parent_root;

        ensure!(
            envelope.message().parent_root() == parent_beacon_block_root,
            Error::<P>::ExecutionPayloadParentBeaconBlockRootMismatch {
                expected: Box::new(parent_beacon_block_root),
                actual: Box::new(envelope.message().parent_root()),
            },
        );

        let Some(post_gloas_state) = state.post_gloas() else {
            return Err(Error::<P>::PayloadEnvelopeWithPreGloasState {
                envelope_slot: slot,
                state_slot: state.slot(),
            }
            .into());
        };

        ensure!(
            envelope.message().parent_hash() == post_gloas_state.latest_block_hash(),
            Error::<P>::ExecutionPayloadParentHashMismatch {
                expected: Box::new(post_gloas_state.latest_block_hash()),
                actual: Box::new(envelope.message().parent_hash()),
            },
        );

        if let Some(payload) = envelope.message().execution_payload() {
            // > [REJECT] The number of transactions is within the limit implied by the parent payload's gas limit
            let max_gas_limit = self.max_payload_gas_limit(bid);
            let maximum = max_gas_limit / self.chain_config.min_transaction_gas;
            let in_payload = payload.transactions.len_u64();

            ensure!(
                in_payload <= maximum,
                Error::<P>::ExecutionPayloadTooManyTransactions {
                    in_payload,
                    maximum,
                },
            );

            // > [REJECT] The payload contains no empty transactions
            ensure!(
                payload
                    .transactions
                    .iter()
                    .all(|transaction| !transaction.as_bytes().is_empty()),
                Error::<P>::ExecutionPayloadEmptyTransaction,
            );
        }

        let withdrawals_root = envelope.message().withdrawals_root();
        let expected_withdrawals_root = post_gloas_state
            .payload_expected_withdrawals()
            .hash_tree_root();

        ensure!(
            withdrawals_root == expected_withdrawals_root,
            Error::<P>::ExecutionPayloadWithdrawalsHashMismatch {
                expected: Box::new(expected_withdrawals_root),
                actual: Box::new(withdrawals_root),
            },
        );

        if origin.verify_signatures() && !verification_status.is_verified() {
            // Verify signature with proposer key if proposer choose to self-build
            let pubkey = if builder_index == BUILDER_INDEX_SELF_BUILD {
                *accessors::public_key(state, block.message().proposer_index())?
            } else {
                post_gloas_state.builders().get(builder_index)?.pubkey
            };

            let signing_root = envelope.message().signing_root(&self.chain_config, state);

            // [REJECT] The builder signature envelope.signature is valid
            match envelope.signature() {
                SignatureRef::Bls(signature) => SingleVerifier.verify_singular(
                    signing_root,
                    signature,
                    self.pubkey_cache.get_or_insert(pubkey)?,
                    SignatureKind::ExecutionPayloadEnvelope,
                )?,
                SignatureRef::Xmss(signature) => {
                    let public_key = if builder_index == BUILDER_INDEX_SELF_BUILD {
                        izar::validator_pubkey(state, block.message().proposer_index())?
                    } else {
                        izar::builder_pubkey(post_gloas_state, builder_index)?
                    };

                    izar::verify_signature(
                        &public_key,
                        &izar::signing_root_message(signing_root),
                        signature,
                        SignatureKind::ExecutionPayloadEnvelope,
                    )?;
                }
            }
        }

        if origin.verify_block_hash()
            && !verification_status.is_verified()
            && let Some(payload) = envelope.message().execution_payload()
        {
            // > assert execution_engine.verify_and_notify_new_payload(...)
            // That includes `is_valid_block_hash`. It is checked here, without the execution layer.
            // It runs after the signature check, so unsigned junk payloads are not hashed.
            let computed_block_hash = compute_block_hash(
                payload,
                envelope.message().parent_root(),
                envelope.message().execution_requests(),
            )?;

            ensure!(
                computed_block_hash == envelope.message().block_hash(),
                Error::<P>::ExecutionPayloadBlockHashInvalid {
                    in_envelope: Box::new(envelope.message().block_hash()),
                    computed: Box::new(computed_block_hash),
                },
            );
        }

        Ok(())
    }

    /// [`get_max_payload_gas_limit`](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/gloas/p2p-interface.md#new-get_max_payload_gas_limit)
    ///
    /// > Return the highest gas limit the EIP-1559 transition rule allows for the
    /// > execution payload of ``block``, given the gas limit of the parent payload,
    /// > i.e. the payload of the closest full ancestor. If no ancestor in the store
    /// > is full, the parent payload is unknown and the bid's gas limit is the bound.
    ///
    /// The closest full ancestor is the one whose payload `bid.parent_block_hash` refers to.
    /// Its gas limit is committed to by its bid, which its envelope must match.
    /// Pre-Gloas blocks carry the payload itself.
    fn max_payload_gas_limit(&self, bid: &ExecutionPayloadBid<P>) -> Gas {
        let last_finalized = self.last_finalized();

        self.unfinalized_chain_link_by_execution_block_hash(bid.parent_block_hash)
            .or_else(|| {
                (last_finalized.execution_block_hash() == Some(bid.parent_block_hash))
                    .then_some(last_finalized)
            })
            .and_then(|chain_link| chain_link.block.execution_gas_limit())
            .map_or(bid.gas_limit, |parent_gas_limit| {
                parent_gas_limit.saturating_add((parent_gas_limit / 1024).saturating_sub(1))
            })
    }

    pub fn validate_payload_attestation(
        &self,
        payload_attestation: PayloadAttestationItem<P>,
        skip_signatures_verification: bool,
    ) -> Result<PayloadAttestationAction<P>, PayloadAttestationValidationError<P>> {
        let data = payload_attestation.data();
        let block_root = data.beacon_block_root;
        let epoch = misc::compute_epoch_at_slot::<P>(data.slot);

        // [REJECT] The payload attestation's slot is at or after the Gloas fork
        if epoch < self.chain_config.gloas_fork_epoch {
            return Err(
                PayloadAttestationValidationError::PayloadAttestationForPreGloas {
                    payload_attestation: Box::new(payload_attestation),
                },
            );
        }

        // [IGNORE] This is the first valid payload attestation from this validator index
        // The mutator checks again when it accepts one, since messages are validated in parallel.
        if payload_attestation.origin.must_be_first_from_validator()
            && let Some(validator_index) = payload_attestation.item.validator_index()
            && self.is_payload_attester_known(validator_index, data.slot)
        {
            return Ok(PayloadAttestationAction::Ignore(payload_attestation));
        }

        if !payload_attestation.origin.is_from_block() {
            // [IGNORE] The message's slot is for the current slot (with a MAXIMUM_GOSSIP_CLOCK_DISPARITY allowance), i.e. data.slot == current_slot
            if data.slot != self.slot() {
                return Ok(PayloadAttestationAction::Ignore(payload_attestation));
            }
        }

        // [REJECT] The message's block data.beacon_block_root passes validation.
        if self.rejected_block_roots.contains(&block_root) {
            return Err(
                PayloadAttestationValidationError::PayloadAttestationInvalidBlock {
                    payload_attestation: Box::new(payload_attestation),
                },
            );
        }

        // [IGNORE] The message's block data.beacon_block_root has been seen (via gossip or non-gossip sources)
        // (a client MAY queue attestation for processing once the block is retrieved. Note a client might want to request payload after).
        let Some(chain_link) = self.chain_link(block_root) else {
            return Ok(PayloadAttestationAction::DelayUntilBlock(
                payload_attestation,
                block_root,
            ));
        };

        // [IGNORE] The block referenced by `data.beacon_block_root` is at slot
        // `data.slot`, i.e. the block has `block.slot == data.slot`.
        if chain_link.slot() != data.slot {
            return Ok(PayloadAttestationAction::Ignore(payload_attestation));
        }

        let state = match payload_attestation.origin {
            PayloadAttestationOrigin::Block(origin_block) => {
                let Some(origin_chain_link) = self.chain_link(origin_block) else {
                    return Ok(PayloadAttestationAction::DelayUntilBlock(
                        payload_attestation,
                        origin_block,
                    ));
                };

                origin_chain_link.state(self)
            }
            _ => chain_link.state(self),
        };

        if payload_attestation.origin.is_from_block() {
            let parent_root = state.latest_block_header().parent_root;

            // > Check that the attestation is for the parent beacon block
            if data.beacon_block_root != parent_root {
                return Err(
                    PayloadAttestationValidationError::BlockPayloadAttestationMismatchParentRoot {
                        parent_root,
                        block_root: data.beacon_block_root,
                        payload_attestation: Box::new(payload_attestation),
                    },
                );
            }

            // > Check that the attestation is for the previous slot
            if data.slot.saturating_add(1) != state.slot() {
                return Err(
                    PayloadAttestationValidationError::BlockPayloadAttestationInvalidSlot {
                        in_state: state.slot(),
                        in_block: data.slot,
                        payload_attestation: Box::new(payload_attestation),
                    },
                );
            }
        }

        // [REJECT] The message's validator index is within the payload committee in get_ptc(state, data.slot).
        // The state is the head state corresponding to processing the block up to the current slot as determined by the fork choice.
        let attesting_indices_positions = match self.attesting_indices_positions(
            &state,
            &payload_attestation.item,
            !skip_signatures_verification && payload_attestation.origin.verify_signatures(),
        ) {
            Ok(indices) => indices,
            Err(source) => {
                return Err(PayloadAttestationValidationError::Other {
                    source,
                    payload_attestation: Box::new(payload_attestation),
                });
            }
        };

        Ok(PayloadAttestationAction::Accept {
            payload_attestation,
            attesting_indices_positions,
        })
    }

    fn attesting_indices_positions(
        &self,
        state: &BeaconState<P>,
        payload_attestation: &CombinedPayloadAttestation<P>,
        validate_signature: bool,
    ) -> Result<Vec<(ValidatorIndex, Vec<usize>)>> {
        let data = payload_attestation.data();

        let attesting_indices = match payload_attestation {
            CombinedPayloadAttestation::Attestation(payload_attestation) => {
                let indexed_payload_attestation = accessors::get_indexed_payload_attestation(
                    &self.chain_config,
                    state,
                    payload_attestation,
                )?;
                let attesting_indices = indexed_payload_attestation.attesting_indices.to_vec();

                if validate_signature {
                    predicates::validate_constructed_indexed_payload_attestation(
                        &self.chain_config,
                        &self.pubkey_cache,
                        state,
                        &indexed_payload_attestation,
                        SingleVerifier,
                    )?;
                }

                attesting_indices
            }
            CombinedPayloadAttestation::Message(payload_attestation) => {
                let validator_index = payload_attestation.validator_index;

                if validate_signature {
                    SingleVerifier.verify_singular(
                        data.signing_root(&self.chain_config, state),
                        payload_attestation.signature,
                        self.pubkey_cache
                            .get_or_insert(*accessors::public_key(state, validator_index)?)?,
                        SignatureKind::PayloadAttestation,
                    )?;
                }

                vec![validator_index]
            }
            CombinedPayloadAttestation::IzarMessage(payload_attestation) => {
                let validator_index = payload_attestation.validator_index;

                if validate_signature {
                    data.verify_xmss(
                        &self.chain_config,
                        state,
                        &payload_attestation.signature,
                        &izar::validator_pubkey(state, validator_index)?,
                    )?;
                }

                vec![validator_index]
            }
        };

        let ptc_members = accessors::get_ptc(&self.chain_config, state, data.slot)?;

        attesting_indices
            .into_iter()
            .map(|validator_index| {
                let positions = ptc_members
                    .iter()
                    .positions(|&member| validator_index == member)
                    .collect_vec();

                ensure!(
                    !positions.is_empty(),
                    Error::<P>::PayloadAttestationNotInCommittee {
                        validator_index,
                        slot: data.slot,
                    }
                );

                Ok((validator_index, positions))
            })
            .collect::<Result<Vec<_>>>()
    }

    /// [`on_tick`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#on_tick)
    pub fn apply_tick(&mut self, new_tick: Tick) -> Result<Option<ApplyTickChanges<P>>> {
        let old_tick = self.tick;

        // If multiple tick updates are performed in quick succession, they can come in any order.
        if new_tick <= old_tick {
            return Ok(None);
        }

        let old_head_segment_id = self.head_segment_id;
        let old_head = self.head().clone();

        // > update store time
        self.tick = new_tick;

        if new_tick.slot <= old_tick.slot {
            // `new_tick` is a later tick in the same slot.
            return Ok(Some(ApplyTickChanges::TickUpdated));
        }

        // > Reset store.proposer_boost_root if this is a new slot
        self.proposer_boost_root = H256::zero();

        let mut finalized_checkpoint_updated = false;

        // > If a new epoch, pull-up justification and finalization from previous epoch
        let epoch_updated = new_tick.epoch::<P>() > old_tick.epoch::<P>();

        if epoch_updated {
            let previous_epoch = self.previous_epoch();
            let old_justified_checkpoint = self.justified_checkpoint;
            let old_finalized_checkpoint = self.finalized_checkpoint;

            self.update_checkpoints(
                self.unrealized_justified_checkpoint,
                self.unrealized_finalized_checkpoint,
            );

            let justified_checkpoint_updated =
                old_justified_checkpoint != self.justified_checkpoint;

            finalized_checkpoint_updated = old_finalized_checkpoint != self.finalized_checkpoint;

            if justified_checkpoint_updated {
                self.update_balances_after_justification()?;
            }

            if finalized_checkpoint_updated {
                self.extend_latest_messages_after_finalization();
            }

            self.prune_seen_gossip_attestations(previous_epoch);
        }

        let current_slot_attestations = core::mem::take(&mut self.current_slot_attestations);
        let differences = self.attestation_balance_differences(current_slot_attestations)?;

        self.apply_balance_differences(differences)?;
        self.update_head_segment_id();

        // The circuit breaker compares attesting balances against the canonical chain, both of
        // which are only up to date after `update_head_segment_id`.
        self.update_builder_circuit_breaker();

        // Pruning the state cache requires the head slot, which depends on head_segment_id
        // pointing to the correct head. Therefore, prune state cache after the head_segment_id
        // is updated.
        if epoch_updated && finalized_checkpoint_updated {
            self.prune_after_finalization();
        }

        self.blob_cache.on_slot(new_tick.slot);
        self.reset_current_slot_blocks_in_processing();

        let changes = if self.reorganized(old_head_segment_id) {
            ApplyTickChanges::Reorganized {
                epoch_updated,
                finalized_checkpoint_updated,
                old_head: Box::new(old_head),
            }
        } else {
            ApplyTickChanges::SlotUpdated {
                epoch_updated,
                finalized_checkpoint_updated,
            }
        };

        Ok(Some(changes))
    }

    /// Applies a block previously validated using [`Self::validate_block`].
    ///
    /// Roughly corresponds to [`on_block`] from the Fork Choice specification.
    ///
    /// [`on_block`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#on_block
    pub fn apply_block(&mut self, chain_link: ChainLink<P>) -> Result<ApplyBlockChanges<P>> {
        let block_root = chain_link.block_root;

        // `Store::insert_block` assumes the block is not present in the store.
        // `fork_choice_control::Mutator::accept_block` ensures this is true.
        assert!(!self.contains_block(block_root));

        // TODO(Grandine Team): Try moving reorganization checks outside `Store::apply_*` methods.
        // The old head must be obtained before making any modifications to the `Store`.
        // Inserting the new block may extend the current head segment, making the head different.
        // Pruning orphans may prune the current head. `Store::head` contains assertions about
        // segment viability that may fail when the `Store` is in an inconsistent state.
        let old_head_segment_id = self.head_segment_id;
        let old_head = self.head().clone();

        let is_before_attestation_due = if self.phase() >= Phase::Gloas {
            self.is_before_due_bps_deadline(self.chain_config.attestation_due_bps_gloas)
        } else {
            self.tick.is_before_attesting_interval()
        };

        let is_before_payload_attestation_due =
            self.is_before_due_bps_deadline(self.chain_config.payload_attestation_due_bps);

        let is_current_slot = self.slot() == chain_link.slot();

        // Record block timeliness
        let block_timeliness = BlockTimeliness {
            before_attestation_due: is_current_slot && is_before_attestation_due,
            before_payload_attestation_due: is_current_slot && is_before_payload_attestation_due,
        };

        self.block_timeliness.insert(block_root, block_timeliness);

        // Apply proposer boost to first block in case of equivocation.
        // See <https://github.com/ethereum/consensus-specs/pull/3352>.
        let is_first_block = self.proposer_boost_root.is_zero();

        // > Add proposer score boost if the block is timely
        //
        // Updating `Store.proposer_boost_root` and the checkpoints before calling
        // `Store::insert_block` can leave the `Store` in an inconsistent state if
        // `Store::insert_block` fails, but only if segment IDs or positions in a segment run out,
        // which is extremely unlikely and at which point the `Store` is unusable anyway.
        if block_timeliness.before_attestation_due && is_first_block {
            // > Add proposer score boost only if the block shares the same dependent root
            // > as the canonical chain head.
            // See <https://github.com/ethereum/consensus-specs/pull/5306>.
            let epoch = self.current_epoch();
            let block_dependent_root =
                self.shuffling_dependent_root(chain_link.parent_root(), epoch);
            let head_dependent_root = self.shuffling_dependent_root(old_head.block_root, epoch);

            if block_dependent_root == head_dependent_root {
                self.proposer_boost_root = block_root;
            }
        }

        let old_justified_checkpoint = self.justified_checkpoint;
        let old_finalized_checkpoint = self.finalized_checkpoint;

        // > Update checkpoints in store if necessary
        self.update_checkpoints(
            chain_link.current_justified_checkpoint,
            chain_link.finalized_checkpoint,
        );

        self.update_unrealized_checkpoints(
            chain_link.unrealized_justified_checkpoint,
            chain_link.unrealized_finalized_checkpoint,
        );

        // > If the block is from a prior epoch, apply the realized values
        if self.is_block_from_prior_epoch(&chain_link) {
            self.update_checkpoints(
                chain_link.unrealized_justified_checkpoint,
                chain_link.unrealized_finalized_checkpoint,
            );
        }

        let justified_checkpoint_updated = old_justified_checkpoint != self.justified_checkpoint;
        let finalized_checkpoint_updated = old_finalized_checkpoint != self.finalized_checkpoint;

        let log_imported_block_info = || {
            if let Some(post_deneb_block_body) = chain_link
                .block
                .message()
                .body()
                .with_blob_kzg_commitments()
                && self.should_check_data_availability_at_slot(chain_link.slot())
            {
                let blob_count = post_deneb_block_body.blob_kzg_commitments().len_usize();

                info_with_peers!(
                    "imported beacon block with {blob_count} blobs (slot: {}, {block_root:?}",
                    chain_link.slot(),
                );

                return;
            }

            info_with_peers!(
                "imported beacon block (slot: {}, {block_root:?})",
                chain_link.slot(),
            );
        };

        log_imported_block_info();

        self.insert_block(chain_link)?;

        if justified_checkpoint_updated {
            self.update_balances_after_justification()?;
        }

        // The head segment does not need to be updated every time a block is added.
        // As of `consensus-specs` 1.1.7 it appears to be necessary only in the following cases:
        // - The block causes a new viable segment to be added.
        // - The block is added to an existing nonviable segment and makes it viable.
        // - The block causes either `Store.justified_checkpoint` or `Store.finalized_checkpoint` to
        //   be updated. This case overlaps with the previous one and may be completely covered by
        //   it depending on how they are implemented. Updating the checkpoints also makes the newly
        //   added block the only viable one, which can be used to speed up the head computation.
        // - The block is timely.
        // However, updating the head segment unconditionally is both easier and more robust,
        // while the cost of it is negligible. Being too clever about it forced us to do some
        // debugging when implementing proposer score boosting.
        self.update_head_segment_id();

        // Pruning the state cache requires the head slot, which depends on head_segment_id
        // pointing to the correct head. Therefore, prune state cache after the head_segment_id
        // is updated.
        if finalized_checkpoint_updated {
            self.extend_latest_messages_after_finalization();
            self.prune_after_finalization();
        }

        if !self.finished_initial_forward_sync && self.head().slot() >= self.slot() {
            self.finished_initial_forward_sync = true;
            self.state_cache.set_log_lock_timeouts(true);
        }

        let changes = if self.reorganized(old_head_segment_id) {
            ApplyBlockChanges::Reorganized {
                finalized_checkpoint_updated,
                old_head: Box::new(old_head),
            }
        } else if old_head.block_root == self.head().block_root {
            ApplyBlockChanges::AlternateChainExtended {
                finalized_checkpoint_updated,
            }
        } else {
            ApplyBlockChanges::CanonicalChainExtended {
                finalized_checkpoint_updated,
            }
        };

        Ok(changes)
    }

    /// [`update_checkpoints`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#update_checkpoints)
    const fn update_checkpoints(
        &mut self,
        justified_checkpoint: Checkpoint,
        finalized_checkpoint: Checkpoint,
    ) {
        // > Update justified checkpoint
        if justified_checkpoint.epoch > self.justified_checkpoint.epoch {
            self.justified_checkpoint = justified_checkpoint;
        }

        // > Update finalized checkpoint
        if finalized_checkpoint.epoch > self.finalized_checkpoint.epoch {
            self.finalized_checkpoint = finalized_checkpoint;
        }
    }

    /// [`update_unrealized_checkpoints`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#update_unrealized_checkpoints)
    const fn update_unrealized_checkpoints(
        &mut self,
        unrealized_justified_checkpoint: Checkpoint,
        unrealized_finalized_checkpoint: Checkpoint,
    ) {
        // > Update unrealized justified checkpoint
        if unrealized_justified_checkpoint.epoch > self.unrealized_justified_checkpoint.epoch {
            self.unrealized_justified_checkpoint = unrealized_justified_checkpoint;
        }

        // > Update unrealized finalized checkpoint
        if unrealized_finalized_checkpoint.epoch > self.unrealized_finalized_checkpoint.epoch {
            self.unrealized_finalized_checkpoint = unrealized_finalized_checkpoint;
        }
    }

    /// Applies an attestation previously validated using [`Self::validate_attestation`] or
    /// [`Self::validate_aggregate_and_proof`].
    ///
    /// Roughly corresponds to [`on_attestation`] from the Fork Choice specification.
    ///
    /// [`on_attestation`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#on_attestation
    pub fn apply_attestation(
        &mut self,
        valid_attestation: ValidAttestation,
    ) -> Result<Option<ChainLink<P>>> {
        self.apply_attestation_batch(core::iter::once(valid_attestation))
    }

    // Note that attestation processing never updates justified or finalized checkpoints even though
    // it may produce checkpoint states with later checkpoints. Updating them would make all known
    // forks non-viable.
    pub fn apply_attestation_batch(
        &mut self,
        valid_attestations: impl IntoIterator<Item = ValidAttestation>,
    ) -> Result<Option<ChainLink<P>>> {
        let differences = self.attestation_balance_differences(valid_attestations)?;

        let old_head_segment_id = self.head_segment_id;
        let old_head = self.head().clone();

        self.apply_balance_differences(differences)?;
        self.update_head_segment_id();

        self.reorganized(old_head_segment_id)
            .then_some(old_head)
            .pipe(Ok)
    }

    /// Applies a payload attestation previously validated using [`Self::validate_payload_attestation`].
    ///
    /// Roughly corresponds to [`on_payload_attestation_message`] from the Fork Choice specification.
    ///
    /// [`on_payload_attestation_message`]: https://github.com/ethereum/consensus-specs/blob/v1.6.1/specs/gloas/fork-choice.md#new-on_payload_attestation_message
    pub fn apply_payload_attestation(
        &mut self,
        valid_payload_attestation: ValidPayloadAttestation,
    ) -> Option<ChainLink<P>> {
        self.apply_payload_attestation_batch(core::iter::once(valid_payload_attestation))
    }

    pub fn apply_payload_attestation_batch(
        &mut self,
        valid_payload_attestations: impl IntoIterator<Item = ValidPayloadAttestation>,
    ) -> Option<ChainLink<P>> {
        let old_head_segment_id = self.head_segment_id;
        let old_head = self.head().clone();

        for ValidPayloadAttestation {
            data,
            attesting_indices_positions,
            ..
        } in valid_payload_attestations
        {
            let block_root = data.beacon_block_root;

            let payload_votes = self.payload_vote.entry(block_root).or_default();

            for &pos in attesting_indices_positions
                .iter()
                .flat_map(|(_, positions)| positions)
            {
                payload_votes.set(pos, true);
            }

            let timeliness_votes = self.payload_timeliness_vote.entry(block_root).or_default();

            for &pos in attesting_indices_positions
                .iter()
                .flat_map(|(_, positions)| positions)
            {
                timeliness_votes.set(pos, data.payload_present);
            }

            let availability_votes = self
                .payload_data_availability_vote
                .entry(block_root)
                .or_default();

            for &pos in attesting_indices_positions
                .iter()
                .flat_map(|(_, positions)| positions)
            {
                availability_votes.set(pos, data.blob_data_available);
            }
        }

        self.update_head_segment_id();

        self.reorganized(old_head_segment_id).then_some(old_head)
    }

    /// [`on_attester_slashing`](https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#on_attester_slashing)
    pub fn apply_attester_slashing(
        &mut self,
        slashable_indices: Vec<ValidatorIndex>,
    ) -> Result<Option<ChainLink<P>>> {
        let mut differences = Self::difference_map();

        for validator_index in slashable_indices {
            // Votes of slashed validators should not be used to compute the head.
            if self.equivocating_indices.insert(validator_index).is_some() {
                continue;
            }

            let index = usize::try_from(validator_index)?;

            let Some(Some(latest_message)) = &self.latest_messages.get(index) else {
                continue;
            };

            let balance = self.justified_active_balance(index);

            let differences_entry = differences.entry(latest_message.root).or_default();

            differences_entry.pending = differences_entry.pending.saturating_sub(balance);

            if latest_message.post_gloas::<P>(&self.chain_config)
                && self
                    .chain_link(latest_message.root)
                    .is_some_and(|chain_link| chain_link.slot() < latest_message.slot)
            {
                if latest_message.payload_present {
                    differences_entry.full = differences_entry.full.saturating_sub(balance);
                } else {
                    differences_entry.empty = differences_entry.empty.saturating_sub(balance);
                }
            }
        }

        let old_head_segment_id = self.head_segment_id;
        let old_head = self.head().clone();

        self.apply_balance_differences(differences)?;
        self.update_head_segment_id();

        self.reorganized(old_head_segment_id)
            .then_some(old_head)
            .pipe(Ok)
    }

    pub fn apply_execution_payload_envelope<E: traits::SignedExecutionPayloadEnvelope<P>>(
        &mut self,
        envelope: Arc<E>,
        is_before_deadline: bool,
        is_persisted: bool,
    ) {
        let slot = envelope.message().slot();
        let beacon_block_root = envelope.message().block_root();
        let builder_index = envelope.message().builder_index();

        let is_block_invalid = self.is_block_invalid(beacon_block_root);
        let first_delivery = self.payloads.insert(beacon_block_root).is_none();

        if is_before_deadline {
            self.timely_payloads.insert(beacon_block_root);
        }

        self.accepted_execution_payload_envelopes
            .insert((slot, beacon_block_root, builder_index));

        if let Some(location) = self.unfinalized_locations.get(&beacon_block_root).copied() {
            self.execution_payload_locations
                .insert(envelope.message().block_hash(), location);

            // On first delivery the status says nothing about this payload.
            // It was inherited, caught up, or set for an envelope the execution engine rejected.
            // Keep the block optimistic until the execution engine rules on it.
            // A verdict that arrived early is replayed after this.
            // A persisted envelope is no exception: the verdict is not stored with it.
            if first_delivery && !is_block_invalid {
                self.unfinalized[&location.segment_id][location.position]
                    .chain_link
                    .payload_status = PayloadStatus::Optimistic;
            }
        }

        if !is_block_invalid && let Some(envelope) = envelope.into_full() {
            self.execution_payload_envelope_cache
                .insert(envelope, is_persisted);
        }

        // `get_node_children` in `consensus-specs` only includes the full node of a block once
        // `is_payload_verified` returns `True`. The head is computed on demand there, so it can
        // move to the full node as soon as the payload is verified.
        if first_delivery {
            self.update_head_segment_id();
        }
    }

    pub fn apply_blob_sidecar(&mut self, blob_sidecar: Arc<BlobSidecar<P>>) {
        let block_header = blob_sidecar.signed_block_header.message;
        let block_root = block_header.hash_tree_root();

        let commitments = self
            .accepted_blob_sidecars
            .entry((
                block_header.slot,
                block_header.proposer_index,
                blob_sidecar.index,
            ))
            .or_default();

        commitments.insert(block_root, blob_sidecar.kzg_commitment);

        self.blob_cache.insert(blob_sidecar);
    }

    /// Applies a bid that passed [`Store::validate_execution_payload_bid`].
    ///
    /// Bids are validated in parallel against snapshots of the store, but applied one at a time.
    /// Checks that depend on bids applied earlier are repeated here, so that the outcome is the
    /// same as if the bids had been validated in the order they are applied.
    pub fn apply_execution_payload_bid(
        &mut self,
        payload_bid: Arc<SignedExecutionPayloadBid<P>>,
        bid_limit: u64,
    ) -> ExecutionPayloadBidOutcome {
        let bids = self
            .accepted_payload_bids
            .entry(payload_bid.message().slot)
            .or_default();

        apply_payload_bid(bids, payload_bid, bid_limit)
    }

    pub fn apply_proposer_preferences(
        &mut self,
        signed_preferences: Arc<SignedProposerPreferences>,
    ) {
        let slot = signed_preferences.message().proposal_slot;
        let dependent_root = signed_preferences.message().dependent_root;
        let validator_index = signed_preferences.message().validator_index;

        self.accepted_proposer_preferences
            .insert((dependent_root, slot, validator_index), signed_preferences);
    }

    pub fn apply_data_column_sidecar(&mut self, data_sidecar: Arc<DataColumnSidecar<P>>) {
        if let Some(data_sidecar) = data_sidecar.pre_gloas() {
            let block_header = data_sidecar.signed_block_header.message;
            let block_root = block_header.hash_tree_root();

            let commitments = self
                .accepted_data_column_sidecars
                .entry((
                    block_header.slot,
                    block_header.proposer_index,
                    data_sidecar.index,
                ))
                .or_default();

            commitments.insert(block_root, data_sidecar.kzg_commitments.clone());
        } else {
            let block_root = data_sidecar.beacon_block_root();
            let column_index = data_sidecar.index();

            self.accepted_gloas_data_column_sidecars
                .insert((block_root, column_index), data_sidecar.slot());
        }

        self.data_column_cache.insert(data_sidecar);
    }

    pub fn accepted_data_column_sidecars_count(
        &self,
        data_column_sidecar: &Arc<DataColumnSidecar<P>>,
    ) -> usize {
        let block_root = data_column_sidecar.beacon_block_root();

        if let Some(data_column_sidecar) = data_column_sidecar.pre_gloas() {
            let block_header = data_column_sidecar.signed_block_header.message;

            self.accepted_data_column_sidecars
                .iter()
                .filter(|((slot, proposer_index, _), commitments)| {
                    *slot == block_header.slot
                        && *proposer_index == block_header.proposer_index
                        && commitments.contains_key(&block_root)
                })
                .count()
        } else {
            self.accepted_gloas_data_column_sidecars
                .iter()
                .filter(|((root, _), slot)| {
                    *root == block_root && **slot == data_column_sidecar.slot()
                })
                .count()
        }
    }

    pub fn accepted_data_column_sidecar(
        &self,
        data_column_sidecar: &Arc<DataColumnSidecar<P>>,
    ) -> bool {
        let block_root = data_column_sidecar.beacon_block_root();

        if let Some(data_column_sidecar) = data_column_sidecar.pre_gloas() {
            let block_header = data_column_sidecar.signed_block_header.message;

            if let Some(accepted) = self.accepted_data_column_sidecars.get(&(
                block_header.slot,
                block_header.proposer_index,
                data_column_sidecar.index,
            )) {
                return accepted.contains_key(&block_root);
            }

            false
        } else {
            self.accepted_gloas_data_column_sidecars
                .contains_key(&(block_root, data_column_sidecar.index()))
        }
    }

    pub fn is_reconstruction_or_early_import_available_for(
        &self,
        block_root: &H256,
        accepted_data_columns_count: usize,
    ) -> bool {
        // samples enough columns for reconstruction
        if self.sampling_columns_count().saturating_mul(2) < P::NumberOfColumns::USIZE {
            return false;
        }

        // accepted enough columns for reconstruction or early import
        if accepted_data_columns_count.saturating_mul(2) < P::NumberOfColumns::USIZE {
            return false;
        }

        // early import is available only when 'is_forward_synced` is true
        self.is_forward_synced() || {
            // otherwise check if reconstruction is available during syncing
            !self.is_sidecars_construction_started(block_root)
                && !self.store_config().sync_without_reconstruction
        }
    }

    fn insert_block(&mut self, chain_link: ChainLink<P>) -> Result<()> {
        let block_root = chain_link.block_root;
        let block = &chain_link.block;
        let parent_root = block.message().parent_root();
        let is_post_gloas = chain_link.is_post_gloas();
        let execution_block_hash = block.execution_block_hash();

        let new_block_location;

        if let Some(parent) = self.unfinalized_locations.get(&parent_root).copied() {
            // Post-Gloas the rejection applies to the parent's payload, not to the parent.
            // A block that builds on the parent's empty node leaves that payload behind.
            // Unless the parent itself is dead. Then nothing built on it survives.
            let parent_is_invalid = self.unfinalized[&parent.segment_id][parent.position]
                .is_invalid()
                && (!chain_link.parent_payload_presence.is_empty()
                    || self.is_block_invalid(parent_root));

            let payload_status = if parent_is_invalid {
                PayloadStatus::Invalid
            } else {
                chain_link.payload_status
            };

            let chain_link = ChainLink {
                payload_status,
                ..chain_link
            };

            if parent.position == self.unfinalized[&parent.segment_id].last_position() {
                new_block_location = Location {
                    segment_id: parent.segment_id,
                    position: parent.position.next()?,
                };

                self.unfinalized[&parent.segment_id].push(UnfinalizedBlock::new(chain_link));
            } else {
                new_block_location = Location {
                    segment_id: self.lowest_unused_segment_id()?,
                    position: Position::default(),
                };

                self.unfinalized
                    .insert(new_block_location.segment_id, Segment::new(chain_link))
                    .unwrap_none();
            }
        } else {
            assert!(self.finalized_indices.contains_key(&parent_root));

            new_block_location = Location {
                segment_id: self.lowest_unused_segment_id()?,
                position: Position::default(),
            };

            self.unfinalized
                .insert(new_block_location.segment_id, Segment::new(chain_link))
                .unwrap_none();
        }

        self.unfinalized_locations
            .insert(block_root, new_block_location)
            .unwrap_none();

        // Post-Gloas blocks only contain a commitment to a payload, the full payload is propagated
        // separately in `ExecutionPayloadEnvelope`. So by the time a block is imported, we can't
        // decide its payload availability yet.
        if let Some(block_hash) = execution_block_hash
            && !is_post_gloas
        {
            self.execution_payload_locations
                .insert(block_hash, new_block_location);
        }

        Ok(())
    }

    fn finalize_blocks(&mut self) -> Option<Location> {
        let locations_from_newest_to_root = core::iter::successors(
            self.unfinalized_locations
                .get(&self.finalized_checkpoint.root)
                .copied(),
            |location| self.parent_location(&self.unfinalized[&location.segment_id]),
        )
        .collect_vec();

        // Updating the finalized checkpoint does not always result in new finalized blocks.
        let locations = locations_from_newest_to_root.split_first()?;
        let (partially_finalized_location, completely_finalized_locations) = locations;

        for completely_finalized_location in completely_finalized_locations.iter().rev() {
            let segment = self
                .unfinalized
                .remove(&completely_finalized_location.segment_id)
                .expect(
                    "self.unfinalized_locations and Segment.parent \
                     should only refer to segments in self.unfinalized",
                );

            let (finalized, orphaned) = segment.split_at(completely_finalized_location.position);

            assert!(!finalized.is_empty());
            assert!(!orphaned.is_empty());

            self.move_to_finalized(finalized);
            self.remove_orphaned(orphaned);
        }

        let finalized = self.unfinalized[&partially_finalized_location.segment_id]
            .finalize_up_to(partially_finalized_location.position);

        self.move_to_finalized(finalized);

        Some(*partially_finalized_location)
    }

    fn move_to_finalized(&mut self, unfinalized_blocks: Vector<UnfinalizedBlock<P>>) {
        let Self {
            finalized,
            finalized_attesting_balances,
            finalized_indices,
            unfinalized_locations,
            execution_payload_locations,
            ..
        } = self;

        let old_len = finalized.len();

        finalized.extend(unfinalized_blocks.into_iter().enumerate().map(
            |(offset, unfinalized_block)| {
                let block_root = unfinalized_block.block_root();

                finalized_indices
                    .insert(block_root, old_len.saturating_add(offset))
                    .unwrap_none();

                unfinalized_locations.remove(&block_root).expect(
                    "roots of unfinalized blocks should be present in self.unfinalized_locations",
                );

                if let Some(block_hash) = unfinalized_block.chain_link.execution_block_hash() {
                    execution_payload_locations.remove(&block_hash);
                }

                finalized_attesting_balances.insert(
                    unfinalized_block.slot(),
                    unfinalized_block.attesting_balances,
                );

                unfinalized_block.chain_link
            },
        ));
    }

    fn prune_orphans(&mut self, partially_finalized_location: Location) {
        let mut previous_segment_id = None;

        while let Some((segment_id, segment)) = self.next_segment(previous_segment_id) {
            previous_segment_id = Some(segment_id);

            if self.should_prune_segment(segment, partially_finalized_location) {
                let segment = self
                    .unfinalized
                    .remove(&segment_id)
                    .expect("segment_id was obtained from self.unfinalized");

                self.remove_orphaned(segment.into());
            }
        }
    }

    fn next_segment(
        &self,
        previous_segment_id: Option<SegmentId>,
    ) -> Option<(SegmentId, &Segment<P>)> {
        if let Some(previous_segment_id) = previous_segment_id {
            let (segment_id, segment) = self
                .unfinalized
                .range((Bound::Excluded(previous_segment_id), Bound::Unbounded))
                .next()?;

            return Some((*segment_id, segment));
        }

        let (segment_id, segment) = self.unfinalized.get_min()?;

        Some((*segment_id, segment))
    }

    fn should_prune_segment(
        &self,
        segment: &Segment<P>,
        partially_finalized_location: Location,
    ) -> bool {
        if self.is_root(segment) {
            return false;
        }

        let Some(parent) = self.parent_location(segment) else {
            return true;
        };

        assert!(self.unfinalized.contains_key(&parent.segment_id));

        if parent.segment_id != partially_finalized_location.segment_id {
            return false;
        }

        parent.position < partially_finalized_location.position
    }

    fn remove_orphaned(&mut self, orphaned_blocks: Vector<UnfinalizedBlock<P>>) {
        for block in orphaned_blocks {
            self.unfinalized_locations
                .remove(&block.block_root())
                .expect(
                    "roots of unfinalized blocks should be present in self.unfinalized_locations",
                );
        }
    }

    fn prune_checkpoint_states(&mut self) {
        let finalized_epoch = self.finalized_epoch();

        self.checkpoint_states
            .retain(|target, _| finalized_epoch <= target.epoch);
    }

    pub fn unload_old_states(&mut self, unfinalized_states_in_memory: Slot) -> Vec<ChainLink<P>> {
        let head_slot = self.head().slot();

        // `OrdMap` has no `iter_mut` or `values_mut` methods or `IntoIterator` impl for `&mut`.
        // See <https://github.com/bodil/im-rs/issues/138>.
        let segment_ids = self.unfinalized.keys().copied().collect_vec();

        let mut to_persist = vec![];

        for segment_id in segment_ids {
            let segment = &self.unfinalized[&segment_id];
            let segment_last_slot = segment
                .last_non_invalid_block()
                .map(UnfinalizedBlock::slot)
                .unwrap_or_else(|| segment.last_block().slot());
            let far_ahead_non_canonical_segment =
                segment_last_slot >= head_slot.saturating_add(P::SlotsPerEpoch::U64);

            for unfinalized_block in &mut self.unfinalized[&segment_id] {
                let chain_link = &mut unfinalized_block.chain_link;

                if far_ahead_non_canonical_segment {
                    // Keep only one epoch of states in memory for far ahead (relative to head) non-canonical chains
                    if chain_link.slot().saturating_add(P::SlotsPerEpoch::U64) > segment_last_slot {
                        break;
                    }
                } else if chain_link
                    .slot()
                    .saturating_add(unfinalized_states_in_memory)
                    > head_slot
                {
                    break;
                }

                // Checking whether `chain_link` is justified is neither necessary nor sufficient.
                // It is not necessary because the justified state can be computed from the anchor
                // (as long as the justified block is not orphaned, which is possible according to
                // the Fork Choice specification). It is not sufficient because it does not prevent
                // `ChainLink`s with unloaded states from becoming justified or finalized later.
                if let Some(state) = chain_link.state.take()
                    && misc::is_epoch_start::<P>(chain_link.slot())
                {
                    to_persist.push(ChainLink {
                        state: Some(state),
                        ..chain_link.clone()
                    });
                }
            }
        }

        to_persist
    }

    fn update_balances_after_justification(&mut self) -> Result<()> {
        // `Store.timely_proposer_score` is derived from `Store.justified_active_balances`.
        self.total_active_balance.take();

        let new_balances = Self::active_balances(self.justified_state());
        let old_balances = core::mem::replace(&mut self.justified_active_balances, new_balances);
        let new_balances = self.justified_active_balances.as_ref();

        let mut differences = Self::difference_map();

        for (validator_index, latest_message, old_balance, new_balance) in izip!(
            0..,
            self.latest_messages.iter(),
            old_balances.iter().copied(),
            new_balances.iter().copied(),
        ) {
            let Some(latest_message) = latest_message else {
                continue;
            };

            // Update `differences` only if the balance changed.
            // This does not affect the result but improves performance.
            if old_balance == new_balance {
                continue;
            }

            // Check `Store.equivocating_indices` last because it's slow.
            // The check is not covered by `consensus-spec-tests` as of version 1.3.0.
            if self.equivocating_indices.contains(&validator_index) {
                continue;
            }

            // Votes cast in the slot of their block only count toward the pending node.
            let payload_present = (latest_message.post_gloas::<P>(&self.chain_config)
                && self
                    .chain_link(latest_message.root)
                    .is_some_and(|chain_link| chain_link.slot() < latest_message.slot))
            .then_some(latest_message.payload_present);

            let differences_entry = differences.entry(latest_message.root).or_default();

            differences_entry
                .checked_sub_balance_mut(old_balance, payload_present)
                .expect("the combined balances of the planned validators fit in i64");
            differences_entry
                .checked_add_balance_mut(new_balance, payload_present)
                .expect("the combined balances of the planned validators fit in i64");
        }

        self.apply_balance_differences(differences)
    }

    pub fn observe_gossip_attester(&self, validator_index: ValidatorIndex, epoch: Epoch) {
        if let Ok(index) = usize::try_from(validator_index) {
            let mut seen_gossip_attestations = self.seen_gossip_attestations.lock();

            let bitfield = seen_gossip_attestations
                .attesters
                .entry(epoch)
                .or_insert_with(|| BitVec::repeat(false, self.justified_active_balances.len()));

            if bitfield.len() <= index {
                bitfield.resize(index.saturating_add(1), false);
            }

            bitfield.set(index, true);
        }
    }

    pub fn is_gossip_attester_known(&self, validator_index: ValidatorIndex, epoch: Epoch) -> bool {
        let Ok(index) = usize::try_from(validator_index) else {
            return false;
        };

        self.seen_gossip_attestations
            .lock()
            .attesters
            .get(&epoch)
            .is_some_and(|bitfield| bitfield.get(index).is_some_and(|bit| *bit))
    }

    /// Returns `false` if a payload attestation from the validator was already seen for the slot.
    pub fn observe_payload_attester(&self, validator_index: ValidatorIndex, slot: Slot) -> bool {
        self.seen_gossip_attestations
            .lock()
            .payload_attesters
            .entry(slot)
            .or_default()
            .insert(validator_index)
    }

    pub fn is_payload_attester_known(&self, validator_index: ValidatorIndex, slot: Slot) -> bool {
        self.seen_gossip_attestations
            .lock()
            .payload_attesters
            .get(&slot)
            .is_some_and(|set| set.contains(&validator_index))
    }

    pub fn observe_gossip_aggregator(&self, aggregator_index: ValidatorIndex, epoch: Epoch) {
        self.seen_gossip_attestations
            .lock()
            .aggregators
            .entry(epoch)
            .or_default()
            .insert(aggregator_index);
    }

    pub fn is_gossip_aggregator_known(
        &self,
        aggregator_index: ValidatorIndex,
        epoch: Epoch,
    ) -> bool {
        self.seen_gossip_attestations
            .lock()
            .aggregators
            .get(&epoch)
            .is_some_and(|set| set.contains(&aggregator_index))
    }

    pub fn observe_gossip_aggregate(&self, aggregate: &Attestation<P>) {
        self.aggregate_and_proof_supersets.observe(aggregate);
    }

    pub fn is_gossip_aggregate_subset_known(&self, aggregate: &Attestation<P>) -> bool {
        self.aggregate_and_proof_supersets
            .is_known_subset(aggregate)
    }

    fn prune_seen_gossip_attestations(&self, oldest_retained_epoch: Epoch) {
        let mut seen_gossip_attestations = self.seen_gossip_attestations.lock();

        seen_gossip_attestations
            .attesters
            .retain(|&epoch, _| epoch >= oldest_retained_epoch);

        seen_gossip_attestations
            .aggregators
            .retain(|&epoch, _| epoch >= oldest_retained_epoch);

        let oldest_retained_slot = misc::compute_start_slot_at_epoch::<P>(oldest_retained_epoch);

        seen_gossip_attestations
            .payload_attesters
            .retain(|&slot, _| slot >= oldest_retained_slot);
    }

    // `Vector` has no `resize` method as of `im` version 15.1.0.
    fn extend_latest_messages_after_finalization(&mut self) {
        let old_length = self.latest_messages.len();
        let new_length = self.finalized_validators().len_usize();
        let added_vacancies = core::iter::repeat_n(None, new_length.saturating_sub(old_length));

        self.latest_messages.extend(added_vacancies);
    }

    fn prune_after_finalization(&mut self) {
        if let Some(partially_finalized_location) = self.finalize_blocks() {
            self.prune_orphans(partially_finalized_location);
        }

        let finalized_slot = self.finalized_slot();

        // Keyed by block slot, not epoch boundary.
        // The last finalized block can precede the start of the finalized epoch.
        // Splitting at `finalized_slot` would drop the entry that is still in use.
        self.finalized_attesting_balances = self
            .finalized_attesting_balances
            .split_off(&self.last_finalized().slot());
        self.execution_payload_envelope_cache
            .prune_finalized(finalized_slot);
        self.rejected_envelopes
            .retain(|_, slot| finalized_slot <= *slot);
        self.block_timeliness
            .retain(|block_root, _| self.unfinalized_locations.contains_key(block_root));
        let last_finalized_root = self.last_finalized().block_root;
        let unfinalized_locations = &self.unfinalized_locations;
        let is_retained = |block_root: &H256| {
            *block_root == last_finalized_root || unfinalized_locations.contains_key(block_root)
        };
        self.payloads.retain(is_retained);
        self.timely_payloads.retain(is_retained);
        self.payload_vote
            .retain(|block_root, _| is_retained(block_root));
        self.payload_timeliness_vote
            .retain(|block_root, _| is_retained(block_root));
        self.payload_data_availability_vote
            .retain(|block_root, _| is_retained(block_root));
        self.accepted_blob_sidecars
            .retain(|(slot, _, _), _| finalized_slot <= *slot);
        self.accepted_data_column_sidecars
            .retain(|(slot, _, _), _| finalized_slot <= *slot);
        self.accepted_gloas_data_column_sidecars
            .retain(|(_, _), slot| finalized_slot <= *slot);
        // TODO: (gloas): prune after block imported, as it's no longer relevant
        self.accepted_payload_bids
            .retain(|slot, _| finalized_slot <= *slot);
        self.accepted_execution_payload_envelopes
            .retain(|(slot, _, _)| finalized_slot <= *slot);
        self.accepted_proposer_preferences
            .retain(|(_, slot, _), _| finalized_slot <= *slot);
        self.sidecars_construction_started
            .retain_sync(|_, slot| finalized_slot <= *slot);
        self.delayed_block_at_slot
            .retain(|slot, _| finalized_slot <= *slot);
        self.requested_blobs_from_el
            .retain(|_, slot| finalized_slot <= *slot);
        self.prune_checkpoint_states();
        self.aggregate_and_proof_supersets
            .prune(self.finalized_epoch());
    }

    pub fn prune_state_cache(&self, preserve_unfinalized_fork_tips: bool) {
        let retain_slots = self
            .store_config
            .max_epochs_to_retain_states_in_cache
            .saturating_mul(P::SlotsPerEpoch::U64);

        let prune_slot = self
            .head()
            .slot()
            .saturating_sub(retain_slots)
            .max(self.finalized_slot());

        let preserved_older_states = if preserve_unfinalized_fork_tips {
            self.unfinalized_fork_tips()
                .map(|chain_link| chain_link.block_root)
                .collect()
        } else {
            [].into()
        };

        let head_slot = self.head().slot();
        let mut pruned_newer_states = StdHashSet::new();
        let slots_to_retain = P::SlotsPerEpoch::U64;

        let far_ahead_non_canonical_segments = self
            .unfinalized
            .values()
            .map(|segment| {
                (
                    segment,
                    segment
                        .last_non_invalid_block()
                        .map(UnfinalizedBlock::slot)
                        .unwrap_or_else(|| segment.last_block().slot()),
                )
            })
            .filter(|(_, last_slot)| *last_slot >= head_slot.saturating_add(slots_to_retain));

        for (segment, last_slot) in far_ahead_non_canonical_segments {
            for unfinalized_block in segment {
                let chain_link = &unfinalized_block.chain_link;

                if chain_link.slot().saturating_add(slots_to_retain) < last_slot {
                    pruned_newer_states.insert(chain_link.block_root);
                }
            }
        }

        let prune_result =
            self.state_cache
                .prune(prune_slot, &preserved_older_states, &pruned_newer_states);

        if let Err(error) = prune_result {
            error_with_peers!("failed to prune beacon state cache: {error:?}");
        }
    }

    /// Applies changes to [`Store.latest_messages`] and computes changes to attesting balances.
    ///
    /// Roughly corresponds to [`update_latest_messages`] from the Fork Choice specification.
    ///
    /// [`Store.latest_messages`]:  Store#structfield.latest_messages
    /// [`update_latest_messages`]: https://github.com/ethereum/consensus-specs/blob/v1.3.0/specs/phase0/fork-choice.md#update_latest_messages
    fn attestation_balance_differences(
        &mut self,
        valid_attestations: impl IntoIterator<Item = ValidAttestation>,
    ) -> Result<HashedMap<H256, Differences>> {
        let mut differences = Self::difference_map();

        // > Update latest messages for attesting indices
        for valid_attestation in valid_attestations {
            let ValidAttestation {
                data,
                ref attesting_indices,
                is_from_block,
            } = valid_attestation;

            let AttestationData {
                slot,
                beacon_block_root: root,
                target: Checkpoint { epoch, .. },
                ..
            } = data;

            // > Attestations can only affect the fork choice of subsequent slots.
            // > Delay consideration in the fork choice until their slot is in the past.
            //
            // 1 happens to be the value of `MIN_ATTESTATION_INCLUSION_DELAY` in every preset, but
            // that appears to be coincidence. The Fork Choice specification does not reference
            // `MIN_ATTESTATION_INCLUSION_DELAY` in any way.
            if self.slot() <= slot {
                self.current_slot_attestations.push_back(valid_attestation);
                continue;
            }

            if !is_from_block && epoch < self.previous_epoch() {
                continue;
            }

            let payload_present = self.phase() >= Phase::Gloas && data.index == 1;

            let latest_message = Arc::new(LatestMessage {
                slot,
                root,
                payload_present,
            });

            // The indices must be filtered here rather than in a task to avoid race conditions.
            // The filtering is not covered by `consensus-spec-tests` as of version 1.3.0.
            let attesting_indices = attesting_indices
                .into_iter()
                .copied()
                .filter(|index| !self.equivocating_indices.contains(index));

            for validator_index in attesting_indices {
                let index = usize::try_from(validator_index)?;
                let balance = self.justified_active_balance(index);

                // The justified state may contain validators added after the last finalized block.
                // Without a latest message, every new vote of one would add its balance again.
                if index >= self.latest_messages.len() {
                    let missing = index
                        .saturating_add(1)
                        .saturating_sub(self.latest_messages.len());

                    self.latest_messages
                        .extend(core::iter::repeat_n(None, missing));
                }

                if let Some(Some(old_message)) = &self.latest_messages.get(index) {
                    let LatestMessage {
                        slot: old_slot,
                        root: old_root,
                        payload_present: old_payload_present,
                    } = **old_message;

                    if slot <= old_slot {
                        continue;
                    }

                    if old_root == root && payload_present == old_payload_present {
                        // Even if root and payload presence are unchanged, this vote may have
                        // moved from "pending" (vote for the current-slot block, doesn't count
                        // toward empty/full) to "empty" (vote for a now-previous-slot block) if
                        // `chain_link.slot()` was equal to `old_slot` but is now less than
                        // `slot` - balances still need updating in that case.
                        let payload_status_changed = old_message
                            .post_gloas::<P>(&self.chain_config)
                            && self.chain_link(old_root).is_some_and(|chain_link| {
                                (old_slot..slot).contains(&chain_link.slot())
                            });

                        if !payload_status_changed {
                            // If nothing changed, it should still update latest message's slot
                            self.latest_messages[index] = Some(latest_message.clone_arc());

                            continue;
                        }
                    }

                    let differences_entry = differences.entry(old_root).or_default();

                    // Subtract balance from node for previous vote
                    differences_entry.pending = differences_entry.pending.saturating_sub(balance);

                    // Subtract balance from node for previous vote for its payload status
                    if old_message.post_gloas::<P>(&self.chain_config)
                        && let Some(chain_link) = self.chain_link(old_root)
                        && chain_link.slot() < old_slot
                    {
                        if old_payload_present {
                            differences_entry.full = differences_entry.full.saturating_sub(balance);
                        } else {
                            differences_entry.empty =
                                differences_entry.empty.saturating_sub(balance);
                        }
                    }
                }

                let differences_entry = differences.entry(root).or_default();

                // Add balance to node for the new vote
                differences_entry.pending = differences_entry.pending.saturating_add(balance);

                // Add balance to node for the new vote for its payload status
                if latest_message.post_gloas::<P>(&self.chain_config)
                    && let Some(chain_link) = self.chain_link(root)
                    && chain_link.slot() < slot
                {
                    if payload_present {
                        differences_entry.full = differences_entry.full.saturating_add(balance);
                    } else {
                        differences_entry.empty = differences_entry.empty.saturating_add(balance);
                    }
                }

                // Note that we mutate `Store.latest_messages` as we go along.
                // This prevents duplicate attestations from being counted more than once.
                self.latest_messages[index] = Some(latest_message.clone_arc());
            }
        }

        Ok(differences)
    }

    fn apply_balance_differences(
        &mut self,
        differences: impl IntoIterator<Item = (H256, Differences)>,
    ) -> Result<()> {
        // This could be parallelized by making `Store::propagate_and_dissolve_differences` return
        // an `Ordmap<SegmentId, DissolvedDifference>`, but it would almost certainly not be worth
        // the overhead.
        let (dissolved_differences, last_finalized_differences) =
            self.propagate_and_dissolve_differences(differences)?;

        // Apply balance differences for the last finalized block
        if last_finalized_differences.non_zero() {
            let new_balances = match self.last_finalized_attesting_balances().apply_differences(
                self.last_finalized().block_root,
                None,
                last_finalized_differences,
            ) {
                Ok(balances) => balances,
                Err(error) => {
                    error_with_peers!("{error:?}");

                    AttestingBalances::default()
                }
            };

            *self.last_finalized_attesting_balances_mut() = new_balances;
        }

        for (segment_id, group) in &dissolved_differences
            .into_iter()
            .chunk_by(|dissolved_difference| dissolved_difference.segment_id)
        {
            let segment = &mut self.unfinalized[&segment_id];

            for dissolved_difference in group {
                let DissolvedDifference {
                    start,
                    end,
                    differences,
                    last_block_payload_presence,
                    ..
                } = dissolved_difference;

                assert!(differences.non_zero());

                let start = start.unwrap_or_else(|| segment.first_position());

                let mut payload_presence = last_block_payload_presence;
                let mut current_differences = differences;

                // Balance updates within a single segment can be easily parallelized with Rayon,
                // but it adds enough overhead to slow down block processing by around 10% even with
                // blocks from the Medalla roughtime incident.
                for unfinalized_block in segment.iter_mut_range_rev(start..=end) {
                    // TODO(Grandine Team): Investigate and fix issue why balances become negative

                    let new_balances = match unfinalized_block.attesting_balances.apply_differences(
                        unfinalized_block.block_root(),
                        payload_presence,
                        current_differences,
                    ) {
                        Ok(balances) => balances,
                        Err(error) => {
                            error_with_peers!("{error:?}");

                            AttestingBalances::default()
                        }
                    };

                    unfinalized_block.attesting_balances = new_balances;

                    let parent_payload_presence = unfinalized_block.parent_payload_presence();

                    payload_presence = Some(parent_payload_presence);

                    match parent_payload_presence {
                        PayloadPresence::Empty => {
                            current_differences.empty = current_differences.pending;
                            current_differences.full = 0;
                        }
                        PayloadPresence::Full => {
                            current_differences.empty = 0;
                            current_differences.full = current_differences.pending;
                        }
                        PayloadPresence::Pending => {
                            current_differences.empty = 0;
                            current_differences.full = 0;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    // This could be rewritten to return an `Iterator` instead of a `Vec`,
    // but the cost of using a `Vec` is probably negligible.
    #[expect(clippy::too_many_lines)]
    fn propagate_and_dissolve_differences(
        &self,
        differences: impl IntoIterator<Item = (H256, Differences)>,
    ) -> Result<(Vec<DissolvedDifference>, Differences)> {
        let last_finalized_block_root = self.last_finalized().block_root;
        let mut last_finalized_differences = Differences::default();

        let mut difference_queue = differences
            .into_iter()
            .filter(|(_, differences)| differences.non_zero())
            .filter_map(|(block_root, differences)| {
                // `block_root` may refer to a finalized block.
                let Some(&location) = self.unfinalized_locations.get(&block_root) else {
                    if block_root == last_finalized_block_root {
                        // If it's a vote for the last finalized block,
                        // track it separately, as finalized block is not in any segment,
                        // and its balance differences will be applied differently
                        last_finalized_differences = differences;
                    }

                    return None;
                };

                Some(DifferenceAtLocation {
                    differences,
                    location,
                    last_block_payload_presence: None,
                })
            })
            .collect::<BinaryHeap<_>>();

        let mut propagated_and_dissolved_differences = vec![];

        while let Some(last_in_segment) = difference_queue.pop() {
            let segment_id = last_in_segment.location.segment_id;

            let mut previous = last_in_segment;

            while let Some(current) = difference_queue.peek_mut() {
                if current.location.segment_id != segment_id {
                    break;
                }

                let current = PeekMut::pop(current);

                if previous.location.position != current.location.position {
                    if previous.differences.non_zero() {
                        propagated_and_dissolved_differences
                            .push(previous.apply_after(current.location.position)?);
                    }

                    let in_segment_child_position = current
                        .location
                        .position
                        .next()
                        .expect(
                            "current block's in-segment child's position should be valid, \
                             because previous difference always has greater location than current difference",
                        );

                    let payload_presence = self.unfinalized[&segment_id][in_segment_child_position]
                        .parent_payload_presence();

                    previous.last_block_payload_presence = Some(payload_presence);

                    match payload_presence {
                        PayloadPresence::Empty => {
                            previous.differences.empty = previous.differences.pending;
                            previous.differences.full = 0;
                        }
                        PayloadPresence::Full => {
                            previous.differences.empty = 0;
                            previous.differences.full = previous.differences.pending;
                        }
                        PayloadPresence::Pending => {
                            previous.differences.empty = 0;
                            previous.differences.full = 0;
                        }
                    }

                    previous.location.position = current.location.position;
                }

                previous.differences.pending = previous
                    .differences
                    .pending
                    .saturating_add(current.differences.pending);
                previous.differences.empty = previous
                    .differences
                    .empty
                    .saturating_add(current.differences.empty);
                previous.differences.full = previous
                    .differences
                    .full
                    .saturating_add(current.differences.full);
            }

            if previous.differences.non_zero() {
                propagated_and_dissolved_differences.push(previous.apply_from_start());

                let segment = &self.unfinalized[&segment_id];

                if previous.differences.pending != 0 {
                    if let Some(parent) = self.parent_location(segment) {
                        let first_block_presence = segment.first_block().parent_payload_presence();

                        let propagated_differences = match first_block_presence {
                            PayloadPresence::Empty => Differences {
                                pending: previous.differences.pending,
                                empty: previous.differences.pending,
                                full: 0,
                            },
                            PayloadPresence::Full => Differences {
                                pending: previous.differences.pending,
                                empty: 0,
                                full: previous.differences.pending,
                            },
                            PayloadPresence::Pending => Differences {
                                pending: previous.differences.pending,
                                empty: 0,
                                full: 0,
                            },
                        };

                        difference_queue.push(DifferenceAtLocation {
                            differences: propagated_differences,
                            location: parent,
                            last_block_payload_presence: Some(first_block_presence),
                        });
                    } else {
                        let first_block = segment.first_block();

                        if first_block.chain_link.parent_root() == last_finalized_block_root {
                            last_finalized_differences.pending = last_finalized_differences
                                .pending
                                .saturating_add(previous.differences.pending);

                            match first_block.parent_payload_presence() {
                                PayloadPresence::Empty => {
                                    last_finalized_differences.empty = last_finalized_differences
                                        .empty
                                        .saturating_add(previous.differences.pending);
                                }
                                PayloadPresence::Full => {
                                    last_finalized_differences.full = last_finalized_differences
                                        .full
                                        .saturating_add(previous.differences.pending);
                                }
                                PayloadPresence::Pending => {}
                            }
                        }
                    }
                }
            }
        }

        Ok((
            propagated_and_dissolved_differences,
            last_finalized_differences,
        ))
    }

    fn ignore_child(
        &self,
        block: &UnfinalizedBlock<P>,
        parent_balances: BlockBalances,
        proposer_boost: Gwei,
        branch_children: &BranchChildren,
    ) -> bool {
        // Pre-Gloas the payload rides along in the block, so a rejected payload takes the block with it.
        if block.is_invalid() && !block.is_post_gloas() {
            return true;
        }

        let parent_payload_presence = block.parent_payload_presence();

        // Post-Gloas this child extends a payload the execution engine rejected, so it goes with it.
        if parent_payload_presence.is_full() && self.is_payload_invalid(parent_balances.block_root)
        {
            return true;
        }

        if self.is_previous_slot_payload_decision(parent_balances.slot, parent_payload_presence) {
            let should_extend_payload = self.should_extend_payload(parent_balances.block_root);

            match parent_payload_presence {
                PayloadPresence::Full if !should_extend_payload => true,
                PayloadPresence::Empty if should_extend_payload => true,
                _ => false,
            }
        } else {
            // If parent does not have a payload presence (pre-Gloas block)
            // then a child is never ignored based on parent's payload presence
            if matches!(parent_payload_presence, PayloadPresence::Pending) {
                return false;
            }

            let (parent_empty, parent_full) = self.payload_weights(parent_balances, proposer_boost);
            let parent_payload_verified = self.is_payload_verified(parent_balances.block_root)
                && !self.is_payload_invalid(parent_balances.block_root);

            // Only proceed selecting the child block if:
            // - it's indicating that it is the child of parent with no payload
            //   or the parent has more votes for its empty payload state;
            // - it's indicating that is the child of parent with payload,
            //   and parent does not have more votes for its empty payload state;
            // - it's a child of parent with "pending" payload
            //   (meaning parent does not have payload presence at all, i.e. pre-Gloas block).
            //
            // A heavier variant only wins if it is viable.
            // See `is_pruned_payload_variant`.
            match parent_payload_presence {
                PayloadPresence::Empty
                    if parent_payload_verified && parent_empty <= parent_full =>
                {
                    !self.is_pruned_payload_variant(
                        parent_balances.block_root,
                        PayloadPresence::Full,
                        branch_children,
                    )
                }
                PayloadPresence::Full if parent_empty > parent_full => !self
                    .is_pruned_payload_variant(
                        parent_balances.block_root,
                        PayloadPresence::Empty,
                        branch_children,
                    ),
                _ => false,
            }
        }
    }

    // `filter_node_tree` drops a childless variant of a block that fails the FFG test.
    // Such a variant cannot be the head, so it should not outweigh its sibling.
    // See <https://github.com/ethereum/consensus-specs/issues/5496>.
    //
    // Only the childless case is handled.
    // A variant whose descendants are all non-viable is not detected here.
    //
    // Children are checked first.
    // They are O(1) lookups, while viability walks ancestors.
    fn is_pruned_payload_variant(
        &self,
        block_root: H256,
        presence: PayloadPresence,
        branch_children: &BranchChildren,
    ) -> bool {
        // The finalized block is always viable.
        let Some(location) = self.unfinalized_locations.get(&block_root).copied() else {
            return false;
        };

        if branch_children.contains(&(block_root, presence)) {
            return false;
        }

        let segment = &self.unfinalized[&location.segment_id];

        let has_child_in_segment = location.position < segment.last_position()
            && location
                .position
                .next()
                .is_ok_and(|position| segment[position].parent_payload_presence() == presence);

        !has_child_in_segment && !self.is_block_viable(&segment[location.position])
    }

    // Parent root and payload presence of every segment's first block.
    // Built once per head update so `is_pruned_payload_variant` does not scan all segments.
    fn branch_children(&self) -> BranchChildren {
        self.unfinalized
            .values()
            .map(Segment::first_block)
            .map(|block| {
                (
                    block.chain_link.parent_root(),
                    block.parent_payload_presence(),
                )
            })
            .collect()
    }

    fn payload_weights(&self, parent: BlockBalances, proposer_boost: Gwei) -> (Gwei, Gwei) {
        let (empty_boost, full_boost) = if proposer_boost == 0 {
            (0, 0)
        } else {
            match self.boosted_payload_presence(parent.block_root) {
                Some(PayloadPresence::Empty) => (proposer_boost, 0),
                Some(PayloadPresence::Full) => (0, proposer_boost),
                Some(PayloadPresence::Pending) | None => (0, 0),
            }
        };

        (
            parent.empty().saturating_add(empty_boost),
            parent.full().saturating_add(full_boost),
        )
    }

    // Payload status of `parent_root` that the boosted block builds on.
    // `None` if the boosted block doesn't descend from `parent_root`.
    // Walks segments rather than blocks to stay cheap in long forks.
    fn boosted_payload_presence(&self, parent_root: H256) -> Option<PayloadPresence> {
        let boosted_location = self.unfinalized_locations.get(&self.proposer_boost_root)?;
        let boosted_segment = &self.unfinalized[&boosted_location.segment_id];
        let parent = self
            .unfinalized_locations
            .get(&parent_root)
            .map(|location| {
                let first_root = self.unfinalized[&location.segment_id]
                    .first_block()
                    .block_root();
                (location.position, first_root)
            });

        // First block of the segment visited before the current one.
        // It's the boosted chain's child of `parent_root` if the chain leaves the current segment there.
        let mut child_presence = None;

        for (segment, last_position) in
            self.segments_ending_with(boosted_segment, boosted_location.position)
        {
            // Every segment starts with a distinct block, so its root identifies the segment.
            if let Some((parent_position, parent_segment_first_root)) = parent
                && segment.first_block().block_root() == parent_segment_first_root
            {
                // It found the segment with containing the parent block
                return match parent_position.cmp(&last_position) {
                    // Get the parent's payload presence info from the child
                    Less => {
                        let child_position = parent_position.next().ok()?;
                        Some(segment[child_position].parent_payload_presence())
                    }
                    // If the parent is the at the branch point of the segment, then previous segment's first block's
                    // payload presence is its parent's payload presence.
                    Equal => child_presence,
                    // The parent in segment containing parent block should not have
                    // its location greater then the location of the branch point in the segment, like, never ever.
                    // This should be unreachable.
                    Greater => None,
                };
            }

            child_presence = Some(segment.first_block().parent_payload_presence());
        }

        // Root segments build on the last finalized block.
        (parent_root == self.last_finalized().block_root)
            .then_some(child_presence)
            .flatten()
    }

    fn update_segment_head(
        &mut self,
        segment_id: SegmentId,
        proposer_boost: Gwei,
        branch_children: &BranchChildren,
    ) {
        let segment = self
            .unfinalized
            .get(&segment_id)
            .expect("segment should exist");

        let parent = segment.first_block();

        // Post-Gloas the block survives its rejected payload as an empty node.
        // Only children that build on the full node go down with it, which `ignore_child` handles.
        if parent.is_invalid() && !parent.is_post_gloas() {
            return;
        }

        let mut parent_balances = parent.balances();
        let mut head_index = 0;

        for (index, block) in segment.into_iter().enumerate().skip(1) {
            if self.ignore_child(block, parent_balances, proposer_boost, branch_children) {
                break;
            }

            parent_balances = block.balances();
            head_index = index;
        }

        let segment = self
            .unfinalized
            .get_mut(&segment_id)
            .expect("segment should exist");

        segment.update_head_position(head_index);
    }

    fn update_head_segment_id(&mut self) {
        let mut branch_points = BinaryHeap::<BranchPoint>::new();
        let mut best = None;

        let proposer_boost = if self.phase() < Phase::Gloas
            || (self.phase() >= Phase::Gloas && self.should_apply_proposer_boost())
        {
            self.timely_proposer_score()
        } else {
            0
        };

        let branch_children = self.branch_children();

        for segment_id in self.unfinalized.keys().copied().collect_vec() {
            self.update_segment_head(segment_id, proposer_boost, &branch_children);
        }

        for (segment_id, segment) in self.unfinalized.iter().rev() {
            let viable = self.is_segment_viable(segment);

            let mut best_descendant_of_segment = viable.then_some(*segment_id);
            let mut best_branch_score: Option<Score> = None;

            while let Some(branch_point) = branch_points.peek_mut() {
                if branch_point.parent.segment_id != *segment_id {
                    break;
                }

                let branch_point = PeekMut::pop(branch_point);
                let parent_position = branch_point.parent.position;

                // The branch hangs off a block past the segment head.
                // An ancestor of that block lost its payload decision or is invalid.
                // Nothing in the branch can become the head.
                if parent_position > segment.head_position() {
                    continue;
                }

                let next_position_in_segment = parent_position
                    .next()
                    .expect("next position in segment must be valid because it is already filled");

                let common_parent_balances = segment[parent_position].balances();
                let sibling = &segment[next_position_in_segment];
                let first_branch_block = self.unfinalized[&branch_point.segment_id].first_block();

                // The branch starts with a block that cannot be in the chain.
                // Neither can the rest of the branch.
                if self.ignore_child(
                    first_branch_block,
                    common_parent_balances,
                    proposer_boost,
                    &branch_children,
                ) {
                    continue;
                }

                if best_descendant_of_segment.is_none() || segment.head().slot() < sibling.slot() {
                    best_descendant_of_segment = Some(branch_point.best_descendant);

                    continue;
                }

                let branch_point_score = self.score(
                    first_branch_block,
                    Some(common_parent_balances),
                    proposer_boost,
                );
                let sibling_score =
                    self.score(sibling, Some(common_parent_balances), proposer_boost);

                // Post-Gloas a rejected payload does not disqualify the sibling.
                // It only costs the sibling its full node, which `ignore_child` accounts for.
                let sibling_ignored = self.ignore_child(
                    sibling,
                    common_parent_balances,
                    proposer_boost,
                    &branch_children,
                );

                if (sibling_score < branch_point_score || sibling_ignored)
                    && best_branch_score.is_none_or(|score| score < branch_point_score)
                {
                    best_branch_score = Some(branch_point_score);
                    best_descendant_of_segment = Some(branch_point.best_descendant);
                }
            }

            if let Some(best_descendant) = best_descendant_of_segment {
                if let Some(parent) = self.parent_location(segment) {
                    branch_points.push(BranchPoint {
                        parent,
                        segment_id: *segment_id,
                        best_descendant,
                    });
                    continue;
                }

                let best_root_segment_score = best.map(|(score, _)| score);
                let finalized_parent = (self.phase() >= Phase::Gloas).then(|| BlockBalances {
                    block_root: self.last_finalized().block_root,
                    slot: self.last_finalized().slot(),
                    attesting_balances: self.last_finalized_attesting_balances(),
                });
                let score = self.score(segment.first_block(), finalized_parent, proposer_boost);

                if best_root_segment_score < Some(score) {
                    best = Some((score, best_descendant));
                }
            }
        }

        assert!(branch_points.is_empty());

        // Fork choice poisoning may cause all forks to become non-viable.
        // When that happens, it may be more useful to stay on the current fork.
        // That would arguably be a deviation from `consensus-specs`.
        // <https://github.com/ethereum/hive/pull/637#issuecomment-1219219657> claims otherwise.
        self.head_segment_id = best.map(|(_, segment_id)| segment_id);
    }

    pub(crate) fn active_balances(state: &BeaconState<P>) -> Arc<[Gwei]> {
        let epoch = accessors::get_current_epoch(state);

        if state.is_post_izar() {
            return Self::core_balances(state, epoch);
        }

        state
            .validators()
            .partial_validators()
            .zip(state.validators().effective_balances())
            .map(|(validator, &effective_balance)| {
                // The `Validator.slashed` check was added in `consensus-specs` version 1.3.0-rc.4.
                if predicates::is_active_validator(validator, epoch) && !validator.slashed {
                    effective_balance
                } else {
                    0
                }
            })
            .collect()
    }

    // > Fork choice counts the latest messages of the core only.
    //
    // Anchor states are validated in `Controller::new`, and every later state holds the attesting
    // set of its own epoch.
    fn core_balances(state: &BeaconState<P>, epoch: Epoch) -> Arc<[Gwei]> {
        let core = &izar::get_attesting_set(state, epoch)
            .expect("PQ states should hold the attesting set of their current epoch")
            .core;

        let validators = state.validators();
        let mut balances = vec![0; validators.len_usize()];

        for &index in core {
            let message = "attesting sets of validated states should only hold known validators";

            if !validators.partial_validator(index).expect(message).slashed {
                let position = usize::try_from(index).expect("validator index should fit in usize");
                balances[position] = validators.effective_balance(index).expect(message);
            }
        }

        balances.into()
    }

    fn justified_active_balance(&self, index: usize) -> Difference {
        self.justified_active_balances[index]
            .try_into()
            .expect("the effective balance of a single validator should fit in i64")
    }

    fn difference_map() -> HashedMap<H256, Differences> {
        // The original implementation used `im::OrdMap` based on findings in
        // `benches/benches/lookup_in_collection.rs`.
        //
        // `std::collections::HashMap` made the loop in `Store::update_balances_after_justification`
        // roughly twice as fast. It outperformed all other map types from `std` and `im`.
        //
        // `hash_hasher::HashedMap` is slightly faster than `std::collections::HashMap`.
        // It should be safe because block roots are already hashed.
        // A deliberate attack would require publishing blocks.
        //
        // Preallocating memory appears to help when using `std::collections::HashMap`,
        // but has the opposite effect with `hash_hasher::HashedMap`.
        HashedMap::default()
    }

    fn reorganized(&self, old_head_segment_id: Option<SegmentId>) -> bool {
        let new_head_segment_id = self.head_segment_id;
        old_head_segment_id.is_some() && old_head_segment_id != new_head_segment_id
    }

    #[must_use]
    pub fn latest_archivable_index(&self) -> Option<usize> {
        let next_archivable_epoch = self.anchor_epoch().saturating_add(1);

        // Restrict the search to valid blocks to avoid archiving optimistic ones.
        // They would be lost because we currently store only valid blocks in the database.
        self.finalized
            .focus()
            .into_iter()
            .enumerate()
            .rev()
            .take_while(|(_, chain_link)| {
                next_archivable_epoch <= Self::epoch_at_slot(chain_link.slot())
            })
            .find(|(_, chain_link)| misc::is_epoch_start::<P>(chain_link.slot()))
            .map(|(index, _)| index)
    }

    #[must_use]
    pub fn archivable_finalized(&self, new_anchor_index: usize) -> Vector<ChainLink<P>> {
        self.finalized.take(new_anchor_index.saturating_add(1))
    }

    pub fn archive_finalized(&mut self, new_anchor_index: usize) {
        self.finalized = self.finalized.skip(new_anchor_index);

        self.finalized_indices = self
            .finalized
            .iter()
            .map(|chain_link| chain_link.block_root)
            .enumerate()
            .map(|(index, block_root)| (block_root, index))
            .collect();
    }

    // Return whether the current tick is before the deadline defined by `due_bps`
    // basis points into the slot.
    //
    // NOTE: only checks tick phase, not which slot the message belongs to. Callers must also
    // verify `message.slot() == self.slot()` (see `Store::apply_block`'s `is_current_slot`).
    //
    // Exact only for due points that start an interval.
    // For others, like `PAYLOAD_DUE_BPS`, use `clock::is_before_due_bps_in_slot` with the arrival time.
    pub fn is_before_due_bps_deadline(&self, due_bps: u64) -> bool {
        self.tick.ends_by_due_bps::<P>(&self.chain_config, due_bps)
    }

    const fn start_of_epoch(epoch: Epoch) -> Slot {
        misc::compute_start_slot_at_epoch::<P>(epoch)
    }

    fn epoch_at_slot(slot: Slot) -> Epoch {
        misc::compute_epoch_at_slot::<P>(slot)
    }

    fn initial_payload_status(
        state: &BeaconState<P>,
        parent: Option<&ChainLink<P>>,
        parent_payload_presence: PayloadPresence,
        parent_block_invalid: bool,
        parent_empty_node_payload_status: PayloadStatus,
    ) -> PayloadStatus {
        let is_post_merge = state
            .post_bellatrix()
            .is_some_and(predicates::is_merge_transition_complete);

        // Pre-merge block cannot be optimistic
        if !is_post_merge || state.slot() == GENESIS_SLOT {
            return PayloadStatus::Valid;
        }

        // Assume anchor has a valid payload
        let Some(parent) = parent else {
            return PayloadStatus::Valid;
        };

        if state.is_post_gloas() {
            // A dead parent takes everything built on it, its empty node included.
            if parent_block_invalid {
                return PayloadStatus::Invalid;
            }

            // Building on the parent's empty node leaves the parent's payload behind.
            // A verdict on it, rejection included, does not carry over.
            if parent_payload_presence.is_empty() {
                return parent_empty_node_payload_status;
            }

            // Newly imported post-Gloas block inherits the status of the payload it builds on
            parent.payload_status
        } else {
            // Newly imported post-merge pre-Gloas block is optimistic until its payload is validated
            PayloadStatus::Optimistic
        }
    }

    pub fn load_beacon_state(
        &self,
        block_root: H256,
        slot: Slot,
        state: Option<&Arc<BeaconState<P>>>,
    ) -> Arc<BeaconState<P>> {
        if let Some(state) = state {
            return state.clone_arc();
        }

        let load_result = self
            .state_cache
            .get_or_insert_with(block_root, slot, true, || {
                let stored_state_opt = match self.stored_state_by_block_root(block_root) {
                    Ok(state_opt) => state_opt,
                    Err(error) => {
                        error_with_peers!("failed to load persisted beacon state: {error:?}");
                        None
                    }
                };

                let loaded_state = stored_state_opt
                    .unwrap_or_else(|| self.load_beacon_state_by_state_transition(block_root));

                Ok((loaded_state, None))
            });

        match load_result {
            Ok(state_with_rewards) => state_with_rewards.0,
            Err(error) => {
                error_with_peers!("failed to load beacon state: {error:?}");
                self.load_beacon_state_by_state_transition(block_root)
            }
        }
    }

    fn load_beacon_state_by_state_transition(&self, block_root: H256) -> Arc<BeaconState<P>> {
        let mut blocks_to_process = vec![];

        let mut state = self
            .chain_ending_with(block_root)
            .find_map(|chain_link| {
                let state = chain_link.state.clone().or_else(|| {
                    match self.stored_state_by_block_root(chain_link.block_root) {
                        Ok(state_opt) => state_opt,
                        Err(error) => {
                            error_with_peers!("failed to load persisted beacon state: {error:?}");
                            None
                        }
                    }
                });

                if state.is_none() {
                    blocks_to_process.push(&chain_link.block);
                }

                state
            })
            .expect("at least one ancestor should have a state in memory or persisted");

        assert!(!blocks_to_process.is_empty());

        for block in blocks_to_process.into_iter().rev() {
            combined::trusted_state_transition(
                self.chain_config(),
                &self.pubkey_cache,
                state.make_mut(),
                block,
            )
            .expect("state transition should succeed because block is already in store");
        }

        state
    }

    pub fn state_before_or_at_slot(
        &self,
        block_root: H256,
        slot: Slot,
    ) -> Option<Arc<BeaconState<P>>> {
        self.state_cache.before_or_at_slot(self, block_root, slot)
    }

    pub fn stored_state_by_block_root(
        &self,
        block_root: H256,
    ) -> Result<Option<Arc<BeaconState<P>>>> {
        // Do not call `self.finalized_validators()` here.
        //
        // `finalized_validators()` tries to load the finalized state when it is
        // not already in memory. That load path eventually calls this function
        // again, which would cause infinite recursion.
        //
        // Instead, use a best-effort approach: read finalized validators only
        // when the finalized state is already present, and fall back to loading
        // validators from disk otherwise.
        let finalized_validators = self
            .last_finalized()
            .state
            .as_ref()
            .map(traits::BeaconState::validators);

        self.storage
            .stored_state_by_block_root(block_root, finalized_validators)
    }

    #[must_use]
    pub fn is_forward_synced(&self) -> bool {
        self.head()
            .slot()
            .saturating_add(self.store_config.max_empty_slots)
            >= self.slot()
    }

    #[must_use]
    pub const fn finished_initial_forward_sync(&self) -> bool {
        self.finished_initial_forward_sync
    }

    #[must_use]
    pub const fn is_back_synced(&self) -> bool {
        self.finished_back_sync
    }

    pub const fn set_back_synced(&mut self, finished_back_sync: bool) {
        self.finished_back_sync = finished_back_sync;
    }

    fn set_block_payload_status(
        &mut self,
        block_hash: ExecutionBlockHash,
        payload_status: PayloadStatus,
    ) -> bool {
        if let Some(location) = self.execution_payload_locations.get(&block_hash) {
            let Location {
                segment_id,
                position,
            } = location;

            self.unfinalized[segment_id][*position]
                .chain_link
                .payload_status = payload_status;

            true
        } else {
            false
        }
    }

    fn set_block_ancestor_payload_statuses(
        &mut self,
        block_hash: ExecutionBlockHash,
        payload_status: PayloadStatus,
    ) {
        // TODO(Grandine Team): Try to avoid the intermediate `HashSet` and redundant lookups.
        if let Some(location) = self.execution_payload_locations.get(&block_hash) {
            let Location {
                segment_id,
                position,
            } = location;

            let segment = &self.unfinalized[segment_id];

            // Walked as (child, parent) pairs, from the block with `block_hash` downwards.
            //
            // Post-Gloas a child that builds on its parent's empty node leaves the parent's
            // payload out of this execution chain, so the verdict says nothing about it.
            // Deeper ancestors can still be in the chain, so the walk goes on past it.
            // Pre-Gloas every presence is `Pending`, so nothing is left out.
            self.unfinalized_chain_ending_with(segment, *position)
                .tuple_windows()
                .filter(|(child, _)| !child.parent_payload_presence.is_empty())
                .map_while(|(_, parent)| parent.execution_block_hash())
                .collect::<HashSet<_>>()
                .into_iter()
                .for_each(|hash| {
                    self.set_block_payload_status(hash, payload_status);
                });

            if self.last_finalized().payload_status != payload_status {
                for chain_link in self.finalized.iter_mut() {
                    chain_link.payload_status = payload_status;
                }
            }
        }
    }

    // Post-Gloas a block's status follows the payload its empty node rests on
    // until its own payload is delivered. Then it follows the verdict on that payload.
    // A block without its own payload is not touched by verdicts on other payloads,
    // so it stays optimistic even after the payload it builds on is validated.
    // This catches those blocks up.
    fn validate_inherited_payload_statuses(&mut self) {
        let mut memo = StdHashMap::new();

        let block_roots = self
            .unfinalized
            .values()
            .flatten()
            .map(|unfinalized_block| &unfinalized_block.chain_link)
            .filter(|chain_link| chain_link.is_post_gloas() && chain_link.is_optimistic())
            .filter(|chain_link| !self.is_payload_verified(chain_link.block_root))
            .filter(|chain_link| {
                self.memoized_empty_node_payload_status(chain_link.block_root, &mut memo)
                    .is_valid()
            })
            .map(|chain_link| chain_link.block_root)
            .collect_vec();

        for block_root in block_roots {
            if let Some(chain_link) = self.unfinalized_chain_link_mut(block_root) {
                chain_link.payload_status = PayloadStatus::Valid;
            }
        }
    }

    // Status of the payload a duty relies on when it uses the block's full or empty node.
    // Pre-Gloas a block has one node, so it is the block's own status.
    pub fn node_payload_status(&self, block_root: H256, full: bool) -> Option<PayloadStatus> {
        let chain_link = self.chain_link(block_root)?;

        if full || !chain_link.is_post_gloas() {
            return Some(chain_link.payload_status);
        }

        if self.is_block_invalid(block_root) {
            return Some(PayloadStatus::Invalid);
        }

        Some(self.empty_node_payload_status(block_root))
    }

    // The parent node a new block extends: the parent's root and whether it is the full node.
    // A bid on the parent's payload extends its full node. Any other bid extends its empty node.
    // Pre-Gloas a block has one node, which counts as full.
    // `None` if fork choice no longer holds the parent.
    pub fn extended_node(
        &self,
        block: &(impl traits::BeaconBlock<P> + ?Sized),
    ) -> Option<(H256, bool)> {
        let parent = self.chain_link(block.parent_root())?;
        let full = !PayloadPresence::of_parent(block, parent.block.message()).is_empty();
        Some((parent.block_root, full))
    }

    // The root of the block whose own payload is `block_hash`, out of the block with `block_root`
    // and the block whose payload is under its empty node.
    // That is the block the payload was sent with in `engine_newPayload`.
    // `None` if neither is, as for the terminal PoW block or the genesis payload.
    #[must_use]
    pub fn block_root_with_payload(
        &self,
        block_root: H256,
        block_hash: ExecutionBlockHash,
    ) -> Option<H256> {
        let block = self.chain_link(block_root)?;

        if block.execution_block_hash() == Some(block_hash) {
            return Some(block_root);
        }

        self.block_with_payload_under_empty_node(block_root)
            .filter(|block| block.execution_block_hash() == Some(block_hash))
            .map(|block| block.block_root)
    }

    // The block whose payload is the latest one under the block's empty node.
    // That is the latest payload in the block's execution chain, leaving its own payload out.
    //
    // Walked as (child, parent) pairs, from the block downwards, into finalized blocks too.
    // A child on its parent's empty node leaves that payload out, so the walk goes past it.
    // A child on its parent's full node needs that payload delivered, so the parent is the answer.
    // Pre-Gloas every presence is `Pending`, so a pre-Gloas parent always ends the walk.
    // `None` if the walk runs past the blocks fork choice holds.
    fn block_with_payload_under_empty_node(&self, block_root: H256) -> Option<&ChainLink<P>> {
        self.chain_ending_with(block_root)
            .tuple_windows()
            .find(|(child, _)| !child.parent_payload_presence.is_empty())
            .map(|(_, parent)| parent)
    }

    // Status of the latest payload under the block's empty node.
    //
    // Walked like `block_with_payload_under_empty_node`, except that the walk stops at the
    // finalized boundary and takes the last finalized block's status.
    // Verdicts update finalized blocks only as a group, when the last finalized block's status
    // changes, so older finalized blocks can hold stale statuses.
    fn empty_node_payload_status(&self, block_root: H256) -> PayloadStatus {
        self.memoized_empty_node_payload_status(block_root, &mut StdHashMap::new())
    }

    // `empty_node_payload_status`, memoized across one pass.
    // A run of blocks on empty nodes shares one answer.
    // Without the memo each of them walks the whole run.
    fn memoized_empty_node_payload_status(
        &self,
        block_root: H256,
        memo: &mut StdHashMap<H256, PayloadStatus>,
    ) -> PayloadStatus {
        let mut visited = vec![];
        let mut root = block_root;

        let status = loop {
            if let Some(status) = memo.get(&root) {
                break *status;
            }

            let Some(location) = self.unfinalized_locations.get(&root) else {
                break self.last_finalized().payload_status;
            };

            let chain_link = &self.unfinalized[&location.segment_id][location.position].chain_link;

            visited.push(root);

            if !chain_link.parent_payload_presence.is_empty() {
                break self.chain_link(chain_link.parent_root()).map_or_else(
                    || self.last_finalized().payload_status,
                    |parent| parent.payload_status,
                );
            }

            root = chain_link.parent_root();
        };

        memo.extend(visited.into_iter().map(|root| (root, status)));

        status
    }

    fn set_block_descendant_payload_statuses(
        &mut self,
        ancestor: ExecutionBlockHash,
        payload_status: PayloadStatus,
    ) {
        // TODO(Grandine Team): Try to avoid the intermediate `HashSet` and redundant lookups.
        self.unfinalized
            .values()
            .flat_map(|segment| {
                self.unfinalized_execution_chain_hashes(ancestor, segment, segment.last_position())
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .for_each(|hash| {
                self.set_block_payload_status(hash, payload_status);
            });
    }

    fn unfinalized_execution_chain_hashes(
        &self,
        ancestor: ExecutionBlockHash,
        ending_segment: &Segment<P>,
        last_included: Position,
    ) -> Vec<ExecutionBlockHash> {
        let mut hashes = vec![];

        for hash in self
            .unfinalized_chain_ending_with(ending_segment, last_included)
            .filter(|chain_link| !chain_link.is_post_gloas())
            .map_while(ChainLink::execution_block_hash)
        {
            if hash == ancestor {
                return hashes;
            }

            hashes.push(hash);
        }

        vec![]
    }

    // Post-Gloas counterpart of `unfinalized_execution_chain_hashes`, which skips post-Gloas blocks.
    // Roots of the post-Gloas blocks whose payloads sit between `ancestor`
    // and the block at `last_included`, leaving both out.
    //
    // Walked as (child, parent) pairs, from the block downwards.
    // A child on its parent's empty node leaves that payload out, so the walk goes past it.
    // Pre-Gloas parents are left to `unfinalized_execution_chain_hashes`.
    // Empty if `ancestor` is not in the chain, same as `unfinalized_execution_chain_hashes`.
    fn unfinalized_post_gloas_payload_block_roots(
        &self,
        ancestor: ExecutionBlockHash,
        ending_segment: &Segment<P>,
        last_included: Position,
    ) -> Vec<H256> {
        let mut block_roots = vec![];

        for (child, parent) in self
            .unfinalized_chain_ending_with(ending_segment, last_included)
            .tuple_windows()
        {
            if parent.execution_block_hash() == Some(ancestor) {
                return block_roots;
            }

            if parent.is_post_gloas() && !child.parent_payload_presence.is_empty() {
                block_roots.push(parent.block_root);
            }
        }

        vec![]
    }

    pub fn invalidate_payload_and_descendant_payloads(
        &mut self,
        block_root: H256,
    ) -> Vec<(Slot, H256)> {
        let invalidate_blocks_with_roots = self
            .unfinalized
            .values()
            .filter_map(|segment| {
                // Ordered from the tip of the chain down to `block_root`.
                let chain_links = self
                    .unfinalized_chain_ending_with(segment, segment.last_position())
                    .take_while_inclusive(|chain_link| chain_link.block_root != block_root)
                    .collect_vec();

                let (block, descendants) = chain_links.split_last()?;

                if block.block_root != block_root {
                    return None;
                }

                // Post-Gloas the rejection condemns the payload, not the block.
                // Only the child decides what happens to this chain.
                // Child builds on the empty node: the rejected payload is left behind, nothing else goes.
                // Child builds on the payload: the child is dead, and so is everything built on it.
                // Grandchildren building on the child's empty node are still built on a dead block.
                // Pre-Gloas every presence is `Pending`, so the whole chain goes.
                let child_builds_on_payload = descendants
                    .last()
                    .is_some_and(|child| !child.parent_payload_presence.is_empty());

                let invalidated_descendants = descendants
                    .iter()
                    .filter(|_| child_builds_on_payload)
                    .map(|chain_link| chain_link.block_root);

                Some(
                    core::iter::once(block_root)
                        .chain(invalidated_descendants)
                        .collect_vec(),
                )
            })
            .flatten()
            .collect::<HashSet<H256>>();

        let mut invalidated_envelopes = vec![];

        for root in invalidate_blocks_with_roots {
            if let Some(chain_link) = self.unfinalized_chain_link_mut(root) {
                chain_link.payload_status = PayloadStatus::Invalid;

                if chain_link.is_post_gloas() {
                    invalidated_envelopes.push((chain_link.slot(), root));
                }
            }
        }

        for (slot, root) in &invalidated_envelopes {
            self.rejected_envelopes.insert(*root, *slot);
            self.execution_payload_envelope_cache.remove(*root);
            self.payloads.remove(root);
            self.timely_payloads.remove(root);
        }

        self.accepted_execution_payload_envelopes
            .retain(|(_, root, _)| !invalidated_envelopes.iter().any(|(_, r)| r == root));

        self.update_head_segment_id();

        invalidated_envelopes
    }

    pub fn update_chain_payload_statuses(
        &mut self,
        latest_valid_hash: ExecutionBlockHash,
        block_hash: Option<ExecutionBlockHash>,
    ) -> PayloadAction {
        if self.set_block_payload_status(latest_valid_hash, PayloadStatus::Valid) {
            self.set_block_ancestor_payload_statuses(latest_valid_hash, PayloadStatus::Valid);
            self.validate_inherited_payload_statuses();

            if let Some(block_hash) = block_hash
                && block_hash != latest_valid_hash
            {
                if let Some(location) = self.execution_payload_locations.get(&block_hash) {
                    let Location {
                        segment_id,
                        position,
                    } = location;

                    let segment = &self.unfinalized[segment_id];

                    let descendant_chain_hashes = self.unfinalized_execution_chain_hashes(
                        latest_valid_hash,
                        segment,
                        *position,
                    );

                    let post_gloas_block_roots = self.unfinalized_post_gloas_payload_block_roots(
                        latest_valid_hash,
                        segment,
                        *position,
                    );

                    if let Some(hash) = descendant_chain_hashes.last() {
                        self.set_block_payload_status(*hash, PayloadStatus::Invalid);
                        self.set_block_descendant_payload_statuses(*hash, PayloadStatus::Invalid);
                    }

                    // The deepest payload is enough.
                    // Its child builds on it, so everything above it goes with it.
                    if let Some(block_root) = post_gloas_block_roots.last() {
                        self.invalidate_payload_and_descendant_payloads(*block_root);
                    }
                } else {
                    return PayloadAction::DelayUntilBlock(block_hash);
                }
            }

            self.update_head_segment_id();

            return PayloadAction::Accept;
        }

        PayloadAction::DelayUntilBlock(latest_valid_hash)
    }

    pub fn indices_of_missing_blobs(&self, block: &SignedBeaconBlock<P>) -> Vec<BlobIndex> {
        let block = block.message();

        let Some(body) = block.body().with_blob_kzg_commitments() else {
            return vec![];
        };

        let block_root = block.hash_tree_root();

        body.blob_kzg_commitments()
            .into_iter()
            .zip(0..)
            .filter(|(block_commitment, index)| {
                // Since blob store only accepts fully verified blobs from network,
                // beacon block only needs to have the same kzg commitments as all of the matching blob sidecars
                // to know if blobs are valid for the beacon block
                !self
                    .accepted_blob_sidecars
                    .get(&(block.slot(), block.proposer_index(), *index))
                    .is_some_and(|kzg_commitments| {
                        kzg_commitments.get(&block_root) == Some(*block_commitment)
                    })
            })
            .map(|(_, index)| index)
            .collect()
    }

    pub fn indices_of_missing_data_columns(
        &self,
        block: &impl traits::SignedBeaconBlock<P>,
    ) -> Vec<ColumnIndex> {
        let block = block.message();
        let phase = self.chain_config().phase_at_slot::<P>(block.slot());

        // `block.phase` has already been checked
        let Some(body) = block.body().with_blob_kzg_commitments() else {
            return vec![];
        };

        if body.blob_kzg_commitments().len_usize() == 0 {
            return vec![];
        }

        let block_root = block.hash_tree_root();

        self.sampling_columns
            .iter()
            .filter(|index| {
                if phase >= Phase::Gloas {
                    self.accepted_gloas_data_column_sidecars
                        .get(&(block_root, **index))
                        .is_none_or(|slot| *slot != block.slot())
                } else {
                    !self
                        .accepted_data_column_sidecars
                        .get(&(block.slot(), block.proposer_index(), **index))
                        .is_some_and(|kzg_commitments| {
                            kzg_commitments.get(&block_root).is_some_and(|commitments| {
                                itertools::equal(commitments, body.blob_kzg_commitments())
                            })
                        })
                }
            })
            .copied()
            .collect()
    }

    pub fn register_rejected_block(&mut self, block_root: H256) {
        self.rejected_block_roots.insert(block_root);
    }

    pub fn has_unpersisted_blob_sidecars(&self) -> bool {
        self.blob_cache.has_unpersisted_blob_sidecars()
    }

    pub fn mark_persisted_blobs(&mut self, persisted_blob_ids: Vec<BlobIdentifier>) {
        self.blob_cache.mark_persisted_blobs(persisted_blob_ids);
    }

    pub fn unpersisted_blob_sidecars(&self) -> impl Iterator<Item = BlobSidecarWithId<P>> + '_ {
        self.blob_cache.unpersisted_blob_sidecars()
    }

    pub fn has_unpersisted_envelopes(&self) -> bool {
        self.execution_payload_envelope_cache
            .has_unpersisted_envelopes()
    }

    pub fn has_rejected_envelopes(&self) -> bool {
        !self.rejected_envelopes.is_empty()
    }

    pub fn mark_persisted_envelopes(
        &mut self,
        persisted_block_roots: Vec<H256>,
        deleted_block_roots: Vec<H256>,
    ) {
        for block_root in deleted_block_roots {
            self.rejected_envelopes.remove(&block_root);
        }

        // Rejected while it was being written.
        for block_root in &persisted_block_roots {
            if let Some(chain_link) = self.chain_link(*block_root)
                && chain_link.is_invalid()
            {
                self.rejected_envelopes
                    .insert(*block_root, chain_link.slot());
            }
        }

        // Do not mark persisted for a replacement that was not written.
        let persisted_block_roots = persisted_block_roots
            .into_iter()
            .filter(|block_root| !self.rejected_envelopes.contains_key(block_root))
            .collect();

        self.execution_payload_envelope_cache
            .mark_persisted_envelopes(persisted_block_roots);
    }

    pub fn unpersisted_envelopes(
        &self,
    ) -> impl Iterator<Item = Arc<SignedExecutionPayloadEnvelope<P>>> + '_ {
        self.execution_payload_envelope_cache
            .unpersisted_envelopes()
            .map(|(_, envelope)| envelope)
    }

    pub fn rejected_envelopes(&self) -> impl Iterator<Item = (Slot, H256)> + '_ {
        self.rejected_envelopes
            .iter()
            .map(|(block_root, slot)| (*slot, *block_root))
    }

    pub fn min_checked_block_availability_epoch(&self) -> Epoch {
        let current_epoch = self.tick.epoch::<P>();
        let phase = self.chain_config.phase_at_epoch(current_epoch);

        current_epoch
            .checked_sub(self.chain_config.min_epochs_for_block_requests(phase))
            .unwrap_or(GENESIS_EPOCH)
    }

    pub fn min_checked_blob_availability_epoch(&self) -> Epoch {
        self.chain_config.deneb_fork_epoch.max(
            self.tick
                .epoch::<P>()
                .checked_sub(
                    self.storage_mode()
                        .min_epochs_for_blob_sidecars_requests(&self.chain_config),
                )
                .unwrap_or(GENESIS_EPOCH),
        )
    }

    pub fn min_checked_data_column_availability_epoch(&self) -> Epoch {
        self.chain_config.fulu_fork_epoch.max(
            self.tick
                .epoch::<P>()
                .checked_sub(
                    self.storage_mode()
                        .min_epochs_for_data_column_sidecars_requests(&self.chain_config),
                )
                .unwrap_or(GENESIS_EPOCH),
        )
    }

    pub fn min_checked_data_availability_epoch(&self, slot: Slot) -> Epoch {
        if self
            .chain_config
            .phase_at_slot::<P>(slot)
            .is_peerdas_activated()
        {
            self.min_checked_data_column_availability_epoch()
        } else {
            self.min_checked_blob_availability_epoch()
        }
    }

    pub fn should_check_data_availability_at_slot(&self, slot: Slot) -> bool {
        misc::compute_epoch_at_slot::<P>(slot) >= self.min_checked_data_availability_epoch(slot)
    }

    pub fn state_cache(&self) -> Arc<StateCacheProcessor<P>> {
        self.state_cache.clone_arc()
    }

    pub fn mark_persisted_data_columns(
        &mut self,
        persisted_data_column_ids: Vec<DataColumnIdentifier>,
    ) {
        self.data_column_cache
            .mark_persisted_data_columns(persisted_data_column_ids);
    }

    pub fn prune_data_columns(&mut self, slot: Slot) {
        self.data_column_cache.prune(slot);
    }

    pub fn prune_persisted_data_columns(&mut self, slot: Slot) {
        self.data_column_cache.prune_persisted(slot);
    }

    pub fn unpersisted_data_column_sidecars(
        &self,
    ) -> impl Iterator<Item = DataColumnSidecarWithId<P>> + '_ {
        self.data_column_cache.unpersisted_data_column_sidecars()
    }

    pub fn store_sampling_columns(&mut self, sampling_columns: StdHashSet<ColumnIndex>) {
        self.sampling_columns = sampling_columns;
    }

    pub fn sampling_columns_count(&self) -> usize {
        self.sampling_columns.len()
    }

    pub const fn sampling_columns(&self) -> &StdHashSet<ColumnIndex> {
        &self.sampling_columns
    }

    pub fn is_sidecars_construction_started(&self, block_root: &H256) -> bool {
        self.sidecars_construction_started.contains_sync(block_root)
    }

    pub fn mark_sidecar_construction_started(&self, block_root: H256, slot: Slot) {
        self.sidecars_construction_started
            .upsert_sync(block_root, slot);
    }

    pub async fn mark_sidecar_construction_failed(&self, block_root: &H256) {
        self.sidecars_construction_started
            .remove_async(block_root)
            .await;
    }

    pub fn delay_block_at_slot(&mut self, slot: Slot, block_root: H256) {
        self.delayed_block_at_slot.insert(slot, block_root);
    }

    pub fn get_delayed_block_at_slot(&self, slot: Slot) -> Option<&H256> {
        self.delayed_block_at_slot.get(&slot)
    }

    pub fn has_requested_blobs_from_el(&self, block_root: &H256) -> bool {
        self.requested_blobs_from_el.contains_key(block_root)
    }

    pub fn mark_requested_blobs_from_el(&mut self, block_root: H256, slot: Slot) {
        self.requested_blobs_from_el.insert(block_root, slot);
    }

    pub fn has_current_slot_blocks_in_processing(&self) -> bool {
        let slot = self.slot();

        self.current_slot_blocks_in_processing
            .any_sync(|_, block_slot| *block_slot == slot)
            .is_some()
    }

    pub fn unmark_current_slot_block_in_processing(&self, block_root: H256) {
        self.current_slot_blocks_in_processing
            .remove_sync(&block_root);
    }

    fn mark_current_slot_block_in_processing(&self, block_root: H256, slot: Slot) {
        self.current_slot_blocks_in_processing
            .upsert_sync(block_root, slot);
    }

    fn reset_current_slot_blocks_in_processing(&self) {
        self.current_slot_blocks_in_processing.clear_sync();
    }

    fn storage_mode(&self) -> StorageMode {
        self.storage.storage_mode()
    }

    #[expect(clippy::too_many_lines)]
    pub fn track_collection_metrics(&self, metrics: &Arc<Metrics>) {
        let type_name = tynm::type_name::<Self>();

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "blob_store",
            self.blob_cache.size(),
        );
        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "data_column_store",
            self.data_column_cache.size(),
        );
        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "finalized",
            self.finalized().len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "unfinalized",
            self.unfinalized().len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "unfinalized_segment_blocks",
            self.unfinalized
                .values()
                .map(|segment| segment.len().get())
                .sum(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "finalized_indices",
            self.finalized_indices.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "unfinalized_locations",
            self.unfinalized_locations.len(),
        );

        metrics.set_collection_length(
            "fork_choice_store",
            &type_name,
            "justified_active_balances",
            self.justified_active_balances.len(),
        );

        metrics.set_collection_length(
            "fork_choice_store",
            &type_name,
            "latest_messages",
            self.latest_messages.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "block_timeliness",
            self.block_timeliness.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "checkpoint_states",
            self.checkpoint_states.len(),
        );

        metrics.set_collection_length(module_path!(), &type_name, "payloads", self.payloads.len());

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "timely_payloads",
            self.timely_payloads.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "payload_vote",
            self.payload_vote.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "payload_timeliness_vote",
            self.payload_timeliness_vote.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "payload_data_availability_vote",
            self.payload_data_availability_vote.len(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "unpersisted_data_columns",
            self.unpersisted_data_column_sidecars().count(),
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "current_slot_attestations",
            self.current_slot_attestations.len(),
        );

        let (seen_gossip_attesters, seen_gossip_aggregators) = {
            let seen_gossip_attestations = self.seen_gossip_attestations.lock();

            (
                seen_gossip_attestations
                    .attesters
                    .values()
                    .map(|bitfield| bitfield.count_ones())
                    .sum(),
                seen_gossip_attestations
                    .aggregators
                    .values()
                    .map(StdHashSet::len)
                    .sum(),
            )
        };

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "seen_gossip_attesters",
            seen_gossip_attesters,
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "seen_gossip_aggregators",
            seen_gossip_aggregators,
        );

        metrics.set_collection_length(
            module_path!(),
            &type_name,
            "timely_payloads",
            self.timely_payloads.len(),
        );
    }
}

fn is_builder_exiting<P: Preset>(
    builder: &Builder,
    execution_requests: EnvelopeExecutionRequests<'_, P>,
) -> bool {
    // Izar builders are kept as `XMSS_DEPOSIT_PREFIX + pubkey`, the form exit requests name them in.
    execution_requests.builder_exits().iter().any(|request| {
        let BuilderExitRequest {
            source_address,
            pubkey,
        } = *request;

        pubkey == builder.pubkey && source_address == builder.execution_address
    })
}

type BidsAtSlot<P> = HashMap<(BuilderIndex, ExecutionBlockHash, H256), BuilderBids<P>>;

fn builder_bids_for_parent<P: Preset>(
    bids: &BidsAtSlot<P>,
    parent_block_hash: ExecutionBlockHash,
    parent_block_root: H256,
) -> impl Iterator<Item = &BuilderBids<P>> {
    bids.iter()
        .filter(
            move |((_, bid_parent_block_hash, bid_parent_block_root), _)| {
                *bid_parent_block_hash == parent_block_hash
                    && *bid_parent_block_root == parent_block_root
            },
        )
        .map(|(_, builder_bids)| builder_bids)
}

/// > [IGNORE] This is the highest value bid seen for the slot and parent
///
/// Only bids counted against a bid limit are compared, like in `consensus-specs`.
/// Bids kept only for the proposer are not.
fn is_bid_value_not_highest<P: Preset>(bids: &BidsAtSlot<P>, bid: &ExecutionPayloadBid<P>) -> bool {
    builder_bids_for_parent(bids, bid.parent_block_hash, bid.parent_block_root)
        .filter_map(|builder_bids| builder_bids.counted.as_ref())
        .map(|counted| counted.message().value)
        .max()
        .is_some_and(|highest_value| bid.value <= highest_value)
}

/// See [`Store::apply_execution_payload_bid`].
fn apply_payload_bid<P: Preset>(
    bids: &mut BidsAtSlot<P>,
    payload_bid: Arc<SignedExecutionPayloadBid<P>>,
    bid_limit: u64,
) -> ExecutionPayloadBidOutcome {
    let bid = payload_bid.message();

    // > [IGNORE] This is the highest value bid seen for the slot and parent
    if is_bid_value_not_highest(bids, bid) {
        return ExecutionPayloadBidOutcome::Ignored(BID_NOT_HIGHEST_VALUE);
    }

    let key = (
        bid.builder_index,
        bid.parent_block_hash,
        bid.parent_block_root,
    );

    let Some(builder_bids) = bids.get_mut(&key) else {
        // > [IGNORE] The builder has not reached its bid limit for this slot and parent
        let (count, counted, outcome) = if bid_limit > 0 {
            (
                1,
                Some(payload_bid.clone_arc()),
                ExecutionPayloadBidOutcome::Accepted,
            )
        } else {
            (
                0,
                None,
                ExecutionPayloadBidOutcome::KeptForProposer(BID_LIMIT_REACHED),
            )
        };

        let builder_bids = BuilderBids {
            count,
            counted,
            best: payload_bid,
        };

        bids.insert(key, builder_bids);

        return outcome;
    };

    // > [IGNORE] The builder has not reached its bid limit for this slot and parent
    //
    // > A bid past the builder's bid limit is still ignored for gossip,
    // > so the proposer does not forward it.
    if builder_bids.count >= bid_limit {
        if bid.value <= builder_bids.best.message().value {
            return ExecutionPayloadBidOutcome::Ignored(BID_LIMIT_REACHED);
        }

        builder_bids.best = payload_bid;

        return ExecutionPayloadBidOutcome::KeptForProposer(BID_LIMIT_REACHED);
    }

    // > Count this bid and update the highest-value bid for this slot/parent
    //
    // Bids are only kept for the proposer once the limit is reached, so `best` is normally the
    // highest counted bid, which this one exceeds. Values are compared anyway to be safe.
    builder_bids.count = builder_bids.count.saturating_add(1);

    if bid.value > builder_bids.best.message().value {
        builder_bids.best = payload_bid.clone_arc();
    }

    builder_bids.counted = Some(payload_bid);

    ExecutionPayloadBidOutcome::Accepted
}

#[cfg(test)]
mod payload_bid_tests {
    use types::{
        gloas::containers::{
            ExecutionPayloadBid, SignedExecutionPayloadBid as GloasSignedExecutionPayloadBid,
        },
        preset::Minimal,
    };

    use super::*;

    const PARENT_BLOCK_HASH: ExecutionBlockHash = H256::repeat_byte(1);
    const PARENT_BLOCK_ROOT: H256 = H256::repeat_byte(2);

    fn bid(builder_index: BuilderIndex, value: Gwei) -> Arc<SignedExecutionPayloadBid<Minimal>> {
        Arc::new(
            GloasSignedExecutionPayloadBid {
                message: ExecutionPayloadBid {
                    builder_index,
                    parent_block_hash: PARENT_BLOCK_HASH,
                    parent_block_root: PARENT_BLOCK_ROOT,
                    value,
                    ..ExecutionPayloadBid::default()
                },
                ..GloasSignedExecutionPayloadBid::default()
            }
            .into(),
        )
    }

    fn best_value(bids: &BidsAtSlot<Minimal>, builder_index: BuilderIndex) -> Option<Gwei> {
        bids.get(&(builder_index, PARENT_BLOCK_HASH, PARENT_BLOCK_ROOT))
            .map(|builder_bids| builder_bids.best.message().value)
    }

    // Bids validated concurrently may be applied in any order. A lower bid validated before a
    // higher one was applied must not be counted or replace it.
    #[test]
    fn lower_bid_applied_after_higher_one_is_ignored() {
        let mut bids = BidsAtSlot::default();

        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 20), 32),
            ExecutionPayloadBidOutcome::Accepted,
        );
        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 10), 32),
            ExecutionPayloadBidOutcome::Ignored(BID_NOT_HIGHEST_VALUE),
        );
        assert_eq!(
            apply_payload_bid(&mut bids, bid(1, 15), 32),
            ExecutionPayloadBidOutcome::Ignored(BID_NOT_HIGHEST_VALUE),
        );
        assert_eq!(best_value(&bids, 0), Some(20));
        assert_eq!(best_value(&bids, 1), None);
    }

    // Bids that every validation passed against the same count must not exceed the limit.
    #[test]
    fn bids_past_the_limit_are_kept_for_the_proposer_but_not_counted() {
        let mut bids = BidsAtSlot::default();

        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 1), 2),
            ExecutionPayloadBidOutcome::Accepted,
        );
        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 2), 2),
            ExecutionPayloadBidOutcome::Accepted,
        );
        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 5), 2),
            ExecutionPayloadBidOutcome::KeptForProposer(BID_LIMIT_REACHED),
        );
        assert_eq!(best_value(&bids, 0), Some(5));

        // Lower bids past the limit do not replace the kept bid.
        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 4), 2),
            ExecutionPayloadBidOutcome::Ignored(BID_LIMIT_REACHED),
        );
        assert_eq!(best_value(&bids, 0), Some(5));

        // The kept bid is not counted, so other builders only have to beat the counted bids.
        assert_eq!(
            apply_payload_bid(&mut bids, bid(1, 3), 2),
            ExecutionPayloadBidOutcome::Accepted,
        );
    }

    #[test]
    fn builder_without_bid_limit_has_its_bid_kept_for_the_proposer() {
        let mut bids = BidsAtSlot::default();

        assert_eq!(
            apply_payload_bid(&mut bids, bid(0, 0), 0),
            ExecutionPayloadBidOutcome::KeptForProposer(BID_LIMIT_REACHED),
        );
        assert_eq!(best_value(&bids, 0), Some(0));
        assert_eq!(
            apply_payload_bid(&mut bids, bid(1, 0), 1),
            ExecutionPayloadBidOutcome::Accepted,
        );
    }
}

#[cfg(test)]
mod envelope_phase_tests {
    use ssz::Hc;
    use types::{
        combined::BeaconBlock,
        gloas::containers::{
            BeaconBlock as GloasBeaconBlock, BeaconBlockBody as GloasBeaconBlockBody,
            ExecutionRequests as GloasExecutionRequests,
            SignedExecutionPayloadBid as GloasSignedExecutionPayloadBid,
            SignedExecutionPayloadEnvelope as GloasSignedExecutionPayloadEnvelope,
        },
        heze::containers::{
            BeaconBlock as HezeBeaconBlock, BeaconBlockBody as HezeBeaconBlockBody,
            ExecutionRequests as HezeExecutionRequests,
            SignedExecutionPayloadEnvelope as HezeSignedExecutionPayloadEnvelope,
        },
        izar::containers::{
            BeaconBlock as IzarBeaconBlock, BeaconBlockBody as IzarBeaconBlockBody,
            SignedExecutionPayloadBid as IzarSignedExecutionPayloadBid,
            SignedExecutionPayloadEnvelope as IzarSignedExecutionPayloadEnvelope,
        },
        preset::Minimal,
    };

    use super::*;

    // The checks under test read no storage.
    struct NoStorage;

    impl Storage<Minimal> for NoStorage {
        fn storage_mode(&self) -> StorageMode {
            StorageMode::default()
        }

        fn stored_state_by_block_root(
            &self,
            _block_root: H256,
            _finalized_validators: Option<&dyn SszValidatorList>,
        ) -> Result<Option<Arc<BeaconState<Minimal>>>> {
            Ok(None)
        }
    }

    // The bid commits to the root of the envelope's own layout, so only the phase check can fail.
    fn signed_execution_payload_bid(
        execution_requests_root: H256,
    ) -> GloasSignedExecutionPayloadBid<Minimal> {
        GloasSignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                execution_requests_root,
                ..ExecutionPayloadBid::default()
            },
            ..GloasSignedExecutionPayloadBid::default()
        }
    }

    fn phase_mismatch(result: Result<&ExecutionPayloadBid<Minimal>>) -> Option<(Phase, Phase)> {
        match result
            .expect_err("an envelope of another phase should be rejected")
            .downcast()
        {
            Ok(Error::<Minimal>::ExecutionPayloadEnvelopePhaseMismatch {
                block_phase,
                envelope_phase,
            }) => Some((block_phase, envelope_phase)),
            _ => None,
        }
    }

    #[test]
    fn heze_envelope_for_gloas_block_is_rejected() {
        let block = BeaconBlock::from(Hc::new(GloasBeaconBlock {
            body: GloasBeaconBlockBody {
                signed_execution_payload_bid: signed_execution_payload_bid(
                    HezeExecutionRequests::<Minimal>::default().hash_tree_root(),
                ),
                ..GloasBeaconBlockBody::default()
            },
            ..GloasBeaconBlock::default()
        }))
        .with_zero_signature();

        let envelope =
            SignedExecutionPayloadEnvelope::from(HezeSignedExecutionPayloadEnvelope::default());

        let result = Store::<Minimal, NoStorage>::validate_execution_payload_envelope_against_bid(
            &envelope, &block,
        );

        assert_eq!(phase_mismatch(result), Some((Phase::Gloas, Phase::Heze)));
    }

    #[test]
    fn gloas_envelope_for_heze_block_is_rejected() {
        let block = BeaconBlock::from(Hc::new(HezeBeaconBlock {
            body: HezeBeaconBlockBody {
                signed_execution_payload_bid: signed_execution_payload_bid(
                    GloasExecutionRequests::<Minimal>::default().hash_tree_root(),
                ),
                ..HezeBeaconBlockBody::default()
            },
            ..HezeBeaconBlock::default()
        }))
        .with_zero_signature();

        let envelope =
            SignedExecutionPayloadEnvelope::from(GloasSignedExecutionPayloadEnvelope::default());

        let result = Store::<Minimal, NoStorage>::validate_execution_payload_envelope_against_bid(
            &envelope, &block,
        );

        assert_eq!(phase_mismatch(result), Some((Phase::Heze, Phase::Gloas)));
    }

    // Izar envelopes have the Heze message, so only the signature tells them apart.
    #[test]
    fn bls_envelope_for_izar_block_is_rejected() {
        let block = izar_block();

        let envelope =
            SignedExecutionPayloadEnvelope::from(HezeSignedExecutionPayloadEnvelope::default());

        let result = Store::<Minimal, NoStorage>::validate_execution_payload_envelope_against_bid(
            &envelope, &block,
        );

        assert_eq!(phase_mismatch(result), Some((Phase::Izar, Phase::Heze)));
    }

    #[test]
    fn izar_envelope_for_izar_block_is_accepted() -> Result<()> {
        let block = izar_block();

        let envelope =
            SignedExecutionPayloadEnvelope::from(IzarSignedExecutionPayloadEnvelope::default());

        Store::<Minimal, NoStorage>::validate_execution_payload_envelope_against_bid(
            &envelope, &block,
        )?;

        Ok(())
    }

    fn izar_block() -> SignedBeaconBlock<Minimal> {
        BeaconBlock::from(Hc::new(IzarBeaconBlock {
            body: IzarBeaconBlockBody {
                signed_execution_payload_bid: IzarSignedExecutionPayloadBid {
                    message: signed_execution_payload_bid(
                        HezeExecutionRequests::<Minimal>::default().hash_tree_root(),
                    )
                    .message,
                    ..IzarSignedExecutionPayloadBid::default()
                },
                ..IzarBeaconBlockBody::default()
            },
            ..IzarBeaconBlock::default()
        }))
        .with_zero_signature()
    }
}
