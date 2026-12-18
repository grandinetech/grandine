use core::ops::DerefMut as _;
use std::sync::Arc;

use clock::Tick;
use crossbeam_utils::sync::WaitGroup;
use database::Database;
use execution_engine::{ExecutionEngine, NullExecutionEngine};
use fork_choice_store::StoreConfig;
use futures::sink::Drain;
use prometheus_metrics::Metrics;
use pubkey_cache::PubkeyCache;
use scc::HashMap as SccHashMap;
use std_ext::ArcExt as _;
use tap::Pipe as _;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config as ChainConfig,
    nonstandard::StorageMode,
    phase0::primitives::Slot,
    preset::Preset,
};

use crate::{
    controller::{Controller, MutatorHandle},
    events::EventChannels,
    messages::{AttestationVerifierMessage, P2pMessage, ValidatorMessage},
    state_storage_config::StateStorageConfig,
    storage::{DEFAULT_ZSTD_COMPRESSION_LEVEL, Storage},
    unbounded_sink::UnboundedSink,
};

#[cfg(test)]
use std::sync::Mutex;

#[cfg(test)]
use spec_test_utils::BlsSetting;

#[cfg(test)]
use ::{
    execution_engine::MockExecutionEngine,
    fork_choice_store::{
        AttestationItem, AttestationOrigin, PayloadAttestationItem, PayloadAttestationOrigin,
    },
    types::{combined::Attestation, gloas::containers::CombinedPayloadAttestation},
};

#[cfg(test)]
use crate::tasks::{AttestationTask, PayloadAttestationTask};

pub type AttestationVerifierDrain<P> = Drain<AttestationVerifierMessage<P, WaitGroup>>;

pub type AdHocBenchController<P> =
    Controller<P, NullExecutionEngine, AttestationVerifierDrain<P>, WaitGroup>;

pub type BenchController<P> =
    Controller<P, NullExecutionEngine, AttestationVerifierDrain<P>, WaitGroup>;

#[cfg(test)]
pub type TestController<P> =
    Controller<P, TestExecutionEngine<P>, AttestationVerifierDrain<P>, WaitGroup>;

#[cfg(test)]
pub type TestExecutionEngine<P> = Arc<Mutex<MockExecutionEngine<P>>>;

impl<P, E, A> Controller<P, E, A, WaitGroup>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
    A: UnboundedSink<AttestationVerifierMessage<P, WaitGroup>> + Sync,
{
    pub fn on_slot(&self, slot: Slot) {
        self.on_tick(Tick::start_of_slot(slot));
    }

    /// Waits until currently spawned tasks are completed.
    ///
    /// If the mutator spawns new tasks while handling messages from old ones,
    /// this waits until the new tasks are completed too.
    ///
    /// This is intended for use in tests and benchmarks.
    /// [`WaitGroup`] is not used in normal operation because it adds some overhead.
    pub fn wait_for_tasks(&self) {
        let wait_group = self
            .wait_group()
            .lock()
            .expect("Store.wait_group mutex is poisoned")
            .deref_mut()
            .pipe(core::mem::take);

        wait_group.wait();

        self.thread_pool().wait_for_persistence_task();
    }
}

impl<P, E> Controller<P, E, AttestationVerifierDrain<P>, WaitGroup>
where
    P: Preset,
    E: ExecutionEngine<P> + Clone + Send + Sync + 'static,
{
    #[expect(clippy::too_many_arguments)]
    fn new_internal(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        store_config: StoreConfig,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        tick: Tick,
        database: Database,
        execution_engine: E,
        metrics: Option<Arc<Metrics>>,
        p2p_tx: impl UnboundedSink<P2pMessage<P>>,
        validator_tx: impl UnboundedSink<ValidatorMessage<P, WaitGroup>>,
        event_channels: Arc<EventChannels<P>>,
        thread_pool_size: Option<usize>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        let storage = Arc::new(
            Storage::new(
                chain_config.clone_arc(),
                pubkey_cache.clone_arc(),
                database,
                StorageMode::Standard {
                    custom_data_availability_window: None,
                },
                true,
                DEFAULT_ZSTD_COMPRESSION_LEVEL,
                StateStorageConfig::default_for_mode(StorageMode::default()),
            )
            .expect("the default state cache sizes are valid"),
        );

        Self::new(
            chain_config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state,
            tick,
            event_channels,
            execution_engine,
            metrics,
            futures::sink::drain(),
            p2p_tx,
            futures::sink::drain(),
            futures::sink::drain(),
            futures::sink::drain(),
            validator_tx,
            storage,
            core::iter::empty(),
            true,
            [].into(),
            Arc::new(SccHashMap::new()),
            thread_pool_size,
        )
        .expect("Controller::new should not fail in tests and benchmarks")
    }
}

impl<P: Preset> AdHocBenchController<P> {
    pub fn with_p2p_tx(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        store_config: StoreConfig,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        database: Database,
        p2p_tx: impl UnboundedSink<P2pMessage<P>>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        let tick = Tick::block_proposal(&anchor_block);

        Self::new_internal(
            chain_config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state,
            tick,
            database,
            NullExecutionEngine,
            None,
            p2p_tx,
            futures::sink::drain(),
            Arc::new(EventChannels::default()),
            None,
        )
    }
}

#[expect(clippy::multiple_inherent_impl)]
impl<P: Preset> BenchController<P> {
    #[must_use]
    pub fn quiet(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        let tick = Tick::block_proposal(&anchor_block);

        Self::new_internal(
            chain_config,
            pubkey_cache,
            StoreConfig::default(),
            anchor_block,
            anchor_state,
            tick,
            Database::in_memory(),
            NullExecutionEngine,
            None,
            futures::sink::drain(),
            futures::sink::drain(),
            Arc::new(EventChannels::default()),
            None,
        )
    }
}

#[cfg(test)]
impl<P: Preset> TestController<P> {
    pub(crate) fn quiet(
        chain_config: Arc<ChainConfig>,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        let store_config = StoreConfig::aggressive(&chain_config);
        let tick = Tick::block_proposal(&anchor_block);

        Self::with_p2p_tx(
            chain_config,
            Arc::new(PubkeyCache::default()),
            anchor_block,
            anchor_state,
            tick,
            Arc::new(Mutex::new(MockExecutionEngine::new(true, false, None))),
            futures::sink::drain(),
            futures::sink::drain(),
            store_config,
            Arc::new(EventChannels::default()),
            None,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub(crate) fn with_p2p_tx(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        tick: Tick,
        execution_engine: TestExecutionEngine<P>,
        p2p_tx: impl UnboundedSink<P2pMessage<P>>,
        validator_tx: impl UnboundedSink<ValidatorMessage<P, WaitGroup>>,
        store_config: StoreConfig,
        event_channels: Arc<EventChannels<P>>,
        thread_pool_size: Option<usize>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        Self::new_internal(
            chain_config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state,
            tick,
            Database::in_memory(),
            execution_engine,
            None,
            p2p_tx,
            validator_tx,
            event_channels,
            thread_pool_size,
        )
    }

    // Starts on `storage`, replaying `unfinalized_blocks` from it as a restarted node does.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn with_storage(
        chain_config: Arc<ChainConfig>,
        pubkey_cache: Arc<PubkeyCache>,
        anchor_block: Arc<SignedBeaconBlock<P>>,
        anchor_state: Arc<BeaconState<P>>,
        tick: Tick,
        execution_engine: TestExecutionEngine<P>,
        p2p_tx: impl UnboundedSink<P2pMessage<P>>,
        validator_tx: impl UnboundedSink<ValidatorMessage<P, WaitGroup>>,
        store_config: StoreConfig,
        event_channels: Arc<EventChannels<P>>,
        storage: Arc<Storage<P>>,
        unfinalized_blocks: Vec<Arc<SignedBeaconBlock<P>>>,
    ) -> (Arc<Self>, MutatorHandle<P, WaitGroup>) {
        Self::new(
            chain_config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state,
            tick,
            event_channels,
            execution_engine,
            None,
            futures::sink::drain(),
            p2p_tx,
            futures::sink::drain(),
            futures::sink::drain(),
            futures::sink::drain(),
            validator_tx,
            storage,
            unfinalized_blocks.into_iter().map(Ok),
            true,
            [].into(),
            Arc::new(SccHashMap::new()),
            None,
        )
        .expect("Controller::new should not fail in tests")
    }

    pub(crate) fn on_test_attestation(
        &self,
        attestation: Arc<Attestation<P>>,
        bls_setting: BlsSetting,
    ) {
        self.spawn(AttestationTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            attestation: AttestationItem::unverified(
                attestation,
                AttestationOrigin::Test(bls_setting),
            ),
            metrics: None,
        })
    }

    pub(crate) fn on_test_payload_attestation(
        &self,
        payload_attestation: Arc<CombinedPayloadAttestation<P>>,
        bls_setting: BlsSetting,
    ) {
        self.spawn(PayloadAttestationTask {
            store_snapshot: self.owned_store_snapshot(),
            mutator_tx: self.owned_mutator_tx(),
            wait_group: self.owned_wait_group(),
            payload_attestation: PayloadAttestationItem::unverified(
                payload_attestation,
                PayloadAttestationOrigin::Test(bls_setting),
            ),
            metrics: None,
        })
    }
}
