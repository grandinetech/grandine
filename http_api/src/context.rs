use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
};
use std::sync::Arc;

use anyhow::Result;
use attestation_verifier::AttestationVerifier;
use block_producer::{BlockProducer, Options as BlockProducerOptions};
use bls::{PublicKeyBytes, SecretKey, traits::SecretKey as _};
use builder_api::{BuilderApiFormat, PayloadBuilderApi};
use clock::Tick;
use database::Database;
use dedicated_executor::DedicatedExecutor;
use deposit_tree::DepositTree;
use enum_iterator::Sequence as _;
use eth1::Eth1Config;
use eth1_api::{Eth1Api, Eth1ExecutionEngine, ExecutionService};
#[cfg(feature = "eth2-cache")]
use eth2_cache_utils::mainnet;
use features::Feature;
use fork_choice_control::{
    Controller, DEFAULT_ZSTD_COMPRESSION_LEVEL, EventChannels, StateLoadStrategy,
    StateStorageConfig, Storage,
};
use fork_choice_store::StoreConfig;
use futures::{future::FutureExt as _, lock::Mutex, select_biased};
use genesis::AnchorCheckpointProvider;
use keymanager::{KeyManager, ProposerConfigs};
use liveness_tracker::LivenessTracker;
use once_cell::sync::OnceCell;
use operation_pools::{
    AttestationAggPool, BlsToExecutionChangePool, PayloadAttestationAggPool, SyncCommitteeAggPool,
};
use p2p::{NetworkConfig, SubnetService, SyncToApi};
use pubkey_cache::PubkeyCache;
use reqwest::Client;
use scc::HashMap as SccHashMap;
use signer::{KeyOrigin, Signer, Web3SignerConfig};
use slashing_protection::{DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT, SlashingProtector};
use snapshot_test_utils::Case;
use ssz::PersistentProgressiveList;
use std_ext::ArcExt as _;
use tap::Pipe as _;
use tokio::runtime::Builder;
use try_from_iterator::TryFromIterator as _;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config as ChainConfig,
    heze::containers::ValidatorPqRegistration,
    nonstandard::{FinalizedCheckpoint, Phase, StorageMode},
    phase0::primitives::{ExecutionAddress, ExecutionBlockHash, H256, NodeId},
    preset::{Mainnet, Minimal, Preset},
    traits::BeaconState as _,
};
use validator::{
    Chain, ChainSource, LocalChain, LocalValidatorChannels, OwnValidatorIndices, Validator,
    ValidatorChannels, ValidatorConfig,
};
use xmss::{Bytes40, XmssPublicKey};

use crate::{
    http_api_config::HttpApiConfig,
    middleware,
    routing::{self, TestState},
    task::{Channels, HttpApi},
};

const IDENTIFY_AGENT_VERSION: &str = "deterministic-version-for-snapshot-tests";

#[must_use]
pub struct Context<P: Preset> {
    chain_config: ChainConfig,
    anchor_checkpoint_provider: AnchorCheckpointProvider<P>,
    anchor_block: Arc<SignedBeaconBlock<P>>,
    anchor_state: Arc<BeaconState<P>>,
    deposit_tree: Option<DepositTree>,
    extra_blocks: Vec<Arc<SignedBeaconBlock<P>>>,
    validator_keys: Vec<(PublicKeyBytes, Arc<SecretKey>, KeyOrigin)>,
}

impl<P: Preset> Context<P> {
    pub fn anchor_state(&self) -> Arc<BeaconState<P>> {
        self.anchor_state.clone_arc()
    }

    pub fn run_case(self, case: Case) {
        self.run_requests(|address| case.run(should_update_responses(), address))
    }

    /// Serves the API while `submit_requests` runs with its address.
    pub fn run_requests<F: Future<Output = Result<()>>>(
        self,
        submit_requests: impl FnOnce(SocketAddr) -> F,
    ) {
        block_on(self.try_run_requests(submit_requests)).unwrap_or_else(|error| panic!("{error:?}"))
    }

    #[expect(clippy::too_many_lines)]
    async fn try_run_requests<F: Future<Output = Result<()>>>(
        self,
        submit_requests: impl FnOnce(SocketAddr) -> F,
    ) -> Result<()> {
        Feature::ServeCostlyEndpoints.enable();
        Feature::ServeLeakyEndpoints.enable();

        let Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree,
            extra_blocks,
            validator_keys,
            ..
        } = self;

        let (api_to_liveness_tx, api_to_liveness_rx) = futures::channel::mpsc::unbounded();
        let (api_to_p2p_tx, api_to_p2p_rx) = futures::channel::mpsc::unbounded();
        let (api_to_validator_tx, api_to_validator_rx) = futures::channel::mpsc::unbounded();
        let (execution_service_to_blob_fetcher_tx, _) = futures::channel::mpsc::unbounded();
        let (fc_to_attestation_verifier_tx, fc_to_attestation_verifier_rx) =
            futures::channel::mpsc::unbounded();
        let (fc_to_p2p_tx, fc_to_p2p_rx) = futures::channel::mpsc::unbounded();
        let (fc_to_pool_tx, _) = futures::channel::mpsc::unbounded();
        let (fc_to_subnet_tx, fc_to_subnet_rx) = futures::channel::mpsc::unbounded();
        let (fc_to_sync_tx, fc_to_sync_rx) = futures::channel::mpsc::unbounded();
        let (fc_to_validator_tx, fc_to_validator_rx) = futures::channel::mpsc::unbounded();
        let (_, p2p_to_validator_rx) = futures::channel::mpsc::unbounded();
        let (pool_to_p2p_tx, pool_to_p2p_rx) = futures::channel::mpsc::unbounded();
        let (subnet_service_to_p2p_tx, _subnet_service_to_p2p_rx) =
            futures::channel::mpsc::unbounded();
        let (sync_to_api_tx, sync_to_api_rx) = futures::channel::mpsc::unbounded();
        let (subnet_service_tx, subnet_service_rx) = futures::channel::mpsc::unbounded();
        let (validator_to_liveness_tx, validator_to_liveness_rx) =
            futures::channel::mpsc::unbounded();
        let (validator_to_p2p_tx, validator_to_p2p_rx) = futures::channel::mpsc::unbounded();
        let (execution_service_tx, execution_service_rx) = futures::channel::mpsc::unbounded();

        let chain_config = Arc::new(chain_config);
        let store_config = StoreConfig::aggressive(&chain_config);

        let eth1_config = Arc::new(Eth1Config {
            default_deposit_tree: deposit_tree,
            ..Eth1Config::default()
        });

        let client = Client::new();

        let eth1_api = Arc::new(Eth1Api::new(
            chain_config.clone_arc(),
            client.clone(),
            eth1_config.eth1_auth.clone_arc(),
            eth1_config.execution_endpoint.clone(),
            None,
            None,
        ));

        let execution_engine = Arc::new(Eth1ExecutionEngine::new(
            chain_config.clone_arc(),
            eth1_api.clone_arc(),
            execution_service_tx,
        ));

        let pubkey_cache = Arc::new(PubkeyCache::default());

        let payload_builder_api = Arc::new(PayloadBuilderApi::new(
            chain_config.clone_arc(),
            client.clone(),
            BuilderApiFormat::default(),
            None,
        ));

        let storage = Arc::new(Storage::new(
            chain_config.clone_arc(),
            pubkey_cache.clone_arc(),
            Database::in_memory(),
            StorageMode::default(),
            true,
            DEFAULT_ZSTD_COMPRESSION_LEVEL,
            StateStorageConfig::default_for_mode(StorageMode::default()),
        )?);

        let state_load_strategy = StateLoadStrategy::Anchor {
            block: anchor_block,
            state: anchor_state,
        };

        let ((anchor_state, anchor_block, mut unfinalized_blocks), loaded_from_remote) =
            storage.load(&client, state_load_strategy).await?;

        assert!(unfinalized_blocks.next().is_none());
        assert!(!loaded_from_remote);

        drop(unfinalized_blocks);

        // If any extra blocks are available, the fork choice store has to be advanced to the slot
        // of the latest one. This should be done using the `tick` parameter of `Controller::new`.
        // Calling `Controller::on_slot` causes `Validator` to attempt to carry out duties and fail.
        let tick = extra_blocks
            .last()
            .unwrap_or(&anchor_block)
            .pipe(Tick::block_proposal);

        let event_channels = Arc::new(EventChannels::default());

        let sidecars_construction_started = Arc::new(SccHashMap::new());

        let (controller, mutator_handle) = Controller::new(
            chain_config,
            pubkey_cache,
            store_config,
            anchor_block,
            anchor_state.clone_arc(),
            tick,
            event_channels.clone_arc(),
            execution_engine.clone_arc(),
            None,
            fc_to_attestation_verifier_tx,
            fc_to_p2p_tx,
            fc_to_pool_tx,
            fc_to_subnet_tx,
            fc_to_sync_tx,
            fc_to_validator_tx,
            storage,
            core::iter::empty(),
            true,
            [].into(),
            sidecars_construction_started,
            None,
        )?;

        for block in extra_blocks {
            // Strictly speaking the blocks are not requested from anywhere, but we want them to be
            // fully validated, so `Controller::on_requested_block` fits the best.
            controller.on_requested_block(block, None);
        }

        let dedicated_executor = Arc::new(DedicatedExecutor::new(
            "dedicated-executor",
            num_cpus::get(),
            None,
            None,
        ));

        let execution_service = ExecutionService::new(
            eth1_api.clone_arc(),
            controller.clone_arc(),
            dedicated_executor.clone_arc(),
            execution_service_rx,
            execution_service_to_blob_fetcher_tx,
        );

        let signer = Arc::new(Signer::new(
            validator_keys,
            client,
            Web3SignerConfig::default(),
            None,
        ));

        let signer_snapshot = signer.load();

        let validator_keys = Arc::new(signer_snapshot.keys().copied().collect());

        let mut slashing_protector =
            SlashingProtector::in_memory(DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT)?;

        slashing_protector.register_validators(signer_snapshot.keys().copied())?;

        let slashing_protector = Arc::new(Mutex::new(slashing_protector));

        let validator_config = Arc::new(ValidatorConfig {
            disable_blockprint_graffiti: true,
            // The snapshots were recorded with a fee recipient, without which none are published.
            suggested_fee_recipient: Some(ExecutionAddress::zero()),
            ..Default::default()
        });

        let proposer_configs = Arc::new(ProposerConfigs::new(
            validator_config.suggested_fee_recipient,
            validator_config.default_gas_limit,
            H256::default(),
            validator_config.builder_settings.clone(),
            validator_config.validator_definitions.clone_arc(),
        ));

        let keymanager = Arc::new(KeyManager::new_in_memory(
            signer.clone_arc(),
            slashing_protector.clone_arc(),
            anchor_state.genesis_validators_root(),
            proposer_configs,
            validator_config.validator_definitions.clone_arc(),
        ));

        let attestation_verifier = AttestationVerifier::new(
            controller.clone_arc(),
            dedicated_executor.clone_arc(),
            None,
            fc_to_attestation_verifier_rx,
        );

        let attestation_agg_pool = AttestationAggPool::new(
            controller.clone_arc(),
            dedicated_executor.clone_arc(),
            None,
            None,
        );

        let sync_committee_agg_pool = SyncCommitteeAggPool::new(
            dedicated_executor.clone_arc(),
            controller.clone_arc(),
            pool_to_p2p_tx.clone(),
            None,
            None,
        );

        let payload_attestation_agg_pool = PayloadAttestationAggPool::new(
            controller.clone_arc(),
            dedicated_executor.clone_arc(),
            None,
        );

        let (bls_to_execution_change_pool, bls_to_execution_change_pool_service) =
            BlsToExecutionChangePool::new(
                controller.clone_arc(),
                event_channels.clone_arc(),
                pool_to_p2p_tx,
                None,
            );

        let liveness_tracker = LivenessTracker::new(
            controller.clone_arc(),
            None,
            api_to_liveness_rx,
            validator_to_liveness_rx,
        );

        let block_producer = Arc::new(BlockProducer::new(
            keymanager.proposer_configs().clone_arc(),
            None,
            payload_builder_api.clone_arc(),
            controller.clone_arc(),
            dedicated_executor.clone_arc(),
            execution_engine,
            attestation_agg_pool.clone_arc(),
            bls_to_execution_change_pool.clone_arc(),
            sync_committee_agg_pool.clone_arc(),
            payload_attestation_agg_pool.clone_arc(),
            None,
            Some(BlockProducerOptions {
                fake_execution_payloads: true,
            }),
        ));

        let validator_channels = ValidatorChannels {
            validator_rx: fc_to_validator_rx,
            local: Some(LocalValidatorChannels {
                api_to_validator_rx,
                p2p_tx: validator_to_p2p_tx,
                p2p_to_validator_rx,
                slasher_to_validator_rx: None,
                subnet_service_tx: subnet_service_tx.clone(),
                api_to_liveness_tx: None,
                validator_to_liveness_tx: Some(validator_to_liveness_tx),
                validator_to_slasher_tx: None,
            }),
        };

        let mut network_config = NetworkConfig::default();
        network_config.identify_agent_version = Some(IDENTIFY_AGENT_VERSION.to_owned());
        let network_config = Arc::new(network_config);

        let chain_source = Arc::new(ChainSource {
            chain_config: controller.chain_config().clone_arc(),
            genesis_time: controller.genesis_time(),
            genesis_validators_root: anchor_state.genesis_validators_root(),
            own_validator_indices: Arc::new(OwnValidatorIndices::new(signer.clone_arc())),
            chain: Chain::Local(Arc::new(LocalChain {
                controller: controller.clone_arc(),
                block_producer: block_producer.clone_arc(),
                attestation_agg_pool: attestation_agg_pool.clone_arc(),
                sync_committee_agg_pool: sync_committee_agg_pool.clone_arc(),
                payload_attestation_agg_pool: payload_attestation_agg_pool.clone_arc(),
                event_channels: event_channels.clone_arc(),
                builder_api: None,
            })),
        });

        let validator = Validator::new(
            validator_config.clone_arc(),
            chain_source,
            None,
            keymanager.proposer_configs().clone_arc(),
            signer.clone_arc(),
            slashing_protector,
            None,
            None,
            validator_channels,
            dedicated_executor.clone_arc(),
            dedicated_executor.clone_arc(),
            None,
        );

        let subnet_service = SubnetService::new(
            attestation_agg_pool.clone_arc(),
            NodeId::ZERO,
            subnet_service_to_p2p_tx,
            fc_to_subnet_rx,
            subnet_service_rx,
        );

        let http_api_config = HttpApiConfig::with_address(Ipv4Addr::LOCALHOST, 0);
        let listener = http_api_config.listener().await?;
        let actual_address = listener.local_addr()?;

        let channels = Channels {
            api_to_liveness_tx: Some(api_to_liveness_tx),
            api_to_p2p_tx,
            api_to_validator_tx,
            subnet_service_tx,
            sync_to_api_rx,
        };

        let http_api = HttpApi {
            block_producer,
            payload_builder_api,
            controller,
            anchor_checkpoint_provider,
            eth1_api,
            event_channels,
            validator_keys,
            validator_config,
            network_config,
            http_api_config,
            attestation_agg_pool,
            sync_committee_agg_pool,
            bls_to_execution_change_pool,
            payload_attestation_agg_pool,
            channels,
            metrics: None,
            tracing_handle: None,
            dedicated_executor,
        };

        let test_state = TestState {
            api_to_p2p_rx: Arc::new(Mutex::new(api_to_p2p_rx)),
            fc_to_p2p_rx: Arc::new(Mutex::new(fc_to_p2p_rx)),
            fc_to_sync_rx: Arc::new(Mutex::new(fc_to_sync_rx)),
            pool_to_p2p_rx: Arc::new(Mutex::new(pool_to_p2p_rx)),
            validator_to_p2p_rx: Arc::new(Mutex::new(validator_to_p2p_rx)),
        };

        let run_http_api = http_api.run_internal(
            |normal_state, router| {
                // Apply `middleware::wait_for_tasks` to all routes.
                // This makes block publishing and tick endpoints deterministic.
                router
                    .merge(routing::test_routes(normal_state.clone(), test_state))
                    .layer(axum::middleware::map_request_with_state(
                        normal_state,
                        middleware::wait_for_tasks,
                    ))
            },
            listener,
        );

        let join_mutator = async { tokio::task::spawn_blocking(|| mutator_handle.join()).await? };
        let submit_requests = submit_requests(actual_address);

        SyncToApi::SyncStatus(true).send(&sync_to_api_tx);

        // Poll the HTTP API first to ensure it handles the messages sent above before any requests.
        // This could also be done by polling it once using `core::future::poll_fn`.
        select_biased! {
            result = run_http_api.fuse() => result,
            result = join_mutator.fuse() => result,
            result = execution_service.run().fuse() => result,
            result = attestation_verifier.run().fuse() => result,
            result = bls_to_execution_change_pool_service.run().fuse() => result,
            result = liveness_tracker.run().fuse() => result,
            result = validator.run().fuse() => result,
            result = subnet_service.run().fuse() => result,
            result = submit_requests.fuse() => result,
        }
    }

    fn interop_validator_keys(count: u64) -> Vec<(PublicKeyBytes, Arc<SecretKey>, KeyOrigin)> {
        (0..count)
            .map(interop::secret_key)
            .map(|secret_key| {
                let secret_key = Arc::new(secret_key);
                let public_key = secret_key.to_public_key().into();
                (public_key, secret_key, KeyOrigin::External)
            })
            .collect()
    }
}

impl Context<Mainnet> {
    pub fn mainnet_genesis_none() -> Self {
        let anchor_checkpoint_provider = predefined_chains::mainnet();

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config: ChainConfig::mainnet(),
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: None,
            extra_blocks: vec![],
            validator_keys: vec![],
        }
    }

    #[cfg(feature = "eth2-cache")]
    pub fn mainnet_genesis_128_slots() -> Self {
        let anchor_checkpoint_provider = predefined_chains::mainnet();

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config: ChainConfig::mainnet(),
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: None,
            extra_blocks: mainnet::BEACON_BLOCKS_UP_TO_SLOT_128.force().to_vec(),
            validator_keys: vec![],
        }
    }

    #[cfg(feature = "eth2-cache")]
    pub fn mainnet_epoch_96214_128_slots() -> Self {
        let extra_blocks = mainnet::ALTAIR_BEACON_BLOCKS_FROM_128_SLOTS
            .force()
            .to_vec();

        Self {
            chain_config: ChainConfig::mainnet(),
            anchor_checkpoint_provider: predefined_chains::mainnet(),
            anchor_block: mainnet::ALTAIR_BEACON_BLOCK.force().clone_arc(),
            anchor_state: mainnet::ALTAIR_BEACON_STATE.force().clone_arc(),
            deposit_tree: None,
            extra_blocks,
            validator_keys: vec![],
        }
    }

    #[cfg(feature = "eth2-cache")]
    pub fn mainnet_epoch_244816_128_slots() -> Self {
        let extra_blocks = mainnet::CAPELLA_BEACON_BLOCKS_FROM_244816_SLOTS
            .force()
            .to_vec();

        Self {
            chain_config: ChainConfig::mainnet(),
            anchor_checkpoint_provider: predefined_chains::mainnet(),
            anchor_block: mainnet::CAPELLA_BEACON_BLOCK.force().clone_arc(),
            anchor_state: mainnet::CAPELLA_BEACON_STATE.force().clone_arc(),
            deposit_tree: None,
            extra_blocks,
            validator_keys: vec![],
        }
    }
}

impl Context<Minimal> {
    pub fn minimal_minimal_all_keys() -> Self {
        let pubkey_cache = PubkeyCache::default();
        let chain_config = ChainConfig::minimal();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let validator_keys = Self::interop_validator_keys(genesis_state.validators().len_u64());

        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state);

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks: vec![],
            validator_keys,
        }
    }

    pub fn minimal_minimal_4_epochs() -> Self {
        let chain_config = ChainConfig::minimal();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state.clone_arc());

        let extra_blocks =
            factory::full_blocks_up_to_epoch(&chain_config, &pubkey_cache, genesis_state, 4)
                .expect("blocks should be constructed successfully");

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks,
            validator_keys: vec![],
        }
    }

    // Slots 3, 4 and 10 are finalized, archived and too old to be in `state_roots` of the head state.
    // Slot 90 is not finalized.
    pub fn minimal_minimal_12_epochs_with_empty_slots() -> Self {
        let chain_config = ChainConfig::minimal();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state.clone_arc());

        let extra_blocks = factory::full_blocks_up_to_epoch_with_empty_slots(
            &chain_config,
            &pubkey_cache,
            genesis_state,
            12,
            &[3, 4, 10, 90],
        )
        .expect("blocks should be constructed successfully");

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks,
            validator_keys: vec![],
        }
    }

    pub fn minimal_rapid_upgrade_none() -> Self {
        let chain_config = ChainConfig::minimal().rapid_upgrade();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state);

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks: vec![],
            validator_keys: vec![],
        }
    }

    pub fn minimal_rapid_upgrade_all_keys() -> Self {
        let chain_config = ChainConfig::minimal().rapid_upgrade();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let validator_keys = Self::interop_validator_keys(genesis_state.validators().len_u64());
        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state);

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks: vec![],
            validator_keys,
        }
    }

    pub fn minimal_rapid_upgrade_all_phases_all_keys() -> Self {
        let chain_config = ChainConfig::minimal().rapid_upgrade();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, deposit_tree) = Self::min_genesis_state(&chain_config, &pubkey_cache);
        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state.clone_arc());
        let validator_keys = Self::interop_validator_keys(genesis_state.validators().len_u64());

        let extra_blocks = factory::full_blocks_up_to_epoch(
            &chain_config,
            &pubkey_cache,
            genesis_state,
            // PQ is not reached by an upgrade.
            (Phase::CARDINALITY - 1)
                .try_into()
                .expect("number of phases should fit in u64"),
        )
        .expect("blocks should be constructed successfully");

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks,
            validator_keys,
        }
    }

    pub fn minimal_pq_config() -> ChainConfig {
        ChainConfig {
            // Small enough to leave some validators out of the attesting sets.
            core_size: 32,
            orbit_size: 16,
            ..ChainConfig::minimal().start_and_stay_in(Phase::Izar)
        }
    }

    /// A PQ genesis whose validators all have the same VRF key.
    pub fn minimal_pq(
        public_keys: impl IntoIterator<Item = XmssPublicKey>,
        vrf_root: Bytes40,
    ) -> Self {
        let chain_config = Self::minimal_pq_config();

        let mut incremental = genesis::Incremental::new(&chain_config);

        for public_key in public_keys {
            incremental
                .add_pq_validator(
                    public_key,
                    vrf_root,
                    H256::zero(),
                    Minimal::MIN_ACTIVATION_BALANCE,
                )
                .expect("the validator should be valid");
        }

        let (genesis_state, deposit_tree) = incremental
            .finish(
                &PubkeyCache::default(),
                ExecutionBlockHash::repeat_byte(1),
                None,
            )
            .expect("the genesis state should be valid");

        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(Arc::new(genesis_state));

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks: vec![],
            validator_keys: vec![],
        }
    }

    pub fn minimal_izar_upgrade_config() -> ChainConfig {
        ChainConfig {
            core_size: 32,
            orbit_size: 16,
            ..ChainConfig::minimal().upgrade_once(Phase::Izar, 1)
        }
    }

    /// A Heze genesis with PQ registrations finalized at genesis, upgrading to Izar at epoch 1.
    pub fn minimal_izar_upgrade(
        registrations: impl IntoIterator<Item = ValidatorPqRegistration>,
    ) -> Self {
        let chain_config = Self::minimal_izar_upgrade_config();
        let pubkey_cache = PubkeyCache::default();
        let (mut genesis_state, deposit_tree) =
            Self::min_genesis_state(&chain_config, &pubkey_cache);

        let BeaconState::Heze(heze_state) = genesis_state.make_mut() else {
            panic!("the genesis state should be in Heze");
        };

        heze_state.validator_pq_registrations =
            PersistentProgressiveList::try_from_iter(registrations)
                .expect("the registrations should fit in the list");

        let anchor_checkpoint_provider =
            AnchorCheckpointProvider::custom_from_genesis(genesis_state);

        let FinalizedCheckpoint {
            block: anchor_block,
            state: anchor_state,
        } = anchor_checkpoint_provider.checkpoint().value;

        Self {
            chain_config,
            anchor_checkpoint_provider,
            anchor_block,
            anchor_state,
            deposit_tree: Some(deposit_tree),
            extra_blocks: vec![],
            validator_keys: vec![],
        }
    }

    fn min_genesis_state(
        chain_config: &ChainConfig,
        pubkey_cache: &PubkeyCache,
    ) -> (Arc<BeaconState<Minimal>>, DepositTree) {
        factory::min_genesis_state(chain_config, pubkey_cache)
            .expect("configurations used in this impl block should be valid")
    }
}

// Responses can be updated by setting the `UPDATE_RESPONSES` environment variable to `true`:
// ```shell
// UPDATE_RESPONSES=true cargo test
// ```
// Setting it to any other value has the same effect as leaving it unset.
#[must_use]
pub fn should_update_responses() -> bool {
    static UPDATE_RESPONSES: OnceCell<bool> = OnceCell::new();

    *UPDATE_RESPONSES.get_or_init(|| {
        std::env::var("UPDATE_RESPONSES")
            .ok()
            .and_then(|string| string.parse().ok())
            .unwrap_or_default()
    })
}

// This is roughly what `#[tokio::test(flavor = "multi_thread", worker_threads = 1)]` expands to.
// See <https://github.com/tokio-rs/tokio/blob/7096a8007502526b23ee1707a6cb37c68c4f0a84/tokio-macros/src/entry.rs#L361-L398>.
// The multi-threaded runtime is needed because `Validator` uses `tokio::task::block_in_place`.
// `tokio::task::block_in_place` panics when called from a `current_thread` runtime.
fn block_on(future: impl Future<Output = Result<()>>) -> Result<()> {
    Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?
        .block_on(future)
}
