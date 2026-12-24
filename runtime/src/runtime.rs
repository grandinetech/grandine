use core::{
    convert::Infallible as Never, future::Future, net::SocketAddr, panic::AssertUnwindSafe,
    pin::pin, time::Duration,
};
#[cfg(feature = "embed")]
use std::sync::LazyLock;
use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{TcpListener, UdpSocket},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    thread::Builder as ThreadBuilder,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use allocator as _;
use anyhow::{Context as _, Result, bail, ensure};
use attestation_verifier::AttestationVerifier;
use binary_utils::TracingHandle;
use block_producer::BlockProducer;
use bls::PublicKeyBytes;
use builder_api::{BuilderApi, PayloadBuilderApi};
use bytesize::ByteSize;
use clock::Tick;
use data_dumper::DataDumper;
use database::{Database, DatabaseMode, RestartMessage};
use dedicated_executor::DedicatedExecutor;
use directories::Directories;
use doppelganger_protection::DoppelgangerProtection;
use eth1::{Eth1Chain, Eth1Config};
use eth1_api::{
    ApiController, Auth, Eth1Api, Eth1ApiToMetrics, Eth1ConnectionData, Eth1ExecutionEngine,
    Eth1Metrics, ExecutionBlobFetcher, ExecutionService, RealController,
};
use eth2_libp2p::NetworkGlobals;
use features::Feature;
use fork_choice_control::{
    Controller, EraSyncer, EventChannels, StateLoadStrategy, Storage, StorageError,
    ValidatorMessage,
};
use futures::{
    FutureExt as _,
    channel::{
        mpsc::{self, UnboundedReceiver, UnboundedSender},
        oneshot,
    },
    future::{BoxFuture, Either},
    lock::Mutex,
    stream::StreamExt as _,
};
use genesis::AnchorCheckpointProvider;
use grandine_version::{
    APPLICATION_NAME_WITH_VERSION_AND_COMMIT, APPLICATION_VERSION_WITH_COMMIT_AND_PLATFORM,
};
use helper_functions::misc;
use http_api::{Channels as HttpApiChannels, HttpApi};
use itertools::Itertools as _;
use keymanager::{
    DefinitionsStorage, KeyManager, LegacyMigration, ProposerConfigs, ValidatorDefinitions,
    ValidatorDefinitionsWithStorage,
};
use kzg_utils::KzgBackend;
use liveness_tracker::LivenessTracker;
use logging::{
    PEER_LOG_METRICS, debug_with_peers, error_with_peers, info_with_peers, warn_with_peers,
};
use metrics::{
    MetricsChannels, MetricsServerConfig, MetricsService, NodeMetrics, run_metrics_server,
};
use operation_pools::{
    AttestationAggPool, BlobReconstructionPool, BlsToExecutionChangePool, Manager,
    PayloadAttestationAggPool, SyncCommitteeAggPool,
};
use p2p::{
    BlockSyncService, BlockSyncServiceChannels, Channels, ListenAddr, Network, NetworkConfig,
    SubnetService,
};
use prometheus_client::registry::Registry;
use pubkey_cache::PubkeyCache;
use reqwest::{Client, ClientBuilder, redirect::Policy};
use scc::HashMap as SccHashMap;
use signer::{
    KeyOrigin, PublishedKeyCaches, Signer, Web3SignerClientOptions, Web3SignerConfig,
    build_web3signer_client,
};
use slasher::{Databases, Slasher};
use slashing_protection::{
    DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT, SlashingProtector,
    interchange_format::InterchangeData,
};
use ssz::{ReadError, SszRead as _};
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::{runtime::Builder, select, time::sleep};
#[cfg(feature = "embed")]
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use types::{
    config::Config as ChainConfig,
    izar::validator_list::padded_pubkey,
    nonstandard::{Phase, PublishedDuty},
    phase0::{
        consts::{FAR_FUTURE_EPOCH, GENESIS_SLOT},
        primitives::{H256, UnixSeconds},
    },
    preset::{Preset, PresetName},
    redacting_url::RedactingUrl,
    traits::{BeaconState as _, SignedBeaconBlock as _},
};
use validator::{
    Chain, ChainSource, Genesis, LocalChain, LocalValidatorChannels, OwnValidatorIndices,
    RemoteBeaconNode, RemoteBeaconNodes, Validator, ValidatorApiConfig, ValidatorChannels,
    ValidatorConfig, ValidatorStartupError, run_validator_api,
};
use validator_key_cache::ValidatorKeyCache;
use validator_statistics::ValidatorStatistics;

use crate::{
    commands::{GrandineCommand, InterchangeCommand},
    db_info, db_stats,
    grandine_args::GrandineArgs,
    grandine_config::{BeaconNodeConfig, GrandineConfig, Mode, ValidatorClientConfig},
    initialize_schema,
    misc::{MetricsConfig, StorageConfig},
    predefined_network::PredefinedNetwork,
    validators::{
        BackgroundPqKeys, PendingPqKeys, PqKeyOptions, UnregisteredValidators, Validators,
        bls_keys_allowed, normalize_definitions, start_leaf_counters, unregistered_validators,
    },
};

#[cfg(any(feature = "preset-mainnet", test))]
use types::preset::Mainnet;
#[cfg(any(feature = "preset-minimal", test))]
use types::preset::Minimal;

#[cfg(all(unix, not(feature = "embed")))]
use tokio::signal::unix::SignalKind;

/// What one run builds the built-in beacon node from.
struct LocalNodeConfig<P: Preset> {
    beacon_node: BeaconNodeConfig,
    pubkey_cache: Arc<PubkeyCache>,
    client: Client,
    eth1_config: Arc<Eth1Config>,
    anchor_checkpoint_provider: AnchorCheckpointProvider<P>,
    report_validator_performance: bool,
    tracing_handle: Option<TracingHandle>,
    eth1_api_to_metrics_tx: Option<UnboundedSender<Eth1ApiToMetrics>>,
    eth1_api_to_metrics_rx: Option<UnboundedReceiver<Eth1ApiToMetrics>>,
    restart_tx: UnboundedSender<RestartMessage>,
    restart_rx: UnboundedReceiver<RestartMessage>,
}

/// What the validator and the built-in beacon node share.
struct SharedConfig {
    chain_config: Arc<ChainConfig>,
    validator_config: Arc<ValidatorConfig>,
    genesis: Genesis,
    signer: Arc<Signer>,
    background_pq_keys: Option<BackgroundPqKeys>,
    validator_keys: Arc<HashSet<PublicKeyBytes>>,
    proposer_configs: Arc<ProposerConfigs>,
    metrics_config: MetricsConfig,
    dedicated_executor_normal_priority: Arc<DedicatedExecutor>,
    dedicated_executor_low_priority: Arc<DedicatedExecutor>,
    tracing_handle: Option<TracingHandle>,
}

/// What the clock drives: fork choice when the built-in node runs, otherwise the validator.
#[derive(Clone)]
enum ClockTarget<P: Preset> {
    ForkChoice(RealController<P>),
    Validator(UnboundedSender<ValidatorMessage<P, ()>>),
}

impl<P: Preset> ClockTarget<P> {
    fn on_tick(&self, tick: Tick) {
        match self {
            Self::ForkChoice(controller) => controller.on_tick(tick),
            Self::Validator(validator_tx) => ValidatorMessage::Tick((), tick).send(validator_tx),
        }
    }

    fn stop(&self) {
        match self {
            Self::ForkChoice(controller) => {
                controller.stop();
                info_with_peers!("saving current chain before exit…");
            }
            Self::Validator(validator_tx) => ValidatorMessage::Stop.send(validator_tx),
        }
    }
}

/// What runs alongside the validator and feeds it.
struct NodeServices<P: Preset> {
    validator_channels: ValidatorChannels<P, ()>,
    clock_target: ClockTarget<P>,
    metrics_registry: Option<Registry>,
    node_metrics: Option<NodeMetrics<P>>,
    metrics_channels: MetricsChannels,
    validator_statistics: Option<Arc<ValidatorStatistics>>,
    run_node: BoxFuture<'static, Result<()>>,
    network_globals: Option<Arc<NetworkGlobals>>,
}

#[expect(clippy::too_many_lines)]
async fn build_local_node<P: Preset>(
    config: LocalNodeConfig<P>,
    shared: &SharedConfig,
) -> Result<(Arc<LocalChain<P, ()>>, NodeServices<P>)> {
    let LocalNodeConfig {
        beacon_node:
            BeaconNodeConfig {
                checkpoint_sync_url,
                back_sync_enabled,
                era_sync_url,
                era_dir,
                keep_downloaded_eras,
                era_import_concurrency,
                network_config,
                storage_config,
                store_config,
                reconstruction_delay,
                slasher_config,
                state_slot,
                http_api_config,
                max_events,
                track_liveness,
                blacklisted_blocks,
                backfill_custody_groups,
                builder_config,
                builder_bid_timeout,
                ..
            },
        pubkey_cache,
        client,
        eth1_config,
        anchor_checkpoint_provider,
        report_validator_performance,
        tracing_handle,
        eth1_api_to_metrics_tx,
        eth1_api_to_metrics_rx,
        restart_tx,
        restart_rx,
    } = config;

    let era_syncer = (era_sync_url.is_some() || era_dir.is_some()).then(|| {
        Arc::new(EraSyncer::new(
            shared.chain_config.clone_arc(),
            client.clone(),
            era_sync_url,
            era_dir,
            keep_downloaded_eras,
            era_import_concurrency,
            storage_config
                .directories
                .store_directory
                .clone()
                .unwrap_or_default()
                .join("era_files"),
        ))
    });

    let state_load_strategy = StateLoadStrategy::Auto {
        state_slot,
        checkpoint_sync_url,
        era_syncer: era_syncer.clone(),
        anchor_checkpoint_provider: anchor_checkpoint_provider.clone(),
    };

    Feature::DebugAttestationPacker.enable();
    Feature::LogBlockProcessingTime.enable();

    preload_kzg_trusted_setup(store_config.kzg_backend);

    let SharedConfig {
        chain_config,
        validator_config,
        validator_keys,
        proposer_configs,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        ..
    } = shared;

    let metrics = &shared.metrics_config.metrics;
    let genesis_time = shared.genesis.genesis_time;
    let metrics_service_enabled = shared.metrics_config.metrics_service_config.is_some();

    // Builder URLs come from API callers, so redirects must not be followed (SSRF).
    let payload_builder_client = ClientBuilder::new()
        .user_agent(APPLICATION_VERSION_WITH_COMMIT_AND_PLATFORM)
        .redirect(Policy::none())
        .build()?;

    let payload_builder_api = Arc::new(
        PayloadBuilderApi::new(
            chain_config.clone_arc(),
            payload_builder_client,
            builder_config
                .as_ref()
                .map(|builder_config| builder_config.builder_api_format)
                .unwrap_or_default(),
            metrics.clone(),
        )
        .with_bid_timeout(builder_bid_timeout),
    );

    let builder_api = builder_config.map(|builder_config| {
        Arc::new(BuilderApi::new(
            builder_config,
            pubkey_cache.clone_arc(),
            client.clone(),
            metrics.clone(),
        ))
    });

    let StorageConfig {
        in_memory,
        ref directories,
        storage_mode,
        store_execution_payloads,
        zstd_compression_level,
        ref state_storage_config,
        ..
    } = storage_config;

    let (blob_fetcher_to_p2p_tx, blob_fetcher_to_p2p_rx) = mpsc::unbounded();
    let (execution_service_to_blob_fetcher_tx, execution_service_to_blob_fetcher_rx) =
        mpsc::unbounded();
    let (execution_service_tx, execution_service_rx) = mpsc::unbounded();
    let (fork_choice_to_attestation_verifier_tx, fork_choice_to_attestation_verifier_rx) =
        mpsc::unbounded();
    let (fork_choice_to_p2p_tx, fork_choice_to_p2p_rx) = mpsc::unbounded();
    let (fork_choice_to_subnet_tx, fork_choice_to_subnet_rx) = mpsc::unbounded();
    let (fork_choice_to_validator_tx, fork_choice_to_validator_rx) = mpsc::unbounded();
    let (p2p_to_sync_tx, p2p_to_sync_rx) = mpsc::unbounded();
    let (fork_choice_to_pool_tx, fork_choice_to_pool_rx) = mpsc::unbounded();
    let (p2p_to_validator_tx, p2p_to_validator_rx) = mpsc::unbounded();
    let (sync_to_p2p_tx, sync_to_p2p_rx) = mpsc::unbounded();
    let (validator_to_p2p_tx, validator_to_p2p_rx) = mpsc::unbounded();
    let (api_to_p2p_tx, api_to_p2p_rx) = mpsc::unbounded();
    let (sync_to_api_tx, sync_to_api_rx) = mpsc::unbounded();
    let (api_to_validator_tx, api_to_validator_rx) = mpsc::unbounded();
    let (pool_to_p2p_tx, pool_to_p2p_rx) = mpsc::unbounded();
    let (subnet_service_to_p2p_tx, subnet_service_to_p2p_rx) = mpsc::unbounded();
    let (subnet_service_tx, subnet_service_rx) = mpsc::unbounded();

    let (fork_choice_to_sync_tx, fork_choice_to_sync_rx) =
        back_sync_enabled.then(mpsc::unbounded).unzip();

    let mut api_to_liveness_tx = None;
    let mut network_to_slasher_tx = None;
    let mut slasher_to_validator_rx = None;
    let mut validator_to_slasher_tx = None;
    let mut validator_to_liveness_tx = None;

    let dedicated_executor_for_recovery = Arc::new(DedicatedExecutor::new(
        "de-recover",
        (num_cpus::get() / 4).max(1),
        Some(19),
        metrics.clone(),
    ));

    let dedicated_executor_for_reconstruction = Arc::new(DedicatedExecutor::new(
        "de-reconstruct",
        1,
        Some(19),
        metrics.clone(),
    ));

    let eth1_api = Arc::new(Eth1Api::new(
        chain_config.clone_arc(),
        client.clone(),
        eth1_config.eth1_auth.clone_arc(),
        eth1_config.execution_endpoint.clone(),
        eth1_api_to_metrics_tx,
        metrics.clone(),
    ));

    eth1_api::spawn_exchange_capabilities_and_versions_task(
        eth1_api.clone_arc(),
        dedicated_executor_low_priority,
    );

    let execution_engine = Arc::new(Eth1ExecutionEngine::new(
        chain_config.clone_arc(),
        eth1_api.clone_arc(),
        execution_service_tx,
    ));

    let storage_database = if in_memory {
        Database::in_memory()
    } else {
        storage_config.beacon_fork_choice_database(
            None,
            DatabaseMode::ReadWrite,
            Some(restart_tx),
        )?
    };

    let storage = Arc::new(Storage::new(
        chain_config.clone_arc(),
        pubkey_cache.clone_arc(),
        storage_database,
        storage_mode,
        store_execution_payloads,
        zstd_compression_level,
        state_storage_config.clone(),
    )?);

    let ((anchor_state, anchor_block, unfinalized_blocks), loaded_from_remote) =
        storage.load(&client, state_load_strategy).await?;

    let is_anchor_genesis = anchor_block.message().slot() == GENESIS_SLOT;
    let current_tick = Tick::current::<P>(chain_config, genesis_time)?;
    let event_channels = Arc::new(EventChannels::new(max_events));
    let sidecars_construction_started = Arc::new(SccHashMap::new());

    let (controller, mutator_handle) = Controller::new(
        chain_config.clone_arc(),
        pubkey_cache.clone_arc(),
        store_config,
        anchor_block,
        anchor_state,
        current_tick,
        event_channels.clone_arc(),
        execution_engine.clone_arc(),
        metrics.clone(),
        fork_choice_to_attestation_verifier_tx,
        fork_choice_to_p2p_tx,
        fork_choice_to_pool_tx,
        fork_choice_to_subnet_tx,
        fork_choice_to_sync_tx,
        fork_choice_to_validator_tx,
        storage.clone_arc(),
        unfinalized_blocks,
        !back_sync_enabled || is_anchor_genesis,
        blacklisted_blocks,
        sidecars_construction_started,
        None,
    )?;

    let received_blob_sidecars = Arc::new(SccHashMap::new());
    let received_data_column_sidecars = Arc::new(SccHashMap::new());

    let execution_service = ExecutionService::new(
        eth1_api.clone_arc(),
        controller.clone_arc(),
        dedicated_executor_low_priority.clone_arc(),
        execution_service_rx,
        execution_service_to_blob_fetcher_tx,
    );

    let execution_blob_fetcher = ExecutionBlobFetcher::new(
        eth1_api.clone_arc(),
        controller.clone_arc(),
        received_blob_sidecars.clone_arc(),
        received_data_column_sidecars.clone_arc(),
        metrics.clone(),
        blob_fetcher_to_p2p_tx,
        execution_service_to_blob_fetcher_rx,
        dedicated_executor_normal_priority.clone_arc(),
    );

    let validator_keys = validator_keys.clone_arc();

    let attestation_verifier = AttestationVerifier::new(
        controller.clone_arc(),
        dedicated_executor_low_priority.clone_arc(),
        metrics.clone(),
        fork_choice_to_attestation_verifier_rx,
    );

    let (sync_to_metrics_tx, sync_to_metrics_rx) =
        metrics_service_enabled.then(mpsc::unbounded).unzip();

    let node_metrics = metrics_service_enabled.then(|| {
        let eth1_connection_data = Eth1ConnectionData {
            sync_eth1_connected: cfg!(feature = "embed")
                || eth1_config.execution_endpoint.is_some(),
        };

        NodeMetrics {
            controller: controller.clone_arc(),
            eth1_metrics: Eth1Metrics {
                eth1_connection_data,
            },
            slasher_active: slasher_config.is_some(),
        }
    });

    let metrics_channels = MetricsChannels {
        eth1_api_to_metrics_rx,
        sync_to_metrics_rx,
    };

    let liveness_tracker = track_liveness.then(|| {
        let (api_tx, api_to_liveness_rx) = mpsc::unbounded();
        let (validator_tx, validator_to_liveness_rx) = mpsc::unbounded();

        api_to_liveness_tx = Some(api_tx);
        validator_to_liveness_tx = Some(validator_tx);

        LivenessTracker::new(
            controller.clone_arc(),
            metrics.clone(),
            api_to_liveness_rx,
            validator_to_liveness_rx,
        )
    });

    let data_dumper = Arc::new(DataDumper::new(&controller.chain_config().config_name)?);

    let validator_statistics =
        report_validator_performance.then(|| Arc::new(ValidatorStatistics::new(metrics.clone())));

    let slasher = slasher_config
        .map(|slasher_config| -> Result<_> {
            let fork_version = chain_config.genesis_fork_version;

            let databases = if in_memory {
                Databases {
                    votes_db: Database::in_memory(),
                    attestations_db: Database::in_memory(),
                    min_targets_db: Database::in_memory(),
                    max_targets_db: Database::in_memory(),
                    blocks_db: Database::in_memory(),
                }
            } else {
                let db_size = ByteSize::gib(128);

                Databases {
                    votes_db: Database::persistent(
                        "SLASHER_ATTESTATION_VOTES",
                        directories
                            .store_directory
                            .clone()
                            .unwrap_or_default()
                            .join(format!("slasher_attestation_votes_{fork_version:?}_db")),
                        db_size,
                        DatabaseMode::ReadWrite,
                        None,
                    )?,
                    attestations_db: Database::persistent(
                        "SLASHER_INDEXED_ATTESTATIONS",
                        directories
                            .store_directory
                            .clone()
                            .unwrap_or_default()
                            .join(format!("slasher_indexed_attestations_{fork_version:?}_db")),
                        db_size,
                        DatabaseMode::ReadWrite,
                        None,
                    )?,
                    min_targets_db: Database::persistent(
                        "SLASHER_MIN_TARGETS",
                        directories
                            .store_directory
                            .clone()
                            .unwrap_or_default()
                            .join(format!("slasher_min_targets_{fork_version:?}_db")),
                        db_size,
                        DatabaseMode::ReadWrite,
                        None,
                    )?,
                    max_targets_db: Database::persistent(
                        "SLASHER_MAX_TARGETS",
                        directories
                            .store_directory
                            .clone()
                            .unwrap_or_default()
                            .join(format!("slasher_max_targets_{fork_version:?}_db")),
                        db_size,
                        DatabaseMode::ReadWrite,
                        None,
                    )?,
                    blocks_db: Database::persistent(
                        "SLASHER_BLOCKS",
                        directories
                            .store_directory
                            .clone()
                            .unwrap_or_default()
                            .join(format!("slasher_blocks_{fork_version:?}_db")),
                        db_size,
                        DatabaseMode::ReadWrite,
                        None,
                    )?,
                }
            };

            let (network_tx, network_to_slasher_rx) = mpsc::unbounded();
            let (slasher_to_validator_tx, validator_rx) = mpsc::unbounded();
            let (validator_tx, validator_to_slasher_rx) = mpsc::unbounded();

            network_to_slasher_tx = Some(network_tx);
            slasher_to_validator_rx = Some(validator_rx);
            validator_to_slasher_tx = Some(validator_tx);

            Ok(Slasher::new(
                slasher_config,
                controller.clone_arc(),
                fork_version,
                databases,
                slasher_to_validator_tx,
                network_to_slasher_rx,
                validator_to_slasher_rx,
            ))
        })
        .transpose()?;

    let attestation_agg_pool = AttestationAggPool::new(
        controller.clone_arc(),
        dedicated_executor_normal_priority.clone_arc(),
        metrics.clone(),
        validator_statistics.clone(),
    );

    let blob_reconstruction_pool = BlobReconstructionPool::new(
        controller.clone_arc(),
        dedicated_executor_for_reconstruction,
        metrics.clone(),
        dedicated_executor_for_recovery,
    );

    let payload_attestation_agg_pool = PayloadAttestationAggPool::new(
        controller.clone_arc(),
        dedicated_executor_normal_priority.clone_arc(),
        metrics.clone(),
    );

    let sync_committee_agg_pool = SyncCommitteeAggPool::new(
        dedicated_executor_normal_priority.clone_arc(),
        controller.clone_arc(),
        pool_to_p2p_tx.clone(),
        metrics.clone(),
        validator_statistics.clone(),
    );

    let (bls_to_execution_change_pool, bls_to_execution_change_pool_service) =
        BlsToExecutionChangePool::new(
            controller.clone_arc(),
            event_channels.clone_arc(),
            pool_to_p2p_tx,
            metrics.clone(),
        );

    let pool_manager = Manager::new(
        attestation_agg_pool.clone_arc(),
        blob_reconstruction_pool,
        bls_to_execution_change_pool.clone_arc(),
        payload_attestation_agg_pool.clone_arc(),
        sync_committee_agg_pool.clone_arc(),
        fork_choice_to_pool_rx,
        reconstruction_delay,
    );

    let block_producer = Arc::new(BlockProducer::new(
        proposer_configs.clone_arc(),
        builder_api.clone(),
        payload_builder_api.clone_arc(),
        controller.clone_arc(),
        dedicated_executor_normal_priority.clone_arc(),
        execution_engine,
        attestation_agg_pool.clone_arc(),
        bls_to_execution_change_pool.clone_arc(),
        sync_committee_agg_pool.clone_arc(),
        payload_attestation_agg_pool.clone_arc(),
        metrics.clone(),
        None,
    ));

    let validator_channels = ValidatorChannels {
        validator_rx: fork_choice_to_validator_rx,
        local: Some(LocalValidatorChannels {
            api_to_validator_rx,
            p2p_tx: validator_to_p2p_tx,
            p2p_to_validator_rx,
            slasher_to_validator_rx,
            subnet_service_tx: subnet_service_tx.clone(),
            api_to_liveness_tx: api_to_liveness_tx.clone(),
            validator_to_liveness_tx,
            validator_to_slasher_tx,
        }),
    };

    let p2p_channels = Channels {
        api_to_p2p_rx,
        blob_fetcher_to_p2p_rx,
        fork_choice_to_p2p_rx,
        pool_to_p2p_rx,
        p2p_to_sync_tx,
        p2p_to_validator_tx,
        sync_to_p2p_rx,
        validator_to_p2p_rx,
        network_to_slasher_tx,
        subnet_service_to_p2p_rx,
    };

    // Prometheus registry for deep gossipsub protocol metrics.
    // This has to be passed to both `libp2p` to collect metrics
    // and the metrics server to convert collected metrics to an HTTP response for Prometheus.
    let gossip_registry = Registry::default();
    let mut metrics_registry = network_config.metrics_enabled.then_some(gossip_registry);
    let network_config = Arc::new(network_config);

    if let Some(metrics) = metrics.as_ref()
        && let Some(grandine_version) = network_config.identify_agent_version.as_ref()
    {
        metrics.set_grandine_version(grandine_version);
    }

    let network = Network::new(
        network_config.clone_arc(),
        controller.clone_arc(),
        current_tick.slot,
        p2p_channels,
        dedicated_executor_normal_priority.clone_arc(),
        sync_committee_agg_pool.clone_arc(),
        bls_to_execution_change_pool.clone_arc(),
        metrics.clone(),
        metrics_registry.as_mut(),
        data_dumper.clone_arc(),
        backfill_custody_groups,
        validator_config.custody_mode,
        storage_mode,
    )
    .await?;

    let block_sync_service_channels = BlockSyncServiceChannels {
        fork_choice_to_sync_rx,
        p2p_to_sync_rx,
        sync_to_p2p_tx,
        sync_to_api_tx,
        sync_to_metrics_tx,
    };

    let block_sync_database = if in_memory {
        Database::in_memory()
    } else {
        storage_config.sync_database(None, DatabaseMode::ReadWrite)?
    };

    let mut block_sync_service = BlockSyncService::new(
        chain_config.clone_arc(),
        block_sync_database,
        anchor_checkpoint_provider.clone(),
        controller.clone_arc(),
        metrics.clone(),
        validator_statistics.clone(),
        block_sync_service_channels,
        back_sync_enabled,
        loaded_from_remote,
        storage_mode,
        network_config.target_peers,
        received_blob_sidecars,
        received_data_column_sidecars,
        data_dumper,
        network.network_globals().clone_arc(),
        dedicated_executor_low_priority.clone_arc(),
    )
    .await?;

    block_sync_service.try_to_spawn_back_sync_states_archiver()?;

    let subnet_service = SubnetService::new(
        attestation_agg_pool.clone_arc(),
        network.node_id(),
        subnet_service_to_p2p_tx,
        fork_choice_to_subnet_rx,
        subnet_service_rx,
    );

    let http_api_channels = HttpApiChannels {
        api_to_liveness_tx,
        api_to_p2p_tx,
        api_to_validator_tx,
        subnet_service_tx,
        sync_to_api_rx,
    };

    let http_api = http_api_config.map(|http_api_config| HttpApi {
        block_producer: block_producer.clone_arc(),
        payload_builder_api,
        controller: controller.clone_arc(),
        anchor_checkpoint_provider,
        eth1_api,
        event_channels: event_channels.clone_arc(),
        validator_keys,
        validator_config: validator_config.clone_arc(),
        network_config,
        http_api_config,
        attestation_agg_pool: attestation_agg_pool.clone_arc(),
        sync_committee_agg_pool: sync_committee_agg_pool.clone_arc(),
        bls_to_execution_change_pool,
        payload_attestation_agg_pool: payload_attestation_agg_pool.clone_arc(),
        channels: http_api_channels,
        metrics: metrics.clone(),
        tracing_handle,
        dedicated_executor: dedicated_executor_low_priority.clone_arc(),
    });

    let network_globals = network.network_globals().clone_arc();

    let era_sync_controller = controller.clone_arc();

    let run_node = async move {
        let join_mutator = async { tokio::task::spawn_blocking(|| mutator_handle.join()).await? };

        let run_era_sync = async {
            if let Some(era_syncer) = era_syncer {
                match era_sync_controller.sync_eras(era_syncer).await {
                    Ok(()) => info_with_peers!("era sync finished"),
                    Err(error) => warn_with_peers!("era sync failed: {error:?}"),
                }
            }

            core::future::pending().await
        };

        let run_http_api = match http_api {
            Some(http_api) => Either::Left(http_api.run()),
            None => Either::Right(core::future::pending()),
        };

        let run_slasher = match slasher {
            Some(slasher) => Either::Left(slasher.run()),
            None => Either::Right(core::future::pending()),
        };

        let run_liveness_tracker = match liveness_tracker {
            Some(service) => Either::Left(service.run()),
            None => Either::Right(core::future::pending()),
        };

        select! {
            result = join_mutator => result,
            result = spawn_fallible(execution_service.run()) => result,
            result = spawn_fallible(execution_blob_fetcher.run()) => result,
            result = spawn_fallible(attestation_verifier.run()) => result,
            result = spawn_fallible(block_sync_service.run()) => result,
            result = spawn_fallible(network.run()) => result,
            result = spawn_fallible(run_http_api) => result,
            result = spawn_fallible(run_slasher) => result.map(from_never),
            result = spawn_fallible(bls_to_execution_change_pool_service.run()) => result,
            result = spawn_fallible(pool_manager.run()) => result,
            result = spawn_fallible(run_liveness_tracker) => result,
            result = spawn_fallible(subnet_service.run()) => result,
            result = run_era_sync => result,
            result = wait_for_restart(restart_rx) => result,
        }
    }
    .boxed();

    let services = NodeServices {
        validator_channels,
        clock_target: ClockTarget::ForkChoice(controller.clone_arc()),
        metrics_registry,
        node_metrics,
        metrics_channels,
        validator_statistics,
        run_node,
        network_globals: Some(network_globals),
    };

    let chain = Arc::new(LocalChain {
        controller,
        block_producer,
        attestation_agg_pool,
        sync_committee_agg_pool,
        payload_attestation_agg_pool,
        event_channels,
        builder_api,
    });

    Ok((chain, services))
}

fn shared_config(
    config: &GrandineConfig,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    background_pq_keys: Option<BackgroundPqKeys>,
    genesis: Genesis,
    tracing_handle: Option<TracingHandle>,
) -> SharedConfig {
    if pq_telemetry::enabled() {
        let chain_config = &config.chain_config;
        let since_genesis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(Duration::from_secs(genesis.genesis_time));
        let slot = since_genesis
            .as_nanos()
            .checked_div(chain_config.slot_duration_ms.as_nanos())
            .and_then(|slot| u64::try_from(slot).ok())
            .unwrap_or_default();
        let epoch = slot / chain_config.preset_base.phase0_preset().slots_per_epoch();

        pq_telemetry::emit_context(&pq_telemetry::Context {
            genesis_validators_root: genesis.genesis_validators_root,
            genesis_time: genesis.genesis_time,
            slot_duration: chain_config.slot_duration_ms,
            client_commit: grandine_version::APPLICATION_COMMIT,
            fork_digest: misc::compute_fork_digest(
                chain_config,
                genesis.genesis_validators_root,
                epoch,
            ),
        });
    }

    let metrics_config = config.metrics_config.clone();
    let metrics = &metrics_config.metrics;

    let num_of_cpus = num_cpus::get();

    let dedicated_executor_low_priority = Arc::new(DedicatedExecutor::new(
        "de-low",
        (num_of_cpus / 4).max(1),
        Some(19),
        metrics.clone(),
    ));

    let dedicated_executor_normal_priority = Arc::new(DedicatedExecutor::new(
        "de-normal",
        num_of_cpus,
        None,
        metrics.clone(),
    ));

    let graffiti = validator_config
        .graffiti
        .first()
        .copied()
        .unwrap_or_else(|| {
            if validator_config.disable_blockprint_graffiti {
                H256::default()
            } else {
                misc::parse_graffiti(APPLICATION_NAME_WITH_VERSION_AND_COMMIT).unwrap_or_default()
            }
        });

    // Kept without a keymanager too: the built-in node produces blocks for remote validator
    // clients.
    let proposer_configs = Arc::new(ProposerConfigs::new(
        validator_config.suggested_fee_recipient,
        validator_config.default_gas_limit,
        graffiti,
        validator_config.builder_settings.clone(),
        validator_config.validator_definitions.clone_arc(),
    ));

    let validator_keys = Arc::new(signer.load().keys().copied().collect::<HashSet<_>>());

    SharedConfig {
        chain_config: config.chain_config.clone_arc(),
        validator_config,
        genesis,
        signer,
        background_pq_keys,
        validator_keys,
        proposer_configs,
        metrics_config,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        tracing_handle,
    }
}

#[expect(clippy::too_many_lines)]
async fn run_services<P: Preset>(
    shared: SharedConfig,
    config: &GrandineConfig,
    chain: Chain<P, ()>,
    services: NodeServices<P>,
    started_at: SystemTime,
) -> Result<()> {
    let validator_client = config.validator_client_config();

    let SharedConfig {
        chain_config,
        validator_config,
        genesis,
        signer,
        background_pq_keys,
        validator_keys,
        proposer_configs,
        metrics_config,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        tracing_handle,
    } = shared;

    let MetricsConfig {
        metrics,
        metrics_server_config,
        metrics_service_config,
    } = metrics_config;

    let in_memory = config.in_memory;
    let directories = config.directories.clone_arc();
    let genesis_validators_root = genesis.genesis_validators_root;

    let validator_api =
        validator_client.and_then(|validator_client| validator_client.validator_api_config.clone());

    // The validator service also feeds the node's pools and liveness tracking from gossip and
    // the API, so without a validator client it still runs, with no keys.
    let (expects_keys, detect_doppelgangers, slashing_protection_history_limit) =
        match validator_client {
            Some(validator_client) => {
                let expects_keys =
                    validator_client.expects_keys(&validator_config.validator_definitions.read());

                (
                    expects_keys,
                    validator_client.detect_doppelgangers,
                    validator_client.slashing_protection_history_limit,
                )
            }
            None => (false, false, DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT),
        };

    if !validator_keys.is_empty() {
        info_with_peers!("loaded {} validator key(s)", validator_keys.len());
    } else if expects_keys {
        warn_with_peers!("failed to load validator keys");
    }

    let mut slashing_protector = if in_memory || validator_client.is_none() {
        SlashingProtector::in_memory(slashing_protection_history_limit)?
    } else {
        SlashingProtector::persistent(
            directories
                .store_directory
                .clone()
                .unwrap_or_default()
                .as_path(),
            directories
                .validator_dir
                .clone()
                .unwrap_or_default()
                .as_path(),
            slashing_protection_history_limit,
            genesis_validators_root,
        )?
    };

    slashing_protector.register_validators(validator_keys.iter().copied())?;

    let started_at = started_at.duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
    // Ticks before genesis are in the genesis slot, which may be the first slot of Izar.
    let started_before_izar = started_at < genesis.genesis_time
        || chain_config
            .fork_slot::<P>(Phase::Izar)
            .into_option()
            .is_some_and(|fork_slot| {
                Tick::at_time::<P>(&chain_config, started_at, genesis.genesis_time)
                    .is_ok_and(|tick| tick.slot < fork_slot)
            });

    start_leaf_counters(
        signer.load().pq_keys(),
        &mut slashing_protector,
        started_before_izar,
    )?;

    let slashing_protector = Arc::new(Mutex::new(slashing_protector));

    if chain_config.genesis_phase() < Phase::Izar {
        let chain_config = chain_config.clone_arc();
        let genesis_time = genesis.genesis_time;
        let signer = signer.clone_arc();

        tokio::spawn(async move {
            if let Err(error) =
                warn_about_idle_bls_keys::<P>(&chain_config, genesis_time, &signer).await
            {
                warn_with_peers!("unable to check for idle BLS keys: {error:?}");
            }
        });
    }

    // Under `vc` the beacon nodes have no endpoint for registrations.
    if chain_config.genesis_phase() < Phase::Izar
        && let Chain::Local(local_chain) = &chain
    {
        let chain_config = chain_config.clone_arc();
        let genesis_time = genesis.genesis_time;
        let controller = local_chain.controller.clone_arc();
        let signer = signer.clone_arc();

        tokio::spawn(async move {
            let result = warn_about_unregistered_validators::<P>(
                &chain_config,
                genesis_time,
                &controller,
                &signer,
            )
            .await;

            if let Err(error) = result {
                warn_with_peers!("unable to check for unregistered validators: {error:?}");
            }
        });
    }

    if let Some(background_pq_keys) = background_pq_keys {
        let chain_config = chain_config.clone_arc();
        let genesis_time = genesis.genesis_time;
        let signer = signer.clone_arc();
        let slashing_protector = slashing_protector.clone_arc();

        tokio::spawn(async move {
            let result = add_background_pq_keys::<P>(
                &chain_config,
                genesis_time,
                background_pq_keys,
                &signer,
                &slashing_protector,
                started_before_izar,
            )
            .await;

            if let Err(error) = result {
                error_with_peers!("unable to load PQ keys: {error:?}");
            }
        });
    }

    let keymanager = validator_client
        .map(|validator_client| -> Result<_> {
            if in_memory {
                Ok(KeyManager::new_in_memory(
                    signer.clone_arc(),
                    slashing_protector.clone_arc(),
                    genesis_validators_root,
                    proposer_configs.clone_arc(),
                    validator_config.validator_definitions.clone_arc(),
                ))
            } else {
                KeyManager::new_persistent(
                    signer.clone_arc(),
                    slashing_protector.clone_arc(),
                    genesis_validators_root,
                    directories.validator_dir.clone().unwrap_or_default(),
                    directories.secrets_dir.clone().unwrap_or_default(),
                    validator_client.keystore_storage_password_file.as_deref(),
                    proposer_configs.clone_arc(),
                    validator_config.validator_definitions.clone_arc(),
                )
            }
        })
        .transpose()?
        .map(|keymanager| {
            Arc::new(if chain_config.genesis_phase() == Phase::Izar {
                keymanager.require_pq_keystores()
            } else {
                keymanager
            })
        });

    let doppelganger_protection =
        detect_doppelgangers.then(|| Arc::new(DoppelgangerProtection::new()));

    if let Some(doppelganger_protection) = doppelganger_protection.as_ref() {
        signer.enable_doppelganger_protection(doppelganger_protection);

        let current_slot = Tick::current::<P>(&chain_config, genesis.genesis_time)?.slot;

        signer.update_doppelganger_protection_pubkeys(current_slot);
    }

    let own_validator_indices = Arc::new(OwnValidatorIndices::new(signer.clone_arc()));

    let chain_source = Arc::new(ChainSource {
        chain_config: chain_config.clone_arc(),
        genesis_time: genesis.genesis_time,
        genesis_validators_root,
        own_validator_indices,
        chain,
    });

    let NodeServices {
        validator_channels,
        clock_target,
        metrics_registry,
        node_metrics,
        metrics_channels,
        validator_statistics,
        run_node,
        network_globals,
    } = services;

    let validator = Validator::new(
        validator_config,
        chain_source.clone_arc(),
        doppelganger_protection,
        proposer_configs,
        signer.clone_arc(),
        slashing_protector,
        metrics.clone(),
        validator_statistics,
        validator_channels,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        network_globals,
    );

    let run_validator_api = match keymanager.zip(validator_api) {
        Some((keymanager, validator_api_config)) => Either::Left(run_validator_api(
            validator_api_config,
            chain_source,
            directories.clone_arc(),
            keymanager,
            signer,
            metrics.clone(),
            tracing_handle,
        )),
        None => Either::Right(core::future::pending()),
    };

    let (stop_clock_tx, stop_clock_rx) = oneshot::channel();

    let run_clock = run_clock::<P>(
        chain_config,
        genesis.genesis_time.saturating_mul(1000),
        clock_target.clone(),
        stop_clock_rx,
    );

    let run_metrics_server = match metrics_server_config {
        Some(config) => Either::Left(run_metrics_server(
            config,
            metrics_registry,
            metrics
                .clone()
                .context("the metrics server needs --metrics")?,
        )),
        None => Either::Right(core::future::pending()),
    };

    let run_metrics_service = match metrics_service_config {
        Some(config) => Either::Left(
            MetricsService::new(
                config,
                node_metrics,
                metrics,
                validator_keys,
                metrics_channels,
            )
            .run(),
        ),
        None => Either::Right(core::future::pending()),
    };

    select! {
        result = spawn_fallible(validator.run()) => result,
        result = spawn_fallible(run_clock) => result,
        result = spawn_fallible(run_validator_api) => result,
        result = spawn_fallible(run_metrics_server) => result,
        result = spawn_fallible(run_metrics_service) => result,
        result = spawn_fallible(run_node) => result,
        result = wait_for_signal() => result,
    }?;

    if stop_clock_tx.send(()).is_err() {
        warn_with_peers!("failed to send the message to stop the clock");
    }

    clock_target.stop();

    Ok(())
}

// Loading takes seconds. Left to the first blob, it stalls the tasks that verify data columns.
fn preload_kzg_trusted_setup(backend: KzgBackend) {
    let result = ThreadBuilder::new()
        .name("kzg-trusted-setup".to_owned())
        .spawn(move || {
            let started_at = Instant::now();

            kzg_utils::preload_trusted_setup(backend);

            debug_with_peers!("loaded KZG trusted setup in {:?}", started_at.elapsed());
        });

    if let Err(error) = result {
        warn_with_peers!("failed to spawn KZG trusted setup thread: {error:?}");
    }
}

async fn run_clock<P: Preset>(
    chain_config: Arc<ChainConfig>,
    genesis_time_in_ms: u64,
    clock_target: ClockTarget<P>,
    mut stop_clock_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let mut ticks = clock::ticks::<P>(&chain_config, genesis_time_in_ms)?.fuse();

    loop {
        select! {
            tick = ticks.select_next_some() => clock_target.on_tick(tick?),
            _ = &mut stop_clock_rx => break,
        }
    }

    Ok(())
}

async fn wait_for_restart(mut rx: UnboundedReceiver<RestartMessage>) -> Result<()> {
    if let Some(message) = rx.next().await {
        match message {
            RestartMessage::StorageMapFull(error) => return Err(error.into()),
        }
    }

    // In-memory databases hold no sender, so the channel closes without a restart being asked.
    core::future::pending().await
}

#[cfg(feature = "embed")]
static SHUTDOWN_TOKEN: LazyLock<CancellationToken> = LazyLock::new(|| CancellationToken::new());

#[cfg(feature = "embed")]
async fn wait_for_signal() -> Result<()> {
    SHUTDOWN_TOKEN.cancelled().await;

    Ok(())
}

#[cfg(feature = "embed")]
pub fn shutdown() {
    SHUTDOWN_TOKEN.cancel();
}

#[cfg(not(feature = "embed"))]
async fn wait_for_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut interrupt = tokio::signal::unix::signal(SignalKind::interrupt())?;
        let mut terminate = tokio::signal::unix::signal(SignalKind::terminate())?;

        select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;

    Ok(())
}

// This exists mainly to flatten the nested `Result` returned by `tokio::spawn`.
async fn spawn_fallible<T: Send + 'static>(
    task: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    tokio::spawn(task).await?
}

const fn from_never<T>(never: Never) -> T {
    match never {}
}

/// [`GrandineConfig`] with the client, the validator's settings and the signer built.
#[derive(Clone)]
struct Context {
    config: GrandineConfig,
    client: Client,
    eth1_auth: Arc<Auth>,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    background_pq_keys: Option<BackgroundPqKeys>,
    tracing_handle: Option<TracingHandle>,
    // Keys take a while to load, so a node started before genesis may run only after it.
    started_at: SystemTime,
}

impl Context {
    fn run_with_restart<P: Preset>(mut self) -> Result<()> {
        let mut db_size_modifier = 1;

        loop {
            // `Context` surprisingly does not implement `UnwindSafe`.
            // Remove the `AssertUnwindSafe` to see the offending types.
            // It is probably unwind safe in practice.
            // All the offending types are trait objects without `UnwindSafe` bounds.
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let mut context = self.clone();

                if let Some(node) = context.config.beacon_node_config_mut() {
                    node.storage_config = node
                        .storage_config
                        .clone()
                        .with_increased_db_sizes(db_size_modifier);

                    if db_size_modifier > 1 {
                        node.storage_config.print_db_sizes();
                    }
                }

                let run = context.run::<P>();
                block_on(run)
            }))
            .map_err(panics::payload_into_error);

            if let Some(node) = self.config.beacon_node_config_mut() {
                node.storage_config.reset_databases = false;
            }

            if Feature::InhibitApplicationRestart.is_enabled() {
                break result?;
            }

            match result {
                Ok(Ok(())) => break Ok(()),
                Ok(Err(error)) => {
                    error_with_peers!("application runtime failed: {error:?}");

                    if error.downcast_ref::<libmdbx::Error>() == Some(&libmdbx::Error::MapFull) {
                        info_with_peers!("increasing environment map size limits");
                        db_size_modifier = db_size_modifier.saturating_mul(2);
                    }

                    if matches!(
                        error.downcast_ref::<doppelganger_protection::Error>(),
                        Some(&doppelganger_protection::Error::DoppelgangersDetected { .. })
                    ) || error.downcast_ref::<ValidatorStartupError>().is_some()
                    {
                        break Err(error);
                    }

                    // Retrying cannot resolve a configuration error, and every
                    // attempt reopens the databases and re-runs Eth1 startup.
                    if matches!(
                        error.downcast_ref::<StorageError>(),
                        Some(
                            StorageError::StateHierarchyMismatch { .. }
                                | StorageError::EraSyncOverExistingAnchor { .. }
                        )
                    ) || matches!(
                        error.downcast_ref::<Error>(),
                        Some(Error::InvalidGenesisState { .. })
                    ) {
                        break Err(error);
                    }
                }
                Err(error) => error_with_peers!("application runtime panicked: {error:?}"),
            }

            // The run that ended may have signed, and leaf counters in memory are gone with it.
            self.started_at = SystemTime::now();
        }
    }

    async fn run<P: Preset>(self) -> Result<()> {
        // The databases are the built-in node's; without it there is nothing to remove.
        if let Some(beacon_node_config) = self.config.beacon_node_config()
            && beacon_node_config.storage_config.reset_databases
        {
            let storage_config = &beacon_node_config.storage_config;

            match remove_database_dir(storage_config.eth1_database_path().as_path()) {
                Ok(()) => info!("successfully removed eth1 database"),
                Err(error) => warn!("failed to remove eth1 database: {error:?}"),
            }

            match remove_database_dir(storage_config.beacon_fork_choice_database_path().as_path()) {
                Ok(()) => info!("successfully removed beacon_fork_choice database"),
                Err(error) => warn!("failed to remove beacon_fork_choice database: {error:?}"),
            }

            match remove_database_dir(storage_config.pubkey_cache_database_path().as_path()) {
                Ok(()) => info!("successfully removed pubkey_cache database"),
                Err(error) => warn!("failed to remove pubkey_cache database: {error:?}"),
            }

            match remove_database_dir(storage_config.sync_database_path().as_path()) {
                Ok(()) => info!("successfully removed sync database"),
                Err(error) => warn!("failed to remove sync database: {error:?}"),
            }
        }

        // Load keys early so we can validate `execution_endpoint`.
        self.signer.load_keys_from_web3signer().await;

        // An execution layer is for the built-in node's blocks; a validator without it has none.
        if let Some(node) = self.config.beacon_node_config()
            && cfg!(not(feature = "embed"))
            && node.execution_endpoint.is_none()
        {
            ensure!(
                self.signer.load().no_keys(),
                Error::MissingExecutionEndpointWithValidators,
            );
        }

        let Self {
            config,
            client,
            eth1_auth,
            validator_config,
            signer,
            background_pq_keys,
            tracing_handle,
            started_at,
        } = self;

        match &config.mode {
            Mode::Local {
                beacon_node_config,
                command,
                ..
            } => {
                run_beacon_node::<P>(
                    &config,
                    client,
                    eth1_auth,
                    validator_config,
                    signer,
                    background_pq_keys,
                    beacon_node_config.clone(),
                    command.clone(),
                    tracing_handle,
                    started_at,
                )
                .await
            }
            Mode::Remote {
                beacon_node_urls,
                publish_to_every_node,
                use_builder,
                ..
            } => {
                run_remote_validator::<P>(
                    &config,
                    client,
                    validator_config,
                    signer,
                    background_pq_keys,
                    beacon_node_urls.clone(),
                    publish_to_every_node.clone(),
                    *use_builder,
                    tracing_handle,
                    started_at,
                )
                .await
            }
        }
    }
}

#[expect(clippy::too_many_arguments)]
#[expect(clippy::too_many_lines)]
async fn run_beacon_node<P: Preset>(
    config: &GrandineConfig,
    client: Client,
    eth1_auth: Arc<Auth>,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    background_pq_keys: Option<BackgroundPqKeys>,
    beacon_node: BeaconNodeConfig,
    command: Option<GrandineCommand>,
    tracing_handle: Option<TracingHandle>,
    started_at: SystemTime,
) -> Result<()> {
    let validator_client = config.validator_client_config();

    let (eth1_api_to_metrics_tx, eth1_api_to_metrics_rx) = config
        .metrics_config
        .metrics_service_config
        .as_ref()
        .and_then(|metrics_config| metrics_config.remote_metrics_url.as_ref())
        .is_some()
        .then(mpsc::unbounded)
        .unzip();

    let (restart_tx, restart_rx) = mpsc::unbounded();

    let pubkey_cache_database = if config.in_memory {
        Database::in_memory()
    } else {
        beacon_node.storage_config.pubkey_cache_database(
            None,
            DatabaseMode::ReadWrite,
            Some(restart_tx.clone()),
        )?
    };

    let pubkey_cache = Arc::new(PubkeyCache::load(pubkey_cache_database));

    let eth1_config = Arc::new(Eth1Config {
        eth1_auth,
        execution_endpoint: beacon_node.execution_endpoint.clone(),
        deposit_contract_starting_block: beacon_node.deposit_contract_starting_block,
        default_deposit_tree: config
            .predefined_network
            .map(PredefinedNetwork::genesis_deposit_tree),
    });

    let slashing_protection_history_limit = validator_client.map_or(
        DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT,
        |validator_client| validator_client.slashing_protection_history_limit,
    );

    // The root of a predefined network is known without its state.
    let known_genesis_validators_root = config
        .genesis_state_file
        .is_none()
        .then_some(config.predefined_network)
        .flatten()
        .map(PredefinedNetwork::genesis_validators_root);

    // Loaded on demand, as downloading or deriving the state is the slowest part of starting.
    let load_anchor_checkpoint_provider = {
        let client = &client;
        let pubkey_cache = &pubkey_cache;
        let storage_config = &beacon_node.storage_config;
        let eth1_config = &eth1_config;
        let eth1_api_to_metrics_tx = eth1_api_to_metrics_tx.as_ref();
        let restart_tx = &restart_tx;

        move || async move {
            match genesis_checkpoint_provider::<P>(config, client).await? {
                Some(provider) => Ok(provider),
                None => {
                    wait_for_genesis_by_deposits::<P>(
                        config,
                        client,
                        pubkey_cache,
                        storage_config,
                        eth1_config,
                        eth1_api_to_metrics_tx,
                        restart_tx,
                    )
                    .await
                }
            }
        }
    };

    if let Some(command) = command {
        return handle_command(
            config.chain_config.clone_arc(),
            &pubkey_cache,
            &beacon_node.storage_config,
            command,
            known_genesis_validators_root,
            load_anchor_checkpoint_provider,
            slashing_protection_history_limit,
        )
        .await
        .inspect_err(|error| error!("error occurred while executing command: {error:?}"));
    }

    let anchor_checkpoint_provider = load_anchor_checkpoint_provider().await?;
    let genesis = anchor_genesis(&config.chain_config, &anchor_checkpoint_provider);

    let shared = shared_config(
        config,
        validator_config,
        signer,
        background_pq_keys,
        genesis,
        tracing_handle,
    );

    let (chain, services) = build_local_node(
        LocalNodeConfig {
            beacon_node,
            pubkey_cache,
            client,
            eth1_config,
            anchor_checkpoint_provider,
            report_validator_performance: validator_client
                .is_some_and(|validator_client| validator_client.report_validator_performance),
            tracing_handle: shared.tracing_handle.clone(),
            eth1_api_to_metrics_tx,
            eth1_api_to_metrics_rx,
            restart_tx,
            restart_rx,
        },
        &shared,
    )
    .await?;

    run_services(shared, config, Chain::Local(chain), services, started_at).await
}

#[expect(clippy::too_many_arguments)]
async fn run_remote_validator<P: Preset>(
    config: &GrandineConfig,
    client: Client,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    background_pq_keys: Option<BackgroundPqKeys>,
    beacon_node_urls: Vec<RedactingUrl>,
    publish_to_every_node: Vec<PublishedDuty>,
    use_builder: bool,
    tracing_handle: Option<TracingHandle>,
    started_at: SystemTime,
) -> Result<()> {
    const GENESIS_RETRY_DELAY: Duration = Duration::from_secs(2);

    // The chain is identified by its genesis validators root, which a predefined network knows
    // without the state; the nodes' word is taken for the rest.
    let expected_genesis_validators_root = if config.genesis_state_file.is_some() {
        genesis_checkpoint_provider::<P>(config, &client)
            .await?
            .map(|provider| provider.checkpoint().value.state.genesis_validators_root())
    } else {
        config
            .predefined_network
            .map(PredefinedNetwork::genesis_validators_root)
    };

    let remote_beacon_nodes = Arc::new(RemoteBeaconNodes::new(
        beacon_node_urls
            .into_iter()
            .map(|url| {
                Arc::new(RemoteBeaconNode::new(
                    config.chain_config.clone_arc(),
                    client.clone(),
                    url,
                    validator_config.max_empty_slots,
                ))
            })
            .collect(),
        publish_to_every_node,
        use_builder,
    ));

    let genesis = loop {
        match remote_beacon_nodes.agreed_genesis().await? {
            Some(genesis) => break genesis,
            None => {
                warn_with_peers!(
                    "no beacon node given with --beacon-node-urls reported genesis; \
                     retrying in {} s",
                    GENESIS_RETRY_DELAY.as_secs(),
                );

                sleep(GENESIS_RETRY_DELAY).await;
            }
        }
    };

    if let Some(expected) = expected_genesis_validators_root {
        ensure!(
            genesis.genesis_validators_root == expected,
            ValidatorStartupError::UnexpectedChain {
                expected,
                actual: genesis.genesis_validators_root,
            },
        );
    }

    info_with_peers!(
        "genesis agreed with the beacon nodes given with --beacon-node-urls \
         (genesis validators root: {:?}, genesis time: {})",
        genesis.genesis_validators_root,
        genesis.genesis_time,
    );

    // Nodes unreachable now are held to the agreed root on their first poll.
    remote_beacon_nodes.seed_genesis_validators_root(genesis.genesis_validators_root);

    let shared = shared_config(
        config,
        validator_config,
        signer,
        background_pq_keys,
        genesis,
        tracing_handle,
    );

    // Without the built-in node's fork choice the validator receives ticks straight from the clock.
    let (runtime_tx, runtime_rx) = mpsc::unbounded();

    let services = NodeServices {
        validator_channels: ValidatorChannels {
            validator_rx: runtime_rx,
            local: None,
        },
        clock_target: ClockTarget::Validator(runtime_tx),
        metrics_registry: None,
        node_metrics: None,
        metrics_channels: MetricsChannels {
            eth1_api_to_metrics_rx: None,
            sync_to_metrics_rx: None,
        },
        validator_statistics: None,
        run_node: core::future::pending().boxed(),
        network_globals: None,
    };

    run_services::<P>(
        shared,
        config,
        Chain::Remote(remote_beacon_nodes),
        services,
        started_at,
    )
    .await
}

fn anchor_genesis<P: Preset>(
    chain_config: &ChainConfig,
    provider: &AnchorCheckpointProvider<P>,
) -> Genesis {
    let genesis_state = provider.checkpoint().value.state;

    Genesis {
        genesis_time: genesis_state.genesis_time(),
        genesis_fork_version: chain_config.genesis_fork_version,
        genesis_validators_root: genesis_state.genesis_validators_root(),
    }
}

fn load_validator_definitions(
    validators: Option<&Validators>,
    keystore_storage_password_file: Option<&Path>,
    directories: &Directories,
    in_memory: bool,
    allow_trusted_payments: bool,
) -> Result<(Arc<ValidatorDefinitionsWithStorage>, ValidatorKeyCache)> {
    let validators_config_path = (!in_memory)
        .then(|| directories.validator_dir.clone())
        .flatten()
        .map(|validator_dir| ValidatorDefinitions::file_path(&validator_dir));

    let mut validator_definitions = match &validators_config_path {
        Some(path) => ValidatorDefinitions::load_or_default(path)?,
        None => ValidatorDefinitions::default(),
    };

    validator_definitions.ensure_trusted_payments_allowed(allow_trusted_payments)?;

    if let Some(validators) = validators {
        validators
            .discover(&mut validator_definitions)
            .context("unable to discover validator keystores")?;
    }

    let keystore_storage = match keystore_storage_password_file {
        Some(password_path) => {
            let password = keymanager::load_key_storage_password(password_path)?;

            keymanager::load_key_storage(
                &password,
                directories.validator_dir.clone().unwrap_or_default(),
            )?
        }
        None => ValidatorKeyCache::default(),
    };

    validator_definitions
        .add_storage_keystores(keystore_storage.keypairs().map(|(pubkey, _)| pubkey));

    let legacy_database_dir = (!in_memory)
        .then_some(directories.validator_dir.as_deref())
        .flatten();

    let legacy_migration = legacy_database_dir
        .map(|validator_dir| {
            keymanager::migrate_legacy_database(&mut validator_definitions, validator_dir)
        })
        .transpose()?
        .flatten();

    if let Some(migration) = &legacy_migration {
        debug_with_peers!("migrated legacy proposer-configs database: {migration:?}");
    }

    if let Some(path) = &validators_config_path {
        validator_definitions.save(path)?;
    }

    // Prune only after the save, so an earlier failure retries the migration instead of
    // losing settings.
    if let Some(LegacyMigration { migrated, skipped }) = legacy_migration
        && let Some(validator_dir) = legacy_database_dir
    {
        match keymanager::prune_legacy_database(validator_dir, &migrated) {
            Ok(true) => {
                info!("successfully migrated legacy proposer configs database");
            }
            Ok(false) => warn!(
                "keeping the legacy proposer configs database: it still holds settings for \
                         validators with no entry in validators.yml ({skipped:?})",
            ),
            Err(error) => {
                warn!("unable to prune legacy proposer configs database: {error}")
            }
        }
    }

    for pubkey in validator_definitions.disabled_pubkeys() {
        info_with_peers!(
            "validator {pubkey:?} is disabled in validators.yml and will not be loaded"
        );
    }

    let validator_definitions = Arc::new(ValidatorDefinitionsWithStorage::new(
        Arc::new(RwLock::new(validator_definitions)),
        match validators_config_path {
            Some(path) => DefinitionsStorage::Persistent(path),
            None => DefinitionsStorage::InMemory,
        },
    ));

    Ok((validator_definitions, keystore_storage))
}

fn load_validator_keys(
    validator_client: &ValidatorClientConfig,
    config: &GrandineConfig,
    client: &Client,
) -> Result<(
    Arc<ValidatorDefinitionsWithStorage>,
    Arc<Signer>,
    Option<BackgroundPqKeys>,
)> {
    let ValidatorClientConfig {
        validators,
        keystore_storage_password_file,
        web3signer_config,
        use_validator_key_cache,
        pq_key_ranges,
        pq_key_cache_sources,
        ..
    } = validator_client;

    let mut web3signer_config = web3signer_config.clone();

    let GrandineConfig {
        chain_config,
        directories,
        metrics_config,
        ..
    } = config;

    let in_memory = config.in_memory;
    let request_timeout = config.request_timeout;

    let (validator_definitions, keystore_storage) = load_validator_definitions(
        validators.as_ref(),
        keystore_storage_password_file.as_deref(),
        directories,
        in_memory,
        config.allow_trusted_payments,
    )?;

    // Fold the `web3signer` entries into the per-URL key policy: each requires its key
    // from its URL.
    for (url, pubkey) in validator_definitions.read().web3signer_definitions() {
        web3signer_config.require_key(url.parse::<RedactingUrl>()?, pubkey);
    }

    let mut validator_key_cache = use_validator_key_cache
        .then(|| ValidatorKeyCache::new(directories.validator_dir.clone().unwrap_or_default()));

    if validator_client.expects_keys(&validator_definitions.read()) {
        info_with_peers!("started loading validator keys");
    }

    let published_caches = PublishedKeyCaches::new(pq_key_cache_sources, client)?;

    let pq_options =
        (chain_config.fork_epoch(Phase::Izar) != FAR_FUTURE_EPOCH).then(|| PqKeyOptions {
            bls_keys_allowed: chain_config.genesis_phase() < Phase::Izar,
            chain_id: chain_config.deposit_chain_id,
            ranges: pq_key_ranges.clone(),
            cache_directory: directories
                .validator_dir
                .as_ref()
                .filter(|_| !in_memory)
                .map(|validator_dir| validator_dir.join("pq_keys")),
            published_caches,
        });

    let bls_keys_allowed = bls_keys_allowed(pq_options.as_ref());

    let (mut validator_keys, pending_pq_keys) = normalize_definitions(
        &validator_definitions.read(),
        directories.validator_dir.as_deref(),
        validator_key_cache.as_mut(),
        pq_options,
    )
    .context("unable to load validator keys")?;

    {
        // Take only the blob keys still declared as `keystore_storage`; anything else is
        // stale.
        let definitions = validator_definitions.read();

        validator_keys.extend(
            keystore_storage
                .keypairs()
                .filter(|(public_key, _)| definitions.loads_from_storage(*public_key))
                .map(|(public_key, secret_key)| (public_key, secret_key, KeyOrigin::Internal)),
        );
    }

    // TODO(PQ): Refuse Web3Signer keys too. They load later, and never match a validator.
    ensure!(
        bls_keys_allowed || validator_keys.is_empty(),
        Error::BlsKeysOnPqNetwork,
    );

    // A single Web3Signer client, separate from `client` so its TLS material never reaches
    // other requests. `web3signer_options` hard-errors on conflicting definitions in
    // `validators.yml`.
    let web3signer_options = validator_definitions.read().web3signer_options()?;

    let web3signer_client = match web3signer_options {
        Some(options) => build_web3signer_client(
            ClientBuilder::new()
                .timeout(request_timeout)
                .user_agent(APPLICATION_VERSION_WITH_COMMIT_AND_PLATFORM)
                .connection_verbose(true),
            &Web3SignerClientOptions {
                root_certificate_path: options.root_certificate_path,
                request_timeout: options.request_timeout_ms.map(Duration::from_millis),
                client_identity_path: options.client_identity_path,
                client_identity_password: options
                    .client_identity_password
                    .as_ref()
                    .map(|password| password.as_str().to_owned()),
            },
        )?,
        None => client.clone(),
    };

    let signer = Arc::new(Signer::new(
        validator_keys,
        web3signer_client,
        web3signer_config,
        metrics_config.metrics.clone(),
    ));

    let background_pq_keys = build_pq_keys(&signer, pending_pq_keys, bls_keys_allowed)?;

    if let Some(cache) = validator_key_cache
        && let Err(error) = cache.save()
    {
        warn_with_peers!("Unable to save validator key cache: {error:?}");
    }

    Ok((validator_definitions, signer, background_pq_keys))
}

// From Izar on, validators sign with PQ keys only.
async fn warn_about_idle_bls_keys<P: Preset>(
    chain_config: &ChainConfig,
    genesis_time: UnixSeconds,
    signer: &Signer,
) -> Result<()> {
    let Some(fork_slot) = chain_config.fork_slot::<P>(Phase::Izar).into_option() else {
        return Ok(());
    };

    let fork_time = Duration::from_secs(genesis_time).saturating_add(
        chain_config
            .slot_duration_ms
            .saturating_mul(fork_slot.try_into()?),
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;

    sleep(fork_time.saturating_sub(now)).await;

    let snapshot = signer.load();
    let bls_keys = snapshot
        .keys()
        .len()
        .saturating_sub(snapshot.pq_keys().count());

    if bls_keys > 0 {
        warn_with_peers!(
            "{bls_keys} BLS key(s) are idle: since the Izar fork validators sign with PQ keys \
             only, so they can be removed",
        );
    }

    Ok(())
}

/// Checks once an epoch until the fork, as registrations are only counted once finalized.
async fn warn_about_unregistered_validators<P: Preset>(
    chain_config: &ChainConfig,
    genesis_time: UnixSeconds,
    controller: &ApiController<P, ()>,
    signer: &Signer,
) -> Result<()> {
    let fork_epoch = chain_config.fork_epoch(Phase::Izar);

    loop {
        let epoch = Tick::current::<P>(chain_config, genesis_time)?.epoch::<P>();

        if epoch >= fork_epoch {
            return Ok(());
        }

        if controller.is_forward_synced() {
            let UnregisteredValidators { indices, pending } = unregistered_validators(
                &controller.last_finalized_state().value,
                &controller.head_state().value,
                signer.load().keys().copied(),
            );

            if !indices.is_empty() {
                let shown = indices.iter().take(10).join(", ");
                let more = if indices.len() > 10 { ", …" } else { "" };

                warn_with_peers!(
                    "{} validator(s) have no finalized PQ registration, so the Izar fork in epoch \
                     {fork_epoch} exits them ({pending} of them registered, but not finalized \
                     yet): {shown}{more}",
                    indices.len(),
                );
            }
        }

        let next_epoch_slot = misc::compute_start_slot_at_epoch::<P>(epoch.saturating_add(1));
        let next_epoch_time = Duration::from_secs(genesis_time).saturating_add(
            chain_config
                .slot_duration_ms
                .saturating_mul(next_epoch_slot.try_into()?),
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;

        sleep(next_epoch_time.saturating_sub(now)).await;
    }
}

// With Izar at genesis there is nothing to sign until the PQ keys are built.
fn build_pq_keys(
    signer: &Signer,
    pending_pq_keys: Option<PendingPqKeys>,
    bls_keys_allowed: bool,
) -> Result<Option<BackgroundPqKeys>> {
    let Some(pending_pq_keys) = pending_pq_keys else {
        return Ok(None);
    };

    if bls_keys_allowed {
        return BackgroundPqKeys::start(pending_pq_keys).map(Some);
    }

    signer.add_pq_keys(&pending_pq_keys.load()?);

    Ok(None)
}

// Like keys imported through the keymanager, but with their leaf counters started first.
async fn add_background_pq_keys<P: Preset>(
    chain_config: &ChainConfig,
    genesis_time: UnixSeconds,
    background_pq_keys: BackgroundPqKeys,
    signer: &Signer,
    slashing_protector: &Mutex<SlashingProtector>,
    started_before_izar: bool,
) -> Result<()> {
    let pq_validators = background_pq_keys.wait().await?;

    {
        let mut slashing_protector = slashing_protector.lock().await;

        slashing_protector.register_validators(pq_validators.iter().map(|(pubkey, _)| *pubkey))?;

        start_leaf_counters(
            pq_validators
                .iter()
                .map(|(pubkey, pq_key)| (*pubkey, pq_key)),
            &mut slashing_protector,
            started_before_izar,
        )?;
    }

    signer.add_pq_keys(&pq_validators);

    let current_slot = Tick::current::<P>(chain_config, genesis_time)?.slot;

    signer.update_doppelganger_protection_pubkeys(current_slot);

    if let Some(fork_slot) = chain_config.fork_slot::<P>(Phase::Izar).into_option()
        && current_slot >= fork_slot
    {
        warn_with_peers!(
            "PQ keys were built {} slot(s) after the Izar fork; their validators missed duties \
             until now",
            current_slot.saturating_sub(fork_slot),
        );
    }

    Ok(())
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("{preset_name} preset is not included in this executable")]
    PresetNotIncluded { preset_name: PresetName },
    #[error("validators of a PQ network need ERC-8519 keystores, but BLS keys are configured")]
    BlsKeysOnPqNetwork,
    #[error("genesis state in {path:?} cannot be decoded: {error}")]
    InvalidGenesisState { path: PathBuf, error: ReadError },
    #[error("--execution-endpoint must be specified when validators are present")]
    MissingExecutionEndpointWithValidators,
    #[error(
        "{service} port ({port}) is unavailable; \
         make sure no other instance of the application is running \
         or specify a different port with {option} (error: {error:?})"
    )]
    PortInUse {
        port: u16,
        service: &'static str,
        option: &'static str,
        error: anyhow::Error,
    },
}

#[expect(clippy::too_many_lines)]
pub fn run(parsed_args: GrandineArgs) -> Result<()> {
    let started_at = SystemTime::now();
    let data_dir = parsed_args.data_dir();

    let log_handle = binary_utils::initialize_tracing_logger(
        module_path!(),
        data_dir.as_deref(),
        parsed_args.telemetry_config(),
        cfg!(feature = "logger-always-write-style"),
        parsed_args.has_network(),
    )?;

    binary_utils::initialize_rayon()?;

    debug_with_peers!("grandine args - {parsed_args:?}");

    let config = parsed_args
        .try_into_config()
        .map_err(GrandineArgs::clap_error)?;

    info_with_peers!(
        "starting {}",
        match &config.mode {
            Mode::Local {
                validator_client_config: Some(_),
                ..
            } => "beacon node with validator client",
            Mode::Local { .. } => "beacon node",
            Mode::Remote { .. } => "validator client",
        }
    );

    config.report();

    if let Some(families) = config.telemetry_events {
        pq_telemetry::init(
            families,
            config.telemetry_attestation_slots.as_deref(),
            config.chain_config.preset_base,
        )?;
    }

    if let Some(node) = config.beacon_node_config() {
        PEER_LOG_METRICS.set_target_peer_count(node.network_config.target_peers);
    }

    // Don't check ports for command runs. None of the commands need a network connection.
    // Check ports before `Context::run_with_restart` to avoid logging an error repeatedly.
    // The ports could in theory be freed or taken between restarts, but it's not likely.
    if config.command().is_none() {
        ensure_ports_not_in_use(
            config
                .beacon_node_config()
                .and_then(|node| node.http_api_config.as_ref())
                .map(|config| config.address),
            config.beacon_node_config().map(|node| &node.network_config),
            config.metrics_config.metrics_server_config.as_ref(),
            config
                .validator_client_config()
                .and_then(|validator_client| validator_client.validator_api_config.as_ref()),
        )
        .map_err(GrandineArgs::clap_error)?;
    }

    if !config.in_memory {
        initialize_schema(config.data_dir.clone())?;
    }

    // Creating multiple `reqwest::Client`s seems to leak memory.
    // See <https://github.com/seanmonstar/reqwest/issues?q=is%3Aissue+memory>.
    // Create a single one for the whole application.
    let client = ClientBuilder::new()
        .timeout(config.request_timeout)
        .user_agent(APPLICATION_VERSION_WITH_COMMIT_AND_PLATFORM)
        .connection_verbose(true)
        .build()?;

    // No command uses the validator keys.
    let validator_client_config = config
        .validator_client_config()
        .filter(|_| config.command().is_none());

    let (validator_definitions, signer, background_pq_keys) = match validator_client_config {
        Some(validator_client_config) => {
            load_validator_keys(validator_client_config, &config, &client)?
        }
        // The validator service still runs under `bn`, with no keys.
        None => (
            Arc::new(ValidatorDefinitionsWithStorage::new(
                Arc::new(RwLock::new(ValidatorDefinitions::default())),
                DefinitionsStorage::InMemory,
            )),
            Arc::new(Signer::new(
                core::iter::empty(),
                client.clone(),
                Web3SignerConfig::default(),
                config.metrics_config.metrics.clone(),
            )),
            None,
        ),
    };

    let validator_config = Arc::new(config.validator_config(validator_definitions));

    let eth1_auth = Arc::new(match config.beacon_node_config() {
        Some(node) => Auth::new(node.auth_options.clone())?,
        None => Auth::default(),
    });

    let context = Context {
        config,
        client,
        eth1_auth,
        validator_config,
        signer,
        background_pq_keys,
        tracing_handle: Some(log_handle),
        started_at,
    };

    match context.config.chain_config.preset_base {
        #[cfg(any(feature = "preset-mainnet", test))]
        PresetName::Mainnet => context.run_with_restart::<Mainnet>(),
        #[cfg(any(feature = "preset-minimal", test))]
        PresetName::Minimal => context.run_with_restart::<Minimal>(),
        preset_name => bail!(Error::PresetNotIncluded { preset_name }),
    }
}

// Ports are checked before binding them for actual use.
// This is a TOCTOU race condition, but the only consequence of it is slightly worse error messages.
fn ensure_network_ports_not_in_use(network_config: &NetworkConfig) -> Result<()> {
    if let Some(listen_addr) = network_config.listen_addrs().v4() {
        let ListenAddr {
            addr,
            disc_port,
            quic_port,
            tcp_port,
        } = listen_addr.clone();

        TcpListener::bind((addr, tcp_port)).map_err(|error| Error::PortInUse {
            port: tcp_port,
            service: "libp2p",
            option: "--libp2p-port",
            error: error.into(),
        })?;

        if !network_config.disable_discovery {
            UdpSocket::bind((addr, disc_port)).map_err(|error| Error::PortInUse {
                port: disc_port,
                service: "discv5",
                option: "--discovery-port",
                error: error.into(),
            })?;
        }

        if !network_config.disable_quic_support {
            UdpSocket::bind((addr, quic_port)).map_err(|error| Error::PortInUse {
                port: quic_port,
                service: "quic",
                option: "--quic-port",
                error: error.into(),
            })?;
        }
    }

    if let Some(listen_addr) = network_config.listen_addrs().v6() {
        let ListenAddr {
            addr,
            disc_port,
            quic_port,
            tcp_port,
        } = listen_addr.clone();

        TcpListener::bind((addr, tcp_port)).map_err(|error| Error::PortInUse {
            port: tcp_port,
            service: "libp2p",
            option: "--libp2p-port-ipv6",
            error: error.into(),
        })?;

        if !network_config.disable_discovery {
            UdpSocket::bind((addr, disc_port)).map_err(|error| Error::PortInUse {
                port: disc_port,
                service: "discv5",
                option: "--discovery-port-ipv6",
                error: error.into(),
            })?;
        }

        if !network_config.disable_quic_support {
            UdpSocket::bind((addr, quic_port)).map_err(|error| Error::PortInUse {
                port: quic_port,
                service: "libp2p",
                option: "--quic-port-ipv6",
                error: error.into(),
            })?;
        }
    }

    // Port numbers in ENR fields are not used to open any sockets.

    Ok(())
}

fn ensure_ports_not_in_use(
    http_address: Option<SocketAddr>,
    network_config: Option<&NetworkConfig>,
    metrics_server_config: Option<&MetricsServerConfig>,
    validator_api_config: Option<&ValidatorApiConfig>,
) -> Result<()> {
    if let Some(network_config) = network_config {
        ensure_network_ports_not_in_use(network_config)?;
    }

    if let Some(http_address) = http_address {
        TcpListener::bind(http_address).map_err(|error| Error::PortInUse {
            port: http_address.port(),
            service: "HTTP API",
            option: "--http-port",
            error: error.into(),
        })?;
    }

    if let Some(config) = metrics_server_config {
        let metrics_port = config.metrics_port;

        TcpListener::bind(SocketAddr::from(config)).map_err(|error| Error::PortInUse {
            port: metrics_port,
            service: "Metrics",
            option: "--metrics-port",
            error: error.into(),
        })?;
    }

    if let Some(config) = validator_api_config {
        TcpListener::bind(config.address).map_err(|error| Error::PortInUse {
            port: config.address.port(),
            service: "Validator",
            option: "--validator-api-port",
            error: error.into(),
        })?;
    }

    Ok(())
}

#[expect(clippy::too_many_lines)]
async fn handle_command<P: Preset, F, Fut>(
    chain_config: Arc<ChainConfig>,
    pubkey_cache: &Arc<PubkeyCache>,
    storage_config: &StorageConfig,
    command: GrandineCommand,
    known_genesis_validators_root: Option<H256>,
    load_anchor_checkpoint_provider: F,
    slashing_protection_history_limit: u64,
) -> Result<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<AnchorCheckpointProvider<P>>>,
{
    Feature::InhibitApplicationRestart.enable();

    let StorageConfig {
        storage_mode,
        store_execution_payloads,
        zstd_compression_level,
        state_storage_config,
        ..
    } = storage_config;

    match command {
        GrandineCommand::DbInfo { database, path } => {
            db_info::print(storage_config, database, path)?
        }
        GrandineCommand::DbStats { path } => db_stats::print::<P>(storage_config, path)?,
        GrandineCommand::Export {
            from,
            to,
            output_dir,
        } => {
            let storage_database =
                storage_config.beacon_fork_choice_database(None, DatabaseMode::ReadOnly, None)?;

            let storage = Storage::new(
                chain_config,
                pubkey_cache.clone_arc(),
                storage_database,
                *storage_mode,
                *store_execution_payloads,
                *zstd_compression_level,
                state_storage_config.clone(),
            )?;

            let output_dir = output_dir.unwrap_or(std::env::current_dir()?);
            let anchor_checkpoint_provider = load_anchor_checkpoint_provider().await?;

            fork_choice_control::export_state_and_blocks(
                pubkey_cache,
                &storage,
                from,
                to,
                &output_dir,
                &anchor_checkpoint_provider,
            )?;

            info_with_peers!("state and blocks exported to {}", output_dir.display());
        }
        GrandineCommand::Replay {
            from,
            to,
            input_dir,
        } => {
            let input_dir = input_dir.unwrap_or(std::env::current_dir()?);
            fork_choice_control::replay_blocks::<P>(
                &chain_config,
                pubkey_cache,
                &input_dir,
                from,
                to,
            )?;
        }
        GrandineCommand::Interchange(interchange_command) => {
            let genesis_validators_root = match known_genesis_validators_root {
                Some(genesis_validators_root) => genesis_validators_root,
                None => load_anchor_checkpoint_provider()
                    .await?
                    .checkpoint()
                    .value
                    .state
                    .genesis_validators_root(),
            };

            let mut slashing_protector = SlashingProtector::persistent(
                storage_config
                    .directories
                    .store_directory
                    .clone()
                    .unwrap_or_default()
                    .as_path(),
                storage_config
                    .directories
                    .validator_dir
                    .clone()
                    .unwrap_or_default()
                    .as_path(),
                slashing_protection_history_limit,
                genesis_validators_root,
            )?;

            match interchange_command {
                InterchangeCommand::Import { file_path } => {
                    let import_report = slashing_protector
                        .import_interchange_file(&file_path, genesis_validators_root)?;

                    info_with_peers!(
                        "interchange file imported (imported records: {}, failed records: {})",
                        import_report.imported_records(),
                        import_report.failed_records(),
                    );
                }
                InterchangeCommand::Export { file_path } => {
                    let interchange = slashing_protector
                        .export_to_interchange_file(&file_path, genesis_validators_root)?;

                    if interchange.is_empty() {
                        warn_with_peers!(
                            "no records were exported. \
                            This may indicate an issue if active validators are present. \
                            Please verify your configuration settings.",
                        );
                    } else {
                        for data in interchange.data {
                            let InterchangeData {
                                pubkey,
                                signed_attestations,
                                signed_blocks,
                            } = data;

                            info_with_peers!(
                                "exported {} records for {pubkey:?}",
                                signed_attestations
                                    .len()
                                    .saturating_add(signed_blocks.len()),
                            );
                        }
                    }

                    info_with_peers!("interchange file exported to {}", file_path.display());
                }
                InterchangeCommand::ImportXmss { file_path } => {
                    let import_report =
                        slashing_protector.import_xmss_keys(&file_path, genesis_validators_root)?;

                    info_with_peers!(
                        "XMSS keys imported (imported records: {}, failed records: {})",
                        import_report.imported_records(),
                        import_report.failed_records(),
                    );
                }
                InterchangeCommand::ExportXmss { file_path } => {
                    let interchange =
                        slashing_protector.export_xmss_keys(&file_path, genesis_validators_root)?;

                    info_with_peers!(
                        "{} XMSS key(s) moved to {}, they cannot sign here anymore",
                        interchange.data.len(),
                        file_path.display(),
                    );
                }
                InterchangeCommand::RaiseXmssLeaf { leaf, public_keys } => {
                    slashing_protector.raise_xmss_leaves(
                        public_keys
                            .iter()
                            .map(|public_key| (padded_pubkey(*public_key), leaf.into())),
                    )?;

                    for public_key in public_keys {
                        if let Some(next_leaf) =
                            slashing_protector.next_xmss_leaf(padded_pubkey(public_key))?
                        {
                            info_with_peers!(
                                "XMSS key {public_key:?} signs next at leaf {next_leaf}",
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn genesis_checkpoint_provider<P: Preset>(
    config: &GrandineConfig,
    client: &Client,
) -> Result<Option<AnchorCheckpointProvider<P>>> {
    if let Some(file_path) = config.genesis_state_file.as_deref() {
        let bytes = fs_err::read(file_path)?;
        let genesis_state =
            Arc::from_ssz(config.chain_config.as_ref(), bytes).map_err(|error| {
                Error::InvalidGenesisState {
                    path: file_path.to_owned(),
                    error,
                }
            })?;
        return Ok(Some(AnchorCheckpointProvider::custom_from_genesis(
            genesis_state,
        )));
    }

    let Some(predefined_network) = config.predefined_network else {
        return Ok(None);
    };

    let store_directory = config
        .directories
        .store_directory
        .clone()
        .unwrap_or_default();

    predefined_network
        .genesis_checkpoint_provider::<P>(
            client,
            store_directory.as_path(),
            config
                .beacon_node_config()
                .and_then(|node| node.genesis_state_download_url.clone()),
        )
        .await
        .map(Some)
}

// Code that waits for genesis by tracking deposits (may be removed in the future).
async fn wait_for_genesis_by_deposits<P: Preset>(
    config: &GrandineConfig,
    client: &Client,
    pubkey_cache: &PubkeyCache,
    storage_config: &StorageConfig,
    eth1_config: &Arc<Eth1Config>,
    eth1_api_to_metrics_tx: Option<&UnboundedSender<Eth1ApiToMetrics>>,
    restart_tx: &UnboundedSender<RestartMessage>,
) -> Result<AnchorCheckpointProvider<P>> {
    let store_directory = config
        .directories
        .store_directory
        .clone()
        .unwrap_or_default();

    let eth1_database = if storage_config.in_memory {
        Database::in_memory()
    } else {
        storage_config.eth1_database(restart_tx.clone())?
    };

    let eth1_chain = Eth1Chain::new(
        config.chain_config.clone_arc(),
        eth1_config.clone_arc(),
        client.clone(),
        eth1_database,
        eth1_api_to_metrics_tx.cloned(),
        config.metrics_config.metrics.clone(),
    )?;

    let eth1_block_stream = pin!(eth1_chain.stream_blocks()?);

    let genesis_state = eth1::wait_for_genesis(
        &config.chain_config,
        pubkey_cache,
        store_directory,
        eth1_block_stream,
        &eth1_chain,
    )
    .await?;

    Ok(AnchorCheckpointProvider::custom_from_genesis(Arc::new(
        genesis_state,
    )))
}

// Some parts of the application spawn and detach long-running Tokio tasks.
// They own resources like databases and network connections, making application restarts fail.
// We work around that by recreating the Tokio runtime on every restart.
// Doing so drops all tasks in the old runtime, freeing resources in detached tasks.
// See <https://docs.rs/tokio/1.28.0/tokio/runtime/struct.Runtime.html#shutdown>.
fn block_on(future: impl Future<Output = Result<()>>) -> Result<()> {
    // This is roughly what `#[tokio::main]` expands to.
    // See <https://github.com/tokio-rs/tokio/blob/7096a8007502526b23ee1707a6cb37c68c4f0a84/tokio-macros/src/entry.rs#L361-L398>.
    Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

fn remove_database_dir(path: &Path) -> std::io::Result<()> {
    if let Err(error) = fs_err::remove_dir_all(path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error);
    }

    Ok(())
}
