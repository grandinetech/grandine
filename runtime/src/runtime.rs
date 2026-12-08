use core::{
    convert::Infallible as Never, future::Future, net::SocketAddr, panic::AssertUnwindSafe,
    pin::pin, time::Duration,
};
#[cfg(feature = "embed")]
use std::sync::LazyLock;
use std::{
    collections::{HashMap, HashSet},
    io::ErrorKind,
    net::{TcpListener, UdpSocket},
    path::Path,
    sync::{Arc, RwLock},
    time::Instant,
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
    Auth, Eth1Api, Eth1ApiToMetrics, Eth1ConnectionData, Eth1ExecutionEngine, Eth1Metrics,
    ExecutionBlobFetcher, ExecutionService, RealController,
};
use eth2_libp2p::NetworkGlobals;
use features::Feature;
use fork_choice_control::{
    Controller, EventChannels, StateLoadStrategy, Storage, StorageError, ValidatorMessage,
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
use keymanager::{
    DefinitionsStorage, KeyManager, LegacyMigration, ProposerConfigs, ValidatorDefinitions,
    ValidatorDefinitionsWithStorage,
};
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
    KeyOrigin, Signer, VrfStateSource, Web3SignerClientOptions, Web3SignerConfig, XmssCacheRecord,
    XmssCacheSource, build_web3signer_client,
};
use slasher::{Databases, Slasher};
use slashing_protection::{
    DEFAULT_SLASHING_PROTECTION_HISTORY_LIMIT, SlashingProtector,
    interchange_format::InterchangeData,
};
use ssz::SszRead as _;
use std_ext::ArcExt as _;
use thiserror::Error;
use tokio::{
    runtime::Builder,
    select,
    time::{MissedTickBehavior, sleep},
};
#[cfg(feature = "embed")]
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use types::{
    combined::BeaconState as CombinedBeaconState,
    config::Config as ChainConfig,
    nonstandard::{Phase, PublishedDuty},
    phase0::{
        consts::{FAR_FUTURE_EPOCH, GENESIS_SLOT},
        primitives::{H256, UnixSeconds},
    },
    pq::validator_list::padded_pubkey,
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
    metered_prover::{MeteredBackend, Role},
    misc::{MetricsConfig, StorageConfig},
    predefined_network::PredefinedNetwork,
    validators::{Validators, normalize_definitions},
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
    validator_keys: Arc<HashSet<PublicKeyBytes>>,
    proposer_configs: Arc<ProposerConfigs>,
    metrics_config: MetricsConfig,
    dedicated_executor_normal_priority: Arc<DedicatedExecutor>,
    dedicated_executor_low_priority: Arc<DedicatedExecutor>,
    tracing_handle: Option<TracingHandle>,
    client: Client,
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
                force_checkpoint_sync,
                back_sync_enabled,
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
                waggle_timing,
                builder_config,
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

    let state_load_strategy = if force_checkpoint_sync {
        StateLoadStrategy::Remote {
            checkpoint_sync_url: checkpoint_sync_url.expect(
                "the requires attribute for force_checkpoint_sync \
                 ensures checkpoint_sync_url is present",
            ),
        }
    } else {
        StateLoadStrategy::Auto {
            state_slot,
            checkpoint_sync_url,
            anchor_checkpoint_provider: anchor_checkpoint_provider.clone(),
        }
    };

    Feature::DebugAttestationPacker.enable();
    Feature::LogBlockProcessingTime.enable();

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

    let payload_builder_api = Arc::new(PayloadBuilderApi::new(
        chain_config.clone_arc(),
        payload_builder_client,
        builder_config
            .as_ref()
            .map(|builder_config| builder_config.builder_api_format)
            .unwrap_or_default(),
        metrics.clone(),
    ));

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
        waggle_timing,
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

    let run_node = async move {
        let join_mutator = async { tokio::task::spawn_blocking(|| mutator_handle.join()).await? };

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

// Other clients' aggregates and blocks carry STARK proofs, which only leanVM verifies.
// `LEANVM_THREADS` sets the prover's threads. 0, the default, lets leanVM choose.
async fn install_pq_prover(chain_config: &ChainConfig) -> Result<()> {
    if chain_config.pq_fork_epoch == FAR_FUTURE_EPOCH {
        return Ok(());
    }

    let threads = match std::env::var("LEANVM_THREADS") {
        Ok(threads) => threads
            .parse()
            .with_context(|| format!("LEANVM_THREADS is not a thread count: {threads:?}"))?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(error) => bail!("LEANVM_THREADS is not valid: {error}"),
    };

    let started = Instant::now();
    let backend =
        tokio::task::spawn_blocking(move || pq_prover::InProcessBackend::start(threads)).await?;
    let backend = Arc::new(backend);

    let aggregate_backend = MeteredBackend {
        inner: backend.clone_arc(),
        role: Role::Aggregate,
    };

    let block_backend = MeteredBackend {
        inner: backend,
        role: Role::Block,
    };

    if pq_prover::install_aggregate_backend(Box::new(aggregate_backend)).is_err()
        || pq_prover::install_block_backend(Box::new(block_backend)).is_err()
    {
        bail!("PQ prover backends were already installed");
    }

    info_with_peers!("started the leanVM prover in {:?}", started.elapsed());

    Ok(())
}

// The VRF roots in the head state by state public key. Empty before the PQ fork.
fn state_vrf_roots<P: Preset>(chain: &Chain<P, ()>) -> HashMap<PublicKeyBytes, H256> {
    // TODO(PQ): Take the VRF roots from the beacon nodes under `vc`.
    let Chain::Local(local_chain) = chain else {
        return HashMap::new();
    };

    let CombinedBeaconState::Pq(state) = &*local_chain.controller.head_state().value else {
        return HashMap::new();
    };

    state
        .validators
        .iter_pq()
        .map(|validator| (padded_pubkey(validator.pubkey), validator.vrf_root))
        .collect()
}

async fn load_xmss_caches<P: Preset>(
    chain: &Chain<P, ()>,
    client: &Client,
    signer: &Signer,
    cache_directory: Option<&Path>,
    xmss_cache_url: &str,
) -> Result<HashMap<PublicKeyBytes, XmssCacheRecord>> {
    let source = XmssCacheSource::new(xmss_cache_url)?;
    let public_parameters = signer.pq_public_parameters(cache_directory);

    if public_parameters.is_empty() {
        info_with_peers!("not fetching XMSS caches: every validator has one saved");
        return Ok(HashMap::new());
    }

    // TODO(PQ): Take the public keys from the beacon nodes under `vc`.
    let Chain::Local(local_chain) = chain else {
        warn_with_peers!("--xmss-cache-url is not supported with remote beacon nodes yet");
        return Ok(HashMap::new());
    };

    let state = local_chain.controller.head_state().value;

    if state.phase() < Phase::Pq {
        info_with_peers!("not loading XMSS caches: the state is from before the PQ fork");
        return Ok(HashMap::new());
    }

    let (records, errors) = source
        .records(client, state.validators().pubkeys(), public_parameters)
        .await;

    for error in errors {
        warn_with_peers!("XMSS cache {source}: {error:?}");
    }

    info_with_peers!("fetched {} XMSS cache records from {source}", records.len());

    Ok(records)
}

fn shared_config(
    config: &GrandineConfig,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    genesis: Genesis,
    tracing_handle: Option<TracingHandle>,
    client: &Client,
) -> SharedConfig {
    pq_telemetry::emit_context(pq_telemetry::Context {
        network: config.chain_config.config_name.to_string(),
        genesis_validators_root: genesis.genesis_validators_root,
        genesis_time: genesis.genesis_time,
        slot_duration: config.chain_config.slot_duration_ms,
        client_commit: grandine_version::APPLICATION_COMMIT,
        waggle_policy: config.beacon_node_config().map(|node| {
            let timing = node.waggle_timing;
            (timing.push_phase, timing.request_delay)
        }),
    });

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
        validator_keys,
        proposer_configs,
        metrics_config,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        tracing_handle,
        client: client.clone(),
    }
}

#[expect(clippy::too_many_lines)]
async fn run_services<P: Preset>(
    shared: SharedConfig,
    config: &GrandineConfig,
    chain: Chain<P, ()>,
    services: NodeServices<P>,
) -> Result<()> {
    let validator_client = config.validator_client_config();

    let SharedConfig {
        chain_config,
        validator_config,
        genesis,
        signer,
        validator_keys,
        proposer_configs,
        metrics_config,
        dedicated_executor_normal_priority,
        dedicated_executor_low_priority,
        tracing_handle,
        client,
    } = shared;

    let MetricsConfig {
        metrics,
        metrics_server_config,
        metrics_service_config,
    } = metrics_config;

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

    let metrics_server = metrics_server_config
        .map(|config| -> Result<_> {
            let metrics = metrics
                .clone()
                .context("the metrics server needs --metrics")?;

            Ok(tokio::spawn(run_metrics_server(
                config,
                metrics_registry,
                metrics,
            )))
        })
        .transpose()?;

    let run_node = tokio::spawn(run_node);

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

    let slashing_protector = Arc::new(Mutex::new(slashing_protector));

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
            if chain_config.pq_fork_epoch == FAR_FUTURE_EPOCH {
                keymanager
            } else {
                keymanager.require_pq_keystores()
            }
        })
        .map(Arc::new);

    let doppelganger_protection =
        detect_doppelgangers.then(|| Arc::new(DoppelgangerProtection::new()));

    if let Some(doppelganger_protection) = doppelganger_protection.as_ref() {
        signer.enable_doppelganger_protection(doppelganger_protection);

        let current_slot = Tick::current::<P>(&chain_config, genesis.genesis_time)?.slot;

        signer.update_doppelganger_protection_pubkeys(current_slot);
    }

    if chain_config.pq_fork_epoch != FAR_FUTURE_EPOCH {
        // In memory, the trees are rebuilt on every start.
        let vrf_tree_directory = (!in_memory)
            .then(|| directories.validator_dir.as_ref())
            .flatten()
            .map(|validator_dir| validator_dir.join("pq_vrf_trees"));

        let xmss_caches = match validator_client
            .and_then(|validator_client| validator_client.xmss_cache_url.as_deref())
        {
            Some(xmss_cache_url) => {
                load_xmss_caches(
                    &chain,
                    &client,
                    &signer,
                    vrf_tree_directory.as_deref(),
                    xmss_cache_url,
                )
                .await?
            }
            None => HashMap::new(),
        };

        info_with_peers!("deriving PQ keys of the validators");

        {
            let signer = signer.clone_arc();
            let vrf_tree_directory = vrf_tree_directory.clone();

            tokio::task::spawn_blocking(move || {
                signer.load_pq_keys(vrf_tree_directory.as_deref(), &xmss_caches)
            })
            .await??;
        }

        // Signing builds the trees of a leaf range first, which takes longer than a duty allows.
        // Slot duties move to another tree every 8192 slots. The trees of the next range are built
        // as soon as the current one starts, one key at a time: building them all at the boundary
        // stalled the validators for minutes.
        let current_slot = Tick::current::<P>(&chain_config, genesis.genesis_time)?.slot;
        let current_epoch = misc::compute_epoch_at_slot::<P>(current_slot);

        tokio::spawn({
            let signer = signer.clone_arc();
            let chain_config = chain_config.clone_arc();
            let genesis_time = genesis.genesis_time;

            async move {
                let prepare_current = tokio::task::spawn_blocking({
                    let signer = signer.clone_arc();
                    move || signer.prepare_pq_keys(current_epoch, current_slot)
                });

                match prepare_current.await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => warn_with_peers!("failed to prepare XMSS keys: {error:?}"),
                    Err(error) => warn_with_peers!("failed to prepare XMSS keys: {error:?}"),
                }

                prepare_next_xmss_trees::<P>(signer, &chain_config, genesis_time).await;
            }
        });

        // TODO(PQ): Load the PQ keys of keys added through the key manager API.
        let vrf_state_source = validator_client
            .and_then(|validator_client| validator_client.vrf_state_url.as_deref())
            .map(VrfStateSource::new)
            .transpose()?;

        let state_vrf_roots = state_vrf_roots(&chain);
        let signer = signer.clone_arc();
        let client = client.clone();

        // Until its VRF tree is loaded, a validator cannot propose.
        tokio::spawn(async move {
            if let Some(source) = vrf_state_source {
                info_with_peers!("loading VRF trees from {source}");

                match source.load(&client).await {
                    Ok(artifact) => {
                        let loaded =
                            signer.load_vrf_trees_from_artifact(&artifact, &state_vrf_roots);
                        info_with_peers!("loaded {loaded} VRF trees from {source}");
                    }
                    Err(error) => {
                        warn_with_peers!("failed to load VRF state from {source}: {error:?}");
                    }
                }
            }

            let build = tokio::task::spawn_blocking(move || signer.build_missing_vrf_trees());

            match build.await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => warn_with_peers!("failed to build VRF trees: {error:?}"),
                Err(error) => warn_with_peers!("failed to build VRF trees: {error:?}"),
            }
        });
    }

    let own_validator_indices = Arc::new(OwnValidatorIndices::new(signer.clone_arc()));

    let chain_source = Arc::new(ChainSource {
        chain_config: chain_config.clone_arc(),
        genesis_time: genesis.genesis_time,
        genesis_validators_root,
        own_validator_indices,
        chain,
    });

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

    let run_metrics_server = async move {
        match metrics_server {
            Some(metrics_server) => metrics_server.await?,
            None => core::future::pending().await,
        }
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
        result = run_metrics_server => result,
        result = spawn_fallible(run_metrics_service) => result,
        result = run_node => result?,
        result = wait_for_signal() => result,
    }?;

    if stop_clock_tx.send(()).is_err() {
        warn_with_peers!("failed to send the message to stop the clock");
    }

    clock_target.stop();

    Ok(())
}

/// Builds the XMSS trees of the next slot duty range as soon as the current one starts, one key at
/// a time on one thread. Checks once a slot and only builds when the range changes.
async fn prepare_next_xmss_trees<P: Preset>(
    signer: Arc<Signer>,
    chain_config: &ChainConfig,
    genesis_time: UnixSeconds,
) {
    let mut interval = tokio::time::interval(chain_config.slot_duration_ms);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut prepared = None;

    loop {
        interval.tick().await;

        let leaves = match Tick::current::<P>(chain_config, genesis_time)
            .and_then(|tick| Signer::pq_leaves_to_prepare::<P>(tick.slot))
        {
            Ok(leaves) => leaves,
            Err(error) => {
                warn_with_peers!("failed to find the next XMSS trees: {error:?}");
                continue;
            }
        };

        if prepared == Some(leaves) {
            continue;
        }

        let signer = signer.clone_arc();

        match tokio::task::spawn_blocking(move || signer.prepare_pq_keys_serially(&leaves)).await {
            Ok(Ok(())) => prepared = Some(leaves),
            Ok(Err(error)) => warn_with_peers!("failed to build the next XMSS trees: {error:?}"),
            Err(error) => warn_with_peers!("failed to build the next XMSS trees: {error:?}"),
        }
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
    tracing_handle: Option<TracingHandle>,
}

impl Context {
    fn run_with_restart<P: Preset>(self) -> Result<()> {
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
                        // don't reset database on restart
                        node.storage_config.reset_databases = false;
                    }
                }

                let run = context.run::<P>();
                block_on(run)
            }))
            .map_err(panics::payload_into_error);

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
                        Some(&StorageError::StateHierarchyMismatch { .. })
                    ) {
                        break Err(error);
                    }
                }
                Err(error) => error_with_peers!("application runtime panicked: {error:?}"),
            }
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
            tracing_handle,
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
                    beacon_node_config.clone(),
                    command.clone(),
                    tracing_handle,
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
                    beacon_node_urls.clone(),
                    publish_to_every_node.clone(),
                    *use_builder,
                    tracing_handle,
                )
                .await
            }
        }
    }
}

#[expect(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_beacon_node<P: Preset>(
    config: &GrandineConfig,
    client: Client,
    eth1_auth: Arc<Auth>,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    beacon_node: BeaconNodeConfig,
    command: Option<GrandineCommand>,
    tracing_handle: Option<TracingHandle>,
) -> Result<()> {
    let validator_client = config.validator_client_config();

    install_pq_prover(&config.chain_config).await?;
    misc::set_committee_rotation::<P>(&config.chain_config)?;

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
        genesis,
        tracing_handle,
        &client,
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

    run_services(shared, config, Chain::Local(chain), services).await
}

#[expect(clippy::too_many_arguments)]
async fn run_remote_validator<P: Preset>(
    config: &GrandineConfig,
    client: Client,
    validator_config: Arc<ValidatorConfig>,
    signer: Arc<Signer>,
    beacon_node_urls: Vec<RedactingUrl>,
    publish_to_every_node: Vec<PublishedDuty>,
    use_builder: bool,
    tracing_handle: Option<TracingHandle>,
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
        genesis,
        tracing_handle,
        &client,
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

    run_services::<P>(shared, config, Chain::Remote(remote_beacon_nodes), services).await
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
) -> Result<(Arc<ValidatorDefinitionsWithStorage>, Arc<Signer>)> {
    let ValidatorClientConfig {
        validators,
        keystore_storage_password_file,
        web3signer_config,
        use_validator_key_cache,
        ..
    } = validator_client;

    let mut web3signer_config = web3signer_config.clone();

    let GrandineConfig {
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

    let chain_config = &config.chain_config;
    let pq_chain_id =
        (chain_config.pq_fork_epoch != FAR_FUTURE_EPOCH).then_some(chain_config.deposit_chain_id);

    let (mut validator_keys, pq_validators) = normalize_definitions(
        &validator_definitions.read(),
        directories.validator_dir.as_deref(),
        validator_key_cache.as_mut(),
        pq_chain_id,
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

    signer.add_pq_validators(pq_validators);

    if let Some(cache) = validator_key_cache
        && let Err(error) = cache.save()
    {
        warn_with_peers!("Unable to save validator key cache: {error:?}");
    }

    Ok((validator_definitions, signer))
}

#[derive(Debug, Error)]
enum Error {
    #[error("{preset_name} preset is not included in this executable")]
    PresetNotIncluded { preset_name: PresetName },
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

pub fn run(parsed_args: GrandineArgs) -> Result<()> {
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
        pq_telemetry::init(families)?;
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

    let (validator_definitions, signer) = match config.validator_client_config() {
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
        tracing_handle: Some(log_handle),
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
        let genesis_state = Arc::from_ssz(config.chain_config.as_ref(), bytes)?;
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
