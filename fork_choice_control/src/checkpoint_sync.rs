use core::time::Duration;
use std::sync::Arc;

use anyhow::{Result, bail};
use helper_functions::{accessors, misc};
use http_api_utils::{BlockId, StateId};
use logging::info_with_peers;
use mime::APPLICATION_OCTET_STREAM;
use reqwest::{Client, StatusCode, header::ACCEPT};
use ssz::{SszHash as _, SszRead};
use thiserror::Error;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config,
    nonstandard::FinalizedCheckpoint,
    phase0::{
        consts::GENESIS_EPOCH,
        containers::Checkpoint,
        primitives::{Epoch, H256, Version},
    },
    preset::Preset,
    redacting_url::RedactingUrl,
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

pub struct LoadedCheckpoint<P: Preset> {
    pub anchor: FinalizedCheckpoint<P>,
    pub protocol_finalized: Option<ProtocolFinalizedCheckpoint<P>>,
}

pub struct ProtocolFinalizedCheckpoint<P: Preset> {
    pub checkpoint: Checkpoint,
    pub block: Option<Arc<SignedBeaconBlock<P>>>,
    pub state: Option<Arc<BeaconState<P>>>,
}

pub async fn load_from_remote<P: Preset>(
    config: &Config,
    client: &Client,
    url: &RedactingUrl,
    block_id: BlockId,
) -> Result<LoadedCheckpoint<P>> {
    info_with_peers!("performing checkpoint sync from block {block_id} at {url}…");

    let mut block = fetch_block(config, client, url, block_id)
        .await?
        .ok_or(Error::BlockNotFound { block_id })?;

    let initial_slot = block.message().slot();

    if !misc::is_epoch_start::<P>(initial_slot) {
        let initial_epoch = misc::compute_epoch_at_slot::<P>(initial_slot);

        block = 'block: {
            for epoch in (GENESIS_EPOCH..=initial_epoch).rev() {
                let slot = misc::compute_start_slot_at_epoch::<P>(epoch);
                let block_id = BlockId::Slot(slot);

                if let Some(fetched_block) = fetch_block(config, client, url, block_id).await? {
                    break 'block fetched_block;
                }
            }

            bail!(Error::NoBlockUsableAsAnchor);
        };
    }

    let slot = block.message().slot();
    let block_root = block.message().hash_tree_root();

    let state = fetch_state(config, client, url, StateId::Slot(slot))
        .await?
        .ok_or(Error::MissingPostState { block_root })?;

    validate_block_and_state(&block, &state)?;
    validate_network(config, &state)?;

    info_with_peers!("loaded state at slot {slot} from {url}");

    let protocol_finalized = if block_id == BlockId::Finalized {
        None
    } else {
        let checkpoint = state.finalized_checkpoint();
        let (finalized_block, finalized_state) = if checkpoint.root == H256::zero() {
            (None, None)
        } else {
            let finalized_block = fetch_block(config, client, url, BlockId::Root(checkpoint.root))
                .await?
                .ok_or(Error::ProtocolFinalizedBlockNotFound {
                    block_root: checkpoint.root,
                })?;

            let fetched_root = finalized_block.message().hash_tree_root();

            if fetched_root != checkpoint.root {
                bail!(Error::ProtocolFinalizedBlockRootMismatch {
                    checkpoint_root: checkpoint.root,
                    fetched_root,
                });
            }

            let finalized_state_root = finalized_block.message().state_root();
            let finalized_state =
                fetch_state(config, client, url, StateId::Root(finalized_state_root))
                    .await?
                    .ok_or(Error::ProtocolFinalizedStateNotFound {
                        state_root: finalized_state_root,
                    })?;

            validate_block_and_state(&finalized_block, &finalized_state)?;
            validate_network(config, &finalized_state)?;

            (Some(finalized_block), Some(finalized_state))
        };

        Some(ProtocolFinalizedCheckpoint {
            checkpoint,
            block: finalized_block,
            state: finalized_state,
        })
    };

    Ok(LoadedCheckpoint {
        anchor: FinalizedCheckpoint { block, state },
        protocol_finalized,
    })
}

async fn fetch_block<P: Preset>(
    config: &Config,
    client: &Client,
    url: &RedactingUrl,
    block_id: BlockId,
) -> Result<Option<Arc<SignedBeaconBlock<P>>>> {
    let url = url.join(&format!("/eth/v2/beacon/blocks/{block_id}"))?;

    fetch(config, client, url).await
}

async fn fetch_state<P: Preset>(
    config: &Config,
    client: &Client,
    url: &RedactingUrl,
    state_id: StateId,
) -> Result<Option<Arc<BeaconState<P>>>> {
    let url = url.join(&format!("/eth/v2/debug/beacon/states/{state_id}"))?;

    fetch(config, client, url).await
}

async fn fetch<T: SszRead<Config>>(
    config: &Config,
    client: &Client,
    url: RedactingUrl,
) -> Result<Option<T>> {
    let response = client
        .get(url.into_url())
        .header(ACCEPT, APPLICATION_OCTET_STREAM.as_ref())
        .timeout(Duration::from_mins(10))
        .send()
        .await?;

    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }

    let response = response.error_for_status()?;
    let bytes = response.bytes().await?;

    Ok(Some(T::from_ssz(config, bytes)?))
}

fn validate_block_and_state<P: Preset>(
    block: &SignedBeaconBlock<P>,
    state: &BeaconState<P>,
) -> Result<()> {
    let block_root = block.message().hash_tree_root();
    let state_root = state.hash_tree_root();

    if block.message().state_root() != state_root {
        bail!(Error::BlockStateRootMismatch {
            block_state_root: block.message().state_root(),
            state_root,
        });
    }

    let state_block_root = accessors::latest_block_root(state);

    if state_block_root != block_root {
        bail!(Error::BlockStateMismatch {
            block_root,
            state_block_root,
        });
    }

    Ok(())
}

/// Rejects states from networks other than the configured one.
///
/// Fork versions are unique to each public network, unlike fork epochs and most other parameters.
fn validate_network<P: Preset>(config: &Config, state: &BeaconState<P>) -> Result<()> {
    let epoch = misc::compute_epoch_at_slot::<P>(state.slot());
    let expected = config.version_at_epoch(epoch);
    let actual = state.fork().current_version;

    if actual != expected {
        bail!(Error::NetworkMismatch {
            epoch,
            expected,
            actual,
        });
    }

    Ok(())
}

#[derive(Debug, Error)]
enum Error {
    #[error(
        "downloaded state does not belong to the configured network \
         (epoch: {epoch}, expected fork version: {expected:?}, actual fork version: {actual:?})"
    )]
    NetworkMismatch {
        epoch: Epoch,
        expected: Version,
        actual: Version,
    },
    #[error(
        "downloaded block state root {block_state_root:?} does not match downloaded state root {state_root:?}"
    )]
    BlockStateRootMismatch {
        block_state_root: H256,
        state_root: H256,
    },
    #[error(
        "downloaded block root {block_root:?} does not match the downloaded state's latest block root {state_block_root:?}"
    )]
    BlockStateMismatch {
        block_root: H256,
        state_block_root: H256,
    },
    #[error("remote beacon node does not have block {block_id}")]
    BlockNotFound { block_id: BlockId },
    #[error("remote beacon node does not have post-state of block {block_root:?}")]
    MissingPostState { block_root: H256 },
    #[error("remote beacon node has no block usable as anchor")]
    NoBlockUsableAsAnchor,
    #[error("remote beacon node does not have protocol-finalized block {block_root:?}")]
    ProtocolFinalizedBlockNotFound { block_root: H256 },
    #[error("remote beacon node does not have protocol-finalized state {state_root:?}")]
    ProtocolFinalizedStateNotFound { state_root: H256 },
    #[error(
        "downloaded protocol-finalized block root {fetched_root:?} does not match checkpoint root {checkpoint_root:?}"
    )]
    ProtocolFinalizedBlockRootMismatch {
        checkpoint_root: H256,
        fetched_root: H256,
    },
}

#[cfg(test)]
mod tests {
    use database::Database;
    use genesis::AnchorCheckpointProvider;
    use httpmock::{Method, MockServer};
    use pubkey_cache::PubkeyCache;
    use ssz::SszWrite as _;
    use std_ext::ArcExt as _;
    use types::{nonstandard::StorageMode, preset::Minimal};

    use crate::storage::{DEFAULT_ARCHIVAL_EPOCH_INTERVAL, StateLoadStrategy, Storage};

    use super::*;

    #[test]
    fn state_from_another_network_is_rejected() -> Result<()> {
        let config = Config::minimal();
        let pubkey_cache = PubkeyCache::default();
        let (state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)?;

        let other_network = Config {
            genesis_fork_version: Version::repeat_byte(0x10),
            ..Config::minimal()
        };

        validate_network(&config, &state)?;

        let error = validate_network(&other_network, &state)
            .expect_err("state from another network should be rejected");

        assert!(matches!(
            error.downcast_ref(),
            Some(Error::NetworkMismatch { .. }),
        ));

        Ok(())
    }

    #[test]
    fn mismatched_block_and_state_are_rejected() -> Result<()> {
        let config = Config::minimal();
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)?;
        let (block, post_state) = factory::empty_block(
            &config,
            &pubkey_cache,
            genesis_state.clone_arc(),
            1,
            H256::zero(),
        )?;

        validate_block_and_state(&block, &post_state)?;

        let error = validate_block_and_state(&block, &genesis_state)
            .expect_err("a state that is not the post-state of the block should be rejected");

        assert!(matches!(
            error.downcast_ref(),
            Some(Error::BlockStateRootMismatch { .. }),
        ));

        Ok(())
    }

    // Regression test for a bug found during Hoodi testing: the protocol-finalized state was
    // requested using the checkpoint's block root instead of the finalized block's state root.
    #[tokio::test]
    async fn non_finalized_selection_fetches_protocol_finalized_state_by_state_root() -> Result<()>
    {
        let config = Arc::new(Config::minimal());
        let pubkey_cache = PubkeyCache::default();
        let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)?;

        // Every block starts an epoch and fully attests the previous one,
        // so the last state finalizes a block older than itself.
        let mut chain = vec![];
        let mut state = genesis_state;

        for epoch in 1..=5 {
            let (block, post_state) = factory::block_justifying_previous_epoch(
                &config,
                &pubkey_cache,
                state,
                epoch,
                H256::zero(),
            )?;

            state = post_state.clone_arc();
            chain.push((block, post_state));
        }

        let (anchor_block, anchor_state) = chain.last().expect("chain should not be empty").clone();
        let anchor_slot = anchor_block.message().slot();
        let checkpoint = anchor_state.finalized_checkpoint();

        let (finalized_block, finalized_state) = chain
            .iter()
            .find(|(block, _)| block.message().hash_tree_root() == checkpoint.root)
            .expect("finalized checkpoint should point to a block in the chain")
            .clone();
        let finalized_state_root = finalized_block.message().state_root();

        assert!(checkpoint.epoch < misc::compute_epoch_at_slot::<Minimal>(anchor_slot));
        assert_ne!(checkpoint.root, H256::zero());
        assert_ne!(checkpoint.root, finalized_state_root);
        assert_eq!(finalized_state.hash_tree_root(), finalized_state_root);

        let server = MockServer::start();

        server.mock(|when, then| {
            when.method(Method::GET)
                .path(format!("/eth/v2/beacon/blocks/{anchor_slot}"));
            then.status(200)
                .body(anchor_block.to_ssz().expect("block should encode"));
        });

        server.mock(|when, then| {
            when.method(Method::GET)
                .path(format!("/eth/v2/debug/beacon/states/{anchor_slot}"));
            then.status(200)
                .body(anchor_state.to_ssz().expect("state should encode"));
        });

        server.mock(|when, then| {
            when.method(Method::GET)
                .path(format!("/eth/v2/beacon/blocks/{:?}", checkpoint.root));
            then.status(200)
                .body(finalized_block.to_ssz().expect("block should encode"));
        });

        let state_by_state_root = server.mock(|when, then| {
            when.method(Method::GET).path(format!(
                "/eth/v2/debug/beacon/states/{finalized_state_root:?}"
            ));
            then.status(200)
                .body(finalized_state.to_ssz().expect("state should encode"));
        });

        let state_by_block_root = server.mock(|when, then| {
            when.method(Method::GET)
                .path(format!("/eth/v2/debug/beacon/states/{:?}", checkpoint.root));
            then.status(404);
        });

        let url = server.url("/").parse::<RedactingUrl>()?;
        let loaded =
            load_from_remote::<Minimal>(&config, &Client::new(), &url, BlockId::Slot(anchor_slot))
                .await?;

        state_by_state_root.assert();
        state_by_block_root.assert_calls(0);

        let protocol_finalized = loaded
            .protocol_finalized
            .expect("non-finalized selection should load protocol finality");

        assert_eq!(loaded.anchor.block.message().slot(), anchor_slot);
        assert_eq!(protocol_finalized.checkpoint, checkpoint);
        assert_eq!(
            protocol_finalized
                .state
                .expect("protocol-finalized state should be loaded")
                .hash_tree_root(),
            finalized_state_root,
        );

        // Startup stores the anchor, then a restart loads it back without the remote node.
        let storage = Storage::<Minimal>::new(
            config,
            Arc::new(pubkey_cache),
            Database::in_memory(),
            DEFAULT_ARCHIVAL_EPOCH_INTERVAL,
            StorageMode::default(),
        );

        let remote = |checkpoint_sync_block_id| StateLoadStrategy::Remote {
            checkpoint_sync_url: url.clone(),
            checkpoint_sync_block_id,
        };

        let local = || StateLoadStrategy::Auto {
            state_slot: None,
            checkpoint_sync_url: None,
            checkpoint_sync_block_id: BlockId::Finalized,
            anchor_checkpoint_provider: AnchorCheckpointProvider::custom_from_genesis(
                chain[0].1.clone_arc(),
            ),
        };

        let client = Client::new();

        let (_, _, first_start) = storage
            .load(&client, remote(BlockId::Slot(anchor_slot)))
            .await?;

        let ((restarted_state, _, _), loaded_from_remote, restarted) =
            storage.load(&client, local()).await?;

        assert!(!loaded_from_remote);
        assert_eq!(restarted_state.slot(), anchor_slot);
        assert_eq!(first_start, Some(checkpoint));
        assert_eq!(restarted, Some(checkpoint));

        // A later sync from a finalized checkpoint must not keep the old anchor marked.
        server.mock(|when, then| {
            when.method(Method::GET)
                .path("/eth/v2/beacon/blocks/finalized");
            then.status(200)
                .body(anchor_block.to_ssz().expect("block should encode"));
        });

        storage.load(&client, remote(BlockId::Finalized)).await?;

        let (_, _, after_finalized_sync) = storage.load(&client, local()).await?;

        assert_eq!(after_finalized_sync, None);

        Ok(())
    }
}
