use core::{
    cmp::Reverse,
    sync::atomic::{AtomicU64, Ordering},
};
use std::{collections::HashMap, sync::Arc};

use anyhow::{Result, bail, ensure};
use bls::PublicKeyBytes;
use futures::{channel::mpsc::UnboundedSender, future::join_all};
use logging::{debug_with_peers, info_with_peers, warn_with_peers};
use std_ext::ArcExt;
use thiserror::Error;
use types::{
    nonstandard::PublishedDuty,
    phase0::primitives::{H256, Slot, ValidatorIndex},
    preset::Preset,
};

use crate::{
    chain_events::stream_events,
    health::Health,
    messages::InternalMessage,
    remote_beacon_node::{Genesis, RemoteBeaconNode},
};

// A head is optimistic for a moment after each block, which one poll or two can land on.
const OPTIMISTIC_POLLS_BEFORE_WARNING: u64 = 3;

/// Only possible on startup and not fixed by restarting, so the restart loop exits on these.
#[derive(Debug, Error)]
pub enum StartupError {
    #[error("beacon node at {node} is on a different network")]
    DifferentNetwork { node: String },
    #[error(
        "beacon nodes at {first} and {second} are on different chains: \
         genesis validators roots {first_root:?} and {second_root:?}"
    )]
    DifferentChains {
        first: String,
        second: String,
        first_root: H256,
        second_root: H256,
    },
    #[error(
        "beacon nodes given with --beacon-node-urls are on a chain with genesis validators root \
         {actual:?} where {expected:?} was expected"
    )]
    UnexpectedChain { expected: H256, actual: H256 },
}

pub struct RemoteBeaconNodes {
    nodes: Vec<Arc<RemoteBeaconNode>>,
    publish_to_every_node: Vec<PublishedDuty>,
    use_builder: bool,
    optimistic_polls: AtomicU64,
}

impl RemoteBeaconNodes {
    #[must_use]
    pub const fn new(
        nodes: Vec<Arc<RemoteBeaconNode>>,
        publish_to_every_node: Vec<PublishedDuty>,
        use_builder: bool,
    ) -> Self {
        Self {
            nodes,
            publish_to_every_node,
            use_builder,
            optimistic_polls: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn publish_to_every_node(&self) -> &[PublishedDuty] {
        &self.publish_to_every_node
    }

    #[must_use]
    pub const fn use_builder(&self) -> bool {
        self.use_builder
    }

    pub fn spawn_event_streams<P: Preset>(&self, internal_tx: UnboundedSender<InternalMessage>) {
        tokio::spawn(stream_events::<P>(
            self.nodes.iter().map(ArcExt::clone_arc).collect(),
            internal_tx,
        ));
    }

    pub async fn agreed_genesis(&self) -> Result<Option<Genesis>> {
        let responses = join_all(
            self.nodes
                .iter()
                .map(|node| async move { (node, node.genesis().await) }),
        )
        .await;

        let mut agreed: Option<(&Arc<RemoteBeaconNode>, Genesis)> = None;

        for (node, result) in responses {
            match result {
                Ok(genesis) => match &agreed {
                    Some((first, first_genesis)) => ensure!(
                        first_genesis.genesis_validators_root == genesis.genesis_validators_root,
                        StartupError::DifferentChains {
                            first: first.to_string(),
                            second: node.to_string(),
                            first_root: first_genesis.genesis_validators_root,
                            second_root: genesis.genesis_validators_root,
                        },
                    ),
                    None => agreed = Some((node, genesis)),
                },
                Err(error) => {
                    debug_with_peers!("{node} beacon node failed to report genesis: {error:?}");
                }
            }
        }

        Ok(agreed.map(|(_, genesis)| genesis))
    }

    pub fn seed_genesis_validators_root(&self, genesis_validators_root: H256) {
        for node in &self.nodes {
            node.seed_genesis_validators_root(genesis_validators_root);
        }
    }

    // A node may not know a key, or may leave one out. The next node is asked for the keys still
    // missing, so one node's incomplete answer cannot hide indices that another node has.
    pub async fn validator_indices(
        &self,
        public_keys: &[PublicKeyBytes],
    ) -> Result<HashMap<PublicKeyBytes, ValidatorIndex>> {
        if public_keys.is_empty() {
            return Ok(HashMap::new());
        }

        let mut missing = public_keys.to_vec();
        let mut resolved = HashMap::new();
        let mut any_answered = false;

        for node in self.serving() {
            if missing.is_empty() {
                break;
            }

            match node.validator_indices(&missing).await {
                Ok(indices) => {
                    any_answered = true;

                    // Only the keys asked for. A node could name others.
                    missing.retain(|public_key| match indices.get(public_key) {
                        Some(validator_index) => {
                            resolved.insert(*public_key, *validator_index);
                            false
                        }
                        None => true,
                    });
                }
                Err(error) => {
                    debug_with_peers!(
                        "{node} beacon node failed to resolve validator indices: {error:?}"
                    );
                }
            }
        }

        ensure!(
            any_answered,
            "no beacon node was able to resolve validator indices"
        );

        Ok(resolved)
    }

    pub fn serving(&self) -> impl Iterator<Item = &Arc<RemoteBeaconNode>> {
        let mut nodes = self
            .nodes
            .iter()
            .filter(|node| node.health().can_serve())
            .collect::<Vec<_>>();

        // Among equally healthy nodes the newest head goes first, then the configured order.
        nodes.sort_by_cached_key(|node| {
            let head_slot = node.chain_head().cached().map_or(0, |(slot, _)| slot);

            Reverse((node.health(), head_slot))
        });

        nodes.into_iter()
    }

    pub async fn refresh(&self, slot: Slot) {
        join_all(self.nodes.iter().map(|node| node.refresh_health(slot))).await;
        join_all(self.nodes.iter().map(|node| node.refresh_head(slot))).await;

        if self.optimistic_for_too_long() {
            warn_with_peers!("no remote beacon node has a head verified by an execution engine");
        }

        // An optimistic node follows the chain; only its head's payload awaits validation.
        if self.nodes.iter().any(|node| node.health().is_synced()) {
            return;
        }

        if self
            .nodes
            .iter()
            .any(|node| node.health() > Health::Unreachable)
        {
            warn_with_peers!("no remote beacon node is fully synced");
        } else {
            warn_with_peers!("no remote beacon node can serve duties");
        }
    }

    /// Counts this poll; true once enough in a row found no node `Ready` and one `Optimistic`.
    fn optimistic_for_too_long(&self) -> bool {
        let healths = || self.nodes.iter().map(|node| node.health());

        if healths().any(Health::is_ready) || !healths().any(Health::is_synced) {
            self.optimistic_polls.store(0, Ordering::Relaxed);
            return false;
        }

        let polls = self
            .optimistic_polls
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);

        polls >= OPTIMISTIC_POLLS_BEFORE_WARNING
    }

    pub async fn check_on_startup(&self, slot: Slot) -> Result<()> {
        info_with_peers!("checking remote beacon nodes");

        self.refresh(slot).await;

        let count_at = |health| {
            self.nodes
                .iter()
                .filter(|node| node.health() == health)
                .count()
        };

        let ready = count_at(Health::Ready);
        let optimistic = count_at(Health::Optimistic);

        info_with_peers!(
            "{ready} of {} remote beacon nodes are ready to serve duties; \
             {optimistic} more are optimistic",
            self.nodes.len(),
        );

        // Only a wrong network is fatal; anything else may be fine by the next poll.
        if let Some(node) = self
            .nodes
            .iter()
            .find(|node| node.health() == Health::Incompatible)
        {
            bail!(StartupError::DifferentNetwork {
                node: node.to_string(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use httpmock::{Method, MockServer};
    use reqwest::Client;
    use serde_json::json;
    use types::config::Config as ChainConfig;

    use super::*;

    fn mock_validators(server: &MockServer, validators: &[(ValidatorIndex, PublicKeyBytes)]) {
        let data = validators
            .iter()
            .map(|(index, pubkey)| {
                json!({
                    "index": index.to_string(),
                    "validator": { "pubkey": pubkey },
                })
            })
            .collect::<Vec<_>>();

        server.mock(|when, then| {
            when.method(Method::POST)
                .path("/eth/v1/beacon/states/finalized/validators");

            then.status(200).json_body(json!({ "data": data }));
        });
    }

    // A node that answers without some keys must not hide the indices another node has.
    #[tokio::test]
    async fn validator_indices_missing_from_one_node_are_asked_of_the_next() -> Result<()> {
        let key_1 = PublicKeyBytes::repeat_byte(1);
        let key_2 = PublicKeyBytes::repeat_byte(2);

        let incomplete = MockServer::start_async().await;
        let complete = MockServer::start_async().await;

        mock_validators(&incomplete, &[(1, key_1)]);
        mock_validators(&complete, &[(1, key_1), (2, key_2)]);

        let nodes = RemoteBeaconNodes::new(
            vec![node(&incomplete.base_url())?, node(&complete.base_url())?],
            vec![],
            false,
        );

        let indices = nodes.validator_indices(&[key_1, key_2]).await?;

        assert_eq!(indices, HashMap::from([(key_1, 1), (key_2, 2)]));

        Ok(())
    }

    // Keys no node knows stay unresolved. That is not an error.
    #[tokio::test]
    async fn validator_indices_unknown_to_every_node_are_left_out() -> Result<()> {
        let key_1 = PublicKeyBytes::repeat_byte(1);
        let key_2 = PublicKeyBytes::repeat_byte(2);

        let first = MockServer::start_async().await;
        let second = MockServer::start_async().await;

        mock_validators(&first, &[]);
        mock_validators(&second, &[(1, key_1)]);

        let nodes = RemoteBeaconNodes::new(
            vec![node(&first.base_url())?, node(&second.base_url())?],
            vec![],
            false,
        );

        let indices = nodes.validator_indices(&[key_1, key_2]).await?;

        assert_eq!(indices, HashMap::from([(key_1, 1)]));

        Ok(())
    }

    fn node(url: &str) -> Result<Arc<RemoteBeaconNode>> {
        Ok(Arc::new(RemoteBeaconNode::new(
            Arc::new(ChainConfig::mainnet()),
            Client::new(),
            url.parse()?,
            32,
        )))
    }

    fn order(nodes: &RemoteBeaconNodes) -> Vec<Arc<RemoteBeaconNode>> {
        nodes.serving().map(ArcExt::clone_arc).collect()
    }

    #[test]
    fn only_a_lasting_optimistic_state_is_warned_about() -> Result<()> {
        let optimistic = node("http://optimistic")?;
        let other = node("http://other")?;

        let nodes = RemoteBeaconNodes::new(
            vec![optimistic.clone_arc(), other.clone_arc()],
            vec![],
            false,
        );

        optimistic.set_health(Health::Optimistic);
        other.set_health(Health::Unusable);

        for _ in 1..OPTIMISTIC_POLLS_BEFORE_WARNING {
            assert!(!nodes.optimistic_for_too_long());
        }

        assert!(nodes.optimistic_for_too_long());
        assert!(nodes.optimistic_for_too_long());

        // One `Ready` node ends the state, and the count starts over.
        other.set_health(Health::Ready);
        assert!(!nodes.optimistic_for_too_long());

        other.set_health(Health::Unusable);

        for _ in 1..OPTIMISTIC_POLLS_BEFORE_WARNING {
            assert!(!nodes.optimistic_for_too_long());
        }

        // With no synced node left, the other warnings take over and the count starts over.
        optimistic.set_health(Health::Unusable);
        assert!(!nodes.optimistic_for_too_long());

        optimistic.set_health(Health::Optimistic);
        assert!(!nodes.optimistic_for_too_long());

        Ok(())
    }

    // Nodes stuck on the same block must not outvote the one that follows the chain.
    #[test]
    fn the_newest_head_outranks_a_head_more_nodes_hold() -> Result<()> {
        let first = node("http://first")?;
        let second = node("http://second")?;
        let ahead = node("http://ahead")?;

        first.chain_head().update(10, H256::repeat_byte(2));
        second.chain_head().update(10, H256::repeat_byte(2));
        ahead.chain_head().update(11, H256::repeat_byte(1));

        let nodes = RemoteBeaconNodes::new(
            vec![first.clone_arc(), second.clone_arc(), ahead.clone_arc()],
            vec![],
            false,
        );

        let order = order(&nodes);

        assert!(Arc::ptr_eq(&order[0], &ahead));
        assert!(Arc::ptr_eq(&order[1], &first));
        assert!(Arc::ptr_eq(&order[2], &second));

        Ok(())
    }

    // The newer head wins over the configured order.
    #[test]
    fn a_newer_head_outranks_the_configured_order() -> Result<()> {
        let behind = node("http://behind")?;
        let ahead = node("http://ahead")?;

        behind.chain_head().update(10, H256::repeat_byte(1));
        ahead.chain_head().update(11, H256::repeat_byte(2));

        let nodes =
            RemoteBeaconNodes::new(vec![behind.clone_arc(), ahead.clone_arc()], vec![], false);
        let order = order(&nodes);

        assert!(Arc::ptr_eq(&order[0], &ahead));
        assert!(Arc::ptr_eq(&order[1], &behind));

        Ok(())
    }

    // Health decides first; the head only orders nodes of equal health.
    #[test]
    fn a_ready_node_outranks_a_fresher_head_on_a_degraded_one() -> Result<()> {
        let ready = node("http://ready")?;
        let unusable = node("http://unusable")?;

        ready.set_health(Health::Ready);
        unusable.set_health(Health::Unusable);
        ready.chain_head().update(10, H256::repeat_byte(1));
        unusable.chain_head().update(11, H256::repeat_byte(2));

        let nodes =
            RemoteBeaconNodes::new(vec![unusable.clone_arc(), ready.clone_arc()], vec![], false);
        let order = order(&nodes);

        assert!(Arc::ptr_eq(&order[0], &ready));
        assert!(Arc::ptr_eq(&order[1], &unusable));

        Ok(())
    }

    // An unreachable node is kept as the last choice; one on another network is never asked.
    #[test]
    fn an_unreachable_node_serves_last_and_an_incompatible_one_not_at_all() -> Result<()> {
        let ready = node("http://ready")?;
        let unreachable = node("http://unreachable")?;
        let incompatible = node("http://incompatible")?;

        ready.set_health(Health::Ready);
        unreachable.set_health(Health::Unreachable);
        incompatible.set_health(Health::Incompatible);

        let nodes = RemoteBeaconNodes::new(
            vec![
                incompatible.clone_arc(),
                unreachable.clone_arc(),
                ready.clone_arc(),
            ],
            vec![],
            false,
        );
        let order = order(&nodes);

        assert_eq!(order.len(), 2);
        assert!(Arc::ptr_eq(&order[0], &ready));
        assert!(Arc::ptr_eq(&order[1], &unreachable));

        Ok(())
    }
}
