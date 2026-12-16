//! The VRF tree of a validator ([`compute_vrf_root`] and [`compute_vrf_proof`]).
//!
//! A tree of depth `VRF_TREE_DEPTH` has `2^32` leaves, so building it takes billions of hashes.
//! [`VrfTree`] builds it once and keeps the nodes at [`CACHE_HEIGHT`]. A proof rebuilds only the
//! subtree under the cached node above its leaf.
//!
//! [`compute_vrf_root`]: https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/validator.md#new-compute_vrf_root
//! [`compute_vrf_proof`]: https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/validator.md#new-compute_vrf_proof

use anyhow::{Result, ensure};
use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};
use ssz::H256;
use tiny_keccak::Xof as _;
use try_from_iterator::TryFromIterator as _;
use types::{
    phase0::primitives::Slot,
    pq::{
        consts::{VRF_SECRET_BATCH_SIZE, VRF_SECRET_DOMAIN, VRF_TREE_DEPTH},
        primitives::VrfProof,
    },
};
use xmss::{Bytes40, MESSAGE_SIZE};

use crate::pq::{compute_vrf_leaf, shake256, shake256_xof};

/// The height of the nodes a [`VrfTree`] keeps. A proof rebuilds a subtree of `2^CACHE_HEIGHT`
/// leaves, and a tree of depth `VRF_TREE_DEPTH` keeps `2^12` nodes (160 KiB).
pub const CACHE_HEIGHT: u32 = 20;

// Secrets come in batches of `VRF_SECRET_BATCH_SIZE`, so subtrees this high share one batch.
const BATCH_HEIGHT: u32 = VRF_SECRET_BATCH_SIZE.trailing_zeros();

const _: () = assert!(VRF_SECRET_BATCH_SIZE.is_power_of_two());

/// [`compute_vrf_secret`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/validator.md#new-compute_vrf_secret)
#[must_use]
pub fn compute_vrf_secret(vrf_seed: H256, index: u64) -> Bytes40 {
    let offset = index % VRF_SECRET_BATCH_SIZE;
    let mut reader = secret_batch_reader(vrf_seed, index / VRF_SECRET_BATCH_SIZE);
    let mut secret = [0; MESSAGE_SIZE];

    for _ in 0..=offset {
        reader.squeeze(&mut secret);
    }

    Bytes40::from_array(secret)
}

fn secret_batch_reader(vrf_seed: H256, batch: u64) -> tiny_keccak::Shake {
    shake256_xof(&[VRF_SECRET_DOMAIN, vrf_seed.as_bytes(), &batch.to_le_bytes()])
}

// The secrets of batch `batch`, in index order.
fn secret_batch(vrf_seed: H256, batch: u64) -> Vec<Bytes40> {
    let mut reader = secret_batch_reader(vrf_seed, batch);

    (0..VRF_SECRET_BATCH_SIZE)
        .map(|_| {
            let mut secret = [0; MESSAGE_SIZE];
            reader.squeeze(&mut secret);
            Bytes40::from_array(secret)
        })
        .collect()
}

/// The leaf at `index` of the VRF tree derived from `vrf_seed`.
#[must_use]
pub fn compute_vrf_seed_leaf(vrf_seed: H256, index: u64) -> Bytes40 {
    compute_vrf_leaf(compute_vrf_secret(vrf_seed, index), index)
}

pub struct VrfTree {
    vrf_seed: H256,
    depth: u32,
    cache_height: u32,
    upper: Upper,
}

// What a tree keeps above `cache_height`. Below it, nodes are rebuilt from the seed.
enum Upper {
    // The nodes at `cache_height`, left to right.
    Full(Vec<Bytes40>),
    // The leftmost node at `cache_height` and the siblings above it on the path of slot 0, from a
    // VRF state artifact. Proofs cover the slots under that node.
    SlotZero {
        subtree_root: Bytes40,
        siblings: Vec<Bytes40>,
    },
}

impl VrfTree {
    /// Builds the tree of depth `VRF_TREE_DEPTH`. Takes hours. Do not call on an async executor
    /// thread.
    #[must_use]
    pub fn build(vrf_seed: H256) -> Self {
        Self::build_with_depth(vrf_seed, depth(), CACHE_HEIGHT)
    }

    /// A tree whose cached nodes were saved by [`Self::cached_nodes`].
    pub fn from_cached_nodes(vrf_seed: H256, cached_nodes: Vec<Bytes40>) -> Result<Self> {
        Self::from_cached_nodes_with_depth(vrf_seed, depth(), CACHE_HEIGHT, cached_nodes)
    }

    /// A tree from the branch of slot 0 in a VRF state artifact, checked against the seed and
    /// `root`. Cheap. Proves only slots among the leftmost `2^CACHE_HEIGHT` leaves.
    pub fn from_slot_zero_branch(
        vrf_seed: H256,
        root: Bytes40,
        branch: &[Bytes40],
    ) -> Result<Self> {
        Self::from_slot_zero_branch_with_depth(vrf_seed, depth(), CACHE_HEIGHT, root, branch)
    }

    fn from_slot_zero_branch_with_depth(
        vrf_seed: H256,
        depth: u32,
        cache_height: u32,
        root: Bytes40,
        branch: &[Bytes40],
    ) -> Result<Self> {
        let cache_height = cache_height.min(depth);

        ensure!(
            branch.len() == usize::try_from(depth)?,
            "a VRF branch of {} nodes for a tree of depth {depth}",
            branch.len(),
        );

        let (lower_branch, siblings) = branch.split_at(usize::try_from(cache_height)?);

        // Proofs rebuild the lower branch from the seed, so it only has to lead to `root`.
        let subtree_root = fold_slot_zero_branch(compute_vrf_seed_leaf(vrf_seed, 0), lower_branch);

        let tree = Self {
            vrf_seed,
            depth,
            cache_height,
            upper: Upper::SlotZero {
                subtree_root,
                siblings: siblings.to_vec(),
            },
        };

        ensure!(
            tree.root() == root,
            "the VRF branch of slot 0 does not lead to root {root:?}",
        );

        Ok(tree)
    }

    fn build_with_depth(vrf_seed: H256, depth: u32, cache_height: u32) -> Self {
        let cache_height = cache_height.min(depth);
        let cached_node_count = 1_u64 << depth.saturating_sub(cache_height);

        let cached_nodes = (0..cached_node_count)
            .into_par_iter()
            .map(|index| compute_node(vrf_seed, cache_height, index, None, &mut []))
            .collect();

        Self {
            vrf_seed,
            depth,
            cache_height,
            upper: Upper::Full(cached_nodes),
        }
    }

    fn from_cached_nodes_with_depth(
        vrf_seed: H256,
        depth: u32,
        cache_height: u32,
        cached_nodes: Vec<Bytes40>,
    ) -> Result<Self> {
        let cache_height = cache_height.min(depth);
        let expected = 1_usize << depth.saturating_sub(cache_height);

        ensure!(
            cached_nodes.len() == expected,
            "expected {expected} cached VRF tree nodes, found {}",
            cached_nodes.len(),
        );

        Ok(Self {
            vrf_seed,
            depth,
            cache_height,
            upper: Upper::Full(cached_nodes),
        })
    }

    /// The nodes a built tree keeps, to be saved and loaded with [`Self::from_cached_nodes`].
    #[must_use]
    pub fn cached_nodes(&self) -> Option<&[Bytes40]> {
        match &self.upper {
            Upper::Full(cached_nodes) => Some(cached_nodes),
            Upper::SlotZero { .. } => None,
        }
    }

    /// [`compute_vrf_root`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/validator.md#new-compute_vrf_root)
    #[must_use]
    pub fn root(&self) -> Bytes40 {
        match &self.upper {
            Upper::Full(cached_nodes) => {
                let mut level = cached_nodes.clone();

                while level.len() > 1 {
                    level = parents(&level);
                }

                level.first().copied().unwrap_or_default()
            }
            Upper::SlotZero {
                subtree_root,
                siblings,
            } => fold_slot_zero_branch(*subtree_root, siblings),
        }
    }

    /// [`compute_vrf_proof`](https://github.com/ethereum/consensus-specs/blob/eda0e51e7f/specs/_features/pq/validator.md#new-compute_vrf_proof)
    pub fn proof(&self, slot: Slot) -> Result<VrfProof> {
        VrfProof::try_from_iter(self.secret_and_branch(slot)?).map_err(Into::into)
    }

    fn secret_and_branch(&self, slot: Slot) -> Result<Vec<Bytes40>> {
        ensure!(
            slot >> self.depth == 0,
            "slot {slot} is past the VRF tree of depth {}",
            self.depth,
        );

        let mut lower_branch = vec![Bytes40::zero(); usize::try_from(self.cache_height)?];

        compute_node(
            self.vrf_seed,
            self.cache_height,
            slot >> self.cache_height,
            Some(slot),
            &mut lower_branch,
        );

        let upper_branch = match &self.upper {
            Upper::Full(cached_nodes) => {
                let mut upper_branch = vec![];
                let mut level = cached_nodes.clone();
                let mut index = usize::try_from(slot >> self.cache_height)?;

                while level.len() > 1 {
                    if let Some(sibling) = level.get(index ^ 1) {
                        upper_branch.push(*sibling);
                    }

                    level = parents(&level);
                    index >>= 1;
                }

                upper_branch
            }
            Upper::SlotZero { siblings, .. } => {
                ensure!(
                    slot >> self.cache_height == 0,
                    "slot {slot} is past the slots a VRF state artifact covers",
                );

                siblings.clone()
            }
        };

        Ok(core::iter::once(compute_vrf_secret(self.vrf_seed, slot))
            .chain(lower_branch)
            .chain(upper_branch)
            .collect())
    }
}

fn depth() -> u32 {
    u32::try_from(VRF_TREE_DEPTH).expect("VRF_TREE_DEPTH fits in u32")
}

fn hash_pair(left: Bytes40, right: Bytes40) -> Bytes40 {
    shake256(&[left.as_array(), right.as_array()])
}

// Slot 0 is the leftmost leaf, so every sibling on its path is a right child.
fn fold_slot_zero_branch(node: Bytes40, siblings: &[Bytes40]) -> Bytes40 {
    siblings
        .iter()
        .fold(node, |node, sibling| hash_pair(node, *sibling))
}

fn parents(level: &[Bytes40]) -> Vec<Bytes40> {
    let (pairs, _) = level.as_chunks::<2>();

    pairs
        .iter()
        .map(|[left, right]| hash_pair(*left, *right))
        .collect()
}

// The spec's `compute_vrf_node`, which also records the siblings on the path to the leaf at
// `path` when the node is above it. `branch[height]` is the sibling at `height`.
fn compute_node(
    vrf_seed: H256,
    height: u32,
    index: u64,
    path: Option<u64>,
    branch: &mut [Bytes40],
) -> Bytes40 {
    if height <= BATCH_HEIGHT {
        return compute_batched_node(vrf_seed, height, index, path, branch);
    }

    let child_height = height.saturating_sub(1);
    let left_index = index << 1;
    let right_index = left_index | 1;

    let left = compute_node(vrf_seed, child_height, left_index, path, branch);
    let right = compute_node(vrf_seed, child_height, right_index, path, branch);

    record_sibling(path, child_height, index, left, right, branch);

    hash_pair(left, right)
}

// A node whose leaves all take their secrets from one batch, built bottom up.
fn compute_batched_node(
    vrf_seed: H256,
    height: u32,
    index: u64,
    path: Option<u64>,
    branch: &mut [Bytes40],
) -> Bytes40 {
    let first_leaf = index << height;
    let leaf_count = 1_usize << height;
    let secrets = secret_batch(vrf_seed, first_leaf / VRF_SECRET_BATCH_SIZE);
    let offset = first_leaf % VRF_SECRET_BATCH_SIZE;

    let mut level = (first_leaf..)
        .take(leaf_count)
        .zip(
            secrets
                .into_iter()
                .skip(usize::try_from(offset).unwrap_or(usize::MAX)),
        )
        .map(|(leaf, secret)| compute_vrf_leaf(secret, leaf))
        .collect::<Vec<_>>();

    for child_height in 0..height {
        if let Some(path) = path
            && path >> height == index
            && let Some(sibling) = usize::try_from(child_height)
                .ok()
                .and_then(|child_height| branch.get_mut(child_height))
        {
            // `first_leaf` has `height` trailing zeros, so this keeps the path below the node.
            let child = (path ^ first_leaf) >> child_height;

            if let Some(node) = usize::try_from(child ^ 1)
                .ok()
                .and_then(|child| level.get(child))
            {
                *sibling = *node;
            }
        }

        level = parents(&level);
    }

    level.first().copied().unwrap_or_default()
}

fn record_sibling(
    path: Option<u64>,
    child_height: u32,
    index: u64,
    left: Bytes40,
    right: Bytes40,
    branch: &mut [Bytes40],
) {
    let Some(path) = path else {
        return;
    };

    let child = path >> child_height;

    if child >> 1 == index
        && let Some(sibling) = usize::try_from(child_height)
            .ok()
            .and_then(|child_height| branch.get_mut(child_height))
    {
        *sibling = if child & 1 == 0 { right } else { left };
    }
}

#[cfg(test)]
mod tests {
    use crate::pq::vrf_root_from_branch;

    use super::*;

    // The spec's `compute_vrf_secret`, transcribed.
    fn spec_compute_vrf_secret(vrf_seed: H256, index: u64) -> Bytes40 {
        let batch = index / VRF_SECRET_BATCH_SIZE;
        let offset = usize::try_from(index % VRF_SECRET_BATCH_SIZE)
            .expect("fits")
            .saturating_mul(MESSAGE_SIZE);
        let mut secrets = vec![0; offset.saturating_add(MESSAGE_SIZE)];

        secret_batch_reader(vrf_seed, batch).squeeze(&mut secrets);

        Bytes40::from_array(secrets[offset..].try_into().expect("length matches"))
    }

    // The spec's `compute_vrf_node`, transcribed.
    fn spec_compute_vrf_node(vrf_seed: H256, height: u32, index: u64) -> Bytes40 {
        let Some(child_height) = height.checked_sub(1) else {
            return compute_vrf_leaf(spec_compute_vrf_secret(vrf_seed, index), index);
        };

        let left = spec_compute_vrf_node(vrf_seed, child_height, index << 1);
        let right = spec_compute_vrf_node(vrf_seed, child_height, (index << 1) | 1);

        hash_pair(left, right)
    }

    #[test]
    fn secrets_match_the_spec() {
        let vrf_seed = H256::repeat_byte(3);

        for index in [0, 1, 1023, 1024, 1025, 5000] {
            assert_eq!(
                compute_vrf_secret(vrf_seed, index),
                spec_compute_vrf_secret(vrf_seed, index),
            );
        }
    }

    #[test]
    fn small_trees_match_the_spec_and_their_proofs_verify() -> Result<()> {
        let vrf_seed = H256::repeat_byte(7);

        // The last case spans two secret batches.
        for (depth, cache_height, slots) in [
            (1, 0, (0..2).collect::<Vec<_>>()),
            (5, 2, (0..32).collect()),
            (6, 3, (0..64).collect()),
            (6, 6, (0..64).collect()),
            (6, 20, (0..64).collect()),
            (11, 11, vec![0, 1023, 1024, 2047]),
        ] {
            let tree = VrfTree::build_with_depth(vrf_seed, depth, cache_height);
            let root = spec_compute_vrf_node(vrf_seed, depth, 0);

            assert_eq!(tree.root(), root);

            for slot in slots {
                let proof = tree.secret_and_branch(slot)?;

                let expected_branch = (0..depth)
                    .map(|height| spec_compute_vrf_node(vrf_seed, height, (slot >> height) ^ 1))
                    .collect::<Vec<_>>();

                assert_eq!(proof[0], spec_compute_vrf_secret(vrf_seed, slot));
                assert_eq!(proof[1..], expected_branch);
                assert_eq!(vrf_root_from_branch(proof[0], slot, &proof[1..]), root);
            }

            let reloaded = VrfTree::from_cached_nodes_with_depth(
                vrf_seed,
                depth,
                cache_height,
                tree.cached_nodes()
                    .expect("a built tree keeps its nodes")
                    .to_vec(),
            )?;

            assert_eq!(reloaded.root(), root);
        }

        Ok(())
    }

    #[test]
    fn trees_from_the_slot_zero_branch_prove_the_slots_under_it() -> Result<()> {
        let vrf_seed = H256::repeat_byte(9);
        let (depth, cache_height) = (6, 3);
        let full = VrfTree::build_with_depth(vrf_seed, depth, cache_height);
        let branch = full.secret_and_branch(0)?[1..].to_vec();

        let tree = VrfTree::from_slot_zero_branch_with_depth(
            vrf_seed,
            depth,
            cache_height,
            full.root(),
            &branch,
        )?;

        assert_eq!(tree.root(), full.root());
        assert!(tree.cached_nodes().is_none());

        for slot in 0..1 << cache_height {
            assert_eq!(tree.secret_and_branch(slot)?, full.secret_and_branch(slot)?);
        }

        tree.secret_and_branch(1 << cache_height)
            .expect_err("the artifact covers only the leftmost subtree");

        VrfTree::from_slot_zero_branch_with_depth(
            vrf_seed,
            depth,
            cache_height,
            Bytes40::zero(),
            &branch,
        )
        .err()
        .expect("a branch must lead to the registered root");

        VrfTree::from_slot_zero_branch_with_depth(
            H256::repeat_byte(8),
            depth,
            cache_height,
            full.root(),
            &branch,
        )
        .err()
        .expect("a branch must match the seed");

        let mut tampered = branch;
        tampered[0] = Bytes40::from_array([7; MESSAGE_SIZE]);

        VrfTree::from_slot_zero_branch_with_depth(
            vrf_seed,
            depth,
            cache_height,
            full.root(),
            &tampered,
        )
        .err()
        .expect("a branch with a wrong node below the cached level must not lead to the root");

        Ok(())
    }

    #[test]
    fn proofs_past_the_tree_are_refused() {
        let tree = VrfTree::build_with_depth(H256::zero(), 4, 2);

        tree.secret_and_branch(16)
            .expect_err("a tree of depth 4 has 16 leaves");
    }
}
