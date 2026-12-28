// Some of the tests cause validators to violate slashing conditions.
// The tests should pass despite this, as slashing is outside the purview of the fork choice store.
//
// Some of the tests are taken from Lighthouse but adapted to make sense in our implementation.
// The original ones test implementation details specific to Lighthouse, test cases that could never
// occur according to `consensus-specs`, and don't bother constructing valid blocks or attestations.
//
// Some of the tests had to be adapted for `consensus-specs` version 1.3.0-rc.4 because of the
// addition of unrealized checkpoints and changes to how viability is determined.

#![expect(clippy::similar_names)]
#![expect(clippy::too_many_lines)]

use core::{ops::Range, time::Duration};
use std::sync::Arc;

use bls::SignatureBytes;
use clock::{Tick, TickKind};
#[cfg(feature = "eth2-cache")]
use eth2_cache_utils::medalla;
use eth2_libp2p::{GossipId, PeerId};
use helper_functions::{accessors, misc, signing::SignForSingleFork as _};
use itertools::Itertools as _;
use pubkey_cache::PubkeyCache;
use spec_test_utils::BlsSetting;
use ssz::{BitVector, ContiguousList, ProgressiveList, SszHash};
use std_ext::ArcExt as _;
use typenum::Unsigned as _;
#[cfg(feature = "eth2-cache")]
use types::preset::Medalla;
use types::{
    combined::{
        Attestation, AttesterSlashing, BeaconBlock, BeaconState, DataColumnSidecar,
        SignedBeaconBlock,
    },
    config::Config,
    deneb::primitives::{KzgCommitment, KzgProof},
    electra::containers::{
        AggregateAndProof as ElectraAggregateAndProof, Attestation as ElectraAttestation,
        SignedAggregateAndProof as ElectraSignedAggregateAndProof,
    },
    fulu::{
        containers::{DataColumnIdentifier, DataColumnSidecar as FuluDataColumnSidecar},
        primitives::ColumnIndex,
    },
    gloas::{
        consts::{PAYLOAD_STATUS_EMPTY, PAYLOAD_STATUS_FULL},
        containers::{
            AttesterSlashing as GloasAttesterSlashing, DataColumnSidecar as GloasDataColumnSidecar,
            IndexedAttestation as GloasIndexedAttestation, PayloadAttestationData,
            PayloadAttestationMessage, PayloadEnvelopeIdentifier, ProposerPreferences,
            SignedProposerPreferences,
        },
    },
    nonstandard::{PayloadStatus, Phase, ValidationOutcome},
    phase0::{
        consts::{GENESIS_EPOCH, GENESIS_SLOT},
        containers::{
            AttestationData, AttesterSlashing as Phase0AttesterSlashing,
            BeaconBlock as Phase0BeaconBlock, Checkpoint, IndexedAttestation,
        },
        primitives::{H256, Slot, SubnetId, ValidatorIndex},
    },
    preset::{Minimal, Preset},
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

use fork_choice_store::{
    AttestationAction, Error as StoreError, ExecutionPayloadEnvelopeAction,
    ExecutionPayloadEnvelopeOrigin, ExecutionPayloadEnvelopeVerificationStatus, PayloadPresence,
    StateCacheError, StoreConfig,
};

use crate::{
    helpers::{Context, Status, epoch_at_slot, is_at_start_of_epoch, start_of_epoch},
    messages::P2pMessage,
    misc::{MutatorIgnoreReason, MutatorRejectionReason},
    mutator::{
        MAX_DELAYED_BLOCKS_UNTIL_BLOCK, MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK,
        MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER,
    },
    storage::StoredBlock,
};

#[cfg(feature = "eth2-cache")]
use crate::specialized::TestController;

// This test was added to reproduce the bug described in
// <https://github.com/ethereum/consensus-specs/issues/1887>.
// The bug would only manifest starting with the first slot of the next epoch.
#[test]
#[cfg(feature = "eth2-cache")]
fn processes_old_attestations_from_medalla_in_a_future_slot() {
    let config = Arc::new(Config::medalla());
    let genesis_state = medalla::GENESIS_BEACON_STATE.force().clone_arc();
    let genesis_block = medalla::GENESIS_BEACON_BLOCK.force().clone_arc();
    let last_slot = 224;

    let next_epoch = misc::compute_epoch_at_slot::<Medalla>(last_slot) + 1;
    let first_slot_of_next_epoch = misc::compute_start_slot_at_epoch::<Medalla>(next_epoch);

    let (controller, _mutator_handle) = TestController::quiet(config, genesis_block, genesis_state);

    controller.on_slot(first_slot_of_next_epoch);
    controller.wait_for_tasks();

    for block in medalla::beacon_blocks(1..=last_slot, 4) {
        controller.on_requested_block(block.clone_arc(), None);
        controller.wait_for_tasks();

        let head = controller.head().value;

        assert_eq!(head.slot(), block.message().slot());
        assert_eq!(head.block_root, block.message().hash_tree_root());
    }
}

#[test]
#[cfg(feature = "eth2-cache")]
fn processes_blocks_from_medalla_in_their_slots() {
    let config = Arc::new(Config::medalla());
    let genesis_state = medalla::GENESIS_BEACON_STATE.force().clone_arc();
    let genesis_block = medalla::GENESIS_BEACON_BLOCK.force().clone_arc();
    let last_slot = 224;

    let (controller, _mutator_handle) = TestController::quiet(config, genesis_block, genesis_state);

    for block in medalla::beacon_blocks(1..=last_slot, 4) {
        controller.on_slot(block.message().slot());
        controller.wait_for_tasks();
        controller.on_gossip_block(block.clone_arc(), GossipId::default());
        controller.wait_for_tasks();

        let head = controller.head().value;

        assert_eq!(head.slot(), block.message().slot());
        assert_eq!(head.block_root, block.message().hash_tree_root());
    }
}

// Based on the only fork choice test we had in the repository from 2019.
#[test]
fn handles_happy_path_with_3_blocks_and_height_difference_of_1() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::repeat_byte(1));
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::repeat_byte(2));
    let (block_3, state_3) = context.empty_block(&state_0, 3, H256::repeat_byte(3));

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());
    assert!(block_2.message().hash_tree_root() < block_3.message().hash_tree_root());

    context.on_slot(start_of_epoch(2));

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_2, 1, 0);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_1, 1, 1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_1, 1, 2);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(2),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_3, 1, 3);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(2),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_3, 1, 4);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(2),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });
}

#[test]
fn best_child_is_updated_when_it_falls_behind_the_2nd_best_one() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, start_of_epoch(1), H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    // At this point the block tree looks like this:
    //
    //          block_0(0) HEAD
    //
    // I.e., there's a single block in slot 0 with attesting balance 0.
    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_slot(start_of_epoch(2));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    // At this point the block tree looks like this:
    //
    //          block_0(0)
    //            / \
    //           /   \
    //          /     \
    //         /       \
    //      block_1(0)  |
    //                  |
    //               block_2(0) HEAD
    //
    // `block_2` is the head because
    // `block_1.message().hash_tree_root() < block_2.message().hash_tree_root()`.
    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_singular_attestation(&state_1, 1, 0);
    context.on_acceptable_singular_attestation(&state_1, 1, 1);
    context.on_acceptable_singular_attestation(&state_1, 1, 2);

    //          block_0(0)
    //            / \
    //           /   \
    //          /     \
    //         /       \
    // HEAD block_1(3)  |
    //                  |
    //               block_2(0)
    //
    // We use the number of attesting validators as a shorthand for the attesting balance.
    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(3),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_slot(start_of_epoch(3));

    context.on_acceptable_singular_attestation(&state_2, 2, 1);
    context.on_acceptable_singular_attestation(&state_2, 2, 2);

    //          block_0(0)
    //            / \
    //           /   \
    //          /     \
    //         /       \
    //      block_1(1)  |
    //                  |
    //               block_2(2) HEAD
    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(2),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });
}

// A block is validated against a snapshot. If an epoch starts before it is applied,
// it becomes a block from a prior epoch, and its unrealized justified checkpoint becomes the
// justified one. That checkpoint's state was never requested. Applying the block must wait for it.
#[test]
fn block_waits_for_justified_state_if_epoch_starts_during_validation() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, start_of_epoch(2), H256::default());
    let (block_2, _) = context.block_justifying_current_epoch(&state_1, 2, H256::default());

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_1);

    context.on_acceptable_block_during_slot_change(&block_2, start_of_epoch(3));

    context.assert_justified_checkpoint(Checkpoint {
        epoch: 2,
        root: block_1.message().hash_tree_root(),
    });
}

// ```text
//   0
//  / \
// |   4  block at the start of epoch 2,
// |   |  justified between epochs 2 and 3 by blocks 5 and 6,
// |   |  finalized between epochs 3 and 4 by blocks 6 and 7
// |   |
// |   5  block at the end of epoch 2,
// |   |  with attestations justifying block 4 in epoch 2
// |   |
// |   6  block at the end of epoch 3,
// |   |  with attestations justifying block 5 in epoch 3 and finalizing block 4 in epoch 2,
// |   |  causing attestations added by block 5 to be processed
// |   |
// |   7  block at the start of epoch 4,
// |   |  causing attestations added by block 6 to be processed
// |   |
// 1   |  block at the start of epoch 4,
// |   |  justified between epochs 4 and 5 by blocks 2 and 3
// |   |
// 2   |  block at the end of epoch 4,
// |   |  with attestations justifying block 1 in epoch 4
// |   |
// 3   |  block at the start of epoch 5,
//     |  causing attestations added by block 2 to be processed
//     |
//     8  block at the end of epoch 5,
//        with attestations justifying block 7 in epoch 5
// ```
//
// This test predates `consensus-specs` v1.3.0-rc.4.
// Some of the blocks may no longer be necessary due to the addition of unrealized checkpoints.
//
// This scenario can only happen if 1/3 of the validators make slashable attestations.
// The 2nd supermajority link on the 4-7 fork is surrounded by the one on the 1-3 fork.
//
// Processing block 6 causes checkpoints in the fork choice store to become inconsistent.
// A fully compliant implementation should return an orphaned block as the head when that happens.
// Our implementation cannot do so because it prunes orphaned blocks as soon as possible.
// The checkpoints become consistent again when block 8 is processed.
//
// This edge case was introduced to the Fork choice specification in `consensus-specs` v1.3.0-rc.4.
// [Pull request #3290] removed the atomic checkpoint update implemented in [pull request #2727].
// The edge case was touched on in the [comments for pull request #3290].
// djrtwo's comment appears to be incorrect.
// It does not consider blocks arriving in an unusual order like in this test.
//
// We [reported this as a bug], but it turned out to be a known limitation:
// > The issue (https://notes.ethereum.org/1gK1XfrDSpiFSFwSnJ-dAw) is known to us, and the design decision to allow inconsistent Store.justified_checkpoint & Store.finalized_checkpoint updates is intentional.
// >
// > Admittedly, the documentation for this behavior is lacking. It is however, specified in fork-choice.md (https://github.com/ethereum/consensus-specs/blame/c90d724392c619c0fd3dbd471567d2bba9921bef/specs/phase0/fork-choice.md#L345-L359) and acknowledged in these test cases:
// > - test_new_finalized_slot_is_justified_checkpoint_ancestor (https://github.com/ethereum/consensus-specs/blob/c90d724392c619c0fd3dbd471567d2bba9921bef/tests/core/pyspec/eth2spec/test/phase0/fork_choice/test_on_block.py#L443-L444)
// > - test_new_finalized_slot_is_not_justified_checkpoint_ancestor (https://github.com/ethereum/consensus-specs/blob/c90d724392c619c0fd3dbd471567d2bba9921bef/tests/core/pyspec/eth2spec/test/phase0/fork_choice/test_on_block.py#L364-L368) (due to limitations in client testing infrastructure, we cannot execute this spec test in clients)
// >
// > Here’s the rationale for the design decision - we have a choice between two properties:
// > P1. monotonicity (https://docs.google.com/document/d/1DltBHQ_-jEi0N4qu5Pu5LtSaBruTj_Uqq_z47E1LelQ/edit#bookmark=id.9v8oqstpww8e) of Store.justified_checkpoint
// > P2. consistency between Store.justified_checkpoint & Store.finalized_checkpoint
// >
// > Note that:
// > - P1 breaks under asynchrony and without slashing. If we don't fix P1, we can end up with validator voting deadlock ("self-slashability").
// > - P2 can break only when >1/3 slashable.
// >
// > In the fork choice upgrade (https://github.com/ethereum/consensus-specs/pull/3290), we preferred to preserve P1 over P2, because the risk of encountering asynchronous network conditions was deemed larger than >1/3 validators producing slashable messages.
//
// [Pull request #3290]:              https://github.com/ethereum/consensus-specs/pull/3290
// [pull request #2727]:              https://github.com/ethereum/consensus-specs/pull/2727
// [comments for pull request #3290]: https://github.com/ethereum/consensus-specs/pull/3290/files#r1135866084
// [reported this as a bug]:          https://notes.ethereum.org/1gK1XfrDSpiFSFwSnJ-dAw
#[test]
fn survives_and_recovers_from_justified_block_being_pruned() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, start_of_epoch(4), H256::default());
    let (block_2, state_2) = context.block_justifying_current_epoch(&state_1, 4, H256::default());
    let (block_3, _) = context.empty_block(&state_2, start_of_epoch(5), H256::default());
    let (block_4, state_4) = context.empty_block(&state_0, start_of_epoch(2), H256::default());
    let (block_5, state_5) = context.block_justifying_current_epoch(&state_4, 2, H256::default());
    let (block_6, state_6) = context.block_justifying_current_epoch(&state_5, 3, H256::default());
    let (block_7, state_7) = context.empty_block(&state_6, start_of_epoch(4), H256::default());
    let (block_8, _) = context.block_justifying_current_epoch(&state_7, 5, H256::default());

    context.on_slot(start_of_epoch(6));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);
    context.on_acceptable_block(&block_5);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 4,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_block(&block_6);

    assert_eq!(context.anchor_block(), block_4);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: None,
        store_justified_epoch: 4,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_7);

    assert_eq!(context.anchor_block(), block_4);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: None,
        store_justified_epoch: 4,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_block(&block_8);

    context.assert_status(Status {
        head: &block_8,
        attesting_validators: Some(0),
        store_justified_epoch: 5,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 4,
        unfinalized_block_count_total: 4,
    });
}

// 0
//  \
//   1
//   |\
//   2 3
//     |\
//     4 5
//     |\
//     6 \
//     |\ \
//     7 \ \
//        \ \
//         8 \
//         |  |
//         9 10
//            |
//           11
//            |\
//           12 |
//              |
//             13  block that gets finalized
//              |
//             14  block with attestations justifying block 13
//              |
//             15  block with attestations finalizing block 13
//              |
//             16  block that causes attestations added by block 15 to be processed
//
// - 1 2 3 4  5 6  segments
//
// Block 0 is not in any segment because it's the genesis block.
#[test]
fn finalizes_and_prunes_many_segments_correctly() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::repeat_byte(0));
    let (block_3, state_3) = context.empty_block(&state_1, 2, H256::repeat_byte(1));
    let (block_4, state_4) = context.empty_block(&state_3, 3, H256::repeat_byte(0));
    let (block_5, _) = context.empty_block(&state_3, 3, H256::repeat_byte(1));
    let (block_6, state_6) = context.empty_block(&state_4, 4, H256::repeat_byte(0));
    let (block_7, _) = context.empty_block(&state_6, 5, H256::repeat_byte(0));
    let (block_8, state_8) = context.empty_block(&state_6, 5, H256::repeat_byte(1));
    let (block_9, _) = context.empty_block(&state_8, 6, H256::default());
    let (block_10, state_10) = context.empty_block(&state_4, 6, H256::repeat_byte(2));
    let (block_11, state_11) = context.empty_block(&state_10, 7, H256::default());
    let (block_12, _) = context.empty_block(&state_11, 8, H256::repeat_byte(0));
    let (block_13, state_13) =
        context.empty_block(&state_11, start_of_epoch(2), H256::repeat_byte(2));
    let (block_14, state_14) =
        context.block_justifying_current_epoch(&state_13, 2, H256::default());
    let (block_15, state_15) =
        context.block_justifying_current_epoch(&state_14, 3, H256::default());
    let (block_16, _) = context.empty_block(&state_15, start_of_epoch(4), H256::default());

    assert!(block_2.message().hash_tree_root() < block_3.message().hash_tree_root());
    assert!(block_4.message().hash_tree_root() > block_5.message().hash_tree_root());
    assert!(block_6.message().hash_tree_root() < block_10.message().hash_tree_root());
    assert_ne!(
        block_7.message().hash_tree_root(),
        block_8.message().hash_tree_root(),
    );
    assert!(block_12.message().hash_tree_root() < block_13.message().hash_tree_root());

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_requested_block(&block_3);
    context.on_acceptable_block(&block_4);
    context.on_acceptable_requested_block(&block_5);
    context.on_acceptable_block(&block_6);
    context.on_acceptable_block(&block_7);
    context.on_acceptable_requested_block(&block_8);
    context.on_acceptable_block(&block_9);
    context.on_acceptable_requested_block(&block_10);
    context.on_acceptable_block(&block_11);
    context.on_acceptable_block(&block_12);
    context.on_acceptable_block(&block_13);

    context.assert_status(Status {
        head: &block_13,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 6,
        fork_count_total: 6,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 6,
        unfinalized_block_count_total: 13,
    });

    context.on_acceptable_block(&block_14);

    context.assert_status(Status {
        head: &block_14,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 6,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 14,
    });

    context.on_acceptable_block(&block_15);

    context.assert_status(Status {
        head: &block_15,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 7,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_16);

    context.assert_status(Status {
        head: &block_16,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 7,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });
}

// States in empty slots are not produced by any block, so no block records their state roots.
// They should still be found by state root after they are archived.
//
// ```text
// | epoch 0| epoch 1| epoch 2| epoch 3| epoch 4|   ...  |epoch 11|
// |--□--□--|--------|□------▣|-------▣|□-------|--------|□-------|
// |  1  2  |        |3      4|       5|6       |        |7       |
// ```
//
// Block 6 finalizes block 3 and causes everything before it to be archived.
// Block 7 moves the head far enough that its state no longer holds the roots of archived slots,
// so they have to be found in storage. It no longer holds the roots of slots right after the anchor
// either, so they have to be found in the state of block 5.
#[test]
fn finds_archived_states_in_empty_slots_by_state_root() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 5, H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, start_of_epoch(2), H256::default());
    let (block_4, state_4) = context.block_justifying_current_epoch(&state_3, 2, H256::default());
    let (block_5, state_5) = context.block_justifying_current_epoch(&state_4, 3, H256::default());
    let (block_6, state_6) = context.empty_block(&state_5, start_of_epoch(4), H256::default());
    let (block_7, _) = context.empty_block(&state_6, start_of_epoch(11), H256::default());

    context.on_slot(start_of_epoch(11));

    for block in [
        &block_1, &block_2, &block_3, &block_4, &block_5, &block_6, &block_7,
    ] {
        context.on_acceptable_block(block);
    }

    context.assert_finalized_epoch(2);

    assert_eq!(
        context.anchor_block().message().hash_tree_root(),
        block_3.message().hash_tree_root(),
    );

    for slot in GENESIS_SLOT..=start_of_epoch(11) {
        context.assert_state_found_by_state_root(slot);
    }
}

// Unfinalized states in empty slots are not in storage.
// They should be found by state root in the state of the head.
//
// ```text
// | epoch 0|
// |--□--□--|
// |  1  2  |
// ```
#[test]
fn finds_unfinalized_states_in_empty_slots_by_state_root() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 5, H256::default());

    context.on_slot(5);
    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    context.assert_finalized_epoch(GENESIS_EPOCH);

    for slot in GENESIS_SLOT..=5 {
        context.assert_state_found_by_state_root(slot);
    }
}

// States in empty slots after the head block are not in its state either.
// They should be found in the head state advanced to the current slot.
//
// ```text
// | epoch 0| epoch 1|
// |--□--□--|------  |
// |  1  2  |      ^ current slot
// ```
#[test]
fn finds_states_in_empty_slots_after_the_head_by_state_root() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 5, H256::default());

    context.on_slot(5);
    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_slot(start_of_epoch(1) + 5);

    for slot in GENESIS_SLOT..=start_of_epoch(1) + 5 {
        context.assert_state_found_by_state_root(slot);
    }
}

// The head state is not advanced to look up state roots if it is more than `max_empty_slots`
// (32 in tests) slots behind the current slot, like when the node is syncing. States in empty
// slots after the head should then not be found by state root, but states up to the head should,
// and unknown state roots should not be found rather than cause errors.
//
// ```text
// | epoch 0| epoch 1|   ...  |epoch 12|
// |--□--□--|--------|--------|^-------|
// |  1  2  |        |        |current slot
// ```
#[test]
fn finds_states_in_empty_slots_by_state_root_with_head_far_behind() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 5, H256::default());

    context.on_slot(5);
    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_slot(start_of_epoch(12));

    for slot in GENESIS_SLOT..=5 {
        context.assert_state_found_by_state_root(slot);
    }

    context.assert_state_in_slot_not_found_by_state_root(6);
    context.assert_state_not_found_by_state_root(H256::repeat_byte(0xff));
}

// Without finality, unfinalized states in empty slots older than `SLOTS_PER_HISTORICAL_ROOT`
// (64 in the minimal preset) slots before the head are not in its state either.
// They should be found in states of older blocks.
//
// ```text
// | epoch 0| epoch 1|   ...  | epoch 7| epoch 8|   ...  |epoch 12|   ...  |epoch 18|
// |--□-----|--------|--------|----□---|--------|--------|----□---|--------|------□-|
// |  1     |        |        |    2   |        |        |    3   |        |      4 |
// ```
#[test]
fn finds_unfinalized_states_in_empty_slots_by_state_root_past_the_head_state() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 60, H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, 100, H256::default());
    let (block_4, _) = context.empty_block(&state_3, 150, H256::default());

    context.on_slot(150);

    for block in [&block_1, &block_2, &block_3, &block_4] {
        context.on_acceptable_block(block);
    }

    context.assert_finalized_epoch(GENESIS_EPOCH);

    for slot in GENESIS_SLOT..=150 {
        context.assert_state_found_by_state_root(slot);
    }
}

// Without finality, a gap longer than `SLOTS_PER_HISTORICAL_ROOT` (64 in the minimal preset) slots
// loses the roots of its earliest empty slots. States in empty slots before the gap should still
// be found in the state of the block right before it.
//
// ```text
// | epoch 0| epoch 1| epoch 2| epoch 3|   ...  |epoch 25|
// |--□-----|--------|--------|------□-|--------|□-------|
// |  1     |        |        |      2 |        |3       |
// ```
#[test]
fn finds_unfinalized_states_in_empty_slots_by_state_root_before_long_gaps() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 30, H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, start_of_epoch(25), H256::default());

    context.on_slot(start_of_epoch(25));

    for block in [&block_1, &block_2, &block_3] {
        context.on_acceptable_block(block);
    }

    context.assert_finalized_epoch(GENESIS_EPOCH);

    // States in the gap cannot be computed by slot either.
    for slot in (GENESIS_SLOT..=30).chain([start_of_epoch(25)]) {
        context.assert_state_found_by_state_root(slot);
    }

    // The state of block 3 holds the roots of the last 64 slots of the gap, but states that far
    // after block 2 cannot be computed. They should not be found rather than cause errors.
    for slot in start_of_epoch(17)..start_of_epoch(25) {
        let state_root = accessors::get_state_root_at_slot(&*state_3, slot)
            .expect("state of block 3 should hold the roots of the 64 slots before it");

        context.assert_state_not_found_by_state_root(state_root);
    }
}

// The archived batch spans more than `SLOTS_PER_HISTORICAL_ROOT` (64 in the minimal preset) slots.
// The head state (block 6) no longer holds the state roots of the earliest empty slots,
// so they have to be taken from the state of block 2.
//
// ```text
// | epoch 0| epoch 1|   ...  | epoch 5|   ...  |epoch 10|epoch 11|epoch 12|
// |-□------|--------|--------|□-------|--------|□------▣|-------▣|□-------|
// | 1      |        |        |2       |        |3      4|       5|6       |
// ```
//
// Block 6 finalizes block 3 and causes everything before it to be archived.
#[test]
fn finds_archived_states_in_empty_slots_by_state_root_across_long_batches() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, start_of_epoch(5), H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, start_of_epoch(10), H256::default());
    let (block_4, state_4) = context.block_justifying_current_epoch(&state_3, 10, H256::default());
    let (block_5, state_5) = context.block_justifying_current_epoch(&state_4, 11, H256::default());
    let (block_6, _) = context.empty_block(&state_5, start_of_epoch(12), H256::default());

    context.on_slot(start_of_epoch(12));

    for block in [&block_1, &block_2, &block_3, &block_4, &block_5, &block_6] {
        context.on_acceptable_block(block);
    }

    context.assert_finalized_epoch(10);

    assert_eq!(
        context.anchor_block().message().hash_tree_root(),
        block_3.message().hash_tree_root(),
    );

    for slot in GENESIS_SLOT..start_of_epoch(10) {
        context.assert_state_found_by_state_root(slot);
    }
}

// The archived gap between blocks 1 and 2 is longer than `SLOTS_PER_HISTORICAL_ROOT`
// (64 in the minimal preset), so no later state holds the roots of its earliest empty slots.
// They have to be computed by advancing the state of block 1 through the gap.
//
// ```text
// | epoch 0| epoch 1|   ...  |epoch 10|epoch 11|epoch 12|
// |-□------|--------|--------|□------▣|-------▣|□-------|
// | 1      |        |        |2      3|       4|5       |
// ```
//
// Block 5 finalizes block 2 and causes everything before it to be archived.
#[test]
fn finds_archived_states_in_empty_slots_by_state_root_after_long_gaps() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, start_of_epoch(10), H256::default());
    let (block_3, state_3) = context.block_justifying_current_epoch(&state_2, 10, H256::default());
    let (block_4, state_4) = context.block_justifying_current_epoch(&state_3, 11, H256::default());
    let (block_5, _) = context.empty_block(&state_4, start_of_epoch(12), H256::default());

    context.on_slot(start_of_epoch(12));

    for block in [&block_1, &block_2, &block_3, &block_4, &block_5] {
        context.on_acceptable_block(block);
    }

    context.assert_finalized_epoch(10);

    assert_eq!(
        context.anchor_block().message().hash_tree_root(),
        block_2.message().hash_tree_root(),
    );

    for slot in GENESIS_SLOT..start_of_epoch(10) {
        context.assert_state_found_by_state_root(slot);
    }
}

// This covers a bug we found in `Store::unload_old_states` while implementing in-memory mode.
// The bug would cause blocks to become anchors while having unloaded post-states, making it
// impossible to access their post-states or compute the post-states of their descendants.
//
// ```text
// | epoch 0| epoch 1| epoch 2| epoch 3| epoch 4|
// |□-------|--------|□------▣|-------▣|□-------|
// |0       |        |1      2|       3|4       |
// ```
//
// | symbol | meaning                                            |
// | :----: | -------------------------------------------------- |
// | □      | block without attestations                         |
// | ▣      | block with enough attestations to justify an epoch |
// | -      | slot that may contain a block                      |
//
// Block 1 becomes justified after processing block 3 (or block 2 with unrealized justification).
// Block 1 becomes the anchor after processing block 4 (or block 3 with unrealized justification).
// Before the fix, its post-state could be unloaded after block 2 became the justified block.
//
// Block 2 delivers attestations that justify block 1.
// Block 2 becomes justified after processing block 4 (or block 3 with unrealized justification).
// Before the fix, block 2 becoming justified would leave block 1 unprotected from unloading.
//
// Block 3 triggers epoch processing that justifies block 1.
// Block 3 delivers attestations that justify block 2 and finalize block 1.
//
// Block 4 triggers epoch processing that justifies block 2 and finalizes block 1.
// Block 4 causes the post-state of block 1 to be unloaded from memory.
// Block 4 causes block 0 to be archived, making block 1 the anchor.
//
// Block 4 is not strictly necessary due to unrealized justification.
// However, unrealized justification is a recent addition.
// It was not present in historical designs of the consensus layer that are commonly taught.
// Other specifications do not use it, though Lighthouse seems to use it at the p2p level.
#[test]
fn does_not_unload_states_that_may_become_anchors() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, start_of_epoch(2), H256::default());
    let (block_2, state_2) = context.block_justifying_current_epoch(&state_1, 2, H256::default());
    let (block_3, state_3) = context.block_justifying_current_epoch(&state_2, 3, H256::default());
    let (block_4, _) = context.empty_block(&state_3, start_of_epoch(4), H256::default());

    assert!(
        is_at_start_of_epoch(&block_1),
        "block 1 must be at the start of an epoch to become the anchor",
    );
    assert!(
        GENESIS_EPOCH + 1 < epoch_at_slot(block_2.message().slot()),
        "block 2 must be in epoch 2 or later to have its attestations processed",
    );
    assert!(
        GENESIS_EPOCH + 1 < epoch_at_slot(block_3.message().slot()),
        "block 3 must be in epoch 2 or later to have its attestations processed",
    );
    assert!(
        epoch_at_slot(block_2.message().slot()) < epoch_at_slot(block_3.message().slot()),
        "block 3 must be in an epoch after block 2 to trigger epoch processing",
    );
    assert!(
        epoch_at_slot(block_3.message().slot()) < epoch_at_slot(block_4.message().slot()),
        "block 4 must be in an epoch after block 3 to trigger epoch processing",
    );
    assert!(
        is_at_start_of_epoch(&block_4),
        "block 4 must be at the start of an epoch to trigger unloading",
    );
    assert!(
        block_4.message().slot() - block_1.message().slot()
            >= context.unfinalized_states_in_memory(),
        "block 1 and block 4 must be sufficiently far apart to unload the post-state of block 1",
    );

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);

    assert_eq!(context.anchor_state(), state_1);
    assert_eq!(context.last_finalized_state(), state_1);
    assert_eq!(context.justified_state(), state_2);
}

// 0
//  \
//   \
//   |\
//   1 2
//     |\
//     3 |
//       |
//       4  block that gets finalized
//       |
//       5  block with attestations justifying block 4
//       |
//       6  block with attestations finalizing block 4
//       |
//       7  block that causes attestations added by block 6 to be processed
//
// - 1 2 3  segments
//
// This test was added to reproduce a bug we encountered while testing in Pyrmont.
// It was caused by a block just like block 3 being pruned incorrectly, leading to a panic in
// `Store::propagate_and_dissolve_differences` later, when processing attestations found in a block.
//
// When block 4 is finalized, both segment 1 and segment 2 should be removed.
// Segment 1 should be pruned in its entirety.
// Segment 2 should be partially finalized and partially pruned.
#[test]
fn handles_attestations_for_previously_known_blocks() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, 3, H256::default());
    let (block_4, state_4) = context.empty_block(&state_2, 4, H256::default());
    let (block_5, state_5) = context.block_justifying_current_epoch(&state_4, 2, H256::default());
    let (block_6, state_6) = context.block_justifying_current_epoch(&state_5, 3, H256::default());
    let (block_7, state_7) = context.empty_block(&state_6, start_of_epoch(4), H256::default());

    context.on_slot(start_of_epoch(2));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);

    // The validators used here are picked from committees in the last slot of epoch 3. This is
    // needed to prevent attestations delivered in block 6 from overwriting the `LatestMessage`s
    // corresponding to the validators. Note that attestations in block 5 are not used for fork
    // choice because they're older than the previous epoch by the time block 5 is added.
    context.on_acceptable_singular_attestation(&state_1, 1, 1);
    context.on_acceptable_singular_attestation(&state_2, 1, 2);
    context.on_acceptable_singular_attestation(&state_3, 1, 4);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 3,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 4,
    });

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_block(&block_5);
    context.on_acceptable_block(&block_6);
    context.on_acceptable_block(&block_7);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 3,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });

    context.on_slot(start_of_epoch(5));

    context.on_acceptable_singular_attestation(&state_7, 4, 1);
    context.on_acceptable_singular_attestation(&state_7, 4, 2);
    context.on_acceptable_singular_attestation(&state_7, 4, 4);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(3),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 3,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });
}

// We ignore attestations that vote for old blocks to prevent denial of service (malicious or not).
// The number of allowed empty slots is configurable through `max_empty_slots`.
// This is a deviation from the Fork Choice specification.
// Other implementations appear to do something similar.
// See <https://medium.com/offchainlabs/post-mortem-report-ethereum-mainnet-finality-05-11-2023-95e271dfd8b2>.
//
// The limit is twice `max_empty_slots`, the same as for other states needed to validate attestations.
// Block 1 is 71 slots behind the start of epoch 9.
#[test]
fn ignores_attestations_that_vote_for_old_blocks() {
    let attestation_epoch = 9;
    let head_slot = misc::compute_start_slot_at_epoch::<Minimal>(attestation_epoch + 1);

    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, head_slot, H256::default());

    context.on_slot(start_of_epoch(attestation_epoch + 1));

    context.on_acceptable_block(&block_1);

    context.assert_forward_synced(false);

    context.on_ignorable_singular_attestation(&state_1, attestation_epoch, 0);

    context.on_acceptable_block(&block_2);

    context.assert_forward_synced(true);

    context.on_ignorable_singular_attestation(&state_1, attestation_epoch, 0);
}

// The target state is the state of the target block advanced to the start of the target epoch.
// Block 1 is in epoch 0, so the target state for epoch 2 is 2 epochs ahead of the state of block 1.
// See <https://github.com/ethereum/consensus-specs/blob/v1.6.1/specs/phase0/fork-choice.md#store_target_checkpoint_state>.
#[test]
fn accepts_attestations_with_target_block_2_epochs_before_target_epoch() {
    let attestation_epoch = 2;

    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    context.on_slot(start_of_epoch(attestation_epoch + 1));

    context.on_acceptable_block(&block_1);

    context.on_acceptable_singular_attestation(&state_1, attestation_epoch, 0);
}

// The target state is built before signatures are checked, so anyone can ask for it.
// Only the canonical target checkpoint is advanced. A vote for an old block off the canonical chain
// would cost a state transition and a cached state per block, so it is ignored.
#[test]
fn ignores_attestations_with_old_non_canonical_target() {
    let attestation_epoch = 2;

    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());
    let (block_1a, state_1a) = context.empty_block(&state_0, 1, H256::repeat_byte(1));

    context.on_slot(start_of_epoch(attestation_epoch + 1));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_requested_block(&block_1a);

    context.assert_head(2, block_2.message().hash_tree_root());

    context.on_ignorable_singular_attestation(&state_1a, attestation_epoch, 0);
}

// Same as `accepts_attestations_with_target_block_2_epochs_before_target_epoch`, for aggregates.
#[test]
fn accepts_aggregates_with_target_block_2_epochs_before_target_epoch() {
    let attestation_epoch = 2;

    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    context.on_slot(start_of_epoch(attestation_epoch + 1));

    context.on_acceptable_block(&block_1);

    context.on_acceptable_aggregate_and_proof(&state_1, attestation_epoch, 0);
}

// 0
//  \
//   1
//   |\
//   2 |
//     |
//     3  block with attestations justifying block 1
//     |
//     4  block that causes attestations added by block 3 to be processed
//
// - 1 2  segments
//
// This test was added to reproduce a bug we encountered while testing in Pyrmont.
// It was caused by an oversight in `Store::update_head_segment_id`.
//
// This could be done with just 1 block in segment 2 by delivering the attestations in block 1.
#[test]
fn non_viable_parent_segment_is_ignored_even_when_it_has_a_higher_score() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, start_of_epoch(1), H256::repeat_byte(0));
    let (block_3, state_3) =
        context.block_justifying_current_epoch(&state_1, 2, H256::repeat_byte(1));
    let (block_4, _) = context.empty_block(&state_3, start_of_epoch(3), H256::default());

    assert!(block_2.message().hash_tree_root() > block_3.message().hash_tree_root());

    context.on_slot(start_of_epoch(3));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);

    context.on_acceptable_singular_attestation(&state_2, 2, 0);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 4,
    });
}

//   0
//  / \
// |   2  block that gets finalized
// |   |
// |   3  block with attestations justifying block 2
// |   |
// 1   |  block that gets orphaned and is rejected when added again
//     |
//     4  block with attestations finalizing block 2
//     |
//     5  block that causes attestations added by block 4 to be processed
//
// This test was added to reproduce a panic we encountered while testing in Pyrmont.
// `Store::validate_block` would accept orphaned blocks if their parents were finalized blocks.
// Combined with the lack of pruning for `Store.state_roots_to_block_roots` this led to a panic in
// `Store::insert_block` later, when inserting roots into `Store.state_roots_to_block_roots`.
#[test]
fn handles_orphan_block_that_was_previously_known() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, _) = context.empty_block(&state_0, start_of_epoch(2) + 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::default());
    let (block_3, state_3) = context.block_justifying_current_epoch(&state_2, 2, H256::default());
    let (block_4, state_4) = context.block_justifying_current_epoch(&state_3, 3, H256::default());
    let (block_5, _) = context.empty_block(&state_4, start_of_epoch(4), H256::default());

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_block(&block_4);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_5);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });

    context.on_block_not_descending_from_finalized(&block_1);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 2,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });
}

// ```text
//   0
//  / \
// |   2  block that gets finalized, before the start of the finalized epoch
// |   |\
// |   | 5  block built on the finalized block
// |   |
// |   3  block with attestations justifying block 2
// |   |
// 1   |  block that does not descend from block 2
//     |
//     4  block with attestations finalizing block 2
// ```
//
// > [REJECT] The current finalized_checkpoint is an ancestor of block
// > -- i.e. get_checkpoint_block(store, block.parent_root, store.finalized_checkpoint.epoch)
// > == store.finalized_checkpoint.root.
//
// The parents of 1 and 5 are both before the start of the finalized epoch.
// The parent of 5 is the finalized block itself, so only 1 is rejected.
#[test]
fn gossip_block_must_descend_from_finalized_checkpoint() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, _) = context.empty_block(&state_0, start_of_epoch(2) + 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::default());
    let (block_3, state_3) = context.block_justifying_current_epoch(&state_2, 2, H256::default());
    let (block_4, _) = context.block_justifying_current_epoch(&state_3, 3, H256::default());
    let (block_5, _) = context.empty_block(&state_2, start_of_epoch(2) + 1, H256::default());

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);

    context.assert_finalized_checkpoint(Checkpoint {
        epoch: 2,
        root: block_2.message().hash_tree_root(),
    });

    assert_eq!(
        block_1.message().parent_root(),
        block_0.message().hash_tree_root()
    );

    context.on_block_not_descending_from_finalized(&block_1);
    context.on_acceptable_block(&block_5);
}

// Based on the test `ffg_case_01` from Lighthouse.
// The name is taken from Prysm. It's called `TestFFGUpdates_OneBranch` there.
//
// A chain with just 4 blocks cannot finalize epoch 1. The 2-block finalization rules
// (rule 2 and rule 4) require the previous checkpoint to have been finalized in its own epoch.
// However, `process_justification_and_finalization` is not run in epoch 1.
// We use finalization rule 4 to finalize epoch 2 instead.
// We could also finalize epoch 1 using finalization rule 3, but that would require 5 blocks.
#[test]
fn lighthouse_ffg_updates_one_branch() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.block_justifying_current_epoch(&state_0, 2, H256::default());
    let (block_2, state_2) = context.block_justifying_current_epoch(&state_1, 3, H256::default());
    let (block_3, _) = context.empty_block(&state_2, start_of_epoch(4), H256::default());

    context.on_slot(start_of_epoch(4));

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });
}

//   0
//  / \
// 1   2  blocks at the start of epoch 2,
// |   |  with attestations justifying block 0 in epoch 1
// |   |
// 7   8  blocks at the start of epoch 3,
// |   |  with attestations justifying blocks 1 and 2 in epoch 2
// |   |
// 9  10  blocks at the start of epoch 4,
//        causing attestations added by blocks 7 and 8 to be processed
//
// Based on the `ffg_case_02` test from Lighthouse.
// The name is taken from Prysm. It's called `TestFFGUpdates_TwoBranches` there.
//
// Blocks 3 to 6 in the original test serve no purpose and have been removed.
#[test]
fn lighthouse_ffg_updates_two_branches_starting_with_lower_in_a_future_slot() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(0));
    let (block_2, state_2) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(2));
    let (block_7, state_7) = context.block_justifying_previous_epoch(&state_1, 3, H256::default());
    let (block_8, state_8) = context.block_justifying_previous_epoch(&state_2, 3, H256::default());
    let (block_9, _) = context.empty_block(&state_7, start_of_epoch(4), H256::default());
    let (block_10, _) = context.empty_block(&state_8, start_of_epoch(4), H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    context.on_slot(start_of_epoch(4));

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_requested_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_7);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_requested_block(&block_8);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 4,
    });

    context.on_acceptable_block(&block_9);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_requested_block(&block_10);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 6,
    });
}

//   0
//  / \
// 1   2  blocks at the start of epoch 2,
// |   |  with attestations justifying block 0 in epoch 1
// |   |
// 7   8  blocks at the start of epoch 3,
// |   |  with attestations justifying blocks 1 and 2 in epoch 2
// |   |
// 9  10  blocks at the start of epoch 4,
//        causing attestations added by blocks 7 and 8 to be processed
//
// Based on the `ffg_case_02` test from Lighthouse.
// The name is taken from Prysm. It's called `TestFFGUpdates_TwoBranches` there.
//
// Blocks 3 to 6 in the original test serve no purpose and have been removed.
#[test]
fn lighthouse_ffg_updates_two_branches_starting_with_higher_in_a_future_slot() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(0));
    let (block_2, state_2) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(2));
    let (block_7, state_7) = context.block_justifying_previous_epoch(&state_1, 3, H256::default());
    let (block_8, state_8) = context.block_justifying_previous_epoch(&state_2, 3, H256::default());
    let (block_9, _) = context.empty_block(&state_7, start_of_epoch(4), H256::default());
    let (block_10, _) = context.empty_block(&state_8, start_of_epoch(4), H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    context.on_slot(start_of_epoch(4));

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_requested_block(&block_1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_8);

    context.assert_status(Status {
        head: &block_8,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_requested_block(&block_7);

    context.assert_status(Status {
        head: &block_8,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 4,
    });

    context.on_acceptable_block(&block_10);

    context.assert_status(Status {
        head: &block_10,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_requested_block(&block_9);

    context.assert_status(Status {
        head: &block_10,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 6,
    });
}

//   0
//  / \
// 1   2  blocks at the start of epoch 2,
// |   |  with attestations justifying block 0 in epoch 1
// |   |
// 7   8  blocks at the start of epoch 3,
// |   |  with attestations justifying blocks 1 and 2 in epoch 2
// |   |
// 9  10  blocks at the start of epoch 4,
//        causing attestations added by blocks 7 and 8 to be processed
//
// Based on the `ffg_case_02` test from Lighthouse.
// The name is taken from Prysm. It's called `TestFFGUpdates_TwoBranches` there.
//
// Blocks 3 to 6 in the original test serve no purpose and have been removed.
#[test]
fn lighthouse_ffg_updates_two_branches_starting_with_lower_in_real_time() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(0));
    let (block_2, state_2) =
        context.block_justifying_previous_epoch(&state_0, 2, H256::repeat_byte(2));
    let (block_7, state_7) = context.block_justifying_previous_epoch(&state_1, 3, H256::default());
    let (block_8, state_8) = context.block_justifying_previous_epoch(&state_2, 3, H256::default());
    let (block_9, _) = context.empty_block(&state_7, start_of_epoch(4), H256::default());
    let (block_10, _) = context.empty_block(&state_8, start_of_epoch(4), H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_slot(start_of_epoch(2));

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_requested_block(&block_2);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_slot(start_of_epoch(3));

    context.on_acceptable_block(&block_7);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_requested_block(&block_8);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 1,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 4,
    });

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_block(&block_9);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_requested_block(&block_10);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 6,
    });
}

// Based on the `no_votes` test from Lighthouse.
#[test]
fn lighthouse_no_votes() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());
    let (block_4, state_4) = context.block_justifying_current_epoch(&state_2, 2, H256::default());
    let (block_5, state_5) = context.empty_block(&state_4, start_of_epoch(3), H256::default());
    let (block_6, _) = context.empty_block(&state_5, start_of_epoch(3) + 1, H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    context.on_slot(start_of_epoch(3) + 1);

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_block(&block_4);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 4,
    });

    context.on_acceptable_block(&block_5);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_block(&block_6);

    context.assert_status(Status {
        head: &block_6,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 4,
        unfinalized_block_count_total: 6,
    });
}

// ```text
// 0
//  \
//   \
//   |\
//   | 1
//   | |
//   2 |
//     |
//     3
//     |
//     4
//     |\
//     5 |
//     | |
//     7 6
//     |
//     8
//     |\
//     | \
//     |  \
//     9  10
//     |
//     11
//     |
//     12
//
// - 1 2 3 4  segments
// ```
//
// Based on the `votes` test from Lighthouse.
//
// The test is quite a bit different from the original one because we cannot arbitrarily alter the
// validators' balances or set the justified and finalized epochs.
//
// We use block 5 to deliver the attestations justifying epoch 2 and block 6 to process them, unlike
// the original, which pretends to process them with block 5. It appears to be impossible to both
// justify epoch 2 with block 5 and finalize the chain up to exactly block 4. We use block 11 along
// with one not present in the original test (block 12) to finalize the chain up to block 4.
#[test]
fn lighthouse_votes() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_0, 2, H256::default());
    let (block_3, state_3) = context.empty_block(&state_1, 3, H256::default());
    let (block_4, state_4) = context.empty_block(&state_3, 4, H256::default());
    let (block_5, state_5) =
        context.block_justifying_current_epoch(&state_4, 2, H256::repeat_byte(4));
    let (block_6, _) = context.empty_block(&state_4, start_of_epoch(3), H256::default());
    let (block_7, state_7) = context.empty_block(&state_5, start_of_epoch(3), H256::default());
    let (block_8, state_8) = context.empty_block(&state_7, start_of_epoch(3) + 1, H256::default());
    let (block_9, state_9) =
        context.empty_block(&state_8, start_of_epoch(3) + 2, H256::repeat_byte(1));
    let (block_10, state_10) =
        context.empty_block(&state_8, start_of_epoch(3) + 2, H256::repeat_byte(0));
    let (block_11, state_11) = context.block_justifying_current_epoch(&state_9, 3, H256::default());
    let (block_12, _) = context.empty_block(&state_11, start_of_epoch(4), H256::default());

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());
    assert!(block_5.message().hash_tree_root() < block_6.message().hash_tree_root());
    assert!(block_9.message().hash_tree_root() < block_10.message().hash_tree_root());

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });

    context.on_slot(start_of_epoch(1));

    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_singular_attestation(&state_1, 0, 0);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_singular_attestation(&state_2, 0, 1);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_slot(start_of_epoch(2));

    context.on_acceptable_singular_attestation(&state_3, 1, 0);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_singular_attestation(&state_3, 1, 1);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(2),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_acceptable_block(&block_4);

    context.assert_status(Status {
        head: &block_4,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 4,
    });

    context.on_slot(start_of_epoch(3));

    context.on_acceptable_block(&block_5);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 4,
        unfinalized_block_count_total: 5,
    });

    context.on_acceptable_block(&block_6);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 4,
        unfinalized_block_count_total: 6,
    });

    context.on_slot(start_of_epoch(4));

    context.on_acceptable_singular_attestation(&state_5, 3, 0);
    context.on_acceptable_singular_attestation(&state_5, 3, 1);

    context.assert_status(Status {
        head: &block_5,
        attesting_validators: Some(2),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 4,
        unfinalized_block_count_total: 6,
    });

    context.on_acceptable_requested_block(&block_7);

    context.assert_status(Status {
        head: &block_7,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 5,
        unfinalized_block_count_total: 7,
    });

    context.on_acceptable_block(&block_8);
    context.on_acceptable_block(&block_9);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 9,
    });

    context.on_slot(start_of_epoch(5));

    context.on_acceptable_singular_attestation(&state_9, 4, 0);
    context.on_acceptable_singular_attestation(&state_9, 4, 1);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(2),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 9,
    });

    context.on_acceptable_requested_block(&block_10);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(2),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 4,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 10,
    });

    context.on_acceptable_singular_attestation(&state_10, 4, 2);
    context.on_acceptable_singular_attestation(&state_10, 4, 3);

    context.assert_status(Status {
        head: &block_10,
        attesting_validators: Some(2),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 4,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 10,
    });

    context.on_acceptable_singular_attestation(&state_9, 4, 4);
    context.on_acceptable_singular_attestation(&state_9, 4, 5);

    context.assert_status(Status {
        head: &block_9,
        attesting_validators: Some(4),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 4,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 7,
        unfinalized_block_count_total: 10,
    });

    context.on_acceptable_block(&block_11);

    context.assert_status(Status {
        head: &block_11,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 4,
        unfinalized_block_count_in_fork: 5,
        unfinalized_block_count_total: 7,
    });

    context.on_acceptable_block(&block_12);

    context.assert_status(Status {
        head: &block_12,
        attesting_validators: Some(0),
        store_justified_epoch: 3,
        store_finalized_epoch: 2,
        fork_count_viable: 1,
        fork_count_total: 3,
        finalized_block_count: 4,
        unfinalized_block_count_in_fork: 6,
        unfinalized_block_count_total: 8,
    });
}

// This was added to reproduce an off-by-one bug in `Segment::iter_up_to`.
#[test]
fn controller_blocks_by_range_can_access_all_blocks_in_a_segment() {
    let mut context = Context::minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, _) = context.empty_block(&state_0, 1, H256::default());

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);

    let expected_blocks = [block_0, block_1];

    let actual_blocks = context
        .stored_blocks_by_range(GENESIS_SLOT..u64::MAX)
        .expect("arguments passed to stored_blocks_by_range are valid")
        .into_iter()
        .map(|block_with_root| match block_with_root.block {
            StoredBlock::Full(block) => block,
            StoredBlock::Blinded(_) => panic!("blocks in the fork choice store are never blinded"),
        });

    itertools::assert_equal(actual_blocks, expected_blocks);
}

#[test]
fn head_falls_back_to_previous_block_if_last_block_of_single_fork_is_invalidated() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 2,
    });

    context.on_notified_invalid_payload(&block_2, None);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });
}

#[test]
fn head_falls_back_to_justified_block_if_every_segment_is_invalidated() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, _) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_notified_invalid_payload(&block_1, None);

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });
}

// The [Optimistic Sync specification] says:
// > When a block transitions from `NOT_VALIDATED` -> `VALID`,
// > all *ancestors* of the block MUST also transition from `NOT_VALIDATED` -> `VALID`.
//
// [Optimistic Sync specification]: https://github.com/ethereum/consensus-specs/blob/a1e46d1ae47dd9d097725801575b46907c12a1f8/sync/optimistic.md#how-to-optimistically-import-blocks
#[test]
fn confirming_a_block_confirms_its_ancestors() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));

    let status = Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    };

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_status(status);
    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_2);

    context.assert_status(status);
    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));
}

// The [Optimistic Sync specification] says:
// > When a block transitions from `NOT_VALIDATED` -> `INVALIDATED`,
// > all *descendants* of the block MUST also transition from `NOT_VALIDATED` -> `INVALIDATED`.
//
// [Optimistic Sync specification]: https://github.com/ethereum/consensus-specs/blob/a1e46d1ae47dd9d097725801575b46907c12a1f8/sync/optimistic.md#how-to-optimistically-import-blocks
#[test]
fn invalidating_a_block_invalidates_its_descendants() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));

    context.on_notified_invalid_payload(&block_2, None);

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
}

// ```text
// 0
//  \
//   1      latest_valid_hash
//   |\
//   2 \    first invalid block
//   |\ \
//   3 | |  execution_block_hash
//     | |
//     4 |  block in another fork that should also be invalidated
//       |
//       5  block whose payload status should remain unknown
//
// - 1 2 3  segments
// ```
//
// See the following for how to determine the first invalid block:
// - [Optimistic Sync specification]
// - [Engine API specification]
//
// [Optimistic Sync specification]: https://github.com/ethereum/consensus-specs/blob/a1e46d1ae47dd9d097725801575b46907c12a1f8/sync/optimistic.md#how-to-apply-latestvalidhash-when-payload-status-is-invalid
// [Engine API specification]:      https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payload-validation
#[test]
fn all_descendants_of_first_invalid_block_are_invalidated() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));
    let (block_4, _) =
        context.block_with_payload(&state_2, 4, H256::default(), H256::repeat_byte(4));
    let (block_5, _) =
        context.block_with_payload(&state_1, 5, H256::default(), H256::repeat_byte(5));

    context.on_slot(block_5.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);
    context.on_acceptable_block(&block_5);

    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_5, Some(PayloadStatus::Optimistic));

    context.on_notified_invalid_payload(&block_3, Some(&block_1));

    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_5, Some(PayloadStatus::Optimistic));
}

// The execution engine syncs and only learns at `engine_forkchoiceUpdated` that 3 is invalid.
// The verdict must invalidate it the same way `engine_newPayload` would.
#[test]
fn forkchoice_updated_invalid_verdict_invalidates_payloads_after_latest_valid_hash() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_head(3, block_3.message().hash_tree_root());
    context.assert_head_optimistic(true);

    context.on_notified_invalid_fork_choice_update(&block_3, Some(&block_1));

    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_head(1, block_1.message().hash_tree_root());
}

// A second identical update would only be a redundant call to the execution engine.
// The update carries the root of the block, so the execution service can recognize
// a head that `engine_newPayload` has already answered INVALID.
#[test]
fn forkchoice_updated_is_sent_once_with_root_for_block_extending_canonical_chain() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    let head_1 = (
        H256::repeat_byte(1),
        Some(block_1.message().hash_tree_root()),
    );
    let head_2 = (
        H256::repeat_byte(2),
        Some(block_2.message().hash_tree_root()),
    );

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);

    assert_eq!(context.take_forkchoice_updated_heads(), [head_1]);

    context.on_acceptable_block(&block_2);

    assert_eq!(context.take_forkchoice_updated_heads(), [head_2]);
}

// ```text
// 0 - 1 - 2 - 3
// ```
//
// The execution engine answers INVALID for 3 with 1 as the latest valid payload.
// Updates after that must move the execution engine to 1, never back to 2 or 3.
#[test]
fn forkchoice_updated_invalid_verdict_is_followed_by_update_to_latest_valid_payload() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));

    let head_1 = (
        H256::repeat_byte(1),
        Some(block_1.message().hash_tree_root()),
    );
    let head_2 = (
        H256::repeat_byte(2),
        Some(block_2.message().hash_tree_root()),
    );
    let head_3 = (
        H256::repeat_byte(3),
        Some(block_3.message().hash_tree_root()),
    );

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    assert_eq!(
        context.take_forkchoice_updated_heads(),
        [head_1, head_2, head_3],
    );

    context.on_notified_invalid_fork_choice_update(&block_3, Some(&block_1));

    context.assert_head(1, block_1.message().hash_tree_root());

    assert_eq!(context.take_forkchoice_updated_heads(), [head_1]);
}

// No `latest_valid_hash` means only the head payload is known to be invalid.
#[test]
fn forkchoice_updated_invalid_verdict_without_latest_valid_hash_invalidates_head() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    context.assert_head(2, block_2.message().hash_tree_root());

    context.on_notified_invalid_fork_choice_update(&block_2, None);

    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_head(1, block_1.message().hash_tree_root());
}

// ```text
// 0
//  \
//   1    latest_valid_hash (0x00…00)
//   |\
//   2 |  merge transition block whose payload status is unknown
//     |
//     3  merge transition block whose payload is invalid
//     |
//     4  execution_block_hash
//
// - 1 2  segments
// ```
//
// See the following for how to determine the first invalid block:
// - [Optimistic Sync specification]
// - [Engine API specification]
//
// [Optimistic Sync specification]: https://github.com/ethereum/consensus-specs/blob/a1e46d1ae47dd9d097725801575b46907c12a1f8/sync/optimistic.md#how-to-apply-latestvalidhash-when-payload-status-is-invalid
// [Engine API specification]:      https://github.com/ethereum/execution-apis/blob/b7c5d3420e00648f456744d121ffbd929862924d/src/engine/paris.md#payload-validation
#[test]
fn payload_statuses_are_updated_if_latest_valid_hash_is_all_zeros() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, state_3) =
        context.block_with_payload(&state_1, 3, H256::default(), H256::repeat_byte(3));
    let (block_4, _) =
        context.block_with_payload(&state_3, 4, H256::default(), H256::repeat_byte(4));

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_acceptable_block(&block_4);

    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Optimistic));

    context.on_notified_invalid_payload(&block_4, Some(&block_1));

    context.assert_payload_status(&block_0, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Invalid));
}

#[test]
fn new_descendants_of_an_invalidated_block_are_immediately_invalidated() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, None);

    context.on_notified_invalid_payload(&block_1, None);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, None);

    context.on_ignorable_block(&block_2);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
}

// This was originally based on [`NoViableHeadDueToOptimisticSync`] in Hive.
// See [Hive pull request #637] for more information.
//
// Not restoring checkpoints is arguably a bug, but doing it correctly may be impossible.
// The [Optimistic Sync specification] treats this as an acceptable limitation. A more appropriate
// solution would be to never set the checkpoints to optimistic values and not expose the optimistic
// head, but that would break compatibility with Hive and the [Eth Beacon Node API specification].
//
// Note that the block that gets invalidated is not the justified block.
// The block justified between epochs 2 and 3 is the genesis block.
// The invalidated block is the one that delivers the attestations to justify it.
// Starting with `consensus-specs` version 1.3.0-rc.4, it also produces a new unrealized checkpoint.
//
// This version of the test should pass both before and after `consensus-specs` version 1.3.0-rc.4.
// Before version 1.3.0-rc.4, block 1 is not needed but block 3 is.
// Starting with version 1.3.0-rc.4, block 3 is no longer needed, but the store must be in epoch 3.
//
// Block 1 is in slot 17 to prevent it from being justified.
// The store is left without viable forks either way,
// but it's harder to tell if block 1 is justified.
//
// [`NoViableHeadDueToOptimisticSync`]: https://github.com/ethereum/hive/blob/53be3f712d23c7f56a4865848b73230341ed4fce/simulators/eth2/engine/scenarios.go#L1777-L2038
// [Hive pull request #637]:            https://github.com/ethereum/hive/pull/637
// [Optimistic Sync specification]:     https://github.com/ethereum/consensus-specs/blob/a1e46d1ae47dd9d097725801575b46907c12a1f8/sync/optimistic.md#helpers
// [Eth Beacon Node API specification]: https://github.com/ethereum/beacon-APIs/tree/94105bbb1fd35b54eb531d47f9498b8ccf3d17aa
#[test]
fn invalidating_a_block_does_not_restore_checkpoints_and_can_leave_all_forks_unviable() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, start_of_epoch(2) + 1, H256::default());
    let (block_2, state_2) = context.block_with_payload_justifying_current_epoch(
        &state_1,
        2,
        H256::default(),
        H256::repeat_byte(1),
    );
    let (block_3, _) = context.block_with_payload(
        &state_2,
        start_of_epoch(3),
        H256::default(),
        H256::repeat_byte(2),
    );

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 3,
        unfinalized_block_count_total: 3,
    });

    context.on_notified_invalid_payload(&block_2, None);

    // There is some disagreement on what the head should be when all forks are non-viable.
    // A strict interpretation of `consensus-specs` is that it should be the justified block.
    // <https://github.com/ethereum/hive/pull/637#issuecomment-1219219657> claims otherwise.
    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 2,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 1,
    });
}

#[test]
fn blocks_after_the_merge_are_optimistic_until_confirmation() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    context.assert_optimistic(&block_0, false);
    context.assert_optimistic(&block_1, true);
    context.assert_optimistic(&block_2, true);

    context.on_notified_valid_payload(&block_1);

    context.assert_optimistic(&block_0, false);
    context.assert_optimistic(&block_1, false);
    context.assert_optimistic(&block_2, true);

    context.on_notified_valid_payload(&block_2);

    context.assert_optimistic(&block_0, false);
    context.assert_optimistic(&block_1, false);
    context.assert_optimistic(&block_2, false);
}

#[test]
fn reorganizing_due_to_invalidation_sends_notifications_if_common_ancestor_is_finalized() {
    let graffiti = H256::repeat_byte(0);

    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, _) = context.block_with_payload(&state_0, 1, graffiti, H256::repeat_byte(1));
    let (block_2, _) = context.block_with_payload(&state_0, 2, graffiti, H256::repeat_byte(2));

    assert!(block_1.message().hash_tree_root() < block_2.message().hash_tree_root());

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 2,
    });

    context.on_notified_invalid_payload(&block_2, None);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });

    context.on_notified_invalid_payload(&block_1, None);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_0,
        attesting_validators: None,
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 0,
        unfinalized_block_count_total: 0,
    });
}

#[test]
fn reorganizing_due_to_invalidation_sends_notifications_if_common_ancestor_is_unfinalized() {
    let graffiti = H256::repeat_byte(6);

    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.block_with_payload(&state_1, 2, graffiti, H256::repeat_byte(2));
    let (block_3, _) = context.block_with_payload(&state_1, 3, graffiti, H256::repeat_byte(3));

    assert!(block_2.message().hash_tree_root() < block_3.message().hash_tree_root());

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_3,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 2,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 3,
    });

    context.on_notified_invalid_payload(&block_3, None);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_2,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 2,
        unfinalized_block_count_total: 2,
    });

    context.on_notified_invalid_payload(&block_2, None);

    context.assert_head_notification_sent();

    context.assert_status(Status {
        head: &block_1,
        attesting_validators: Some(0),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 2,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    });
}

#[test]
fn gloas_genesis_accepts_blocks_built_on_it() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_2);
}

// ```text
//   1  R, the head
//  /
// 0
//  \
//   15 S
// ```
//
// Validator 0 votes R in epoch 1, S in epoch 2 and R again in epoch 3.
// The epoch 3 vote arrives before the epoch 2 one.
// The repeated vote for R moves no weight, but it still makes the epoch 2 vote stale.
// The head must not depend on delivery order.
#[test]
fn repeated_vote_for_same_root_makes_older_votes_stale() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_r, state_r) = context.empty_block(&state_0, 1, H256::default());
    let (block_s, state_s) = context.empty_block(&state_0, 15, H256::default());

    context.on_slot(block_s.message().slot());
    context.on_acceptable_block(&block_r);
    context.on_acceptable_block(&block_s);

    context.on_slot(20);
    context.on_acceptable_singular_attestation(&state_r, 1, 0);
    context.assert_head(1, block_r.message().hash_tree_root());

    context.on_slot(30);
    context.on_acceptable_singular_attestation(&state_r, 3, 0);
    context.on_acceptable_singular_attestation(&state_s, 2, 0);
    context.assert_head(1, block_r.message().hash_tree_root());
}

// The same slashing arrives twice, e.g. via gossip and then in a block.
// The slashed validator's vote must be removed once, not once per copy.
#[test]
fn repeated_attester_slashing_removes_vote_once() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    context.on_slot(start_of_epoch(2));
    context.on_acceptable_singular_attestation(&state_1, 1, 0);
    context.on_acceptable_singular_attestation(&state_1, 1, 1);

    let attestation_data = |beacon_block_root| AttestationData {
        beacon_block_root,
        target: Checkpoint {
            epoch: 1,
            ..Checkpoint::default()
        },
        ..AttestationData::default()
    };

    let indexed_attestation = |beacon_block_root| IndexedAttestation {
        attesting_indices: [0].try_into().expect("length is under maximum"),
        data: attestation_data(beacon_block_root),
        ..IndexedAttestation::default()
    };

    let attester_slashing = Phase0AttesterSlashing {
        attestation_1: indexed_attestation(H256::repeat_byte(1)),
        attestation_2: indexed_attestation(H256::repeat_byte(2)),
    };

    let expected_status = || Status {
        head: &block_1,
        attesting_validators: Some(1),
        store_justified_epoch: 0,
        store_finalized_epoch: 0,
        fork_count_viable: 1,
        fork_count_total: 1,
        finalized_block_count: 1,
        unfinalized_block_count_in_fork: 1,
        unfinalized_block_count_total: 1,
    };

    context.on_test_attester_slashing(attester_slashing.clone().into(), BlsSetting::Ignored);
    context.assert_status(expected_status());

    context.on_test_attester_slashing(attester_slashing.into(), BlsSetting::Ignored);
    context.assert_status(expected_status());
}

// ```text
//   / 1a
// 0
//   \ 1b
// ```
//
// 1a and 1b have the same proposer and slot.
// Only the first of them received on gossip is imported and forwarded.
#[test]
fn gossip_ignores_second_block_of_proposer_in_slot() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1a, _) = context.empty_block(&state_0, 1, H256::repeat_byte(1));
    let (block_1b, _) = context.empty_block(&state_0, 1, H256::repeat_byte(2));

    context.on_slot(1);

    context.on_acceptable_block(&block_1a);
    context.on_ignorable_block(&block_1b);

    context.assert_head(1, block_1a.message().hash_tree_root());
}

// Advancing the parent state to the block's slot costs slot and epoch processing,
// and the result is cached. Anyone can send unsigned blocks for many slots.
// They must be rejected before the state is advanced.
#[test]
fn unsigned_block_is_rejected_before_parent_state_is_advanced() {
    let mut context = Context::minimal();

    let (genesis, state_0) = context.genesis();
    let genesis_root = genesis.message().hash_tree_root();
    let slot = start_of_epoch(2) + 1;
    let (block, _) = context.empty_block(&state_0, slot, H256::default());

    let with_proposer_index = |proposer_index| {
        let (message, _) = block.as_ref().clone().split();

        let BeaconBlock::Phase0(mut message) = message else {
            panic!("the minimal configuration starts in Phase 0");
        };

        message.proposer_index = proposer_index;

        Arc::new(BeaconBlock::Phase0(message).with_zero_signature())
    };

    context.on_slot(slot);

    // No such validator: rejected for good.
    context.on_rejected_block(&with_proposer_index(ValidatorIndex::MAX));
    context.assert_no_state_cached_at(genesis_root, slot);

    // A real validator without its signature: this copy is rejected.
    context.on_block_with_invalid_signature(&with_proposer_index(0));
    context.assert_no_state_cached_at(genesis_root, slot);

    context.on_acceptable_block(&block);
}

// A chain without blocks for longer than the usual slot processing limit is moved on only by its
// next block. The built-in validator finds the proposer in the head state at the current slot.
// Past the usual limit it advances the head state itself, as far as block production may.
// It keeps the result and passes it back, so each slot costs one slot of processing.
#[test]
fn stalled_head_state_is_advanced_past_the_usual_limit() -> anyhow::Result<()> {
    let mut context = Context::minimal();

    let (genesis, state_0) = context.genesis();
    let genesis_root = genesis.message().hash_tree_root();
    let slot = start_of_epoch(12);

    context.on_slot(slot + 1);

    let error = context
        .state_post_block(genesis_root, slot)
        .expect_err("the usual limit is 64 slots");

    assert!(matches!(
        error.downcast_ref(),
        Some(StateCacheError::StateFarBehind { .. }),
    ));

    let state = context.stalled_head_state(slot, None)?;
    assert_eq!(state.slot(), slot);

    // The kept state is used: at its own slot it comes back as is.
    let again = context.stalled_head_state(slot, Some(state.clone_arc()))?;
    assert!(Arc::ptr_eq(&again, &state));

    // Continuing from the kept state gives the same state as starting over.
    let continued = context.stalled_head_state(slot + 1, Some(state))?;
    let from_scratch = context.stalled_head_state(slot + 1, None)?;
    assert_eq!(continued.slot(), slot + 1);
    assert_eq!(
        SszHash::hash_tree_root(&*continued),
        SszHash::hash_tree_root(&*from_scratch),
    );

    // A kept state of another head is not continued.
    let (other_block, other_state) = context.empty_block(&state_0, 1, H256::default());
    assert_ne!(other_block.message().hash_tree_root(), genesis_root);
    let not_continued = context.stalled_head_state(slot + 1, Some(other_state))?;
    assert_eq!(
        not_continued.hash_tree_root(),
        from_scratch.hash_tree_root()
    );

    // Block production may not go further either.
    let error = context
        .stalled_head_state(slot + 100 * 32 * 2, None)
        .expect_err("block production allows 100 times `max_empty_slots`");

    assert!(matches!(
        error.downcast_ref(),
        Some(StateCacheError::StateFarBehind { .. }),
    ));

    Ok(())
}

// A vote cast in the slot of its block, or before Gloas, counts only toward the block's pending
// node. A later Gloas vote for the same block and payload counts toward its empty or full node too.
// Without that weight, voting elsewhere later would take away weight that was never added.
#[test]
fn post_gloas_vote_for_the_same_pre_gloas_block_counts_toward_its_empty_node() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let block_root = block_1.message().hash_tree_root();

    assert_eq!(block_1.phase(), Phase::Fulu);

    context.on_slot(start_of_epoch(1) - 1);
    context.on_acceptable_block(&block_1);

    // A validator whose epoch 0 vote comes after the block's slot.
    let (validator_index, pre_gloas_vote, pre_gloas_subnet) = (0..64)
        .map(|validator_index| {
            let (vote, subnet_id) =
                context.single_attestation_signed_by(&state_1, 0, validator_index, validator_index);
            (validator_index, vote, subnet_id)
        })
        .find(|(_, vote, _)| vote.data().slot > 1)
        .expect("some validator should attest after slot 1 in epoch 0");

    assert!(matches!(
        context.on_gossip_attestation(pre_gloas_vote, pre_gloas_subnet),
        Some(P2pMessage::Accept(_)),
    ));

    let (pending, empty, _) = context
        .stored_attesting_balances(block_root)
        .expect("block 1 should be unfinalized");

    assert!(pending > 0);
    assert_eq!(empty, 0);

    // The same validator in epoch 1, again for block 1 and without its payload.
    context.on_slot(start_of_epoch(2) - 1);
    context.on_acceptable_singular_attestation(&state_1, 1, validator_index);
    context.on_slot(start_of_epoch(2));

    assert_eq!(
        context.stored_attesting_balances(block_root),
        Some((pending, pending, 0)),
    );
}

// A rejected root is remembered so its descendants are rejected too.
// Anyone can add roots by sending invalid blocks, so they are forgotten once finalized.
#[test]
fn rejected_block_roots_are_forgotten_after_finalization() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, _) = context.empty_block(&state_0, 1, H256::default());
    let (block_4, state_4) = context.empty_block(&state_0, start_of_epoch(2), H256::default());
    let (block_5, state_5) = context.block_justifying_current_epoch(&state_4, 2, H256::default());
    let (block_6, _) = context.block_justifying_current_epoch(&state_5, 3, H256::default());

    let config = Config::minimal();

    let resigned = |block: &Arc<SignedBeaconBlock<Minimal>>,
                    edit: &dyn Fn(&mut Phase0BeaconBlock<Minimal>)| {
        let (message, _) = block.as_ref().clone().split();

        let BeaconBlock::Phase0(mut message) = message else {
            panic!("the minimal configuration starts in Phase 0");
        };

        edit(&mut message);

        let secret_key = interop::secret_key(message.proposer_index);
        let message = BeaconBlock::Phase0(message);
        let signature = message.sign(&config, &state_0, &secret_key).into();

        Arc::new(message.with_signature(signature))
    };

    // Not the expected proposer: the block is invalid and its root is remembered.
    let invalid_block = resigned(&block_1, &|message| {
        message.proposer_index = (message.proposer_index + 1) % state_0.validators().len_u64();
    });
    let invalid_root = invalid_block.message().hash_tree_root();

    let child_of_invalid = |slot| {
        let (block, _) = context.empty_block(&state_0, slot, H256::default());
        resigned(&block, &|message| message.parent_root = invalid_root)
    };

    let early_child = child_of_invalid(2);
    let late_child = child_of_invalid(start_of_epoch(6));

    context.on_slot(2);
    context.on_rejected_block(&invalid_block);
    context.on_rejected_block(&early_child);

    context.on_slot(start_of_epoch(6));
    context.on_acceptable_block(&block_4);
    context.on_acceptable_block(&block_5);
    context.on_acceptable_block(&block_6);

    context.assert_finalized_checkpoint(Checkpoint {
        epoch: 2,
        root: block_4.message().hash_tree_root(),
    });

    // The root was rejected before the finalized slot. A child is now merely waiting for it.
    context.on_block_with_unknown_parent(&late_child);
}

// From Fulu the parent state names the proposers of its epoch and the next one.
// A block signed by another validator is rejected before the parent state is advanced.
// Anyone with one validator key could otherwise make the node advance and cache many states.
#[test]
fn block_from_unexpected_proposer_is_rejected_before_parent_state_is_advanced() {
    let mut context = Context::fulu_minimal();

    let (genesis, state_0) = context.genesis();
    let genesis_root = genesis.message().hash_tree_root();
    let slot = start_of_epoch(1) + 1;
    let (block, _) = context.empty_block(&state_0, slot, H256::default());

    let (message, _) = block.as_ref().clone().split();

    let BeaconBlock::Fulu(mut message) = message else {
        panic!("the configuration starts in Fulu");
    };

    let other_validator = (message.proposer_index + 1) % state_0.validators().len_u64();

    message.proposer_index = other_validator;

    let message = BeaconBlock::Fulu(message);
    let signature = message
        .sign(
            &Config::minimal().start_and_stay_in(Phase::Fulu),
            &state_0,
            &interop::secret_key(other_validator),
        )
        .into();
    let block_from_other_validator = Arc::new(message.with_signature(signature));

    context.on_slot(slot);

    context.on_rejected_block(&block_from_other_validator);
    context.assert_no_state_cached_at(genesis_root, slot);

    context.on_acceptable_block(&block);
}

// ```text
// 0 - 1 - 2 - 3
// ```
//
// The execution engine finds the payload of 1 invalid before 1 is imported.
// 1 and its descendants are ignored, not rejected: the peers that sent or served them are not at
// fault.
#[test]
fn gossip_ignores_block_with_invalid_payload_and_its_child() {
    let mut context = Context::bellatrix_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, state_2) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));
    let (block_3, _) =
        context.block_with_payload(&state_2, 3, H256::default(), H256::repeat_byte(3));

    context.on_slot(block_3.message().slot());

    context.on_notified_invalid_payload(&block_1, None);

    context.on_ignorable_block(&block_1);
    context.on_ignorable_block(&block_2);

    // Descendants are ignored too, rather than waiting for a parent that will never be imported.
    context.on_ignorable_block(&block_3);

    // A peer serving them by request is not penalized either.
    context.on_unimportable_requested_block_without_penalty(&block_2);
    context.on_unimportable_requested_block_without_penalty(&block_3);

    context.assert_head(0, block_0.message().hash_tree_root());
}

// A child of an invalid-payload block is remembered so its own children are ignored.
// One whose signature could not be checked is ignored without being remembered.
// Otherwise anyone could add roots without a penalty.
#[test]
fn unsigned_child_of_block_with_invalid_payload_is_not_remembered() {
    let mut context = Context::bellatrix_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_2, _) =
        context.block_with_payload(&state_1, 2, H256::default(), H256::repeat_byte(2));

    // No such validator, so the signature cannot be checked.
    let (message, _) = block_2.as_ref().clone().split();
    let BeaconBlock::Bellatrix(mut message) = message else {
        panic!("the configuration starts in Bellatrix");
    };
    message.proposer_index = ValidatorIndex::MAX;
    let unsigned_child = Arc::new(BeaconBlock::Bellatrix(message).with_zero_signature());
    let unsigned_child_root = unsigned_child.message().hash_tree_root();

    let (grandchild_message, _) = block_2.as_ref().clone().split();
    let BeaconBlock::Bellatrix(mut grandchild_message) = grandchild_message else {
        panic!("the configuration starts in Bellatrix");
    };
    grandchild_message.slot = 3;
    grandchild_message.parent_root = unsigned_child_root;
    let proposer_index = grandchild_message.proposer_index;
    let grandchild_message = BeaconBlock::Bellatrix(grandchild_message);
    let signature = grandchild_message
        .sign(
            &Config::minimal().start_and_stay_in(Phase::Bellatrix),
            &state_1,
            &interop::secret_key(proposer_index),
        )
        .into();
    let grandchild = Arc::new(grandchild_message.with_signature(signature));

    context.on_slot(3);
    context.on_notified_invalid_payload(&block_1, None);
    context.on_ignorable_block(&block_1);
    context.on_ignorable_block(&unsigned_child);

    // The unsigned child was not remembered, so its child waits for it like any orphan.
    context.on_block_with_unknown_parent(&grandchild);
}

// ```text
// 0 - 1 - 2
// ```
//
// A block root does not cover the signature.
// Anyone can rewrap 1 with a bad signature and send it first.
// That copy is rejected, but it says nothing about the genuine 1.
// 2 arrives before the genuine 1 and must wait for it, not be rejected.
#[test]
fn block_with_invalid_signature_does_not_condemn_its_root() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());

    let (message_1, _) = block_1.as_ref().clone().split();
    let forged_block_1 = Arc::new(message_1.with_zero_signature());

    context.on_slot(block_2.message().slot());

    context.on_block_with_invalid_signature(&forged_block_1);
    context.on_block_with_unknown_parent(&block_2);
    context.on_acceptable_block(&block_1);
    context.assert_delayed_block_accepted();

    context.assert_head(2, block_2.message().hash_tree_root());
}

// Post-Gloas the execution engine judges a block's payload, not the block.
// The tests below check that a rejected payload only takes down what builds on it.
//
// Notation in the diagrams:
// - `-e-` child builds on the parent's empty node (skips the payload).
// - `-f-` child builds on the parent's full node (extends the payload).

// ```text
// 0 -e- 1 -e- 2
// ```
//
// Payload of 1 is rejected.
// 1 survives as an empty node. 2 never touched the payload, so it survives too.
#[test]
fn gloas_invalid_payload_spares_block_and_children_on_empty_node() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);

    context.assert_head(2, block_2.message().hash_tree_root());

    context.assert_execution_payload_envelope_present(&block_1, true);
    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_head(2, block_2.message().hash_tree_root());
    context.assert_execution_payload_envelope_present(&block_1, false);
    context.assert_execution_payload_envelope_present(&block_2, true);
    context.assert_execution_payload_envelope_persisted(&block_1, false);
    context.assert_execution_payload_envelope_persisted(&block_2, true);

    // A replacement envelope for 1 is not deduplicated against the rejected one.
    // It stays persisted while its own payload is being verified.
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.assert_execution_payload_envelope_present(&block_1, true);
    context.assert_execution_payload_envelope_persisted(&block_1, true);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_execution_payload_envelope_persisted(&block_1, true);
}

// ```text
// 0 -e- 1 -f- 2 -e- 3
// ```
//
// Payload of 1 is rejected.
// 2 extends that payload, so 2 is dead.
// 3 skips 2's payload but still builds on dead 2, so 3 is dead too.
// Head falls back to 1, and it has to be the empty node.
#[test]
fn gloas_invalid_payload_kills_children_on_full_node_and_their_descendants() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_2, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);
    context.on_acceptable_block(&block_3);

    context.assert_head(3, block_3.message().hash_tree_root());

    context.assert_execution_payload_envelope_present(&block_1, true);
    context.assert_execution_payload_envelope_present(&block_2, true);
    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_head(1, block_1.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
    context.assert_execution_payload_envelope_present(&block_1, false);
    context.assert_execution_payload_envelope_present(&block_2, false);

    // An envelope arriving for dead 2 does not revive it.
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_execution_payload_envelope_present(&block_2, false);
    context.assert_execution_payload_envelope_persisted(&block_2, false);
    context.assert_head(1, block_1.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
}

// ```text
// 0 -e- 1 -f- 2 -e- 3
// ```
//
// Same chain as above, but the rejection comes from `engine_forkchoiceUpdated`.
// Head 3 skips 2's payload, so the head payload sent is 1's.
// The verdict must find 1 by that payload and take down 2 and 3.
#[test]
fn gloas_forkchoice_updated_invalid_verdict_invalidates_the_block_carrying_the_head_payload() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_2, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_head(3, block_3.message().hash_tree_root());

    context.on_notified_invalid_fork_choice_update(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_head(1, block_1.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
}

// ```text
// 0 -e- 1 -e- 2
// ```
//
// The execution engine answers INVALID for 1's payload, which was sent as the head.
// 1 stays the head on its empty node, so later updates must send the payload 1 builds on.
// That is the genesis payload. No block was sent with it, so the updates carry no root.
#[test]
fn gloas_forkchoice_updated_after_invalid_head_payload_sends_payload_under_empty_node() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let payload_0_hash = block_1
        .message()
        .payload_bid()
        .expect("Gloas blocks have payload bids")
        .parent_block_hash;

    let payload_1_hash = envelope_1.message.payload.block_hash;

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    assert_eq!(
        context.take_forkchoice_updated_heads(),
        [
            (payload_0_hash, None),
            (payload_1_hash, Some(block_1.message().hash_tree_root())),
        ],
    );

    context.on_notified_invalid_fork_choice_update(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_head(1, block_1.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_head(2, block_2.message().hash_tree_root());

    assert_eq!(
        context.take_forkchoice_updated_heads(),
        [(payload_0_hash, None)],
    );
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// 2 is the head on its empty node, which rests on 1's payload.
// The update carries 1's root, so the execution service can recognize the payload
// if `engine_newPayload` has answered INVALID for it.
#[test]
fn gloas_forkchoice_updated_for_empty_node_carries_root_of_block_with_payload() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let payload_1_hash = envelope_1.message.payload.block_hash;

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.take_forkchoice_updated_heads();

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_head(2, block_2.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    assert_eq!(
        context.take_forkchoice_updated_heads(),
        [(payload_1_hash, Some(block_1.message().hash_tree_root()))],
    );
}

// ```text
// 0 -e- 1 -f- 2 -e- 3
// ```
//
// 3 is the head on its empty node, which rests on 1's payload two blocks down.
// The update carries 1's root, not that of 3's parent.
#[test]
fn gloas_forkchoice_updated_for_empty_node_carries_root_of_block_with_payload_past_empty_nodes() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_2, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let payload_1_hash = envelope_1.message.payload.block_hash;

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.take_forkchoice_updated_heads();

    context.on_slot(block_3.message().slot());
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_head(3, block_3.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    let head = (payload_1_hash, Some(block_1.message().hash_tree_root()));

    // One update for 2, then one for 3.
    assert_eq!(context.take_forkchoice_updated_heads(), [head, head]);
}

// ```text
// 0 -e- 1
// ```
//
// The execution engine rejects 1's payload after its envelope is applied.
// 1 stays in fork choice on its empty node.
// A vote saying 1's payload is present must be rejected.
#[test]
fn gloas_rejects_attestation_for_invalid_payload() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_head(1, block_1.message().hash_tree_root());

    context.on_slot(16);
    context.on_rejectable_singular_attestation_for_payload(&state_1, 1, 0);
    context.on_acceptable_singular_attestation(&state_1, 1, 1);
}

// Same chain, but the payload is valid. The same vote is accepted.
#[test]
fn gloas_accepts_attestation_for_valid_payload() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_slot(16);
    context.on_acceptable_singular_attestation_for_payload(&state_1, 1, 0);
}

// ```text
//       f- 2
//      /
// 0 -e- 1
//      \
//       e- 3
// ```
//
// Payload of 1 is rejected.
// The branch on the full node dies. The branch on the empty node takes over.
#[test]
fn gloas_invalid_payload_switches_head_to_sibling_on_empty_node() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));
    context.assert_head(3, block_3.message().hash_tree_root());
}

// ```text
// 0 -e- 1 -f- 2 -e- 4
//       |
//       e- 3
// ```
//
// Payload of 1 is rejected before 2, 3 and 4 arrive.
// Late blocks must get the same verdict as if they had been there all along.
// 3 skips the rejected payload and is accepted. 2 extends it, so 2 and 4 wait for a replacement.
#[test]
fn gloas_new_descendants_of_invalid_payload_inherit_the_right_status() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());
    let (block_4, _) = context.empty_block(&state_2, 4, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));

    context.on_block_delayed_until_payload(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_block_with_unknown_parent(&block_4);

    context.assert_payload_status(&block_2, None);
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_4, None);
    context.assert_head(3, block_3.message().hash_tree_root());
}

// ```text
// 0 -e- 1 -f- 2 -e- 4
//       |
//       e- 3
// ```
//
// Payload of 1 is rejected and 2 and 4 wait for a replacement, as above.
// The replacement envelope releases them before its own payload is verified.
// Its verdict validates the chain built on it.
#[test]
fn gloas_replacement_envelope_releases_descendants_of_invalid_payload() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());
    let (block_4, _) = context.empty_block(&state_2, 4, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Invalid));

    context.on_block_delayed_until_payload(&block_2);
    context.on_acceptable_block(&block_3);
    context.on_block_with_unknown_parent(&block_4);

    context.assert_payload_status(&block_2, None);
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_4, None);
    context.assert_head(3, block_3.message().hash_tree_root());

    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.assert_payload_envelope_needed(&block_2);
    context.assert_delayed_block_accepted();
    context.assert_payload_envelope_needed(&block_4);
    context.assert_delayed_block_accepted();

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Valid));
    context.assert_head(4, block_4.message().hash_tree_root());
}

// ```text
// 0 --- 1 ===== 8 -e- 9
// ```
//
// 1 is pre-Gloas and optimistic. 8 is the first Gloas block. 8 and 9 inherit the optimistic status.
// 8's payload is validated. That proves 1 too.
// 9 skips 8's payload, has none of its own, and builds on a validated chain, so it is valid too.
#[test]
fn gloas_blocks_without_payload_become_valid_when_chain_they_build_on_is_validated() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_8, state_8) = context.empty_block(&state_1, 8, H256::default());
    let (block_9, _) = context.empty_block(&state_8, 9, H256::default());

    assert_eq!(block_1.phase(), Phase::Fulu);
    assert_eq!(block_8.phase(), Phase::Gloas);

    let envelope_8 = context.execution_payload_envelope(&block_8, &state_8);

    context.on_slot(block_9.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_8);
    context.on_valid_execution_payload(&envelope_8, BlsSetting::Required, true);
    context.on_acceptable_block(&block_9);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_8, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_9, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_8);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_8, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_9, Some(PayloadStatus::Valid));
}

// ```text
// 0 --- 1 ===== 8 -e- 9
// ```
//
// 1 is pre-Gloas and optimistic. 8 is the first Gloas block.
// 8's payload is delivered but the execution engine has not ruled on it.
// 1's payload is validated.
// 8 waits for its own verdict. 9 skips 8's payload, so it rests on 1 and is valid.
#[test]
fn gloas_block_on_empty_node_of_unvalidated_payload_becomes_valid_with_payload_below() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_8, state_8) = context.empty_block(&state_1, 8, H256::default());
    let (block_9, _) = context.empty_block(&state_8, 9, H256::default());

    let envelope_8 = context.execution_payload_envelope(&block_8, &state_8);

    context.on_slot(block_9.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_8);
    context.on_valid_execution_payload(&envelope_8, BlsSetting::Required, true);
    context.on_acceptable_block(&block_9);

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_8, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_9, Some(PayloadStatus::Valid));
}

// ```text
// 0 --- 1 ===== 8 -f- 9
// ```
//
// Same as above, but 9 builds on 8's payload.
// 8's payload is still unvalidated, so 9 must stay optimistic.
#[test]
fn gloas_block_on_full_node_of_unvalidated_payload_stays_optimistic() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_8, state_8) = context.empty_block(&state_1, 8, H256::default());
    let (block_9, _) = context.empty_block_extending_parent_payload(&state_8, 9, H256::default());

    let envelope_8 = context.execution_payload_envelope(&block_8, &state_8);

    context.on_slot(block_9.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_block(&block_8);
    context.on_valid_execution_payload(&envelope_8, BlsSetting::Required, true);
    context.on_acceptable_block(&block_9);

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_8, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_9, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_8);

    context.assert_payload_status(&block_8, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_9, Some(PayloadStatus::Valid));
}

// ```text
//       f- 2
//      /
// 0 -e- 1
//      \
//       e- 3
// ```
//
// 1 inherits a valid status from genesis before its payload arrives.
// That status says nothing about 1's own payload.
// Once the payload is delivered, 1 waits for the execution engine's verdict.
// 2 builds on that payload and waits too. 3 skips it and stays valid.
#[test]
fn gloas_delivered_payload_is_optimistic_until_validated() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_3.message().slot());

    context.on_acceptable_block(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));

    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_acceptable_block(&block_3);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));

    // Duties on 1's empty node do not depend on its payload.
    context.assert_node_payload_status(&block_1, true, Some(PayloadStatus::Optimistic));
    context.assert_node_payload_status(&block_1, false, Some(PayloadStatus::Valid));

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Valid));
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// Both envelopes are persisted, 1's as timely. After a restart, replay restores both payloads and
// their timeliness. 2 builds on 1's payload, so it is only accepted if 1's envelope was replayed.
// Verdicts are not persisted, so 1 and 2 are optimistic after the restart, even 1, which was
// validated before it. 2 was never validated and must not come back valid.
// A verdict on 2 validates both.
#[test]
fn gloas_persisted_envelopes_are_replayed_at_restart() {
    assert_persisted_envelopes_are_replayed_at_restart(false);
}

// Same as above, but on a node that does not store payloads, so its envelopes are stored blinded.
// Replay gets blinded envelopes, so no payload is sent to the execution engine.
#[test]
fn gloas_persisted_blinded_envelopes_are_replayed_at_restart() {
    assert_persisted_envelopes_are_replayed_at_restart(true);
}

fn assert_persisted_envelopes_are_replayed_at_restart(blinded: bool) {
    let mut context = if blinded {
        Context::gloas_minimal_without_stored_payloads()
    } else {
        Context::gloas_minimal()
    };

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);

    context.on_slot(block_2.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_acceptable_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_notified_valid_payload(&block_1);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, false);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_present_timely(&block_1, true);
    context.assert_payload_present_timely(&block_2, false);
    context.assert_execution_payload_envelope_persisted(&block_1, true);
    context.assert_execution_payload_envelope_persisted(&block_2, true);

    context = context.restarted(vec![block_1.clone_arc(), block_2.clone_arc()]);

    context.assert_head(2, block_2.message().hash_tree_root());
    context.assert_payload_verified(&block_1, true);
    context.assert_payload_verified(&block_2, true);
    context.assert_payload_present_timely(&block_1, true);
    context.assert_payload_present_timely(&block_2, false);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_2);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Valid));
}

// ```text
// 0 -e- 1 -f- 2 -f- 3
//             |
//             e- 4
// ```
//
// 3's payload is rejected, and the execution engine names 1's payload as the latest valid one.
// 2's payload sits in between, so it is rejected too, along with 3 built on it.
// 4 skips 2's payload and rests on 1, so it stays valid.
#[test]
fn gloas_invalid_payload_with_older_latest_valid_hash_invalidates_payloads_in_between() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, state_3) =
        context.empty_block_extending_parent_payload(&state_2, 3, H256::default());
    let (block_4, _) = context.empty_block(&state_2, 4, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);
    let envelope_3 = context.execution_payload_envelope(&block_3, &state_3);

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);
    context.on_acceptable_block(&block_3);
    context.on_valid_execution_payload(&envelope_3, BlsSetting::Required, true);
    context.on_acceptable_block(&block_4);

    context.on_notified_valid_payload(&block_1);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Valid));

    context.on_notified_invalid_payload(&block_3, Some(&block_1));
    context.assert_payload_envelope_invalidated(&block_3);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Valid));
    context.assert_head(4, block_4.message().hash_tree_root());
}

// ```text
// 0 -e- 1 -f- 2 -e- 3 -f- 4
//             |
//             f- 5
// ```
//
// 4's payload is rejected, and the execution engine names 1's payload as the latest valid one.
// 3's payload sits in between, so it is rejected too, along with 4 built on it.
// 4's chain skips 2's payload, so the verdict says nothing about it.
// 2 and 5 built on its payload are untouched.
#[test]
fn gloas_invalid_payload_with_older_latest_valid_hash_skips_payloads_left_out() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, state_3) = context.empty_block(&state_2, 3, H256::default());
    let (block_4, state_4) =
        context.empty_block_extending_parent_payload(&state_3, 4, H256::default());
    let (block_5, _) = context.empty_block_extending_parent_payload(&state_2, 5, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);
    let envelope_3 = context.execution_payload_envelope(&block_3, &state_3);
    let envelope_4 = context.execution_payload_envelope(&block_4, &state_4);

    context.on_slot(block_5.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);
    context.on_acceptable_block(&block_3);
    context.on_valid_execution_payload(&envelope_3, BlsSetting::Required, true);
    context.on_acceptable_block(&block_4);
    context.on_valid_execution_payload(&envelope_4, BlsSetting::Required, true);
    context.on_acceptable_block(&block_5);

    context.on_notified_valid_payload(&block_1);
    context.on_notified_invalid_payload(&block_4, Some(&block_1));
    context.assert_payload_envelope_invalidated(&block_4);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Optimistic));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_5, Some(PayloadStatus::Optimistic));
}

// ```text
//       f- 2f
//      /
// 0 -e- 1
//      \
//       e- 2e
// ```
//
// 2f and 2e are proposals, not imported. The validator checks them right before signing.
// 1's payload is delivered, but the execution engine has not ruled on it.
// 2f extends that payload, so it must not be signed. Who built 2f's payload does not matter.
// 2e leaves it out and rests on genesis, so it can be signed.
// Once the verdict comes in, 2f can be signed too.
#[test]
fn gloas_proposal_extending_unvalidated_payload_is_not_signable_until_validated() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2f, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_2e, _) = context.empty_block(&state_1, 2, H256::repeat_byte(1));

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_2f.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.assert_extended_payload_status(&block_2f, Some(PayloadStatus::Optimistic));
    context.assert_extended_payload_status(&block_2e, Some(PayloadStatus::Valid));

    context.on_notified_valid_payload(&block_1);

    context.assert_extended_payload_status(&block_2f, Some(PayloadStatus::Valid));
    context.assert_extended_payload_status(&block_2e, Some(PayloadStatus::Valid));
}

// ```text
//             f- 3f
//            /
// 0 -e- 1 -f- 2
//            \
//             e- 3e
// ```
//
// 3f and 3e are proposals, not imported.
// 2's payload is rejected, and the execution engine names 1's payload as the latest valid one.
// 3f extends the rejected payload, so it must never be signed.
// 3e leaves it out and rests on 1, so it can be signed.
#[test]
fn gloas_proposal_extending_rejected_payload_is_not_signable() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3f, _) = context.empty_block_extending_parent_payload(&state_2, 3, H256::default());
    let (block_3e, _) = context.empty_block(&state_2, 3, H256::repeat_byte(1));

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);

    context.on_slot(block_3f.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);

    context.on_notified_valid_payload(&block_1);
    context.on_notified_invalid_payload(&block_2, Some(&block_1));
    context.assert_payload_envelope_invalidated(&block_2);

    context.assert_extended_payload_status(&block_3f, Some(PayloadStatus::Invalid));
    context.assert_extended_payload_status(&block_3e, Some(PayloadStatus::Valid));
}

// ```text
// 0 --- 1 ===== 8
// ```
//
// 1 is pre-Gloas and optimistic. 8 is a proposal for the first Gloas slot, not imported.
// A pre-Gloas parent has one node, so 8 extends 1's payload either way.
// It can only be signed once 1's payload is validated.
#[test]
fn gloas_first_proposal_on_unvalidated_pre_gloas_parent_is_not_signable_until_validated() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));
    let (block_8, _) = context.empty_block(&state_1, 8, H256::default());

    assert_eq!(block_1.phase(), Phase::Fulu);
    assert_eq!(block_8.phase(), Phase::Gloas);

    context.on_slot(block_8.message().slot());

    context.on_acceptable_block(&block_1);

    context.assert_extended_payload_status(&block_8, Some(PayloadStatus::Optimistic));

    context.on_notified_valid_payload(&block_1);

    context.assert_extended_payload_status(&block_8, Some(PayloadStatus::Valid));
}

// A Gloas-slot vote for a Fulu block with `index = 1`.
// The envelope it waits for never comes, so the vote is ignored at once.
// No envelope request goes out for it.
#[test]
fn gloas_full_vote_for_pre_gloas_block_is_ignored_without_requesting_envelope() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) =
        context.block_with_payload(&state_0, 1, H256::default(), H256::repeat_byte(1));

    assert_eq!(block_1.phase(), Phase::Fulu);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    context.on_slot(16);
    context.on_ignorable_singular_attestation_for_payload(&state_1, 1, 0);
}

// An envelope from too far in the future is ignored right away.
// Even if its block is unknown. No point asking peers for that block.
#[test]
fn gloas_envelope_from_far_future_is_ignored_before_looking_up_its_block() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_10, state_10) = context.empty_block(&state_1, 10, H256::default());

    let envelope_10 = context.execution_payload_envelope(&block_10, &state_10);

    context.on_slot(block_1.message().slot());

    // Sync records a requested envelope before fork choice sees it.
    // If p2p is not told to forget it, sync never fetches an envelope for the block again.
    let expected_identifier = PayloadEnvelopeIdentifier::from(envelope_10.as_ref());

    assert!(matches!(
        context.on_requested_execution_payload(&envelope_10, PeerId::random()),
        Some(P2pMessage::IgnoreWithReason(
            None,
            MutatorIgnoreReason::ExecutionPayloadEnvelopeIgnored {
                payload_envelope_identifier,
            },
        )) if payload_envelope_identifier == expected_identifier,
    ));

    // Gossipsub still needs the validation outcome.
    context.on_ignorable_execution_payload(&envelope_10, BlsSetting::Required);
}

// ```text
// 0 -e- 1
// ```
//
// 1 has a blob, and its columns have not arrived yet.
// Copies of 1's envelope with invalid signatures are rejected, not delayed until the columns.
// They do not replace the genuine envelope, whether they arrive before it or after.
// Neither does a signed envelope whose payload does not match its block hash.
// Once the columns arrive, the genuine envelope is applied.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_invalid_envelopes_do_not_replace_envelope_delayed_until_data() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = gloas_block_with_zero_blob(&context, &state_0, 1);

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let mut unsigned_envelope = envelope_1.as_ref().clone();
    unsigned_envelope.signature = block_1.signature();

    let mut forged_envelope = envelope_1.as_ref().clone();
    forged_envelope.message.payload.gas_used += 1;

    let unsigned_envelope = Arc::new(unsigned_envelope);
    let forged_envelope = Arc::new(forged_envelope);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    context.on_rejected_execution_payload(&unsigned_envelope, BlsSetting::Required);
    context.on_rejected_execution_payload(&forged_envelope, BlsSetting::Required);

    context.on_acceptable_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    context.on_rejected_execution_payload(&unsigned_envelope, BlsSetting::Required);
    context.on_rejected_execution_payload(&forged_envelope, BlsSetting::Required);
    context.on_gossip_execution_payload_with_invalid_block_hash(&envelope_1);

    context.on_duplicate_of_delayed_execution_payload(&envelope_1, BlsSetting::Required);

    accept_columns_of_zero_blob(
        &mut context,
        &block_1,
        0..<Minimal as Preset>::NumberOfColumns::U64,
    )
    .await;

    context.assert_retried_execution_payload_outcome_not_reported();
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
}

// ```text
// 0 -e- 1
// ```
//
// 1 has a blob, and enough of its columns for reconstruction have arrived before its envelope.
// The envelope is delayed, not validated over and over until the columns are reconstructed.
// `Controller::wait_for_tasks` would never return if it were.
// Its outcome is reported once, and so is that of its duplicate.
// It is not reported again when the envelope is retried.
// Reconstruction is started again if it fails.
// Once the other columns arrive, the envelope is applied.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_envelope_is_delayed_until_data_columns_are_reconstructed() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = gloas_block_with_zero_blob(&context, &state_0, 1);

    let block_1_root = block_1.message().hash_tree_root();
    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let column_count = <Minimal as Preset>::NumberOfColumns::U64;

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.assert_forward_synced(true);

    accept_columns_of_zero_blob(&mut context, &block_1, 0..column_count / 2).await;

    assert!(!context.is_sidecars_construction_started(block_1_root));

    context.on_acceptable_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    assert!(context.is_sidecars_construction_started(block_1_root));

    context.on_duplicate_of_delayed_execution_payload(&envelope_1, BlsSetting::Required);

    context.on_failed_reconstruction(block_1_root).await;

    assert!(context.is_sidecars_construction_started(block_1_root));

    accept_columns_of_zero_blob(&mut context, &block_1, column_count / 2..column_count).await;

    context.assert_retried_execution_payload_outcome_not_reported();
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);

    // There is nothing left to reconstruct.
    context.on_failed_reconstruction(block_1_root).await;

    assert!(!context.is_sidecars_construction_started(block_1_root));
}

// ```text
// 0 -e- 1
// ```
//
// 1 has a blob, and its columns have not arrived yet.
// An envelope is rejected if its signature or block hash is invalid.
// Neither is checked again for an envelope that has already passed verification.
// Its data is still checked.
#[test]
fn gloas_verified_envelope_is_not_verified_again() {
    use ExecutionPayloadEnvelopeVerificationStatus::{Unverified, Verified};

    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = gloas_block_with_zero_blob(&context, &state_0, 1);

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let mut unsigned_envelope = envelope_1.as_ref().clone();
    unsigned_envelope.signature = block_1.signature();

    let unsigned_envelope = Arc::new(unsigned_envelope);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    // The block hashes of factory envelopes are only checked for origins like these.
    let gossip = ExecutionPayloadEnvelopeOrigin::Gossip(GossipId::default());
    let test = ExecutionPayloadEnvelopeOrigin::Test(BlsSetting::Required);

    for (envelope, origin) in [(&unsigned_envelope, &test), (&envelope_1, &gossip)] {
        context
            .validate_execution_payload(envelope, origin, Unverified)
            .expect_err("unverified envelope should be rejected");

        assert!(matches!(
            context.validate_execution_payload(envelope, origin, Verified),
            Ok(ExecutionPayloadEnvelopeAction::DelayUntilData(_, _)),
        ));
    }
}

// ```text
// 0 -e- 1
// ```
//
// 1 has a blob. Its envelope arrives before any of its columns and is delayed until data.
// Reconstruction is started once enough columns for it arrive, not only when an envelope does.
// Once the other columns arrive, the envelope is applied.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_reconstruction_starts_when_enough_columns_arrive_for_delayed_envelope() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = gloas_block_with_zero_blob(&context, &state_0, 1);

    let block_1_root = block_1.message().hash_tree_root();
    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let column_count = <Minimal as Preset>::NumberOfColumns::U64;

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.assert_forward_synced(true);

    context.on_acceptable_execution_payload(&envelope_1, BlsSetting::Required, true);

    accept_columns_of_zero_blob(&mut context, &block_1, 0..column_count / 2 - 1).await;

    assert!(!context.is_sidecars_construction_started(block_1_root));

    accept_columns_of_zero_blob(
        &mut context,
        &block_1,
        column_count / 2 - 1..column_count / 2,
    )
    .await;

    assert!(context.is_sidecars_construction_started(block_1_root));
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    accept_columns_of_zero_blob(&mut context, &block_1, column_count / 2..column_count).await;

    context.assert_retried_execution_payload_outcome_not_reported();
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
}

// ```text
// 0 -e- 1
// ```
//
// 1 has a blob, and its columns have not arrived yet.
// Its envelope arrives from an origin that sends no events and is delayed until data.
// Envelopes from tests stand in for ones fetched by root, whose block hashes the factory can't fake.
// The same envelope then arrives from an origin that sends events, our own in this case.
// The delayed envelope takes that origin, so events are sent once it is applied.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_envelope_delayed_until_data_takes_origin_of_duplicate_that_sends_events() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = gloas_block_with_zero_blob(&context, &state_0, 1);

    let block_1_root = block_1.message().hash_tree_root();
    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.assert_head_v2_events(&[(block_1_root, PayloadPresence::Empty, false)]);

    context.on_acceptable_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_own_execution_payload(&envelope_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
    context.assert_head_v2_events(&[]);

    accept_columns_of_zero_blob(
        &mut context,
        &block_1,
        0..<Minimal as Preset>::NumberOfColumns::U64,
    )
    .await;

    context.assert_retried_execution_payload_outcome_not_reported();
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
    context.assert_head_v2_events(&[(block_1_root, PayloadPresence::Full, true)]);
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope has an invalid signature and arrives before 1, so it is delayed until 1 arrives.
// Its signature has not been checked yet, so the envelope is rejected once 1 arrives.
// The genuine envelope is still accepted after that.
#[test]
fn gloas_envelope_delayed_until_block_is_verified_when_retried() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let mut unsigned_envelope = envelope_1.as_ref().clone();
    unsigned_envelope.signature = block_1.signature();

    let unsigned_envelope = Arc::new(unsigned_envelope);

    context.on_slot(block_1.message().slot());

    context.on_execution_payload_delayed_until_block(
        &unsigned_envelope,
        BlsSetting::Required,
        false,
    );
    context.on_acceptable_block(&block_1);
    context.assert_delayed_execution_payload_rejected(&unsigned_envelope);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope arrives before the deadline but before 1, so it is delayed until 1 arrives.
// It keeps the timeliness it arrived with, so it is accepted and stored as timely once 1 arrives.
#[test]
fn gloas_envelope_delayed_until_block_keeps_its_timeliness() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());

    context.on_execution_payload_delayed_until_block(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_1);
    context.assert_delayed_execution_payload_accepted();

    context.assert_payload_verified(&block_1, true);
    context.assert_payload_present_timely(&block_1, true);
    context.assert_execution_payload_envelope_persisted(&block_1, true);
    context.assert_execution_payload_envelope_persisted_timely(&block_1, true);
}

fn zero_blob_kzg_commitment() -> KzgCommitment {
    // The commitment and proof of an all-zero blob are both the point at infinity.
    let mut point_at_infinity = KzgCommitment::zero();
    point_at_infinity.as_bytes_mut()[0] = 0xc0;
    point_at_infinity
}

// The anchor's payload is verified and no vote prefers either node.
// `get_payload_status_tiebreaker` then prefers the full node, which has no children.
// A child of the empty node must not become the head.
#[test]
fn gloas_child_of_empty_anchor_node_is_not_head_when_full_node_wins() {
    let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
    let pubkey_cache = Arc::new(PubkeyCache::default());

    let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)
        .expect("minimal configuration modified to start in Gloas is valid");

    let (anchor_block, anchor_state) = factory::empty_block(
        &config,
        &pubkey_cache,
        genesis_state,
        start_of_epoch(1),
        H256::default(),
    )
    .expect("block should be constructed successfully");

    let anchor_root = anchor_block.message().hash_tree_root();

    let mut context = Context::new(
        config,
        pubkey_cache,
        anchor_block.clone_arc(),
        anchor_state.clone_arc(),
        true,
        None,
    );

    let envelope = context.execution_payload_envelope(&anchor_block, &anchor_state);
    let (child, _) = context.empty_block(&anchor_state, start_of_epoch(1) + 1, H256::default());

    context.on_valid_execution_payload(&envelope, BlsSetting::Required, true);

    // The child arrives late, so it gets no proposer boost.
    context.on_slot(start_of_epoch(1) + 2);
    context.on_acceptable_block(&child);

    context.assert_head(start_of_epoch(1), anchor_root);
}

// With a child on each payload node of the anchor and no votes, the full node wins the tie.
// A higher block root on the empty side must not override that.
#[test]
fn gloas_block_root_does_not_break_tie_between_anchor_payload_nodes() {
    let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
    let pubkey_cache = Arc::new(PubkeyCache::default());

    let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)
        .expect("minimal configuration modified to start in Gloas is valid");

    let (anchor_block, anchor_state) = factory::empty_block(
        &config,
        &pubkey_cache,
        genesis_state,
        start_of_epoch(1),
        H256::default(),
    )
    .expect("block should be constructed successfully");

    let mut context = Context::new(
        config,
        pubkey_cache,
        anchor_block.clone_arc(),
        anchor_state.clone_arc(),
        true,
        None,
    );

    let envelope = context.execution_payload_envelope(&anchor_block, &anchor_state);
    let child_slot = start_of_epoch(1) + 1;

    let (full_child, _) =
        context.empty_block_extending_parent_payload(&anchor_state, child_slot, H256::default());

    let full_root = full_child.message().hash_tree_root();

    let empty_child = (0..=u8::MAX)
        .map(|byte| {
            context
                .empty_block(&anchor_state, child_slot, H256::repeat_byte(byte))
                .0
        })
        .find(|block| block.message().hash_tree_root() > full_root)
        .expect("some graffiti gives the empty child a higher root");

    context.on_valid_execution_payload(&envelope, BlsSetting::Required, true);

    // Both children arrive late, so neither gets proposer boost.
    context.on_slot(child_slot + 1);
    context.on_acceptable_block(&full_child);
    context.on_acceptable_requested_block(&empty_child);

    context.assert_head(child_slot, full_root);
}

// Like `gloas_child_of_empty_anchor_node_is_not_head_when_full_node_wins`, but a vote for the
// anchor's empty node makes it win. Its child is then the head.
#[test]
fn gloas_child_of_empty_anchor_node_is_head_when_empty_node_wins() {
    let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
    let pubkey_cache = Arc::new(PubkeyCache::default());

    let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)
        .expect("minimal configuration modified to start in Gloas is valid");

    let (anchor_block, anchor_state) = factory::empty_block(
        &config,
        &pubkey_cache,
        genesis_state,
        start_of_epoch(1),
        H256::default(),
    )
    .expect("block should be constructed successfully");

    let mut context = Context::new(
        config.clone_arc(),
        pubkey_cache.clone_arc(),
        anchor_block.clone_arc(),
        anchor_state.clone_arc(),
        true,
        None,
    );

    let envelope = context.execution_payload_envelope(&anchor_block, &anchor_state);
    let (child, _) = context.empty_block(&anchor_state, start_of_epoch(1) + 1, H256::default());

    context.on_valid_execution_payload(&envelope, BlsSetting::Required, true);

    context.on_slot(start_of_epoch(1) + 2);
    context.on_acceptable_block(&child);

    let voter = accessors::beacon_committee(&anchor_state, start_of_epoch(1) + 1, 0)
        .expect("the slot has a committee")
        .into_iter()
        .next()
        .expect("the committee is not empty");

    let (attestation, subnet_id) =
        factory::singular_attestation(&config, &pubkey_cache, anchor_state, 1, voter, false)
            .expect("attestation should be constructed successfully");

    assert_eq!(
        attestation.data().beacon_block_root,
        anchor_block.message().hash_tree_root(),
    );

    assert!(matches!(
        context.on_gossip_attestation(attestation, subnet_id),
        Some(P2pMessage::Accept(_)),
    ));

    context.assert_head(start_of_epoch(1) + 1, child.message().hash_tree_root());
}

// Proposer preferences for an unknown dependent block are queued before their signatures are checked.
// The queue is capped, and preferences for slots that have started are dropped every slot.
#[test]
fn gloas_proposer_preferences_delayed_until_block_are_capped() {
    let mut context = Context::gloas_minimal();

    let (_, _) = context.genesis();

    context.on_slot(1);

    let preferences = |proposal_slot, dependent_root_byte| {
        Arc::new(SignedProposerPreferences {
            message: ProposerPreferences {
                dependent_root: H256::repeat_byte(dependent_root_byte),
                proposal_slot,
                ..ProposerPreferences::default()
            },
            ..SignedProposerPreferences::default()
        })
    };

    let limit = 2 * 2 * <Minimal as Preset>::SlotsPerEpoch::USIZE;

    for byte in 1..=limit {
        let byte = u8::try_from(byte).expect("limit fits in u8");

        assert!(matches!(
            context.on_gossip_proposer_preferences(preferences(2, byte)),
            Some(P2pMessage::BlockNeeded(..)),
        ));
    }

    assert!(matches!(
        context.on_gossip_proposer_preferences(preferences(2, u8::MAX)),
        Some(P2pMessage::Ignore(_)),
    ));

    // Slot 2 has started, so the queued preferences are dropped.
    context.on_slot(2);
    context.drain_p2p_messages();

    assert!(matches!(
        context.on_gossip_proposer_preferences(preferences(3, u8::MAX)),
        Some(P2pMessage::BlockNeeded(..)),
    ));
}

// Payload attestation messages for an unknown block are queued before their signatures are checked.
// The queue is capped, and messages from earlier slots are dropped every slot.
#[test]
fn gloas_payload_attestation_messages_delayed_until_block_are_capped() {
    let mut context = Context::gloas_minimal();

    let (_, _) = context.genesis();

    context.on_slot(1);

    let message = |slot, validator_index| {
        Arc::new(PayloadAttestationMessage {
            validator_index,
            data: PayloadAttestationData {
                beacon_block_root: H256::repeat_byte(1),
                slot,
                ..PayloadAttestationData::default()
            },
            ..PayloadAttestationMessage::default()
        })
    };

    let limit = 2 * <Minimal as Preset>::PtcSize::U64;

    for validator_index in 0..limit {
        assert!(matches!(
            context.on_payload_attestation_message(message(1, validator_index)),
            Some(P2pMessage::PayloadEnvelopeNeeded(..)),
        ));

        context.drain_p2p_messages();
    }

    assert!(matches!(
        context.on_payload_attestation_message(message(1, limit)),
        Some(P2pMessage::Ignore(_)),
    ));

    context.on_slot(2);
    context.drain_p2p_messages();

    assert!(matches!(
        context.on_payload_attestation_message(message(2, 0)),
        Some(P2pMessage::PayloadEnvelopeNeeded(..)),
    ));

    context.drain_p2p_messages();
}

fn gloas_block_with_zero_blob(
    context: &Context<Minimal>,
    pre_state: &Arc<BeaconState<Minimal>>,
    slot: Slot,
) -> (Arc<SignedBeaconBlock<Minimal>>, Arc<BeaconState<Minimal>>) {
    let blob_kzg_commitments = ProgressiveList::try_from(vec![zero_blob_kzg_commitment()])
        .expect("progressive lists have no practical limit");

    context.empty_block_with_blob_kzg_commitments(
        pre_state,
        slot,
        H256::default(),
        blob_kzg_commitments,
    )
}

async fn accept_columns_of_zero_blob(
    context: &mut Context<Minimal>,
    block: &SignedBeaconBlock<Minimal>,
    indices: Range<ColumnIndex>,
) {
    for index in indices {
        let data_column_sidecar = DataColumnSidecar::Gloas(GloasDataColumnSidecar {
            index,
            column: ProgressiveList::try_from(vec![Box::default()])
                .expect("progressive lists have no practical limit"),
            kzg_proofs: ProgressiveList::try_from(vec![zero_blob_kzg_commitment()])
                .expect("progressive lists have no practical limit"),
            slot: block.message().slot(),
            beacon_block_root: block.message().hash_tree_root(),
        });

        assert!(matches!(
            context.on_data_column_sidecar(data_column_sidecar).await,
            Some(P2pMessage::Accept(_)),
        ));
    }
}

// ```text
// 0 -e- 1 -f- 2 -f- 3 -f- 4
// ```
//
// 4's payload is rejected, and the execution engine names 1's payload as the latest valid one.
// 2's and 3's payloads sit in between, so they are rejected too.
// Only the deepest of them is invalidated directly. The rest go with it as its descendants.
#[test]
fn gloas_invalid_payload_with_older_latest_valid_hash_invalidates_all_payloads_in_between() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) =
        context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, state_3) =
        context.empty_block_extending_parent_payload(&state_2, 3, H256::default());
    let (block_4, state_4) =
        context.empty_block_extending_parent_payload(&state_3, 4, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_2 = context.execution_payload_envelope(&block_2, &state_2);
    let envelope_3 = context.execution_payload_envelope(&block_3, &state_3);
    let envelope_4 = context.execution_payload_envelope(&block_4, &state_4);

    context.on_slot(block_4.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.on_acceptable_block(&block_2);
    context.on_valid_execution_payload(&envelope_2, BlsSetting::Required, true);
    context.on_acceptable_block(&block_3);
    context.on_valid_execution_payload(&envelope_3, BlsSetting::Required, true);
    context.on_acceptable_block(&block_4);
    context.on_valid_execution_payload(&envelope_4, BlsSetting::Required, true);

    context.on_notified_valid_payload(&block_1);
    context.on_notified_invalid_payload(&block_4, Some(&block_1));
    context.assert_payload_envelope_invalidated(&block_4);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Valid));
    context.assert_payload_status(&block_2, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_3, Some(PayloadStatus::Invalid));
    context.assert_payload_status(&block_4, Some(PayloadStatus::Invalid));
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// 1's envelope arrives and the head turns full.
// The execution engine has not ruled on 1's payload yet, so the head is optimistic.
// The envelope is our own, so a `head_v2` event goes out for the full head, optimistic.
// The verdict sends the head events again, no longer optimistic.
// 2 builds on 1's validated payload, so its `head_v2` event is not optimistic from the start.
#[test]
fn gloas_head_v2_events_are_sent_again_when_the_head_is_validated() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);
    context.assert_head_v2_events(&[(root_1, PayloadPresence::Empty, false)]);

    context.assert_head_optimistic(false);

    context.on_own_execution_payload(&envelope_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_head_v2_events(&[(root_1, PayloadPresence::Full, true)]);
    context.assert_head_optimistic(true);

    context.on_notified_valid_payload(&block_1);
    context.assert_head_v2_events(&[(root_1, PayloadPresence::Full, false)]);
    context.assert_head_optimistic(false);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);
    context.assert_head_v2_events(&[(root_2, PayloadPresence::Empty, false)]);
}

// ```text
// 0 --- 7
// ```
//
// 7 is the last pre-Gloas block. It arrives once the clock is already in the first Gloas slot.
// Its head events go out once its payload is validated.
// A pre-Gloas block embeds its payload, so its `head_v2` event reports it as full.
#[test]
fn gloas_head_v2_event_for_pre_gloas_head_reports_full_payload() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_7, state_7) = context.empty_block(&state_0, 7, H256::default());
    let (block_8, _) = context.empty_block(&state_7, 8, H256::default());

    assert_eq!(block_7.phase(), Phase::Fulu);
    assert_eq!(block_8.phase(), Phase::Gloas);

    let root_7 = block_7.message().hash_tree_root();

    context.on_slot(block_8.message().slot());

    context.on_acceptable_block(&block_7);
    context.on_notified_valid_payload(&block_7);
    context.assert_head_v2_events(&[(root_7, PayloadPresence::Full, false)]);
}

// ```text
// 0 --- 7
//   \
//    -- 8
// ```
//
// 7 is the last pre-Gloas block. 8 is the first Gloas block and arrives late, so it gets no boost.
// 7 stays the head.
// The event for a payload attestation to 8 is versioned by the phase of slot 8, not of the head.
#[test]
fn gloas_payload_attestation_event_is_versioned_by_its_slot() {
    let mut context = Context::gloas_at_epoch_1_minimal();

    let (_, state_0) = context.genesis();
    let (block_7, _) = context.empty_block(&state_0, 7, H256::default());
    let (block_8, state_8) = context.empty_block(&state_0, 8, H256::default());

    assert_eq!(block_7.phase(), Phase::Fulu);
    assert_eq!(block_8.phase(), Phase::Gloas);

    let root_7 = block_7.message().hash_tree_root();
    let root_8 = block_8.message().hash_tree_root();

    context.on_slot(block_7.message().slot());
    context.on_acceptable_block(&block_7);

    context.on_tick(Tick {
        slot: block_8.message().slot(),
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_8);
    context.assert_head(7, root_7);

    let payload_attestation = context.payload_attestation_message(&state_8, root_8, 8);

    assert!(matches!(
        context.on_payload_attestation_message(payload_attestation),
        Some(P2pMessage::Accept(_)),
    ));

    context.assert_payload_attestation_events(&[(root_8, Phase::Gloas)]);
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope comes from gossip with a block hash that does not match its payload.
// The factory's block hashes are placeholders, so its envelopes are exactly that.
// Gossip rejects it, and the head stays empty.
// The same envelope from a test checks the signature but not the block hash, and is accepted.
// That is the only difference from gossip, so the block hash check is what rejected it.
#[test]
fn gloas_gossip_envelope_with_invalid_block_hash_is_rejected() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    context.on_gossip_execution_payload_with_invalid_block_hash(&envelope_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);

    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope is accepted, then submitted again through the API.
// The identical envelope may be published again.
// An envelope for the same slot, block and builder with another signature or message may not.
#[test]
fn gloas_api_envelope_seen_before_is_publishable_only_if_identical() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let mut envelope_with_other_signature = envelope_1.as_ref().clone();
    envelope_with_other_signature.signature = SignatureBytes::default();
    let envelope_with_other_signature = Arc::new(envelope_with_other_signature);

    let mut envelope_with_other_message = envelope_1.as_ref().clone();
    envelope_with_other_message.message.parent_beacon_block_root = H256::repeat_byte(1);
    let envelope_with_other_message = Arc::new(envelope_with_other_message);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    assert_eq!(
        context
            .validate_api_execution_payload_for_gossip(&envelope_1)
            .ok(),
        Some(ValidationOutcome::Ignore(true)),
    );

    assert_eq!(
        context
            .validate_api_execution_payload_for_gossip(&envelope_with_other_signature)
            .ok(),
        Some(ValidationOutcome::Ignore(false)),
    );

    assert_eq!(
        context
            .validate_api_execution_payload_for_gossip(&envelope_with_other_message)
            .ok(),
        Some(ValidationOutcome::Ignore(false)),
    );
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope reaches the API before 1 does.
// It is not published, so the API must not report success.
#[test]
fn gloas_api_envelope_for_unknown_block_fails_gossip_validation() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());

    context
        .validate_api_execution_payload_for_gossip(&envelope_1)
        .expect_err("envelope for unknown block should fail gossip validation");
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope reaches the API with a block hash that does not match its payload.
// The factory's block hashes are placeholders, so its envelopes are exactly that.
// The checks before publishing include the block hash, so the envelope fails them.
#[test]
fn gloas_api_envelope_with_invalid_block_hash_fails_gossip_validation() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);

    let error = context
        .validate_api_execution_payload_for_gossip(&envelope_1)
        .expect_err("envelope with invalid block hash should fail gossip validation");

    assert!(matches!(
        error.downcast_ref(),
        Some(StoreError::<Minimal>::ExecutionPayloadBlockHashInvalid { .. }),
    ));
}

// ```text
// 0 -e- 1
// ```
//
// 1's envelope arrives and the head turns full.
// The execution engine has not ruled on 1's payload yet, so the head is optimistic.
// Then an attestation votes for 1 without its payload, and the head turns empty.
// The empty node rests on genesis, which is valid, so the head is no longer optimistic.
// 1's own payload is still waiting for its verdict.
#[test]
fn gloas_head_on_empty_node_of_unvalidated_payload_is_not_optimistic() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    context.on_slot(block_1.message().slot());

    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
    context.assert_head_optimistic(true);

    context.on_slot(16);
    context.on_acceptable_singular_attestation(&state_1, 1, 0);

    context.assert_head(1, block_1.message().hash_tree_root());
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_head_optimistic(false);
}

// ```text
// 0 -e- 1
//  \
//   e- 2
// ```
//
// 1's payload is delivered, but the execution engine has not ruled on it.
// 2 arrives on time and takes the head with proposer boost. Nothing in 2 is unvalidated.
// 2 has the larger root, so it keeps the head once the boost is gone.
// Then an attestation votes for 1 without its payload, and the head moves back to 1.
// 1's empty node rests on genesis, so the reorg is not optimistic and is sent at once.
// 1's own payload is still waiting for its verdict. It must not hold the reorg back.
#[test]
fn gloas_reorg_to_empty_node_of_unvalidated_payload_is_sent_at_once() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_0, 2, H256::repeat_byte(1));

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    assert!(root_1 < root_2);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_head(2, root_2);
    context.assert_chain_reorg_events(&[(root_2, false)]);

    context.on_slot(16);

    // Without votes or boost, the head is the larger root.
    context.assert_head(2, root_2);
    context.assert_chain_reorg_events(&[]);

    context.on_acceptable_singular_attestation(&state_1, 1, 0);

    context.assert_head(1, root_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_chain_reorg_events(&[(root_1, false)]);
}

// ```text
//       f- 2
//      /
// 0 -e- 1
//      \
//       e- 3
// ```
//
// 3's payload is delivered, but the execution engine has not ruled on it.
// 2 arrives on time and takes the head with proposer boost.
// 2 rests on 1's payload, which is unvalidated, so that reorg is held back.
// Then 1's payload is rejected. 2 dies and the head moves to 3's full node.
// 3's payload is unvalidated, so this reorg is held back too.
// The verdict on 3's payload sends it, no longer optimistic.
#[test]
fn gloas_reorg_to_full_node_of_unvalidated_payload_is_held_until_validated() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 3, H256::default());
    let (block_3, state_3) = context.empty_block(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);
    let envelope_3 = context.execution_payload_envelope(&block_3, &state_3);

    let root_3 = block_3.message().hash_tree_root();

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_slot(block_3.message().slot());
    context.on_acceptable_block(&block_3);
    context.on_valid_execution_payload(&envelope_3, BlsSetting::Required, true);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_head(3, block_2.message().hash_tree_root());
    context.assert_chain_reorg_events(&[]);

    context.on_notified_invalid_payload(&block_1, None);
    context.assert_payload_envelope_invalidated(&block_1);

    context.assert_head(2, root_3);
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
    context.assert_head_optimistic(true);
    context.assert_chain_reorg_events(&[]);

    context.on_notified_valid_payload(&block_3);

    context.assert_head_optimistic(false);
    context.assert_chain_reorg_events(&[(root_3, false)]);
}

// ```text
// 0 -e- 1
//  \
//   e- 2
// ```
//
// 1's payload is delivered, but the execution engine has not ruled on it.
// 2 arrives on time and takes the head with proposer boost.
// 1 has the larger root, so the head moves back to 1 once the boost is gone.
// Fork choice resolves it to 1's full node, which rests on 1's unvalidated payload.
// That reorg is held back.
// Then an attestation votes for 1 without its payload, and the head turns empty.
// The head block stays the same, but the head is no longer optimistic.
// That sends the held reorg, before 1's own payload gets its verdict.
#[test]
fn gloas_held_reorg_is_sent_when_the_head_turns_empty() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::repeat_byte(1));
    let (block_2, _) = context.empty_block(&state_0, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    assert!(root_1 > root_2);

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_head(2, root_2);
    context.assert_chain_reorg_events(&[(root_2, false)]);

    context.on_slot(3);

    context.assert_head(1, root_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_FULL);
    context.assert_head_optimistic(true);
    context.assert_chain_reorg_events(&[]);

    context.on_slot(16);
    context.on_acceptable_singular_attestation(&state_1, 1, 0);

    context.assert_head(1, root_1);
    context.assert_head_payload_status(PAYLOAD_STATUS_EMPTY);
    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_head_optimistic(false);
    context.assert_chain_reorg_events(&[(root_1, false)]);
}

// ```text
// 0 -e- 1 -f- 2
//        \
//         e- 3
// ```
//
// 1's payload is delivered, but the execution engine has not ruled on it.
// 1 rests on genesis, so its `block` event is not optimistic.
// 2 builds on 1's unvalidated payload, so its `block` event is optimistic.
// 3 skips 1's payload and rests on genesis, so its `block` event is not optimistic.
#[test]
fn gloas_block_events_are_optimistic_if_the_payload_they_rest_on_is() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());
    let (block_3, _) = context.empty_block(&state_1, 3, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();
    let root_3 = block_3.message().hash_tree_root();

    context.on_slot(block_1.message().slot());
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.assert_block_events(&[(root_1, false)]);

    context.on_slot(block_2.message().slot());
    context.on_acceptable_block(&block_2);

    context.assert_payload_status(&block_1, Some(PayloadStatus::Optimistic));
    context.assert_block_events(&[(root_2, true)]);

    context.on_slot(block_3.message().slot());
    context.on_acceptable_block(&block_3);

    context.assert_block_events(&[(root_3, false)]);
}

// A single attestation correctly signed by a validator outside the committee it names is rejected
// at validation, before it would be forwarded, published or handed to the attestation pool.
#[test]
fn rejects_single_attestation_from_validator_outside_committee() {
    let mut context = Context::electra_minimal();

    let (_, state_0) = context.genesis();

    context.on_slot(1);

    let member = 0;
    let (attestation, subnet_id) =
        context.single_attestation_signed_by(&state_0, GENESIS_EPOCH, member, member);

    let Attestation::Single(single_attestation) = &attestation else {
        unreachable!("single_attestation_signed_by builds a single attestation");
    };

    let committee = accessors::beacon_committee(
        &state_0,
        single_attestation.data.slot,
        single_attestation.committee_index,
    )
    .expect("the committee the attestation names exists in the genesis state");

    let outsider = (0..state_0.validators().len_u64())
        .find(|index| !committee.into_iter().contains(index))
        .expect("the minimal genesis has more validators than one committee");

    assert!(matches!(
        context.on_gossip_attestation(attestation, subnet_id),
        Some(P2pMessage::Accept(_)),
    ));

    let (forged, subnet_id) =
        context.single_attestation_signed_by(&state_0, GENESIS_EPOCH, member, outsider);

    assert!(matches!(
        context.on_gossip_attestation(forged, subnet_id),
        Some(P2pMessage::Reject(_, _)),
    ));
}

// A validator can sign blocks with made-up parents for its own index.
// Only a few of them may wait for their parent.
// A newer block takes the place of the proposer's oldest one. An older block is ignored.
#[test]
fn verified_gossip_blocks_delayed_until_parent_are_capped_per_proposer() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // Block 1 is never delivered, so its children wait for it.
    let (_, state_1) = context.empty_block(&state_0, 1, H256::default());

    let last_slot = 200;

    let blocks = (2..=last_slot)
        .map(|slot| context.empty_block(&state_1, slot, H256::default()).0)
        .into_group_map_by(|block| block.message().proposer_index())
        .into_values()
        .find(|blocks| blocks.len() >= MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER + 2)
        .expect("some validator proposes at least 4 times in these slots");

    let [oldest, parked @ .., newest] =
        &blocks[..MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER + 2]
    else {
        unreachable!("the slice has at least 3 elements");
    };

    context.on_slot(last_slot);

    for block in parked {
        context.on_block_with_unknown_parent(block);
    }

    context.on_block_with_unknown_parent_over_limit(oldest);
    context.on_block_with_unknown_parent_evicting(newest, &parked[0]);
}

// Importing a parked block still imports the blocks waiting for it.
// So it is not evicted while other parked blocks wait for it.
#[test]
fn verified_gossip_block_with_parked_children_is_not_evicted() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // Block 1 is never delivered, so its children wait for it.
    let (_, state_1) = context.empty_block(&state_0, 1, H256::default());

    let last_slot = 200;

    let blocks = (2..last_slot)
        .map(|slot| context.empty_block(&state_1, slot, H256::default()))
        .into_group_map_by(|(block, _)| block.message().proposer_index())
        .into_values()
        .find(|blocks| blocks.len() > MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER)
        .expect("some validator proposes more than twice in these slots");

    let [(oldest, oldest_state), (middle, _), (newest, _), ..] = blocks.as_slice() else {
        unreachable!("the group has at least 3 blocks");
    };

    let (child, _) = context.empty_block(oldest_state, last_slot, H256::default());

    context.on_slot(last_slot);
    context.on_block_with_unknown_parent(oldest);
    context.on_block_with_unknown_parent(middle);
    context.on_block_with_unknown_parent(&child);
    context.on_block_with_unknown_parent_evicting(newest, middle);
}

// Only waiting blocks protect a parked block from eviction.
// Anyone can delay an attestation until any root.
#[test]
fn verified_gossip_block_with_delayed_attestation_is_evicted() {
    let config = Config::minimal();
    let pubkey_cache = PubkeyCache::default();
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // Block 1 is never delivered, so its children wait for it.
    let (_, state_1) = context.empty_block(&state_0, 1, H256::default());

    let last_slot = 200;

    let blocks = (2..last_slot)
        .map(|slot| context.empty_block(&state_1, slot, H256::default()))
        .into_group_map_by(|(block, _)| block.message().proposer_index())
        .into_values()
        .find(|blocks| blocks.len() > MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER)
        .expect("some validator proposes more than twice in these slots");

    let [(oldest, oldest_state), (middle, _), (newest, _), ..] = blocks.as_slice() else {
        unreachable!("the group has at least 3 blocks");
    };

    context.on_slot(last_slot);
    context.on_block_with_unknown_parent(oldest);
    context.on_block_with_unknown_parent(middle);

    // The attestation votes for the oldest block, which is unknown, so it waits for it.
    let (attestation, subnet_id) = factory::singular_attestation(
        &config,
        &pubkey_cache,
        oldest_state.clone_arc(),
        epoch_at_slot(last_slot) - 1,
        0,
        false,
    )
    .expect("attestation should be constructed successfully");

    let oldest_root = oldest.message().hash_tree_root();

    assert_eq!(attestation.data().beacon_block_root, oldest_root);

    assert!(matches!(
        context.on_gossip_attestation(attestation, subnet_id),
        Some(P2pMessage::BlockNeeded(block_root, _)) if block_root == oldest_root,
    ));

    context.on_block_with_unknown_parent_evicting(newest, oldest);
}

// Many validators together cannot park more than the total either.
// A full queue makes room by evicting its lowest slot, so stale blocks cannot hold it.
// A block older than everything parked is ignored instead.
#[test]
fn verified_gossip_blocks_delayed_until_parent_are_capped_in_total() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // Block 1 is never delivered, so its children wait for it.
    let (_, state_1) = context.empty_block(&state_0, 1, H256::default());

    let last_slot = 300;

    let blocks = (2..=last_slot)
        .map(|slot| context.empty_block(&state_1, slot, H256::default()).0)
        .into_group_map_by(|block| block.message().proposer_index())
        .into_values()
        .flat_map(|blocks| {
            blocks
                .into_iter()
                .take(MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK_PER_PROPOSER)
        })
        .take(MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK + 2)
        .sorted_by_key(|block| block.message().slot())
        .collect_vec();

    assert_eq!(blocks.len(), MAX_DELAYED_GOSSIP_BLOCKS_UNTIL_BLOCK + 2);

    let (oldest, rest) = blocks.split_first().expect("blocks are not empty");
    let (newest, parked) = rest.split_last().expect("blocks are not empty");

    context.on_slot(last_slot);

    for block in parked {
        context.on_block_with_unknown_parent(block);
    }

    context.on_block_with_unknown_parent_over_limit(oldest);
    context.on_block_with_unknown_parent_evicting(newest, &parked[0]);
}

// Blocks from a future slot wait in their own capped queue.
// Holding gossip limit places until their slot would let them crowd out current blocks.
#[test]
fn gossip_block_from_future_slot_stops_counting_against_gossip_limit() {
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();
    let (block_1, _) = context.empty_block(&state_0, 1, H256::default());

    context.on_block_delayed_until_slot(&block_1);

    // The block is retried at its slot and accepted then.
    context.on_slot(1);
    context.drain_p2p_messages();
    context.assert_head(1, block_1.message().hash_tree_root());
}

// A block attestation whose target block is two epochs older than the target epoch is checked
// against the state of the block that includes it, as in its state transition. The target need not
// be on the canonical chain: the block's state transition already verified the signature.
#[test]
fn block_attestation_with_old_target_off_the_canonical_chain_is_accepted() {
    let config = Config::minimal();
    let pubkey_cache = PubkeyCache::default();
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    let (block_a_1, state_a_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_a_2, _) = context.empty_block(&state_a_1, start_of_epoch(2) + 1, H256::default());
    let (block_b_1, state_b_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_b_2, _) = context.empty_block(&state_b_1, start_of_epoch(2) + 2, H256::default());

    context.on_slot(start_of_epoch(3) - 1);
    context.on_acceptable_block(&block_a_1);
    context.on_acceptable_block(&block_a_2);
    context.on_acceptable_requested_block(&block_b_1);
    context.on_acceptable_requested_block(&block_b_2);

    // Use the branch that did not become the head.
    let head_root = context.head_root();

    let (target, target_state, including_block) =
        if head_root == block_a_2.message().hash_tree_root() {
            (block_b_1, state_b_1, block_b_2)
        } else {
            (block_a_1, state_a_1, block_a_2)
        };

    let (attestation, _) = factory::singular_attestation(
        &config,
        &pubkey_cache,
        target_state.clone_arc(),
        2,
        0,
        false,
    )
    .expect("attestation should be constructed successfully");

    assert_eq!(
        attestation.data().target.root,
        target.message().hash_tree_root(),
    );

    // The block's own post-state, from epoch 0, is too old for the committees of epoch 2.
    context.cache_only_post_state(target.message().hash_tree_root(), &target_state);

    assert!(matches!(
        context.validate_block_attestation(
            Arc::new(attestation),
            including_block.message().hash_tree_root(),
        ),
        Ok(AttestationAction::Accept { .. }),
    ));
}

// A block attestation was checked against the committees of the block's branch.
// Under the shuffling of another branch its bits name validators that did not sign it.
#[test]
fn block_attestation_under_another_shuffling_is_ignored() {
    let config = Config::minimal();
    let pubkey_cache = PubkeyCache::default();
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // The branches split before the shuffling of epoch 2 is decided at the end of epoch 0.
    let (block_a_1, state_a_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_b_1, state_b_1) = context.empty_block(&state_0, 2, H256::default());

    // The target of the attestation, and blocks that could include it.
    let (target, target_state) =
        context.empty_block(&state_a_1, start_of_epoch(2), H256::default());
    let (block_a_2, _) = context.empty_block(&target_state, start_of_epoch(2) + 1, H256::default());
    let (block_b_2, _) = context.empty_block(&state_b_1, start_of_epoch(2) + 1, H256::default());

    context.on_slot(start_of_epoch(3) - 1);
    context.on_acceptable_block(&block_a_1);
    context.on_acceptable_block(&block_b_1);
    context.on_acceptable_block(&target);
    context.on_acceptable_block(&block_a_2);
    context.on_acceptable_requested_block(&block_b_2);

    let (attestation, _) =
        factory::singular_attestation(&config, &pubkey_cache, target_state, 2, 0, false)
            .expect("attestation should be constructed successfully");

    assert_eq!(
        attestation.data().target.root,
        target.message().hash_tree_root(),
    );

    let attestation = Arc::new(attestation);

    assert!(matches!(
        context.validate_block_attestation(
            attestation.clone_arc(),
            block_b_2.message().hash_tree_root(),
        ),
        Ok(AttestationAction::Ignore(_)),
    ));

    assert!(matches!(
        context.validate_block_attestation(
            attestation.clone_arc(),
            block_a_2.message().hash_tree_root(),
        ),
        Ok(AttestationAction::Accept { .. }),
    ));

    // Without a cached target state, the state of the including block must not stand in for it.
    // Its committees would credit the signer with a vote for the other branch.
    context.evict_cached_states(target.message().hash_tree_root());

    assert!(matches!(
        context.validate_block_attestation(attestation, block_b_2.message().hash_tree_root()),
        Ok(AttestationAction::Ignore(_)),
    ));
}

// A block can include votes for an old target on another branch.
// Its state is advanced to check them, but only canonical target states are kept.
#[test]
fn old_target_state_off_the_canonical_chain_is_not_cached() {
    let config = Config::minimal();
    let pubkey_cache = PubkeyCache::default();
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    // The branches split before the shuffling of epoch 2 is decided at the end of epoch 0.
    let (block_a_1, state_a_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_a_2, _) = context.empty_block(&state_a_1, start_of_epoch(2) + 1, H256::default());
    let (block_b_1, state_b_1) = context.empty_block(&state_0, 2, H256::default());
    let (block_b_2, _) = context.empty_block(&state_b_1, start_of_epoch(2) + 2, H256::default());

    context.on_slot(start_of_epoch(3) - 1);
    context.on_acceptable_block(&block_a_1);
    context.on_acceptable_block(&block_a_2);
    context.on_acceptable_requested_block(&block_b_1);
    context.on_acceptable_requested_block(&block_b_2);

    // The target is on the branch that did not become the head.
    // The including block is on the head branch, with another shuffling.
    let head_root = context.head_root();

    let (target, target_state, including_block) =
        if head_root == block_a_2.message().hash_tree_root() {
            (block_b_1, state_b_1, block_a_2)
        } else {
            (block_a_1, state_a_1, block_b_2)
        };

    let (attestation, _) = factory::singular_attestation(
        &config,
        &pubkey_cache,
        target_state.clone_arc(),
        2,
        0,
        false,
    )
    .expect("attestation should be constructed successfully");

    let target_root = target.message().hash_tree_root();

    assert_eq!(attestation.data().target.root, target_root);

    // The block's own post-state, from epoch 0, is too old for the committees of epoch 2.
    context.cache_only_post_state(target_root, &target_state);

    // The committees of the including block's branch name other validators.
    assert!(matches!(
        context.validate_block_attestation(
            Arc::new(attestation),
            including_block.message().hash_tree_root(),
        ),
        Ok(AttestationAction::Ignore(_)),
    ));

    context.assert_no_state_cached_at(target_root, start_of_epoch(2));
}

// Two blocks of one proposer at the dependent slot have the same RANDAO reveal.
// Their branches have different dependent roots but the same committees, so the vote counts.
#[test]
fn block_attestation_under_the_same_shuffling_counts_across_branches() {
    let config = Config::minimal();
    let pubkey_cache = PubkeyCache::default();
    let mut context = Context::minimal();

    let (_, state_0) = context.genesis();

    let dependent_slot = start_of_epoch(1) - 1;

    let (block_a_1, state_a_1) =
        context.empty_block(&state_0, dependent_slot, H256::repeat_byte(1));
    let (block_b_1, state_b_1) =
        context.empty_block(&state_0, dependent_slot, H256::repeat_byte(2));

    let (target, target_state) =
        context.empty_block(&state_a_1, start_of_epoch(2), H256::default());
    let (block_b_2, _) = context.empty_block(&state_b_1, start_of_epoch(2) + 1, H256::default());

    context.on_slot(start_of_epoch(3) - 1);
    context.on_acceptable_block(&block_a_1);
    context.on_acceptable_requested_block(&block_b_1);
    context.on_acceptable_block(&target);
    context.on_acceptable_block(&block_b_2);

    let (attestation, _) =
        factory::singular_attestation(&config, &pubkey_cache, target_state, 2, 0, false)
            .expect("attestation should be constructed successfully");

    assert!(matches!(
        context.validate_block_attestation(
            Arc::new(attestation),
            block_b_2.message().hash_tree_root(),
        ),
        Ok(AttestationAction::Accept { .. }),
    ));
}

// A vote in slot 1 for the block of slot 2 passes every gossip rule.
// It is accepted and forwarded, but fork choice does not count it.
#[test]
fn accepts_gossip_attestation_for_block_newer_than_its_slot_without_counting_it() {
    let mut context = Context::electra_minimal();

    let (_, state_0) = context.genesis();
    let (block_2, _) = context.empty_block(&state_0, 2, H256::default());
    let block_root = block_2.message().hash_tree_root();

    context.on_slot(2);
    context.on_acceptable_block(&block_2);

    let (attestation, subnet_id) = future_block_vote(&context, &state_0, block_root, true);

    assert!(matches!(
        context.on_gossip_attestation(attestation, subnet_id),
        Some(P2pMessage::Accept(_)),
    ));

    context.on_slot(3);

    assert_eq!(context.stored_attestation_score(block_root), Some(0));
}

// The fork choice rule must not hide gossip rules: a bad signature is still rejected.
#[test]
fn rejects_gossip_attestation_for_block_newer_than_its_slot_with_invalid_signature() {
    let mut context = Context::electra_minimal();

    let (_, state_0) = context.genesis();
    let (block_2, _) = context.empty_block(&state_0, 2, H256::default());
    let block_root = block_2.message().hash_tree_root();

    context.on_slot(2);
    context.on_acceptable_block(&block_2);

    let (attestation, subnet_id) = future_block_vote(&context, &state_0, block_root, false);

    assert!(matches!(
        context.on_gossip_attestation(attestation, subnet_id),
        Some(P2pMessage::Reject(_, _)),
    ));
}

// A single attestation in slot 1 voting for `block_root`.
// Signed over the changed data if `sign` is set, otherwise left with the old signature.
fn future_block_vote(
    context: &Context<Minimal>,
    state_0: &Arc<BeaconState<Minimal>>,
    block_root: H256,
    sign: bool,
) -> (Attestation<Minimal>, SubnetId) {
    let config = Config::minimal().start_and_stay_in(Phase::Electra);

    let member = accessors::beacon_committee(state_0, 1, 0)
        .expect("slot 1 has a committee in the genesis state")
        .into_iter()
        .next()
        .expect("the committee is not empty");

    let (attestation, subnet_id) =
        context.single_attestation_signed_by(state_0, GENESIS_EPOCH, member, member);

    let Attestation::Single(mut single_attestation) = attestation else {
        unreachable!("single_attestation_signed_by builds a single attestation");
    };

    assert_eq!(single_attestation.data.slot, 1);

    single_attestation.data.beacon_block_root = block_root;

    if sign {
        single_attestation.signature = single_attestation
            .data
            .sign(&config, &**state_0, &interop::secret_key(member))
            .into();
    }

    (Attestation::Single(single_attestation), subnet_id)
}

// Passes the structural checks that run before the future slot check. Nothing else is valid.
fn fulu_data_column_sidecar_at_slot(slot: Slot) -> DataColumnSidecar<Minimal> {
    let mut sidecar = FuluDataColumnSidecar::<Minimal> {
        column: ContiguousList::try_from(vec![Box::default()])
            .expect("one cell is within the limit"),
        kzg_commitments: ContiguousList::try_from(vec![KzgCommitment::default()])
            .expect("one commitment is within the limit"),
        kzg_proofs: ContiguousList::try_from(vec![KzgProof::default()])
            .expect("one proof is within the limit"),
        ..Default::default()
    };

    sidecar.signed_block_header.message.slot = slot;

    DataColumnSidecar::Fulu(sidecar)
}

// Sidecars for a block whose parent state is not cached wait for that state.
// They are queued before their signatures are checked, so anyone can send them.
// The queue is capped. The next sidecar is refused with `DataColumnQueueFull`.
#[tokio::test(flavor = "multi_thread")]
async fn data_column_sidecars_delayed_until_state_are_capped() {
    let mut context = Context::fulu_minimal();

    context.on_slot(1);

    let sidecar_for_unknown_parent = |slot, proposer_index| {
        let mut sidecar = FuluDataColumnSidecar::<Minimal> {
            column: ContiguousList::try_from(vec![Box::default()])
                .expect("one cell is within the limit"),
            kzg_commitments: ContiguousList::try_from(vec![KzgCommitment::default()])
                .expect("one commitment is within the limit"),
            kzg_proofs: ContiguousList::try_from(vec![KzgProof::default()])
                .expect("one proof is within the limit"),
            ..Default::default()
        };

        sidecar.signed_block_header.message.slot = slot;
        sidecar.signed_block_header.message.proposer_index = proposer_index;
        sidecar.signed_block_header.message.parent_root = H256::repeat_byte(1);

        DataColumnSidecar::Fulu(sidecar)
    };

    let limit = MAX_DELAYED_BLOCKS_UNTIL_BLOCK * <Minimal as Preset>::NumberOfColumns::USIZE;

    for proposer_index in 0..limit.try_into().expect("limit fits in u64") {
        assert!(matches!(
            context
                .on_data_column_sidecar(sidecar_for_unknown_parent(1, proposer_index))
                .await,
            Some(P2pMessage::BlockNeeded(..)),
        ));
    }

    assert!(matches!(
        context
            .on_data_column_sidecar(sidecar_for_unknown_parent(1, u64::MAX))
            .await,
        Some(P2pMessage::IgnoreWithReason(
            Some(_),
            MutatorIgnoreReason::DataColumnQueueFull { .. },
        )),
    ));

    // A newer sidecar evicts an older one instead of being refused.
    context.on_slot(2);

    let newer = sidecar_for_unknown_parent(2, u64::MAX);
    let newer_root = newer.beacon_block_root();

    assert!(matches!(
        context.on_data_column_sidecar(newer).await,
        Some(P2pMessage::IgnoreWithReason(
            Some(_),
            MutatorIgnoreReason::DataColumnQueueFull { data_column_identifier },
        )) if data_column_identifier.block_root != newer_root,
    ));

    context.assert_block_needed_for_any_root();
}

// Sync records a requested column before fork choice sees it.
// If p2p is not told to forget it, sync never fetches it again and its block cannot import.
// This stops at the mutator's message: `p2p` depends on this crate, so it is out of reach here.
#[tokio::test(flavor = "multi_thread")]
async fn requested_data_column_sidecar_too_far_in_future_tells_p2p_to_forget_it() {
    let mut context = Context::fulu_minimal();

    let data_column_sidecar = fulu_data_column_sidecar_at_slot(2);
    let expected_identifier = DataColumnIdentifier::from(&data_column_sidecar);

    // Store is at slot 0 and allows 1 future slot.
    let message = context
        .on_requested_data_column_sidecar(data_column_sidecar, PeerId::random())
        .await;

    assert!(matches!(
        message,
        Some(P2pMessage::IgnoreWithReason(
            None,
            MutatorIgnoreReason::DataColumnIgnored { data_column_identifier },
        )) if data_column_identifier == expected_identifier,
    ));
}

// Gossipsub still needs the validation outcome for this message.
#[tokio::test(flavor = "multi_thread")]
async fn gossip_data_column_sidecar_too_far_in_future_reports_outcome_and_tells_p2p_to_forget_it() {
    let mut context = Context::fulu_minimal();

    let data_column_sidecar = fulu_data_column_sidecar_at_slot(2);
    let expected_identifier = DataColumnIdentifier::from(&data_column_sidecar);

    let message = context.on_data_column_sidecar(data_column_sidecar).await;

    assert!(matches!(
        message,
        Some(P2pMessage::IgnoreWithReason(
            Some(_),
            MutatorIgnoreReason::DataColumnIgnored { data_column_identifier },
        )) if data_column_identifier == expected_identifier,
    ));
}

// Shows what a refetch gets once the clock catches up: delayed, then retried on the tick.
#[tokio::test(flavor = "multi_thread")]
async fn refetched_data_column_sidecar_is_retried_when_its_slot_arrives() {
    let mut context = Context::fulu_minimal();

    let data_column_sidecar = fulu_data_column_sidecar_at_slot(2);
    let block_root = data_column_sidecar.beacon_block_root();
    let peer_id = PeerId::random();

    let message = context
        .on_requested_data_column_sidecar(data_column_sidecar.clone(), peer_id)
        .await;

    assert!(matches!(
        message,
        Some(P2pMessage::IgnoreWithReason(
            None,
            MutatorIgnoreReason::DataColumnIgnored { .. },
        )),
    ));

    context.on_slot(1);

    let message = context
        .on_requested_data_column_sidecar(data_column_sidecar, peer_id)
        .await;

    assert!(message.is_none());

    context.on_slot(2);
    context.assert_block_needed(block_root, peer_id);
}

// Malformed sidecars must be rejected before the slot checks can queue them.
// Rejecting also scores the peer, which an ignore would not.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_future_fulu_data_column_sidecar_is_rejected_not_queued() {
    let mut context = Context::fulu_minimal();

    // Store is at slot 0 and allows 1 future slot.
    // Slot 1 would be delayed and slot 2 ignored, if the sidecar were well formed.
    // The well-formed case at slot 2 is covered above.
    let well_formed = fulu_data_column_sidecar_at_slot(1);

    assert!(
        context
            .on_requested_data_column_sidecar(well_formed, PeerId::random())
            .await
            .is_none(),
    );

    for slot in [1, 2] {
        let mut data_column_sidecar = fulu_data_column_sidecar_at_slot(slot);

        let DataColumnSidecar::Fulu(sidecar) = &mut data_column_sidecar else {
            unreachable!("fulu_data_column_sidecar_at_slot builds a Fulu sidecar");
        };

        // One cell, one commitment, no proofs.
        sidecar.kzg_proofs = ContiguousList::default();

        assert!(matches!(
            context.on_data_column_sidecar(data_column_sidecar).await,
            Some(P2pMessage::Reject(Some(_), _)),
        ));
    }
}

// Commitments are unknown until the block arrives. Nothing else about a Gloas sidecar is.
fn gloas_data_column_sidecar(
    slot: Slot,
    beacon_block_root: H256,
    cell_count: usize,
    proof_count: usize,
) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar::Gloas(GloasDataColumnSidecar {
        column: ProgressiveList::try_from(vec![Box::default(); cell_count])
            .expect("progressive lists have no practical limit"),
        kzg_proofs: ProgressiveList::try_from(vec![KzgProof::default(); proof_count])
            .expect("progressive lists have no practical limit"),
        slot,
        beacon_block_root,
        ..Default::default()
    })
}

// Gloas sidecars for an unknown block are queued after only a shape check, so anyone can fill
// the queue. A newer gossip sidecar evicts the oldest one, so junk cannot keep it out.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_data_column_sidecars_delayed_until_block_evict_the_oldest() {
    let mut context = Context::gloas_minimal();

    context.on_slot(1);

    let limit = MAX_DELAYED_BLOCKS_UNTIL_BLOCK * <Minimal as Preset>::NumberOfColumns::USIZE;

    for junk in 0..limit {
        let block_root = H256::from_low_u64_be(junk.try_into().expect("limit fits in u64"));

        assert!(matches!(
            context
                .on_data_column_sidecar(gloas_data_column_sidecar(1, block_root, 1, 1))
                .await,
            Some(P2pMessage::BlockNeeded(..)),
        ));
    }

    context.on_slot(2);

    let honest_root = H256::repeat_byte(0xff);
    let honest = gloas_data_column_sidecar(2, honest_root, 1, 1);

    // The honest sidecar is queued and a junk one is evicted to make room.
    assert!(matches!(
        context.on_data_column_sidecar(honest).await,
        Some(P2pMessage::BlockNeeded(needed, _)) if needed == honest_root,
    ));

    context.assert_data_column_evicted_for_other_root(honest_root);
}

// A Gloas sidecar for an unknown block is parked until the block arrives.
// A malformed one must be rejected instead: it would take a queue slot and could evict good ones.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_gloas_data_column_sidecar_for_unknown_block_is_rejected_not_queued() {
    let mut context = Context::gloas_minimal();

    let max_blobs_per_block = Config::minimal()
        .start_and_stay_in(Phase::Gloas)
        .get_blob_schedule_entry(GENESIS_EPOCH)
        .max_blobs_per_block;

    // Past the finalized slot and not in the future, so only the block is missing.
    let slot = 1;

    context.on_slot(slot);

    let well_formed = [1, max_blobs_per_block];

    for (byte, cell_count) in (1..).zip(well_formed) {
        let block_root = H256::repeat_byte(byte);
        let sidecar = gloas_data_column_sidecar(slot, block_root, cell_count, cell_count);

        assert!(matches!(
            context.on_data_column_sidecar(sidecar).await,
            Some(P2pMessage::BlockNeeded(needed, _)) if needed == block_root,
        ));
    }

    let malformed = [
        (0, 0),
        (1, 0),
        (1, 2),
        (max_blobs_per_block + 1, max_blobs_per_block + 1),
    ];

    for (byte, (cell_count, proof_count)) in (0x10..).zip(malformed) {
        let block_root = H256::repeat_byte(byte);
        let sidecar = gloas_data_column_sidecar(slot, block_root, cell_count, proof_count);

        assert!(matches!(
            context.on_data_column_sidecar(sidecar).await,
            Some(P2pMessage::Reject(Some(_), _)),
        ));
    }
}

// Finalized columns are never needed again. Forgetting them would only cause redownloads.
#[tokio::test(flavor = "multi_thread")]
async fn data_column_sidecar_at_finalized_slot_stays_known_to_sync() {
    let mut context = Context::fulu_minimal();

    let message = context
        .on_data_column_sidecar(fulu_data_column_sidecar_at_slot(0))
        .await;

    assert!(matches!(message, Some(P2pMessage::Ignore(_))));
}

// After checkpoint sync the anchor sits at the finalized slot and still needs its columns.
// Ignoring them leaves its payload unavailable and every child waiting for it.
#[tokio::test(flavor = "multi_thread")]
async fn gloas_data_column_sidecar_for_anchor_at_finalized_slot_is_accepted() {
    let config = Arc::new(Config::minimal().start_and_stay_in(Phase::Gloas));
    let pubkey_cache = Arc::new(PubkeyCache::default());

    let (genesis_state, _) = factory::min_genesis_state::<Minimal>(&config, &pubkey_cache)
        .expect("minimal configuration modified to start in Gloas is valid");

    // The commitment and proof of an all-zero blob are both the point at infinity.
    let mut point_at_infinity = KzgCommitment::zero();
    point_at_infinity.as_bytes_mut()[0] = 0xc0;

    let blob_kzg_commitments = ProgressiveList::try_from(vec![point_at_infinity])
        .expect("progressive lists have no practical limit");

    let slot = start_of_epoch(1);

    let (anchor_block, anchor_state) = factory::empty_block_with_blob_kzg_commitments(
        &config,
        &pubkey_cache,
        genesis_state,
        slot,
        H256::default(),
        blob_kzg_commitments,
    )
    .expect("block should be constructed successfully");

    let beacon_block_root = anchor_block.message().hash_tree_root();

    let mut context = Context::new(config, pubkey_cache, anchor_block, anchor_state, true, None);

    let data_column_sidecar = DataColumnSidecar::Gloas(GloasDataColumnSidecar {
        column: ProgressiveList::try_from(vec![Box::default()])
            .expect("progressive lists have no practical limit"),
        kzg_proofs: ProgressiveList::try_from(vec![point_at_infinity])
            .expect("progressive lists have no practical limit"),
        slot,
        beacon_block_root,
        ..Default::default()
    });

    assert!(matches!(
        context.on_data_column_sidecar(data_column_sidecar).await,
        Some(P2pMessage::Accept(_)),
    ));
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// 2 arrives after the attestation deadline and gets no votes.
// The attesters of slots 1 and 2 vote for 1, which makes it strong.
// A proposal at slot 3 re-orgs 2 and builds on the node of 1 that 2 extended.
// Once the proposal is no longer on time, it builds on 2.
#[test]
fn gloas_proposal_reorgs_late_weak_head_onto_parent_node() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    for slot in 1..=2 {
        let attesters = accessors::beacon_committees(&state_1, slot)
            .expect("committees of the current epoch can be computed")
            .flatten()
            .collect_vec();

        for validator_index in attesters {
            // Attesters of slot 2 vote for the full node of 1, which 2 extends.
            if slot == 1 {
                context.on_acceptable_singular_attestation(
                    &state_1,
                    GENESIS_EPOCH,
                    validator_index,
                );
            } else {
                context.on_acceptable_singular_attestation_for_payload(
                    &state_1,
                    GENESIS_EPOCH,
                    validator_index,
                );
            }
        }
    }

    context.assert_head(2, root_2);

    context.assert_predicted_proposer_head(root_1);

    context.on_slot(3);

    context.assert_head(2, root_2);
    context.assert_proposer_head(root_1);

    context.assert_builds_on_full(root_1, 3, true);

    // The `Propose` tick lasts past the cutoff, so the time of the proposal has to decide.
    let cutoff = context.proposer_reorg_cutoff();

    context.assert_proposer_head_at(cutoff, root_1);
    context.assert_proposer_head_at(cutoff.saturating_add(Duration::from_millis(1)), root_2);

    context.on_tick(Tick {
        slot: 3,
        kind: TickKind::Attest,
    });

    context.assert_proposer_head(root_2);
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// 2 arrives after the attestation deadline, but nobody votes for 1 either.
// At the end of slot 2, the payload for slot 3 is prepared on 1 in case the proposal re-orgs 2.
// The head goes last, which leaves the execution engine on it.
// 1 is not strong, so the proposal builds on 2 after all.
#[test]
fn gloas_proposal_keeps_late_head_if_parent_is_not_strong() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    context.assert_predicted_proposer_head(root_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::PayloadAttestFourth,
    });

    assert_eq!(context.next_prepared_payload_after(3, root_1), (3, root_2));

    context.on_slot(3);

    context.assert_proposer_head(root_2);
}

// ```text
// 0 -e- 1 -f- 2
// ```
//
// The state of 1 at slot 3 is preprocessed at the `Attest` tick of slot 2, while 1 is the head.
// 2 arrives after that, as late heads do, so the payload for slot 3 is prepared on 1
// from the cached state at the last tick. The head goes last, leaving the execution engine on it.
#[test]
fn gloas_proposal_prepares_payload_on_parent_from_cached_state() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block_extending_parent_payload(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Attest,
    });

    context.wait_for_prepared_payload(3, root_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    context.wait_for_prepared_payload(3, root_2);

    context.assert_head(2, root_2);
    context.assert_predicted_proposer_head(root_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::PayloadAttestFourth,
    });

    assert_eq!(context.next_prepared_payload(), (3, root_1));
    assert_eq!(context.next_prepared_payload(), (3, root_2));
}

// ```text
// 0 -e- 1 -e- 2
//   \
//    e- 3'
// ```
//
// `PreprocessStateTask`s may finish after the head has changed.
// Preparing payloads on what they preprocessed would move the execution engine off the head.
// 3' is never imported. It only provides a state at slot 3 that descends from 0.
#[test]
fn gloas_outdated_preprocessed_states_do_not_prepare_payloads() {
    let mut context = Context::gloas_minimal();

    let (block_0, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 2, H256::default());
    let (_, state_3_on_0) = context.empty_block(&state_0, 3, H256::default());
    let (_, state_3_on_1) = context.empty_block(&state_1, 3, H256::default());
    let (_, state_3_on_2) = context.empty_block(&state_2, 3, H256::default());

    let root_0 = block_0.message().hash_tree_root();
    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);

    context.on_slot(2);
    context.on_acceptable_block(&block_2);

    // Wait for the payload prepared for the new head, which leaves no `PreprocessStateTask` running.
    context.wait_for_prepared_payload(3, root_2);

    context.assert_head(2, root_2);

    // A task spawned while 1 was the head.
    context.on_preprocessed_state(root_1, &state_3_on_1, None);

    // A task spawned while 1 was the head and a proposal might re-org it.
    context.on_preprocessed_state(root_0, &state_3_on_0, Some(root_1));

    context.on_slot(3);

    // A task spawned in slot 2 for a proposal in slot 3 that might re-org 2.
    context.on_preprocessed_state(root_1, &state_3_on_1, Some(root_2));

    // A task for the head is still acted on.
    context.on_preprocessed_state(root_2, &state_3_on_2, None);

    assert_eq!(context.next_prepared_payload(), (3, root_2));
}

// ```text
// 0 -e- 1 -e- 2
// ```
//
// 1 has a payload, but 2 extends its empty node.
// A proposal that re-orgs 2 has to keep building on that node.
#[test]
fn gloas_proposal_reorg_preserves_empty_parent_node() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, state_2) = context.empty_block(&state_1, 2, H256::default());

    let envelope_1 = context.execution_payload_envelope(&block_1, &state_1);

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);
    context.on_valid_execution_payload(&envelope_1, BlsSetting::Required, true);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    let attesters = accessors::beacon_committees(&state_2, 2)
        .expect("committees of the current epoch can be computed")
        .flatten()
        .collect_vec();

    for validator_index in attesters {
        context.on_acceptable_singular_attestation(&state_2, GENESIS_EPOCH, validator_index);
    }

    context.on_slot(3);

    context.assert_head(2, root_2);
    context.assert_builds_on_full(root_1, 3, false);
}

// ```text
// 0 -e- 1 -e- 2a
//         \
//          e- 2b
// ```
//
// The proposer of slot 2 equivocates. 2a and 2b are on time and nobody votes for them.
// The boost of the head has not worn off when the payload for slot 3 is prepared,
// but a proposal for slot 3 re-orgs the head, so the payload has to be prepared on 1 as well.
#[test]
fn gloas_proposal_reorgs_timely_equivocating_head() {
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2a, _) = context.empty_block(&state_1, 2, H256::default());
    let (block_2b, _) = context.empty_block(&state_1, 2, H256::repeat_byte(1));

    let root_1 = block_1.message().hash_tree_root();
    let root_2a = block_2a.message().hash_tree_root();
    let root_2b = block_2b.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);

    context.on_slot(2);
    context.on_acceptable_block(&block_2a);
    context.on_acceptable_requested_block(&block_2b);

    context.assert_predicted_proposer_head(root_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::PayloadAttestFourth,
    });

    // The execution engine has to be left on the head, which is either of 2a and 2b.
    let (_, next_root) = context.next_prepared_payload_after(3, root_1);

    assert!([root_2a, root_2b].contains(&next_root));

    context.on_slot(3);

    context.assert_proposer_head(root_1);
}

// ```text
// 0 -e- 1 -e- 2
// ```
//
// 2 is late and weak, and the attesters of slots 1 and 2 vote for 1, which makes it strong.
// With re-orgs enabled, a proposal at slot 3 would build on 1, but they are disabled.
// The proposal has to build on 2, and the prediction keeps a payload from being prepared on 1.
#[test]
fn gloas_proposal_keeps_late_weak_head_if_reorgs_are_disabled() {
    let mut context = Context::gloas_minimal_without_proposer_reorgs();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());

    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    // 2 extends the empty node of 1, so the attesters of slot 2 vote for that node.
    for slot in 1..=2 {
        let attesters = accessors::beacon_committees(&state_1, slot)
            .expect("committees of the current epoch can be computed")
            .flatten()
            .collect_vec();

        for validator_index in attesters {
            context.on_acceptable_singular_attestation(&state_1, GENESIS_EPOCH, validator_index);
        }
    }

    context.assert_head(2, root_2);
    context.assert_predicted_proposer_head(root_2);

    context.on_slot(3);

    context.assert_head(2, root_2);
    context.assert_proposer_head(root_2);
}

// ```text
// 0 -e- 1 -e- 2
// ```
//
// Two members of the committee of slot 2 are slashed in the justified state.
// 2 is late and gets no votes. The other attesters of slots 1 and 2 vote for 1, making it strong.
// A proposal at slot 3 re-orgs 2 until the two are known to equivocate.
// `is_head_weak` then counts their effective balances for 2, even though they are slashed.
// That lifts 2 to 64 ETH, above the threshold of 20% of 62 * 32 ETH / 8, which is 49.6 ETH.
#[test]
fn gloas_proposal_counts_equivocators_slashed_in_justified_state_for_head() {
    gloas_proposal_counts_equivocators_slashed_in_justified_state(|context, equivocators| {
        context.on_equivocating_validators(equivocators);
    });
}

// Same, but the equivocators are recorded through an attester slashing.
// `on_attester_slashing` records every validator in both attestations, slashed or not.
#[test]
fn gloas_attester_slashing_records_equivocators_slashed_in_justified_state() {
    gloas_proposal_counts_equivocators_slashed_in_justified_state(|context, equivocators| {
        let indexed_attestation = |beacon_block_root| GloasIndexedAttestation::<Minimal> {
            attesting_indices: ProgressiveList::try_from(equivocators.clone())
                .expect("progressive lists have no practical limit"),
            data: AttestationData {
                beacon_block_root,
                ..AttestationData::default()
            },
            ..GloasIndexedAttestation::default()
        };

        let attester_slashing = GloasAttesterSlashing {
            attestation_1: indexed_attestation(H256::repeat_byte(1)),
            attestation_2: indexed_attestation(H256::repeat_byte(2)),
        };

        context.on_test_attester_slashing(
            AttesterSlashing::Gloas(attester_slashing),
            BlsSetting::Ignored,
        );
    });
}

fn gloas_proposal_counts_equivocators_slashed_in_justified_state(
    record_equivocators: impl FnOnce(&mut Context<Minimal>, Vec<ValidatorIndex>),
) {
    let slot_2_attesters;
    let proposers;

    // Slashing does not change committees or proposers, so they can be found beforehand.
    {
        let context = Context::gloas_minimal();
        let (_, state_0) = context.genesis();

        slot_2_attesters = accessors::beacon_committees(&state_0, 2)
            .expect("committees of the current epoch can be computed")
            .flatten()
            .collect_vec();

        proposers = (1..=3)
            .map(|slot| {
                let (block, _) = context.empty_block(&state_0, slot, H256::default());
                block.message().proposer_index()
            })
            .collect_vec();
    }

    // Slashed validators cannot propose.
    let equivocators = slot_2_attesters
        .iter()
        .copied()
        .filter(|validator_index| !proposers.contains(validator_index))
        .take(2)
        .collect_vec();

    assert_eq!(equivocators.len(), 2);

    let mut context = Context::gloas_minimal_with_slashed_validators(&equivocators);

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let (block_2, _) = context.empty_block(&state_1, 2, H256::default());

    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);

    context.on_tick(Tick {
        slot: 2,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_2);

    for slot in 1..=2 {
        let attesters = accessors::beacon_committees(&state_1, slot)
            .expect("committees of the current epoch can be computed")
            .flatten()
            .filter(|validator_index| !equivocators.contains(validator_index))
            .collect_vec();

        for validator_index in attesters {
            context.on_acceptable_singular_attestation(&state_1, GENESIS_EPOCH, validator_index);
        }
    }

    context.on_slot(3);

    context.assert_head(2, root_2);
    context.assert_proposer_head(root_1);

    record_equivocators(&mut context, equivocators);

    context.assert_head(2, root_2);
    context.assert_proposer_head(root_2);
}

// ```text
// 0 - 23 - 30 - 31
// ```
//
// 23 justifies epoch 2. 30 carries enough attestations to justify epoch 3 and finalize epoch 2.
// 31 arrives late, in the last slot of the epoch, and is competitive with 30.
// The finalized checkpoint is still far behind, but the tick of slot 32 will pull it up.
#[test]
fn proposal_reorg_is_predicted_for_first_slot_of_epoch_on_finalizing_chain() {
    let mut context = Context::fulu_minimal();

    let (_, state_0) = context.genesis();
    let (block_23, state_23) = context.block_justifying_current_epoch(&state_0, 2, H256::default());
    let (block_30, state_30) =
        context.block_with_attestations_from_current_epoch(&state_23, 30, H256::default());
    let (block_31, _) = context.empty_block(&state_30, 31, H256::default());

    let root_30 = block_30.message().hash_tree_root();
    let root_31 = block_31.message().hash_tree_root();

    context.on_slot(30);
    context.on_acceptable_block(&block_23);
    context.on_acceptable_block(&block_30);

    context.on_tick(Tick {
        slot: 31,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_31);

    context.assert_head(31, root_31);
    context.assert_finalized_epoch(GENESIS_EPOCH);
    context.assert_predicted_proposer_head(root_30);

    context.on_slot(32);

    context.assert_finalized_epoch(2);
}

// ```text
// 0 - 30 - 31
// ```
//
// 31 arrives late, in the last slot of the epoch, but nothing is about to be finalized.
// A proposal for slot 32 will not re-org 31, so no payload has to be prepared on 30.
#[test]
fn proposal_reorg_is_not_predicted_for_first_slot_of_epoch_on_non_finalizing_chain() {
    let mut context = Context::fulu_minimal();

    let (_, state_0) = context.genesis();
    let (block_30, state_30) = context.empty_block(&state_0, 30, H256::default());
    let (block_31, _) = context.empty_block(&state_30, 31, H256::default());

    let root_31 = block_31.message().hash_tree_root();

    context.on_slot(30);
    context.on_acceptable_block(&block_30);

    context.on_tick(Tick {
        slot: 31,
        kind: TickKind::Aggregate,
    });

    context.on_acceptable_block(&block_31);

    context.assert_predicted_proposer_head(root_31);
}

#[test]
fn fast_confirmation_rule_runs_at_the_start_of_every_slot() {
    let mut context =
        Context::minimal_with_fast_confirmation(StoreConfig::default().max_empty_slots);

    let (genesis_block, genesis_state) = context.genesis();
    let genesis_root = genesis_block.message().hash_tree_root();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 3);

    let confirmed_slot = |context: &Context<Minimal>| {
        let confirmed_root = context.fast_confirmation().confirmed_root;

        blocks
            .iter()
            .find(|block| block.message().hash_tree_root() == confirmed_root)
            .map(|block| block.message().slot())
            .unwrap_or_default()
    };

    let mut confirmed_slots = vec![];

    for block in &blocks {
        context.on_slot(block.message().slot());
        context.on_acceptable_block(block);
        confirmed_slots.push(confirmed_slot(&context));
    }

    // Each block contains attestations from the previous slot, so votes lag one slot behind.
    // Epoch 1 is only justified by the block in slot 16. Until then the observed justified
    // checkpoint stays in epoch 0, so the Fast Confirmation Rule falls back to the finalized block
    // (genesis) for the whole of epoch 2.
    //
    // Committee weights are computed precisely, so ranges spanning the epoch boundary need no
    // safety margin. That lets the block in slot 6 be confirmed in slots 10 to 12.
    assert_eq!(
        confirmed_slots,
        [
            0, 0, 0, 0, 0, 1, 2, // slots 1-7
            3, 5, 6, 6, 6, 7, 7, 7, // slots 8-15
            0, 0, 0, 0, 0, 0, 0, 0,  // slots 16-23
            19, // slot 24
        ],
    );

    // The confirmed block is persisted whenever it changes.
    let confirmed_root = context.fast_confirmation().confirmed_root;

    assert_ne!(confirmed_root, genesis_root);
    assert_eq!(
        context.persisted_fast_confirmed_root(),
        Some(confirmed_root)
    );
}

#[test]
fn fast_confirmation_rule_restores_block_confirmed_before_restart() {
    // A small number of allowed empty slots makes it easy to start out of sync.
    let max_empty_slots = 4;

    // The node is not synced at this point, so the Fast Confirmation Rule does not run.
    let mut context = Context::minimal_restarted_with_fast_confirmation(max_empty_slots, 16);

    let (_, genesis_state) = context.genesis();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 2);
    let root_before_restart = blocks[12].message().hash_tree_root();

    assert_eq!(blocks[12].message().slot(), 13);

    context.persist_fast_confirmed_root(root_before_restart);

    // The last block brings the head to the current slot.
    for block in &blocks {
        context.on_acceptable_block(block);
    }

    // Running the Fast Confirmation Rule for the first time in epoch 2 falls back to the
    // finalized block because the variables have not been updated in previous epochs.
    // The block confirmed before the restart is newer, not old enough to have been finalized,
    // and canonical, so it is restored.
    context.on_slot(17);

    assert_eq!(
        context.fast_confirmation().confirmed_root,
        root_before_restart,
    );
}

// The head may still be where it was before the restart, so it says nothing about whether the block
// confirmed before the restart is canonical.
#[test]
fn fast_confirmation_rule_does_not_restore_block_until_head_reaches_current_slot() {
    // A small number of allowed empty slots makes it easy to start out of sync.
    let max_empty_slots = 4;
    let mut context = Context::minimal_restarted_with_fast_confirmation(max_empty_slots, 17);

    let (_, genesis_state) = context.genesis();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 2);
    let root_before_restart = blocks[12].message().hash_tree_root();

    context.persist_fast_confirmed_root(root_before_restart);

    for block in &blocks {
        context.on_acceptable_block(block);
    }

    // The head is at slot 16, which counts as forward synced, but no block has reached
    // the current slot since the restart.
    context.on_slot(18);

    assert_ne!(
        context.fast_confirmation().confirmed_root,
        root_before_restart,
    );
}

// The stored root is the block to restore until it has been restored.
#[test]
fn fast_confirmation_rule_does_not_overwrite_stored_block_before_restoring_it() {
    let mut context = Context::minimal_restarted_with_fast_confirmation(4, 1);

    let (genesis_block, genesis_state) = context.genesis();
    let genesis_root = genesis_block.message().hash_tree_root();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 2);
    let root_before_restart = H256::repeat_byte(1);

    context.persist_fast_confirmed_root(root_before_restart);

    // Every block arrives one slot late, so the head never reaches the current slot.
    for block in blocks
        .iter()
        .take_while(|block| block.message().slot() < 15)
    {
        context.on_slot(block.message().slot() + 1);
        context.on_acceptable_block(block);
    }

    assert_ne!(context.fast_confirmation().confirmed_root, genesis_root);
    assert_eq!(
        context.persisted_fast_confirmed_root(),
        Some(root_before_restart),
    );
}

// Votes cast in the slot of their block count only toward its pending node.
// Treating them as votes for the empty node made the balance of that node go below zero when the
// justified balances decreased, which reset all balances of the block.
#[test]
fn justification_preserves_score_of_block_voted_for_in_its_own_slot() {
    let balance = 16_000_000_000;
    let mut context = Context::gloas_at_epoch_2_minimal_with_balance(balance);

    let (_, state_0) = context.genesis();
    let blocks = context.full_blocks_up_to_epoch(&state_0, 2);
    let (last_block, earlier_blocks) = blocks
        .split_last()
        .expect("blocks up to epoch 2 should not be empty");

    // A competing block in the first slot of Gloas. It gets no other votes.
    let (voted_block, voted_state) = context.empty_block(&state_0, 16, H256::repeat_byte(1));
    let voted_root = voted_block.message().hash_tree_root();

    let validator_index = accessors::beacon_committees(voted_state.as_ref(), 16)
        .expect("committees should be available")
        .flatten()
        .next()
        .expect("slot 16 should have attesters");

    for block in earlier_blocks {
        context.on_slot(block.message().slot());
        context.on_acceptable_block(block);
    }

    context.on_slot(16);
    context.on_acceptable_block(&voted_block);
    context.on_acceptable_singular_attestation(&voted_state, 2, validator_index);
    context.on_slot(17);

    assert_eq!(
        context.stored_attestation_score(voted_root),
        Some(32_000_000_000),
    );

    // The last block makes epoch 1 unrealized justified. Because it arrives after its epoch, the
    // checkpoint is pulled up at once and the lower effective balances of epoch 1 take effect.
    context.on_slot(24);
    context.on_acceptable_block(last_block);

    assert_eq!(context.stored_attestation_score(voted_root), Some(balance));
}

// > [IGNORE] This is the first valid payload attestation from this validator index
// A second message from the same PTC member must not replace the first vote.
#[test]
fn second_payload_attestation_from_validator_is_ignored() {
    let config = Config::minimal().start_and_stay_in(Phase::Gloas);
    let mut context = Context::gloas_minimal();

    let (_, state_0) = context.genesis();
    let (block_1, state_1) = context.empty_block(&state_0, 1, H256::default());
    let block_root = block_1.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);

    let validator_index = *accessors::get_ptc(&config, &*state_1, 1)
        .expect("Gloas state has a PTC")
        .iter()
        .next()
        .expect("PTC is not empty");

    let message = |payload_present| {
        let data = PayloadAttestationData {
            beacon_block_root: block_root,
            slot: 1,
            payload_present,
            blob_data_available: false,
        };

        Arc::new(PayloadAttestationMessage {
            validator_index,
            data,
            signature: data
                .sign(&config, &*state_1, &interop::secret_key(validator_index))
                .into(),
        })
    };

    assert!(matches!(
        context.on_payload_attestation_message(message(false)),
        Some(P2pMessage::Accept(_)),
    ));

    assert!(matches!(
        context.on_payload_attestation_message(message(true)),
        Some(P2pMessage::Ignore(_)),
    ));
}

#[test]
fn aggregate_from_multiple_committees_is_rejected_before_other_validations() {
    let mut context = Context::electra_minimal();

    let (genesis_block, _) = context.genesis();
    let genesis_root = genesis_block.message().hash_tree_root();
    let target = Checkpoint {
        epoch: GENESIS_EPOCH,
        root: genesis_root,
    };

    let unknown_block = AttestationData {
        slot: 1,
        beacon_block_root: H256::repeat_byte(1),
        target,
        ..AttestationData::default()
    };

    let future_slot = AttestationData {
        slot: 2,
        beacon_block_root: genesis_root,
        target,
        ..AttestationData::default()
    };

    // Outside the current and previous epoch once the clock reaches epoch 2.
    // Without the committee check running first, this aggregate would be ignored.
    let old_epoch = AttestationData {
        slot: 1,
        beacon_block_root: genesis_root,
        target,
        ..AttestationData::default()
    };

    let old_epoch_clock_slot = misc::compute_start_slot_at_epoch::<Minimal>(2);

    for (clock_slot, data) in [
        (1, unknown_block),
        (1, future_slot),
        (old_epoch_clock_slot, old_epoch),
    ] {
        context.on_slot(clock_slot);

        let mut committee_bits = BitVector::default();

        committee_bits.set(0, true);
        committee_bits.set(1, true);

        let aggregate_and_proof = ElectraSignedAggregateAndProof {
            message: ElectraAggregateAndProof {
                aggregator_index: 0,
                aggregate: ElectraAttestation {
                    data,
                    committee_bits,
                    ..ElectraAttestation::default()
                },
                selection_proof: SignatureBytes::default(),
            },
            signature: SignatureBytes::default(),
        };

        assert!(matches!(
            context.on_gossip_aggregate_and_proof(aggregate_and_proof.into()),
            Some(P2pMessage::Reject(
                _,
                MutatorRejectionReason::InvalidAggregateAndProof,
            )),
        ));
    }
}

// Execution clients reject forkchoice states with a safe block outside the chain of the head.
#[test]
fn safe_block_is_finalized_block_if_confirmed_block_is_not_canonical() {
    let mut context = Context::bellatrix_minimal_with_fast_confirmation();

    let (_, state_0) = context.genesis();
    let hash_1 = H256::repeat_byte(1);
    let hash_2 = H256::repeat_byte(2);
    let (block_1, _) = context.block_with_payload(&state_0, 1, H256::default(), hash_1);
    let (block_2, _) = context.block_with_payload(&state_0, 1, H256::default(), hash_2);
    let root_1 = block_1.message().hash_tree_root();
    let root_2 = block_2.message().hash_tree_root();

    context.on_slot(1);
    context.on_acceptable_block(&block_1);
    context.on_acceptable_requested_block(&block_2);

    // Which of the two competing blocks becomes the head depends on their roots.
    let (canonical_root, canonical_hash, other_root) = if context.head_root() == root_1 {
        (root_1, hash_1, root_2)
    } else {
        (root_2, hash_2, root_1)
    };

    assert_eq!(context.head_root(), canonical_root);
    assert_eq!(
        context.safe_execution_payload_hash_if_confirmed(canonical_root),
        canonical_hash,
    );
    assert_eq!(
        context.safe_execution_payload_hash_if_confirmed(other_root),
        H256::default(),
    );
}

// Without this, a node that falls behind would keep reporting an old block as safe.
#[test]
fn fast_confirmation_rule_reverts_to_finalized_block_while_not_synced() {
    // A small number of allowed empty slots makes it easy to fall out of sync.
    let max_empty_slots = 4;
    let mut context = Context::minimal_with_fast_confirmation(max_empty_slots);

    let (_, genesis_state) = context.genesis();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 2);

    // The block in slot 16 justifies epoch 1, which makes the rule fall back to genesis.
    // Stop before it, while the block in slot 7 is confirmed.
    for block in blocks
        .iter()
        .take_while(|block| block.message().slot() < 16)
    {
        context.on_slot(block.message().slot());
        context.on_acceptable_block(block);
    }

    let confirmed_root = context.fast_confirmation().confirmed_root;

    assert_eq!(confirmed_root, blocks[6].message().hash_tree_root());
    assert_eq!(blocks[6].message().slot(), 7);
    assert_eq!(
        context.persisted_fast_confirmed_root(),
        Some(confirmed_root)
    );

    // The node falls behind. The Fast Confirmation Rule does not run, but the confirmed block
    // is now more than an epoch old, so `get_latest_confirmed` would revert to the finalized block.
    context.on_slot(30);

    let finalized_root = context.finalized_root();

    assert_eq!(context.fast_confirmation().confirmed_root, finalized_root);
    assert_eq!(
        context.persisted_fast_confirmed_root(),
        Some(finalized_root)
    );
}

#[test]
fn fast_confirmation_rule_keeps_block_confirmed_before_restart_while_not_synced() {
    // A small number of allowed empty slots makes it easy to start out of sync.
    let max_empty_slots = 4;
    let mut context = Context::minimal_with_fast_confirmation(max_empty_slots);

    let (genesis_block, genesis_state) = context.genesis();
    let genesis_root = genesis_block.message().hash_tree_root();
    let blocks = context.full_blocks_up_to_epoch(&genesis_state, 5);
    let root_before_restart = blocks[12].message().hash_tree_root();

    context.persist_fast_confirmed_root(root_before_restart);

    context.on_slot(45);

    for block in &blocks {
        context.on_acceptable_block(block);
    }

    // The node is still not synced. Finality has advanced past the anchor, so the confirmed block
    // reverts to the finalized block, but the block confirmed before the restart must not be
    // overwritten before it has been restored.
    context.on_slot(46);

    let finalized_root = context.finalized_root();

    assert_ne!(finalized_root, genesis_root);
    assert_eq!(context.fast_confirmation().confirmed_root, finalized_root);
    assert_eq!(
        context.persisted_fast_confirmed_root(),
        Some(root_before_restart),
    );
}
