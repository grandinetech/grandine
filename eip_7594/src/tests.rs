use std::collections::HashSet;

use duplicate::duplicate_item;
use serde::Deserialize;
use spec_test_utils::Case;
use test_generator::test_resources;
use types::{
    config::Config,
    fulu::primitives::{ColumnIndex, CustodyIndex},
    nonstandard::Phase,
    phase0::primitives::NodeId,
    preset::{Mainnet, Minimal, Preset},
};

use crate::{compute_columns_for_custody_group, get_custody_groups};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetCustodyGroupsMeta {
    node_id: NodeId,
    custody_group_count: u64,
    result: HashSet<CustodyIndex>,
}

#[duplicate_item(
    glob                                                                            function_name                       preset      phase;
    ["consensus-spec-tests/tests/mainnet/fulu/networking/get_custody_groups/*/*"]   [fulu_get_custody_groups_mainnet]   [Mainnet]   [Fulu];
    ["consensus-spec-tests/tests/minimal/fulu/networking/get_custody_groups/*/*"]   [fulu_get_custody_groups_minimal]   [Minimal]   [Fulu];
    ["consensus-spec-tests/tests/mainnet/gloas/networking/get_custody_groups/*/*"]  [gloas_get_custody_groups_mainnet]  [Mainnet]   [Gloas];
    ["consensus-spec-tests/tests/minimal/gloas/networking/get_custody_groups/*/*"]  [gloas_get_custody_groups_minimal]  [Minimal]   [Gloas];
)]
#[test_resources(glob)]
fn function_name(case: Case) {
    let config = preset::default_config().start_and_stay_in(Phase::phase);
    run_get_custody_groups_case(&config, case);
}

fn run_get_custody_groups_case(config: &Config, case: Case) {
    let GetCustodyGroupsMeta {
        node_id,
        custody_group_count,
        result,
    } = case.yaml("meta");
    let mut raw_node_id = [0u8; 32];
    node_id.into_raw().to_big_endian(&mut raw_node_id);

    let custody_groups = get_custody_groups(config, raw_node_id, custody_group_count)
        .expect("custody groups must be valid");

    assert_eq!(custody_groups, result);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeColumnsForCustodyGroup {
    custody_group: CustodyIndex,
    result: Vec<ColumnIndex>,
}

#[duplicate_item(
    glob                                                                                            function_name                   preset     phase;
    ["consensus-spec-tests/tests/mainnet/fulu/networking/compute_columns_for_custody_group/*/*"]    [fulu_compute_columns_mainnet]  [Mainnet]  [Fulu];
    ["consensus-spec-tests/tests/minimal/fulu/networking/compute_columns_for_custody_group/*/*"]    [fulu_compute_columns_minimal]  [Minimal]  [Fulu];
    ["consensus-spec-tests/tests/mainnet/gloas/networking/compute_columns_for_custody_group/*/*"]   [gloas_compute_columns_mainnet] [Mainnet]  [Gloas];
    ["consensus-spec-tests/tests/minimal/gloas/networking/compute_columns_for_custody_group/*/*"]   [gloas_compute_columns_minimal] [Minimal]  [Gloas];

)]
#[test_resources(glob)]
fn function_name(case: Case) {
    let config = preset::default_config().start_and_stay_in(Phase::phase);
    run_compute_columns_for_custody_group::<preset>(&config, case);
}

fn run_compute_columns_for_custody_group<P: Preset>(config: &Config, case: Case) {
    let ComputeColumnsForCustodyGroup {
        custody_group,
        result,
    } = case.yaml("meta");

    let columns = compute_columns_for_custody_group::<P>(config, custody_group)
        .expect("custody group must be valid");

    assert_eq!(columns.collect::<Vec<_>>(), result);
}

// Cell proofs from a builder are checked against the block's commitments before publishing.
#[test]
fn verify_cell_proofs_of_blobs_rejects_proofs_for_other_commitments() {
    use std::sync::Arc;

    use dedicated_executor::DedicatedExecutor;
    use kzg_utils::DEFAULT_KZG_BACKEND;
    use typenum::Unsigned as _;
    use types::deneb::primitives::{Blob, KzgCommitment, KzgProof};

    use crate::verify_cell_proofs_of_blobs;

    // The commitment and cell proofs of an all-zero blob are the point at infinity.
    let mut point_at_infinity = [0; 48];
    point_at_infinity[0] = 0xc0;

    // The compressed generator of G1 is a valid commitment, but not to the all-zero blob.
    let generator = hex_literal::hex!(
        "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
    );

    let proofs =
        vec![KzgProof::from(point_at_infinity); <Minimal as Preset>::CellsPerExtBlob::USIZE];

    let executor = Arc::new(DedicatedExecutor::new("test", 1, None, None));

    let verify = |commitment: [u8; 48]| {
        futures::executor::block_on(verify_cell_proofs_of_blobs::<Minimal>(
            core::iter::once(Blob::<Minimal>::default()),
            &proofs,
            &[KzgCommitment::from(commitment)],
            DEFAULT_KZG_BACKEND,
            Arc::clone(&executor),
        ))
    };

    verify(point_at_infinity).expect("proofs of the all-zero blob are valid");
    verify(generator).expect_err("proofs do not match the commitment");
}

#[test]
fn get_validator_custody_requirement_skips_indices_not_in_state() {
    use types::{
        fulu::beacon_state::BeaconState, phase0::containers::Validator, traits::BeaconState as _,
    };

    use crate::get_validator_custody_requirement;

    let config = Config::minimal();
    let mut state = BeaconState::<Minimal>::default();

    state
        .validators_mut()
        .push(Validator {
            effective_balance: 2_048_000_000_000,
            ..Validator::default()
        })
        .expect("the validator registry has room for one validator");

    // Index 1 is not in `state.validators`, e.g. because its deposit is not finalized yet.
    let validator_indices = HashSet::from([0, 1]);

    assert_eq!(
        get_validator_custody_requirement(&config, &state, &validator_indices),
        64,
    );
}
