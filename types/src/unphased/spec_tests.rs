use core::fmt::Debug;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use spec_test_utils::Case;
use ssz::{SszHash, SszReadDefault, SszWrite};

use crate::phase0::primitives::H256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roots {
    root: H256,
}

// This is nearly the same as `ssz::spec_tests::run_valid_case`, but reuse isn't worth the trouble.
//
// Cases in the `ssz_limit` suite have `valid` in `meta.yaml` and no `value.yaml`. See:
// <https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.6/tests/formats/ssz_static/core.md#limit-suite>
pub fn run_spec_test_case<T>(case: Case)
where
    T: SszReadDefault + SszWrite + SszHash + DeserializeOwned + Serialize + PartialEq + Debug,
{
    let expected_ssz_bytes = case.bytes("serialized.ssz_snappy");

    if !case.meta().valid.unwrap_or(true) {
        T::from_ssz_default(expected_ssz_bytes.as_slice())
            .expect_err("SSZ decoding should fail for a list over its limit");

        return;
    }

    let Roots { root } = case.yaml("roots");

    let ssz_value =
        T::from_ssz_default(expected_ssz_bytes.as_slice()).expect("SSZ decoding should succeed");

    assert_eq!(
        ssz_value.to_ssz().expect("SSZ encoding should succeed"),
        expected_ssz_bytes
    );
    assert_eq!(ssz_value.hash_tree_root(), root);

    if let Some(yaml_value) = case.try_yaml::<T>("value") {
        assert_eq!(
            yaml_value.to_ssz().expect("SSZ encoding should succeed"),
            expected_ssz_bytes
        );
        assert_eq!(ssz_value, yaml_value);
        serde_utils::assert_json_contains_no_numbers(&yaml_value);
    }
}
