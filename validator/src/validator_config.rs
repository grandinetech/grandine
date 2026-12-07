use std::sync::Arc;

use derivative::Derivative;
use helper_functions::misc;
use keymanager::{BuilderSettings, ValidatorDefinitionsWithStorage};
use types::{
    bellatrix::primitives::Gas,
    nonstandard::CustodyMode,
    phase0::primitives::{ExecutionAddress, H256, Slot},
    preset::Preset,
};

#[derive(Clone, Debug, Derivative)]
#[derivative(Default)]
pub struct ValidatorConfig {
    pub disable_blockprint_graffiti: bool,
    pub graffiti: Vec<H256>,
    #[derivative(Default(value = "32"))]
    pub max_empty_slots: u64,
    pub suggested_fee_recipient: Option<ExecutionAddress>,
    pub default_gas_limit: Option<Gas>,
    pub builder_settings: BuilderSettings,
    pub custody_mode: CustodyMode,
    pub disable_wait_for_late_blocks: bool,
    /// The `validators.yml` definitions, shared with the Keymanager API so runtime settings changes
    /// are reflected in both the running node and the file.
    pub validator_definitions: Arc<ValidatorDefinitionsWithStorage>,
}

impl ValidatorConfig {
    // Whether attesting in `slot` waits for a late block that is being processed.
    //
    // A block in the first slot of an epoch is also the target of votes for it.
    // If such a late block is re-orged, having waited for it costs the target as well as the head.
    #[must_use]
    pub fn attesting_waits_for_late_blocks<P: Preset>(&self, slot: Slot) -> bool {
        !self.disable_wait_for_late_blocks && !misc::is_epoch_start::<P>(slot)
    }
}

#[cfg(test)]
mod tests {
    use types::preset::Mainnet;

    use super::*;

    #[test]
    fn attesting_does_not_wait_for_late_blocks_in_the_first_slot_of_an_epoch() {
        let config = ValidatorConfig::default();

        assert!(config.attesting_waits_for_late_blocks::<Mainnet>(15_785_311));
        assert!(!config.attesting_waits_for_late_blocks::<Mainnet>(15_785_312));
        assert!(config.attesting_waits_for_late_blocks::<Mainnet>(15_785_313));
    }

    #[test]
    fn attesting_never_waits_for_late_blocks_if_waiting_is_disabled() {
        let config = ValidatorConfig {
            disable_wait_for_late_blocks: true,
            ..ValidatorConfig::default()
        };

        assert!(!config.attesting_waits_for_late_blocks::<Mainnet>(15_785_311));
        assert!(!config.attesting_waits_for_late_blocks::<Mainnet>(15_785_312));
    }
}
