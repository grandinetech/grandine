use core::num::NonZeroU64;
use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use arithmetic::U64Ext as _;
use deposit_tree::DepositTree;
use helper_functions::{accessors, fork, misc, mutators::increase_balance};
use pubkey_cache::PubkeyCache;
use ssz::{Hc, PersistentVector, SszHash as _, SszList as _, SszListMut as _};
use std_ext::ArcExt as _;
use thiserror::Error;
use transition_functions::{combined, izar};
use types::{
    altair::{
        beacon_state::BeaconState as AltairBeaconState,
        containers::{BeaconBlock as AltairBeaconBlock, BeaconBlockBody as AltairBeaconBlockBody},
    },
    bellatrix::{
        beacon_state::BeaconState as BellatrixBeaconState,
        containers::{
            BeaconBlock as BellatrixBeaconBlock, BeaconBlockBody as BellatrixBeaconBlockBody,
        },
    },
    cache::Cache,
    capella::{
        beacon_state::BeaconState as CapellaBeaconState,
        containers::{
            BeaconBlock as CapellaBeaconBlock, BeaconBlockBody as CapellaBeaconBlockBody,
        },
    },
    combined::{BeaconBlock, BeaconState, ExecutionPayloadHeader, SignedBeaconBlock},
    config::Config,
    deneb::{
        beacon_state::BeaconState as DenebBeaconState,
        containers::{BeaconBlock as DenebBeaconBlock, BeaconBlockBody as DenebBeaconBlockBody},
    },
    electra::{
        beacon_state::BeaconState as ElectraBeaconState,
        consts::UNSET_DEPOSIT_REQUESTS_START_INDEX,
        containers::{
            BeaconBlock as ElectraBeaconBlock, BeaconBlockBody as ElectraBeaconBlockBody,
        },
    },
    fulu::{
        beacon_state::BeaconState as FuluBeaconState,
        containers::{BeaconBlock as FuluBeaconBlock, BeaconBlockBody as FuluBeaconBlockBody},
    },
    gloas::{
        beacon_state::BeaconState as GloasBeaconState,
        containers::{
            BeaconBlock as GloasBeaconBlock, BeaconBlockBody as GloasBeaconBlockBody,
            ExecutionPayloadBid, ExecutionRequests, SignedExecutionPayloadBid,
        },
    },
    heze::{
        beacon_state::BeaconState as HezeBeaconState,
        containers::{
            BeaconBlock as HezeBeaconBlock, BeaconBlockBody as HezeBeaconBlockBody,
            ExecutionRequests as HezeExecutionRequests,
        },
    },
    izar::{
        beacon_state::BeaconState as IzarBeaconState,
        containers::{
            BeaconBlock as IzarBeaconBlock, BeaconBlockBody as IzarBeaconBlockBody,
            ExecutionRequests as IzarExecutionRequests,
            SignedExecutionPayloadBid as IzarSignedExecutionPayloadBid,
        },
        primitives::VrfRoot,
        validator_list::padded_pubkey,
    },
    nonstandard::{FinalizedCheckpoint, Phase, RelativeEpoch, WithOrigin},
    phase0::{
        beacon_state::BeaconState as Phase0BeaconState,
        consts::{GENESIS_EPOCH, GENESIS_SLOT},
        containers::{
            BeaconBlock as Phase0BeaconBlock, BeaconBlockBody as Phase0BeaconBlockBody,
            BeaconBlockHeader, DepositData, Fork,
        },
        primitives::{DepositIndex, ExecutionBlockHash, Gwei, H256, UnixSeconds},
    },
    preset::Preset,
    traits::{BeaconState as _, PostGloasBeaconState, SszValidatorList as _},
};
use xmss::XmssPublicKey;

pub struct Incremental<'config, P: Preset> {
    config: &'config Config,
    beacon_state: BeaconState<P>,
    deposit_tree: DepositTree,
}

impl<'config, P: Preset> Incremental<'config, P> {
    /// <https://github.com/ethereum/consensus-specs/blob/2fa396f67df35df236b6aa6fe714a59ee1032dc8/specs/phase0/beacon-chain.md#genesis>
    #[must_use]
    #[expect(clippy::too_many_lines)]
    pub fn new(config: &'config Config) -> Self {
        let slot = GENESIS_SLOT;
        let phase = config.phase_at_slot::<P>(slot);
        let version = config.version(phase);

        let fork = Fork {
            previous_version: version,
            current_version: version,
            epoch: GENESIS_EPOCH,
        };

        let gloas_execution_payload_bid = ExecutionPayloadBid::<P> {
            execution_requests_root: ExecutionRequests::<P>::default().hash_tree_root(),
            ..ExecutionPayloadBid::default()
        };

        let heze_execution_payload_bid = ExecutionPayloadBid::<P> {
            execution_requests_root: HezeExecutionRequests::<P>::default().hash_tree_root(),
            ..ExecutionPayloadBid::default()
        };

        let izar_execution_payload_bid = ExecutionPayloadBid::<P> {
            execution_requests_root: IzarExecutionRequests::<P>::default().hash_tree_root(),
            ..ExecutionPayloadBid::default()
        };

        let body_root = match phase {
            Phase::Phase0 => Phase0BeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Altair => AltairBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Bellatrix => BellatrixBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Capella => CapellaBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Deneb => DenebBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Electra => ElectraBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Fulu => FuluBeaconBlockBody::<P>::default().hash_tree_root(),
            Phase::Gloas => GloasBeaconBlockBody::<P> {
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    message: gloas_execution_payload_bid.clone(),
                    ..SignedExecutionPayloadBid::default()
                },
                ..GloasBeaconBlockBody::default()
            }
            .hash_tree_root(),
            Phase::Heze => HezeBeaconBlockBody::<P> {
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    message: heze_execution_payload_bid.clone(),
                    ..SignedExecutionPayloadBid::default()
                },
                ..HezeBeaconBlockBody::default()
            }
            .hash_tree_root(),
            Phase::Izar => {
                izar_beacon_block_body(izar_execution_payload_bid.clone()).hash_tree_root()
            }
        };

        let latest_block_header = BeaconBlockHeader {
            slot,
            body_root,
            ..BeaconBlockHeader::default()
        };

        let beacon_state = match phase {
            Phase::Phase0 => Phase0BeaconState {
                slot,
                fork,
                latest_block_header,
                ..Phase0BeaconState::default()
            }
            .into(),
            Phase::Altair => AltairBeaconState {
                slot,
                fork,
                latest_block_header,
                ..AltairBeaconState::default()
            }
            .into(),
            Phase::Bellatrix => BellatrixBeaconState {
                slot,
                fork,
                latest_block_header,
                ..BellatrixBeaconState::default()
            }
            .into(),
            Phase::Capella => CapellaBeaconState {
                slot,
                fork,
                latest_block_header,
                ..CapellaBeaconState::default()
            }
            .into(),
            Phase::Deneb => DenebBeaconState {
                slot,
                fork,
                latest_block_header,
                ..DenebBeaconState::default()
            }
            .into(),
            Phase::Electra => ElectraBeaconState {
                slot,
                fork,
                latest_block_header,
                deposit_requests_start_index: UNSET_DEPOSIT_REQUESTS_START_INDEX,
                ..ElectraBeaconState::default()
            }
            .into(),
            Phase::Fulu => FuluBeaconState {
                slot,
                fork,
                latest_block_header,
                deposit_requests_start_index: UNSET_DEPOSIT_REQUESTS_START_INDEX,
                ..FuluBeaconState::default()
            }
            .into(),
            Phase::Gloas => GloasBeaconState {
                slot,
                fork,
                latest_block_header,
                deposit_requests_start_index: UNSET_DEPOSIT_REQUESTS_START_INDEX,
                latest_execution_payload_bid: gloas_execution_payload_bid,
                ..GloasBeaconState::default()
            }
            .into(),
            Phase::Heze => HezeBeaconState {
                slot,
                fork,
                latest_block_header,
                latest_execution_payload_bid: heze_execution_payload_bid,
                ..HezeBeaconState::default()
            }
            .into(),
            Phase::Izar => IzarBeaconState {
                slot,
                fork,
                latest_block_header,
                deposit_requests_start_index: UNSET_DEPOSIT_REQUESTS_START_INDEX,
                latest_execution_payload_bid: izar_execution_payload_bid,
                ..IzarBeaconState::default()
            }
            .into(),
        };

        Self {
            config,
            beacon_state,
            deposit_tree: DepositTree::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_genesis_state(self.config, &self.beacon_state)
    }

    pub fn set_eth1_timestamp(&mut self, eth1_timestamp: UnixSeconds) {
        *self.beacon_state.genesis_time_mut() =
            eth1_timestamp.saturating_add(self.config.genesis_delay);
    }

    pub fn add_deposit_data(
        &mut self,
        pubkey_cache: &PubkeyCache,
        data: DepositData,
        deposit_index: DepositIndex,
    ) -> Result<()> {
        ensure!(
            !self.beacon_state.is_post_izar(),
            Error::DepositDataAfterIzar,
        );

        let is_post_electra = self.beacon_state.is_post_electra();
        let eth1_data = self.beacon_state.eth1_data_mut();

        eth1_data.deposit_root = self
            .deposit_tree
            .push_and_compute_root(deposit_index, data)?;

        eth1_data.deposit_count = self.deposit_tree.deposit_count;

        if let Some(validator_index) =
            combined::process_deposit_data(self.config, pubkey_cache, &mut self.beacon_state, data)?
        {
            if let Some(state) = self.beacon_state.post_electra_mut() {
                let pending_deposits = state.pending_deposits().clone_boxed();

                for deposit in &*pending_deposits {
                    let validator_index = accessors::index_of_public_key(state, &deposit.pubkey)
                        .expect(
                            "public keys in state.pending_deposits are taken from state.validators",
                        );

                    let balance = state.balances_mut().get_mut(validator_index)?;
                    increase_balance(balance, deposit.amount)?;
                }

                state
                    .pending_deposits_mut()
                    .try_assign_from_iter(&mut core::iter::empty())?;
            }

            let balance = *self.beacon_state.balances().get(validator_index)?;

            if is_post_electra {
                let validator = self
                    .beacon_state
                    .validators()
                    .partial_validator(validator_index)?;

                let effective_balance = balance
                    .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
                    .min(misc::get_max_effective_balance::<P>(
                        validator,
                        self.beacon_state.is_post_izar(),
                    ));

                *self
                    .beacon_state
                    .validators_mut()
                    .effective_balance_mut(validator_index)? = effective_balance;

                if effective_balance >= P::MIN_ACTIVATION_BALANCE {
                    let validator = self
                        .beacon_state
                        .validators_mut()
                        .partial_validator_mut(validator_index)?;

                    validator.activation_eligibility_epoch = GENESIS_EPOCH;
                    validator.activation_epoch = GENESIS_EPOCH;
                }
            } else {
                let effective_balance = balance
                    .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
                    .min(P::MAX_EFFECTIVE_BALANCE);

                *self
                    .beacon_state
                    .validators_mut()
                    .effective_balance_mut(validator_index)? = effective_balance;

                if effective_balance == P::MAX_EFFECTIVE_BALANCE {
                    let validator = self
                        .beacon_state
                        .validators_mut()
                        .partial_validator_mut(validator_index)?;

                    validator.activation_eligibility_epoch = GENESIS_EPOCH;
                    validator.activation_epoch = GENESIS_EPOCH;
                }
            }
        }

        Ok(())
    }

    /// Adds a validator to a PQ genesis state, which takes no deposit data.
    /// Like a deposit, it tops up a validator that is already in the registry.
    pub fn add_pq_validator(
        &mut self,
        pubkey: XmssPublicKey,
        vrf_root: VrfRoot,
        withdrawal_credentials: H256,
        amount: Gwei,
    ) -> Result<()> {
        let BeaconState::Izar(state) = &mut self.beacon_state else {
            bail!(Error::PqValidatorBeforeIzar);
        };

        let state: &mut IzarBeaconState<P> = state;

        let validator_index = match accessors::index_of_public_key(state, &padded_pubkey(pubkey)) {
            Some(validator_index) => {
                increase_balance(state.balances.get_mut(validator_index)?, amount)?;
                validator_index
            }
            None => {
                izar::add_validator_to_registry(
                    state,
                    pubkey,
                    vrf_root,
                    withdrawal_credentials,
                    amount,
                )?;

                state.validators.len_u64().try_sub(1)?
            }
        };

        let balance = *state.balances.get(validator_index)?;
        let validator = state.validators.partial_validator(validator_index)?;

        let effective_balance = balance
            .prev_multiple_of(P::EFFECTIVE_BALANCE_INCREMENT)
            .min(misc::get_max_effective_balance::<P>(
                validator,
                state.is_post_izar(),
            ));

        *state.validators.effective_balance_mut(validator_index)? = effective_balance;

        if effective_balance >= P::MIN_ACTIVATION_BALANCE {
            let validator = state.validators.partial_validator_mut(validator_index)?;
            validator.activation_eligibility_epoch = GENESIS_EPOCH;
            validator.activation_epoch = GENESIS_EPOCH;
        }

        Ok(())
    }

    pub fn finish(
        self,
        pubkey_cache: &PubkeyCache,
        eth1_block_hash: ExecutionBlockHash,
        execution_payload_header: Option<ExecutionPayloadHeader<P>>,
    ) -> Result<(BeaconState<P>, DepositTree)> {
        let Self {
            config: self_config,
            mut beacon_state,
            deposit_tree,
        } = self;

        beacon_state.eth1_data_mut().block_hash = eth1_block_hash;

        // > [New in Fulu:EIP6110] The Eth1 bridge transition is already complete at a
        // > Fulu (or later) genesis, so mark its completion.
        if let Some(state) = beacon_state.post_fulu_mut() {
            let deposit_count = state.eth1_data().deposit_count;
            *state.deposit_requests_start_index_mut() = deposit_count;
        }

        // [New in Gloas:EIP7732] There is no execution payload envelope for the genesis block, so
        // the genesis block is empty.
        if let Some(state) = beacon_state.post_gloas_mut() {
            *state.latest_block_hash_mut() = eth1_block_hash;
        }

        // > Seed RANDAO with Eth1 entropy
        *beacon_state.randao_mixes_mut() = PersistentVector::repeat_element(eth1_block_hash);

        // > Set genesis validators root for domain separation and chain versioning
        *beacon_state.genesis_validators_root_mut() = beacon_state.validators().hash_tree_root();

        // PQ has attesting sets instead of sync committees.
        if let BeaconState::Izar(state) = &mut beacon_state {
            let state: &mut IzarBeaconState<P> = state;

            // Blocks on the empty genesis block extend this payload.
            let bid = &mut state.latest_execution_payload_bid;
            bid.parent_block_hash = eth1_block_hash;
            state.latest_block_header.body_root =
                izar_beacon_block_body(bid.clone()).hash_tree_root();

            helper_functions::izar::initialize_attesting_sets(self_config, state)?;
            state.ptc_window = helper_functions::izar::initialize_ptc_window(state)?;
            state.proposer_lookahead = fork::initialize_proposer_lookahead(self_config, state)?;
            state.cache = Cache::default();
        }
        // > [New in Altair] Fill in sync committees
        // > Note: A duplicate committee is assigned for the current and next committee at genesis
        else if let Some(state) = beacon_state.post_altair_mut() {
            let sync_committee = accessors::get_next_sync_committee(pubkey_cache, state)?;
            *state.current_sync_committee_mut() = sync_committee.clone_arc();
            *state.next_sync_committee_mut() = sync_committee;
        }

        // > [New in Bellatrix] Initialize the execution payload header
        // > If empty, will initialize a chain that has not yet gone through the Merge transition
        let beacon_state = beacon_state.with_execution_payload_header(execution_payload_header)?;

        Ok((beacon_state, deposit_tree))
    }
}

#[derive(Clone)]
pub enum AnchorCheckpointProvider<P: Preset> {
    Predefined(WithOrigin<FinalizedCheckpoint<P>>, H256),
    Custom(WithOrigin<FinalizedCheckpoint<P>>),
}

impl<P: Preset> AnchorCheckpointProvider<P> {
    pub fn custom_from_genesis(genesis_state: Arc<BeaconState<P>>) -> Self {
        let block = Arc::new(beacon_block(&genesis_state));

        Self::Custom(WithOrigin::new_from_genesis(FinalizedCheckpoint {
            block,
            state: genesis_state,
        }))
    }

    #[must_use]
    pub fn checkpoint(&self) -> WithOrigin<FinalizedCheckpoint<P>> {
        match self {
            Self::Custom(checkpoint) | Self::Predefined(checkpoint, _) => checkpoint.clone(),
        }
    }

    #[must_use]
    pub fn state_root(&self) -> H256 {
        match self {
            Self::Predefined(_, state_root) => *state_root,
            Self::Custom(checkpoint) => checkpoint.value.state.hash_tree_root(),
        }
    }
}

#[derive(Debug, Error)]
enum Error {
    #[error("PQ genesis states take validators, not deposit data")]
    DepositDataAfterIzar,
    #[error("only PQ genesis states take PQ validators")]
    PqValidatorBeforeIzar,
}

#[derive(Debug, Error)]
enum GenesisTriggerError {
    #[error("too early ({actual_genesis_time} < {minimum_genesis_time})")]
    TooEarly {
        minimum_genesis_time: UnixSeconds,
        actual_genesis_time: UnixSeconds,
    },
    #[error("not enough active validators ({actual_validator_count} < {minimum_validator_count})")]
    NotEnoughActiveValidators {
        minimum_validator_count: NonZeroU64,
        actual_validator_count: u64,
    },
}

/// <https://github.com/ethereum/consensus-specs/blob/2fa396f67df35df236b6aa6fe714a59ee1032dc8/specs/phase0/beacon-chain.md#genesis-block>
#[must_use]
pub fn beacon_block<P: Preset>(genesis_state: &BeaconState<P>) -> SignedBeaconBlock<P> {
    let execution_payload_bid = genesis_state
        .post_gloas()
        .map(PostGloasBeaconState::latest_execution_payload_bid)
        .cloned();
    beacon_block_internal(
        genesis_state.phase(),
        genesis_state.hash_tree_root(),
        execution_payload_bid,
    )
}

fn beacon_block_internal<P: Preset>(
    phase: Phase,
    state_root: H256,
    execution_payload_bid: Option<ExecutionPayloadBid<P>>,
) -> SignedBeaconBlock<P> {
    // The way the genesis block is constructed makes it possible for many parties to independently
    // produce the same block. But why does the genesis block have to exist at all? Perhaps the
    // first block could be proposed by a validator as well (and not necessarily in slot 0)?

    // Note that `BeaconBlock.body.eth1_data` is not set to `genesis_state.eth1_data()`.
    match phase {
        Phase::Phase0 => BeaconBlock::from(Hc::new(Phase0BeaconBlock::default())),
        Phase::Altair => BeaconBlock::from(Hc::new(AltairBeaconBlock::default())),
        Phase::Bellatrix => BeaconBlock::from(Hc::new(BellatrixBeaconBlock::default())),
        Phase::Capella => BeaconBlock::from(Hc::new(CapellaBeaconBlock::default())),
        Phase::Deneb => BeaconBlock::from(Hc::new(DenebBeaconBlock::default())),
        Phase::Electra => BeaconBlock::from(Hc::new(ElectraBeaconBlock::default())),
        Phase::Fulu => BeaconBlock::from(Hc::new(FuluBeaconBlock::default())),
        Phase::Gloas => BeaconBlock::from(Hc::new(GloasBeaconBlock {
            body: GloasBeaconBlockBody {
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    message: execution_payload_bid.unwrap_or_default(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })),
        Phase::Heze => BeaconBlock::from(Hc::new(HezeBeaconBlock {
            body: HezeBeaconBlockBody {
                signed_execution_payload_bid: SignedExecutionPayloadBid {
                    message: execution_payload_bid.unwrap_or_default(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })),
        Phase::Izar => BeaconBlock::from(Hc::new(IzarBeaconBlock {
            body: izar_beacon_block_body(execution_payload_bid.unwrap_or_default()),
            ..Default::default()
        })),
    }
    .with_state_root(state_root)
    .with_zero_signature()
}

fn izar_beacon_block_body<P: Preset>(
    execution_payload_bid: ExecutionPayloadBid<P>,
) -> IzarBeaconBlockBody<P> {
    IzarBeaconBlockBody {
        signed_execution_payload_bid: IzarSignedExecutionPayloadBid {
            message: execution_payload_bid,
            ..IzarSignedExecutionPayloadBid::default()
        },
        ..IzarBeaconBlockBody::default()
    }
}

/// <https://github.com/ethereum/consensus-specs/blob/2fa396f67df35df236b6aa6fe714a59ee1032dc8/specs/phase0/beacon-chain.md#genesis-state>
fn validate_genesis_state<P: Preset>(config: &Config, state: &BeaconState<P>) -> Result<()> {
    let minimum_genesis_time = config.min_genesis_time;
    let actual_genesis_time = state.genesis_time();

    ensure!(
        minimum_genesis_time <= actual_genesis_time,
        GenesisTriggerError::TooEarly {
            minimum_genesis_time,
            actual_genesis_time,
        },
    );

    let minimum_validator_count = config.min_genesis_active_validator_count;
    // `helper_functions::accessors::active_validator_count_u64` cannot be used here.
    // Caching is not designed to work with candidate genesis states.
    // Candidate PQ genesis states have no attesting sets yet.
    let actual_validator_count = if state.is_post_izar() {
        helper_functions::izar::get_attesting_candidates(state, GENESIS_EPOCH).len()
    } else {
        accessors::get_active_validator_indices(state, RelativeEpoch::Current)?.count()
    }
    .try_into()?;

    ensure!(
        minimum_validator_count.get() <= actual_validator_count,
        GenesisTriggerError::NotEnoughActiveValidators {
            minimum_validator_count,
            actual_validator_count,
        },
    );

    Ok(())
}

#[cfg(test)]
mod spec_tests {
    use duplicate::duplicate_item;
    use serde::Deserialize;
    use spec_test_utils::Case;
    use test_generator::test_resources;
    use types::{
        phase0::{
            containers::Deposit,
            primitives::{ExecutionBlockHash, UnixSeconds},
        },
        preset::Minimal,
    };

    use super::*;

    // We do not honor `bls_setting` in genesis tests because none of them customize it.
    //
    // The globs passed to `test_resources` match all presets but we run the test cases with
    // the minimal preset because genesis tests are only provided for the minimal preset.

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Eth1 {
        eth1_block_hash: ExecutionBlockHash,
        eth1_timestamp: UnixSeconds,
    }

    #[duplicate_item(
        glob                                                                  function_name              phase;
        ["consensus-spec-tests/tests/*/phase0/genesis/initialization/*/*"]    [phase0_initialization]    [Phase0];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        run_initialization_case(case, Phase::phase);
    }

    #[duplicate_item(
        glob                                                            function_name;
        ["consensus-spec-tests/tests/*/phase0/genesis/validity/*/*"]    [phase0_validity];
    )]
    #[test_resources(glob)]
    fn function_name(case: Case) {
        run_validity_case(case);
    }

    fn run_initialization_case(case: Case, phase: Phase) {
        let config = Arc::new(Config::minimal().start_and_stay_in(phase));
        let pubkey_cache = PubkeyCache::default();

        let Eth1 {
            eth1_block_hash,
            eth1_timestamp,
        } = case.yaml("eth1");

        let meta = case.meta();
        let deposits_count = meta.deposits_count;
        let deposits = case.numbered_default::<Deposit>("deposits", 0..deposits_count);
        let expected_genesis_state = case.ssz::<_, BeaconState<Minimal>>(&config, "state");

        let execution_payload_header = match phase {
            Phase::Phase0 | Phase::Altair | Phase::Gloas | Phase::Heze | Phase::Izar => {
                assert!(!case.exists("execution_payload_header"));
                None
            }
            Phase::Bellatrix => case
                .try_ssz_default("execution_payload_header")
                .map(ExecutionPayloadHeader::Bellatrix),
            Phase::Capella => case
                .try_ssz_default("execution_payload_header")
                .map(ExecutionPayloadHeader::Capella),
            Phase::Deneb | Phase::Electra | Phase::Fulu => case
                .try_ssz_default("execution_payload_header")
                .map(ExecutionPayloadHeader::Deneb),
        };

        assert_eq!(
            execution_payload_header.is_some(),
            meta.execution_payload_header,
        );

        let mut incremental = Incremental::new(&config);

        incremental.set_eth1_timestamp(eth1_timestamp);

        for (deposit, index) in deposits.zip(0..) {
            incremental
                .add_deposit_data(&pubkey_cache, deposit.data, index)
                .expect("deposits are not enough to fill tree and have correct indices");
        }

        let (actual_genesis_state, _) = incremental
            .finish(&pubkey_cache, eth1_block_hash, execution_payload_header)
            .expect("genesis state should be constructed successfully");

        assert_eq!(actual_genesis_state, expected_genesis_state);
    }

    fn run_validity_case(case: Case) {
        let config = Config::minimal().start_and_stay_in(Phase::Phase0);
        let genesis_state = case.ssz::<_, BeaconState<Minimal>>(&config, "genesis");
        let is_valid = case.yaml("is_valid");

        let result = validate_genesis_state(&config, &genesis_state);

        if is_valid {
            result.expect("state should be a valid genesis state");
        } else {
            result.expect_err("state should not be a valid genesis state");
        }
    }
}

#[cfg(test)]
mod extra_tests {
    use bls::{SecretKey, SecretKeyBytes, traits::SecretKey as _};
    use helper_functions::signing::SignForAllForks;
    use std::collections::HashSet;
    use std_ext::CopyExt as _;
    use tap::{Conv as _, TryConv as _};

    use types::{
        phase0::{containers::DepositMessage, primitives::H256},
        preset::{Mainnet, Minimal},
    };

    use super::*;

    #[test]
    fn genesis_add_deposit_data_activates_validator_if_top_up_maxes_balance() -> Result<()> {
        let config = Config::mainnet();
        let pubkey_cache = PubkeyCache::default();
        let half_deposit_data = half_deposit_data::<Mainnet>()?;
        let eth1_block_hash = ExecutionBlockHash::default();

        let mut incremental = Incremental::<Mainnet>::new(&config);

        incremental.add_deposit_data(&pubkey_cache, half_deposit_data, 0)?;
        incremental.add_deposit_data(&pubkey_cache, half_deposit_data, 1)?;

        let (beacon_state, _) = incremental.finish(&pubkey_cache, eth1_block_hash, None)?;

        assert_eq!(beacon_state.validators().len_usize(), 1);
        assert_eq!(
            accessors::active_validator_count_usize(&beacon_state, RelativeEpoch::Current)?,
            1,
        );

        Ok(())
    }

    #[test]
    fn pq_genesis_state_survives_epoch_transitions() -> Result<()> {
        let config = Config::minimal().start_and_stay_in(Phase::Izar);
        let pubkey_cache = PubkeyCache::default();
        let validator_count: u8 = 64;

        let mut incremental = Incremental::<Minimal>::new(&config);

        for index in 1..=validator_count {
            incremental.add_pq_validator(
                XmssPublicKey::from_array([index; xmss::PUBLIC_KEY_SIZE]),
                VrfRoot::from_array([index; xmss::MESSAGE_SIZE]),
                H256::default(),
                Minimal::MIN_ACTIVATION_BALANCE,
            )?;
        }

        // Too little for activation, so outside the attesting sets.
        incremental.add_pq_validator(
            XmssPublicKey::from_array([0xff; xmss::PUBLIC_KEY_SIZE]),
            VrfRoot::default(),
            H256::default(),
            Minimal::MIN_ACTIVATION_BALANCE / 2,
        )?;

        incremental.validate().expect_err("genesis time is unset");

        let (genesis_state, _) =
            incremental.finish(&pubkey_cache, ExecutionBlockHash::repeat_byte(1), None)?;

        let BeaconState::Izar(izar_state) = &genesis_state else {
            bail!("genesis state should be a PQ state");
        };

        helper_functions::izar::validate_attesting_sets(izar_state)?;

        for epoch in [0, 1] {
            let attesting_set = helper_functions::izar::get_attesting_set(&**izar_state, epoch)?;
            assert_eq!(attesting_set.core.len_u64(), u64::from(validator_count));
            assert!(attesting_set.orbit.is_empty());
        }

        let mut stale = izar_state.as_ref().clone();
        let mut attesting_sets = stale.attesting_sets.as_ref().as_ref().clone();
        attesting_sets[1].epoch = 4;
        stale.attesting_sets = Arc::new(Hc::from(attesting_sets));
        helper_functions::izar::validate_attesting_sets(&stale)
            .expect_err("the attesting set of epoch 1 is missing");

        let mut repeated = izar_state.as_ref().clone();
        let mut attesting_sets = repeated.attesting_sets.as_ref().as_ref().clone();
        attesting_sets[1].orbit = attesting_sets[1].core.clone();
        repeated.attesting_sets = Arc::new(Hc::from(attesting_sets));
        helper_functions::izar::validate_attesting_sets(&repeated)
            .expect_err("the orbit of epoch 1 repeats its core");

        let proposers = izar_state
            .proposer_lookahead
            .into_iter()
            .collect::<HashSet<_>>();
        assert!(
            proposers.len() > 1,
            "proposers should not all be validator 0"
        );
        assert!(
            proposers
                .iter()
                .all(|index| **index < u64::from(validator_count))
        );

        let mut advanced_state = genesis_state;
        let slot = misc::compute_start_slot_at_epoch::<Minimal>(3);

        combined::process_slots(&config, &pubkey_cache, &mut advanced_state, slot)?;

        let BeaconState::Izar(izar_state) = &advanced_state else {
            bail!("state should stay a PQ state");
        };

        helper_functions::izar::validate_attesting_sets(izar_state)?;

        Ok(())
    }

    #[test]
    fn pq_genesis_puts_validators_beyond_core_size_in_orbit() -> Result<()> {
        let config = Config {
            core_size: 24,
            ..Config::minimal().start_and_stay_in(Phase::Izar)
        };

        let mut incremental = Incremental::<Minimal>::new(&config);

        for index in 1..=64 {
            incremental.add_pq_validator(
                XmssPublicKey::from_array([index; xmss::PUBLIC_KEY_SIZE]),
                VrfRoot::default(),
                H256::default(),
                Minimal::MIN_ACTIVATION_BALANCE,
            )?;
        }

        let (genesis_state, _) =
            incremental.finish(&PubkeyCache::default(), ExecutionBlockHash::default(), None)?;

        let BeaconState::Izar(izar_state) = &genesis_state else {
            bail!("genesis state should be a PQ state");
        };

        for epoch in [0, 1] {
            let attesting_set = helper_functions::izar::get_attesting_set(&**izar_state, epoch)?;
            assert_eq!(attesting_set.core.len_u64(), 24);
            assert_eq!(attesting_set.orbit.len_u64(), 40);
            assert_eq!(attesting_set.orbit_candidate_count, 40);
        }

        Ok(())
    }

    fn half_deposit_data<P: Preset>() -> Result<DepositData> {
        let secret_key = b"????????????????????????????????"
            .copy()
            .conv::<SecretKeyBytes>()
            .try_conv::<SecretKey>()?;

        let pubkey = secret_key.to_public_key().into();
        let withdrawal_credentials = H256::default();
        let amount = P::MAX_EFFECTIVE_BALANCE / 2;

        let deposit_message = DepositMessage {
            pubkey,
            withdrawal_credentials,
            amount,
        };

        let signature = deposit_message
            .sign(&P::default_config(), &secret_key)
            .into();

        Ok(DepositData {
            pubkey,
            withdrawal_credentials,
            amount,
            signature,
        })
    }
}
