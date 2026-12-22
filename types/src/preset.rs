#![expect(clippy::module_name_repetitions)]

use core::{
    fmt::Debug,
    hash::Hash,
    num::NonZeroU64,
    ops::{Add, Div, Mul, Sub},
};

use arithmetic::NonZeroExt as _;
use bls::PublicKeyBytes;
use generic_array::ArrayLength;
use nonzero_ext::nonzero;
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use ssz::{
    BitVectorBits, ByteVectorBytes, ContiguousVector, ContiguousVectorElements, FitsInU64,
    IncompletePersistentVectorElements, MerkleBits, MerkleElements, PersistentVectorElements,
    UnhashedBundleSize,
};
use strum::{Display, EnumString};
use typenum::{
    B1, IsGreaterOrEqual, NonZero, Prod, Quot, Sub1, Sum, True, U1, U2, U4, U8, U16, U17, U32, U64,
    U128, U256, U512, U1024, U2048, U4096, U8192, U16384, U65536, U262144, U1048576, U16777216,
    U134217728, U1073741824, U1099511627776, Unsigned,
};

use crate::{
    altair::consts::SyncCommitteeSubnetCount,
    bellatrix::primitives::Transaction,
    capella::containers::{SignedBlsToExecutionChange, Withdrawal},
    collections::Ptc,
    config::Config,
    deneb::{
        consts::BytesPerFieldElement,
        primitives::{Blob, KzgCommitment, KzgProof},
    },
    electra::containers::{
        Attestation as ElectraAttestation, AttesterSlashing as ElectraAttesterSlashing,
        ConsolidationRequest, DepositRequest, PendingConsolidation, PendingDeposit,
        PendingPartialWithdrawal, WithdrawalRequest,
    },
    fulu::primitives::{Cell, ColumnIndex},
    gloas::containers::{
        Attestation as GloasAttestation, AttesterSlashing as GloasAttesterSlashing,
        BuilderDepositRequest, BuilderExitRequest, BuilderPendingPayment, BuilderPendingWithdrawal,
        PayloadAttestation,
    },
    gloas::primitives::Transaction as GloasTransaction,
    heze::containers::{
        BuilderPqRegistrationRequest as HezeBuilderPqRegistrationRequest,
        ValidatorPqRegistrationRequest as HezeValidatorPqRegistrationRequest,
    },
    izar::consts::ATTESTING_SET_EPOCHS,
    izar::containers::{
        Attestation as IzarAttestation, AttesterSlashing as IzarAttesterSlashing,
        BuilderPqRegistrationRequest, BuilderPreregistrationRequest,
        ValidatorPqRegistrationRequest, ValidatorPreregistrationRequest, VoluntaryExitRequest,
    },
    phase0::{
        consts::TargetAggregatorsPerCommittee,
        containers::{
            Attestation, AttesterSlashing, Deposit, ProposerSlashing, SignedVoluntaryExit,
        },
        primitives::{Gwei, H256, ValidatorIndex},
    },
};

#[cfg(test)]
use ::{enum_iterator::Sequence, strum::VariantNames};

/// Compile-time configuration variables.
///
/// See [presets in `consensus-specs`](https://github.com/ethereum/consensus-specs/tree/aac851f860fa384916f62027b2dbe3318a354c5b/presets).
pub trait Preset: Copy + Eq + Ord + Hash + Default + Debug + Send + Sync + 'static {
    // Phase 0
    type EpochsPerEth1VotingPeriod: Unsigned
        + NonZero
        + Mul<Self::SlotsPerEpoch, Output: Unsigned + NonZero + Send + Sync>;
    type EpochsPerHistoricalRoot: Unsigned
        + NonZero
        + Mul<
            Self::SlotsPerEpoch,
            Output: PersistentVectorElements<H256, UnhashedBundleSize<H256>>
                        + BitVectorBits
                        + MerkleBits
                        + IsGreaterOrEqual<Sub1<Self::SlotsPerEpoch>, Output = True>
                        + Send
                        + Sync,
        >;
    type EpochsPerHistoricalVector: PersistentVectorElements<H256, UnhashedBundleSize<H256>>
        + Debug
        + Send
        + Sync;
    type EpochsPerSlashingsVector: PersistentVectorElements<Gwei, UnhashedBundleSize<Gwei>>
        + Debug
        + Send
        + Sync;
    type HistoricalRootsLimit: Unsigned + Debug + Send + Sync;
    type MaxAttestations: MerkleElements<Attestation<Self>>
        + Mul<Self::SlotsPerEpoch, Output: Unsigned + Send + Sync>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxAttesterSlashings: MerkleElements<AttesterSlashing<Self>> + Eq + Debug + Send + Sync;
    type MaxCommitteesPerSlot: BitVectorBits + MerkleBits + NonZero + Eq + Ord + Debug + Send + Sync;
    type MaxDeposits: MerkleElements<Deposit> + Eq + Debug + Send + Sync;
    type MaxProposerSlashings: MerkleElements<ProposerSlashing> + Eq + Debug + Send + Sync;
    type MaxValidatorsPerCommittee: MerkleElements<ValidatorIndex>
        + MerkleBits
        + NonZero
        + Eq
        + Ord
        + Debug
        + Send
        + Sync;
    type MaxVoluntaryExits: MerkleElements<SignedVoluntaryExit> + Eq + Debug + Send + Sync;
    type MinSeedLookahead: Unsigned
        + Add<
            U1,
            Output: Mul<
                Self::SlotsPerEpoch,
                Output: PersistentVectorElements<
                    ValidatorIndex,
                    UnhashedBundleSize<ValidatorIndex>,
                > + Debug
                            + Send
                            + Sync,
            >,
        > + Add<
            U2,
            Output: Mul<
                Self::SlotsPerEpoch,
                Output: IncompletePersistentVectorElements<
                    Ptc<Self>,
                    UnhashedBundleSize<Ptc<Self>>,
                > + IncompletePersistentVectorElements<
                    ContiguousVector<ValidatorIndex, Self::PtcSizeIzar>,
                    UnhashedBundleSize<ContiguousVector<ValidatorIndex, Self::PtcSizeIzar>>,
                > + Debug
                            + Send
                            + Sync,
            >,
        >;
    type SlotsPerEpoch: Unsigned
        + NonZero
        + Sub<B1>
        + Mul<
            U2,
            Output: PersistentVectorElements<
                BuilderPendingPayment,
                UnhashedBundleSize<BuilderPendingPayment>,
            > + Debug
                        + Send
                        + Sync,
        >;
    type ValidatorRegistryLimit: FitsInU64 + NonZero + Debug + Send + Sync;

    // Altair
    type SyncCommitteeSize: ContiguousVectorElements<ValidatorIndex>
        + ContiguousVectorElements<PublicKeyBytes>
        + MerkleElements<PublicKeyBytes>
        + BitVectorBits
        + MerkleBits
        + Div<SyncCommitteeSubnetCount, Output: BitVectorBits + MerkleBits + NonZero>
        + Eq
        + Debug
        + Send
        + Sync;

    // Bellatrix
    type BytesPerLogsBloom: ByteVectorBytes + MerkleElements<u8> + Eq + Debug;
    type MaxBytesPerTransaction: MerkleElements<u8> + Send + Sync;
    type MaxExtraDataBytes: MerkleElements<u8> + Eq + Debug + Send + Sync;
    type MaxTransactionsPerPayload: MerkleElements<Transaction<Self>>
        + MerkleElements<GloasTransaction<Self>>
        + Eq
        + Debug
        + Send
        + Sync;

    // Capella
    type MaxBlsToExecutionChanges: MerkleElements<SignedBlsToExecutionChange>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxWithdrawalsPerPayload: MerkleElements<Withdrawal> + NonZero + Eq + Debug + Send + Sync;

    // TODO(feature/deneb): `KZG_COMMITMENT_INCLUSION_PROOF_DEPTH` is derived from
    //                      `MAX_BLOB_COMMITMENTS_PER_BLOCK` but still included in
    //                      the preset even in `consensus-specs`.
    //                      Consider adding bounds to verify they are consistent.
    // Deneb
    type FieldElementsPerBlob: Unsigned
        + NonZero
        + Mul<BytesPerFieldElement, Output: ByteVectorBytes + MerkleElements<u8>>;
    type KzgCommitmentInclusionProofDepth: ContiguousVectorElements<H256>
        + MerkleElements<H256>
        + ArrayLength<H256, ArrayType: Copy>
        + Debug
        + Eq;
    type MaxBlobCommitmentsPerBlock: MerkleElements<Blob<Self>>
        + MerkleElements<Cell<Self>>
        + MerkleElements<KzgCommitment>
        + Eq
        + Debug
        + Send
        + Sync;

    // Electra
    type MaxAttestationsElectra: MerkleElements<ElectraAttestation<Self>>
        + MerkleElements<GloasAttestation<Self>>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxAttesterSlashingsElectra: MerkleElements<ElectraAttesterSlashing<Self>>
        + MerkleElements<GloasAttesterSlashing<Self>>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxConsolidationRequestsPerPayload: MerkleElements<ConsolidationRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxDepositRequestsPerPayload: MerkleElements<DepositRequest> + Eq + Debug + Send + Sync;
    type MaxWithdrawalRequestsPerPayload: MerkleElements<WithdrawalRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type PendingDepositsLimit: MerkleElements<PendingDeposit> + Eq + Debug + Send + Sync;
    type PendingConsolidationsLimit: MerkleElements<PendingConsolidation> + Eq + Debug + Send + Sync;
    type PendingPartialWithdrawalsLimit: MerkleElements<PendingPartialWithdrawal>
        + Eq
        + Debug
        + Send
        + Sync;

    // Fulu
    type FieldElementsPerCell: Unsigned
        + NonZero
        + Mul<BytesPerFieldElement, Output: ByteVectorBytes + MerkleElements<u8>>;
    type KzgCommitmentsInclusionProofDepth: ContiguousVectorElements<H256>
        + MerkleElements<H256>
        + ArrayLength<H256, ArrayType: Copy>
        + Debug
        + Eq;
    type FieldElementsPerExtBlob: Unsigned
        + NonZero
        + Mul<BytesPerFieldElement, Output: ByteVectorBytes + MerkleElements<u8>>;
    type NumberOfColumns: MerkleElements<ColumnIndex> + Eq + Debug + Send + Sync;

    // Gloas
    type PtcSize: ContiguousVectorElements<ValidatorIndex>
        + MerkleElements<ValidatorIndex>
        + BitVectorBits
        + MerkleBits
        + NonZero
        + Eq
        + Ord
        + Debug
        + Send
        + Sync;
    type MaxPayloadAttestation: MerkleElements<PayloadAttestation<Self>> + Eq + Debug + Send + Sync;
    type BuilderRegistryLimit: FitsInU64 + NonZero + Debug + Send + Sync;
    type BuilderPendingWithdrawalsLimit: MerkleElements<BuilderPendingWithdrawal>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxBuilderDepositRequestsPerPayload: MerkleElements<BuilderDepositRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxBuilderExitRequestsPerPayload: MerkleElements<BuilderExitRequest>
        + Eq
        + Debug
        + Send
        + Sync;

    // In Gloas, `ExecutionRequests.deposits` is the only request list without a limit.
    // This bounds it where a finite length is needed, in `SignedExecutionPayloadEnvelope::full`.
    // A list this long does not fit in a gossip message.
    type GloasDepositRequestsBound: MerkleElements<DepositRequest> + Eq + Debug + Send + Sync;

    // Heze
    type MaxValidatorPqRegistrationRequestsPerPayload: MerkleElements<HezeValidatorPqRegistrationRequest>
        + MerkleElements<ValidatorPqRegistrationRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxBuilderPqRegistrationRequestsPerPayload: MerkleElements<HezeBuilderPqRegistrationRequest>
        + MerkleElements<BuilderPqRegistrationRequest>
        + Eq
        + Debug
        + Send
        + Sync;

    // PQ
    type PtcSizeIzar: ContiguousVectorElements<ValidatorIndex>
        + MerkleElements<ValidatorIndex>
        + BitVectorBits
        + MerkleBits
        + NonZero
        + Eq
        + Ord
        + Debug
        + Send
        + Sync;
    type AttestingSetLimit: MerkleElements<ValidatorIndex> + Eq + Debug + Send + Sync;
    type MaxAttestationsIzar: MerkleElements<IzarAttestation<Self>> + Eq + Debug + Send + Sync;
    type MaxAttesterSlashingsIzar: MerkleElements<IzarAttesterSlashing<Self>>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxValidatorPreregistrationRequestsPerPayload: MerkleElements<ValidatorPreregistrationRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxBuilderPreregistrationRequestsPerPayload: MerkleElements<BuilderPreregistrationRequest>
        + Eq
        + Debug
        + Send
        + Sync;
    type MaxVoluntaryExitRequestsPerPayload: MerkleElements<VoluntaryExitRequest>
        + Eq
        + Debug
        + Send
        + Sync;

    // Derived type-level variables
    type MaxAttestersPerSlot: MerkleElements<ValidatorIndex>
        + MerkleBits
        + NonZero
        + Eq
        + Ord
        + Debug
        + Send
        + Sync;
    type MaxAggregatesPerSlot: Unsigned + Send + Sync;
    type CellsPerExtBlob: ContiguousVectorElements<KzgProof>
        + ContiguousVectorElements<Cell<Self>>
        + ArrayLength<KzgProof, ArrayType: Copy>
        + Debug
        + Eq;

    // Maximum possible number of cell proofs per block:
    // CellsPerExtBlob * MaxBlobCommitmentsPerBlock
    type MaxCellProofsPerBlock: MerkleElements<KzgProof> + Unsigned + Eq + Debug + Send + Sync;

    // Meta
    const NAME: PresetName;

    // Phase 0
    const BASE_REWARD_FACTOR: u64 = 64;
    const EFFECTIVE_BALANCE_INCREMENT: NonZeroU64 = nonzero!(1_000_000_000_u64);
    const HYSTERESIS_DOWNWARD_MULTIPLIER: u64 = 1;
    const HYSTERESIS_QUOTIENT: NonZeroU64 = nonzero!(4_u64);
    const HYSTERESIS_UPWARD_MULTIPLIER: u64 = 5;
    const INACTIVITY_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(1_u64 << 26);
    const MAX_EFFECTIVE_BALANCE: Gwei = 32_000_000_000;
    const MAX_SEED_LOOKAHEAD: u64 = 4;
    const MIN_ATTESTATION_INCLUSION_DELAY: NonZeroU64 = NonZeroU64::MIN;
    const MIN_DEPOSIT_AMOUNT: Gwei = 1_000_000_000;
    const MIN_EPOCHS_TO_INACTIVITY_PENALTY: u64 = 4;
    const MIN_SLASHING_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(128_u64);
    const PROPORTIONAL_SLASHING_MULTIPLIER: u64 = 1;
    const PROPOSER_REWARD_QUOTIENT: NonZeroU64 = nonzero!(8_u64);
    const SHUFFLE_ROUND_COUNT: u8 = 90;
    const TARGET_COMMITTEE_SIZE: NonZeroU64 = nonzero!(128_u64);
    const WHISTLEBLOWER_REWARD_QUOTIENT: NonZeroU64 = nonzero!(512_u64);

    // Altair
    const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: NonZeroU64 = nonzero!(256_u64);
    const INACTIVITY_PENALTY_QUOTIENT_ALTAIR: NonZeroU64 = nonzero!(3_u64 << 24);
    const MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR: NonZeroU64 = nonzero!(64_u64);
    const MIN_SYNC_COMMITTEE_PARTICIPANTS: usize = 1;
    const PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR: u64 = 2;
    // Preset files in `consensus-specs` contain `UPDATE_TIMEOUT` as well,
    // but it's derived from other variables in the preset.

    // Bellatrix
    const INACTIVITY_PENALTY_QUOTIENT_BELLATRIX: NonZeroU64 = nonzero!(1_u64 << 24);
    const MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX: NonZeroU64 = nonzero!(32_u64);
    const PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX: u64 = 3;

    // Capella
    const MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64 = 1 << 14;

    // Electra
    const MAX_EFFECTIVE_BALANCE_ELECTRA: Gwei = 2_048_000_000_000;
    const MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: u64 = 8;
    const MAX_PENDING_DEPOSITS_PER_EPOCH: u64 = 16;
    const MIN_ACTIVATION_BALANCE: Gwei = 32_000_000_000;
    const MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA: NonZeroU64 = nonzero!(4096_u64);
    const WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA: NonZeroU64 = nonzero!(4096_u64);

    // Gloas
    const MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: u64 = 1 << 14;

    // PQ
    const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1 << 10;
    const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: u64 = 1 << 7;
    const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1 << 7;
    const PREREGISTRATIONS_LIMIT: u64 = 1 << 19;
    const PREREGISTRATION_EXPIRY_EPOCHS: u64 = 1 << 13;

    /// Returns the default configuration associated with a preset.
    ///
    /// This should only be used in tests and benchmarks.
    ///
    /// This must be a function instead of a constant because of [`Config.unknown`].
    ///
    /// [`Config.unknown`]: Config#structfield.unknown
    #[must_use]
    fn default_config() -> Config {
        Self::NAME.default_config()
    }
}

/// [Mainnet preset](https://github.com/ethereum/consensus-specs/tree/aac851f860fa384916f62027b2dbe3318a354c5b/presets/mainnet).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct Mainnet;

impl Preset for Mainnet {
    // Phase 0
    type EpochsPerEth1VotingPeriod = U64;
    type EpochsPerHistoricalRoot = U256;
    type EpochsPerHistoricalVector = U65536;
    type EpochsPerSlashingsVector = U8192;
    type HistoricalRootsLimit = U16777216;
    type MaxAttestations = U128;
    type MaxAttesterSlashings = U2;
    type MaxCommitteesPerSlot = U64;
    type MaxDeposits = U16;
    type MaxProposerSlashings = U16;
    type MaxValidatorsPerCommittee = U2048;
    type MaxVoluntaryExits = U16;
    type MinSeedLookahead = U1;
    type SlotsPerEpoch = U32;
    type ValidatorRegistryLimit = U1099511627776;

    // Altair
    type SyncCommitteeSize = U512;

    // Bellatrix
    type BytesPerLogsBloom = U256;
    type MaxBytesPerTransaction = U1073741824;
    type MaxExtraDataBytes = U32;
    type MaxTransactionsPerPayload = U1048576;

    // Capella
    type MaxBlsToExecutionChanges = U16;
    type MaxWithdrawalsPerPayload = U16;

    // Deneb
    type FieldElementsPerBlob = U4096;
    type MaxBlobCommitmentsPerBlock = U4096;
    type KzgCommitmentInclusionProofDepth = U17;

    // Electra
    type MaxAttestationsElectra = U8;
    type MaxAttesterSlashingsElectra = U1;
    type MaxConsolidationRequestsPerPayload = U2;
    type MaxDepositRequestsPerPayload = U8192;
    type MaxWithdrawalRequestsPerPayload = U16;
    type PendingDepositsLimit = U134217728;
    type PendingConsolidationsLimit = U262144;
    type PendingPartialWithdrawalsLimit = U134217728;

    // Fulu
    type FieldElementsPerCell = U64;
    type KzgCommitmentsInclusionProofDepth = U4;
    type FieldElementsPerExtBlob = U8192;
    type NumberOfColumns = U128;

    // Gloas
    type PtcSize = U512;
    type MaxPayloadAttestation = U4;
    type BuilderRegistryLimit = U1099511627776;
    type BuilderPendingWithdrawalsLimit = U1048576;
    type MaxBuilderDepositRequestsPerPayload = U64;
    type MaxBuilderExitRequestsPerPayload = U16;
    type GloasDepositRequestsBound = U65536;

    // Heze
    type MaxValidatorPqRegistrationRequestsPerPayload = U1024;
    type MaxBuilderPqRegistrationRequestsPerPayload = U1024;

    // PQ
    type PtcSizeIzar = U32;
    type AttestingSetLimit = U16384;
    type MaxAttestationsIzar = U16;
    type MaxAttesterSlashingsIzar = U64;
    type MaxValidatorPreregistrationRequestsPerPayload = U64;
    type MaxBuilderPreregistrationRequestsPerPayload = U4;
    type MaxVoluntaryExitRequestsPerPayload = U16;

    // Derived type-level variables
    type MaxAttestersPerSlot = Prod<Self::MaxValidatorsPerCommittee, Self::MaxCommitteesPerSlot>;
    type MaxAggregatesPerSlot = Prod<Self::MaxCommitteesPerSlot, TargetAggregatorsPerCommittee>;
    type MaxCellProofsPerBlock = Prod<Self::CellsPerExtBlob, Self::MaxBlobCommitmentsPerBlock>;
    type CellsPerExtBlob = Quot<Self::FieldElementsPerExtBlob, Self::FieldElementsPerCell>;

    // Meta
    const NAME: PresetName = PresetName::Mainnet;
}

macro_rules! delegate_preset_items {
    (
        super $base_preset: ident;
        $(type $associated_type: ident;)*
        $(const $associated_constant: ident : $constant_type: ty;)*
        $(fn $associated_function: ident : $function_return_type: ty;)*
    ) => {
        $(type $associated_type = <$base_preset as Preset>::$associated_type;)*
        $(
            const $associated_constant: $constant_type =
                <$base_preset as Preset>::$associated_constant;
        )*
        $(
            fn $associated_function() -> $function_return_type {
                <$base_preset as Preset>::$associated_function()
            }
        )*
    };
}

/// [Minimal preset](https://github.com/ethereum/consensus-specs/tree/aac851f860fa384916f62027b2dbe3318a354c5b/presets/minimal).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct Minimal;

impl Preset for Minimal {
    delegate_preset_items! {
        super Mainnet;

        // Phase 0
        type HistoricalRootsLimit;
        type MaxAttestations;
        type MaxAttesterSlashings;
        type MaxDeposits;
        type MaxProposerSlashings;
        type MaxValidatorsPerCommittee;
        type MaxVoluntaryExits;
        type MinSeedLookahead;
        type ValidatorRegistryLimit;

        // Bellatrix
        type BytesPerLogsBloom;
        type MaxBytesPerTransaction;
        type MaxExtraDataBytes;
        type MaxTransactionsPerPayload;

        // Capella
        type MaxBlsToExecutionChanges;

        // Deneb
        type FieldElementsPerBlob;
        type MaxBlobCommitmentsPerBlock;
        type KzgCommitmentInclusionProofDepth;

        // Electra
        type MaxAttestationsElectra;
        type MaxAttesterSlashingsElectra;
        type MaxConsolidationRequestsPerPayload;
        type MaxDepositRequestsPerPayload;
        type MaxWithdrawalRequestsPerPayload;
        type PendingDepositsLimit;

        // Fulu
        type FieldElementsPerCell;
        type KzgCommitmentsInclusionProofDepth;
        type FieldElementsPerExtBlob;
        type NumberOfColumns;

        // Gloas
        type MaxPayloadAttestation;
        type BuilderRegistryLimit;
        type BuilderPendingWithdrawalsLimit;
        type MaxBuilderDepositRequestsPerPayload;
        type MaxBuilderExitRequestsPerPayload;
        type GloasDepositRequestsBound;

        // Heze
        type MaxValidatorPqRegistrationRequestsPerPayload;
        type MaxBuilderPqRegistrationRequestsPerPayload;

        // PQ
        type AttestingSetLimit;
        type MaxAttestationsIzar;
        type MaxValidatorPreregistrationRequestsPerPayload;
        type MaxBuilderPreregistrationRequestsPerPayload;
        type MaxVoluntaryExitRequestsPerPayload;
    }

    // Phase 0
    type EpochsPerEth1VotingPeriod = U4;
    type EpochsPerHistoricalRoot = U8;
    type EpochsPerHistoricalVector = U64;
    type EpochsPerSlashingsVector = U64;
    type MaxCommitteesPerSlot = U4;
    type SlotsPerEpoch = U8;

    // Altair
    type SyncCommitteeSize = U32;

    // Capella
    type MaxWithdrawalsPerPayload = U4;

    // Electra
    type PendingConsolidationsLimit = U64;
    type PendingPartialWithdrawalsLimit = U64;

    // Gloas
    type PtcSize = U16;

    // PQ
    type PtcSizeIzar = U8;
    type MaxAttesterSlashingsIzar = U32;

    // Derived type-level variables
    type MaxAttestersPerSlot = Prod<Self::MaxValidatorsPerCommittee, Self::MaxCommitteesPerSlot>;
    type MaxAggregatesPerSlot = Prod<Self::MaxCommitteesPerSlot, TargetAggregatorsPerCommittee>;
    type MaxCellProofsPerBlock = Prod<Self::CellsPerExtBlob, Self::MaxBlobCommitmentsPerBlock>;
    type CellsPerExtBlob = Quot<Self::FieldElementsPerExtBlob, Self::FieldElementsPerCell>;

    // Meta
    const NAME: PresetName = PresetName::Minimal;

    // Phase 0
    const INACTIVITY_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(1_u64 << 25);
    const MIN_SLASHING_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(64_u64);
    const PROPORTIONAL_SLASHING_MULTIPLIER: u64 = 2;
    const SHUFFLE_ROUND_COUNT: u8 = 10;
    const TARGET_COMMITTEE_SIZE: NonZeroU64 = nonzero!(4_u64);

    // Altair
    const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: NonZeroU64 = nonzero!(8_u64);

    // Capella
    const MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64 = 16;

    // Electra
    const MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: u64 = 2;

    // Gloas
    const MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: u64 = 16;

    // PQ
    const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1 << 7;
    const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: u64 = 1 << 6;
    const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1 << 4;
    const PREREGISTRATIONS_LIMIT: u64 = 1 << 6;
    const PREREGISTRATION_EXPIRY_EPOCHS: u64 = 1 << 3;
}

/// [Medalla preset](https://github.com/eth-clients/eth2-networks/blob/674f7a1d01d9c18345456eab76e3871b3df2126b/shared/medalla/config.yaml).
///
/// Also available at <https://github.com/goerli/medalla/blob/124fe40d26e8a10fa44dbe48dcba828ea1237054/medalla/chain.yaml>.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct Medalla;

impl Preset for Medalla {
    delegate_preset_items! {
        super Mainnet;

        // Phase 0
        type EpochsPerHistoricalRoot;
        type EpochsPerHistoricalVector;
        type EpochsPerSlashingsVector;
        type HistoricalRootsLimit;
        type MaxAttestations;
        type MaxAttesterSlashings;
        type MaxCommitteesPerSlot;
        type MaxDeposits;
        type MaxProposerSlashings;
        type MaxValidatorsPerCommittee;
        type MaxVoluntaryExits;
        type MinSeedLookahead;
        type SlotsPerEpoch;
        type ValidatorRegistryLimit;

        // Altair
        type SyncCommitteeSize;

        // Bellatrix
        type BytesPerLogsBloom;
        type MaxBytesPerTransaction;
        type MaxExtraDataBytes;
        type MaxTransactionsPerPayload;

        // Capella
        type MaxBlsToExecutionChanges;
        type MaxWithdrawalsPerPayload;

        // Deneb
        type FieldElementsPerBlob;
        type MaxBlobCommitmentsPerBlock;
        type KzgCommitmentInclusionProofDepth;

        // Electra
        type MaxAttestationsElectra;
        type MaxAttesterSlashingsElectra;
        type MaxConsolidationRequestsPerPayload;
        type MaxDepositRequestsPerPayload;
        type MaxWithdrawalRequestsPerPayload;
        type PendingDepositsLimit;
        type PendingConsolidationsLimit;
        type PendingPartialWithdrawalsLimit;

        // Fulu
        type FieldElementsPerCell;
        type KzgCommitmentsInclusionProofDepth;
        type FieldElementsPerExtBlob;
        type NumberOfColumns;

        // Gloas
        type PtcSize;
        type MaxPayloadAttestation;
        type BuilderRegistryLimit;
        type BuilderPendingWithdrawalsLimit;
        type MaxBuilderDepositRequestsPerPayload;
        type MaxBuilderExitRequestsPerPayload;
        type GloasDepositRequestsBound;

        // Heze
        type MaxValidatorPqRegistrationRequestsPerPayload;
        type MaxBuilderPqRegistrationRequestsPerPayload;

        // PQ
        type PtcSizeIzar;
        type AttestingSetLimit;
        type MaxAttestationsIzar;
        type MaxAttesterSlashingsIzar;
        type MaxValidatorPreregistrationRequestsPerPayload;
        type MaxBuilderPreregistrationRequestsPerPayload;
        type MaxVoluntaryExitRequestsPerPayload;

        // Derived type-level variables
        type MaxAttestersPerSlot;
        type MaxAggregatesPerSlot;
        type MaxCellProofsPerBlock;
        type CellsPerExtBlob;
    }

    // Phase 0
    type EpochsPerEth1VotingPeriod = U32;

    // Meta
    const NAME: PresetName = PresetName::Medalla;

    // Phase 0
    const INACTIVITY_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(1_u64 << 24);
    const MIN_SLASHING_PENALTY_QUOTIENT: NonZeroU64 = nonzero!(32_u64);
    const PROPORTIONAL_SLASHING_MULTIPLIER: u64 = 3;
}

// Derived type-level variables
pub type BytesPerBlob<P> = Prod<<P as Preset>::FieldElementsPerBlob, BytesPerFieldElement>;

pub type BytesPerCell<P> = Prod<<P as Preset>::FieldElementsPerCell, BytesPerFieldElement>;

pub type MaxAttestationsPerEpoch<P> =
    Prod<<P as Preset>::MaxAttestations, <P as Preset>::SlotsPerEpoch>;

pub type SlotsPerEth1VotingPeriod<P> =
    Prod<<P as Preset>::EpochsPerEth1VotingPeriod, <P as Preset>::SlotsPerEpoch>;

pub type SlotsPerHistoricalRoot<P> =
    Prod<<P as Preset>::EpochsPerHistoricalRoot, <P as Preset>::SlotsPerEpoch>;

pub type ProposerLookaheadLength<P> =
    Prod<Sum<<P as Preset>::MinSeedLookahead, U1>, <P as Preset>::SlotsPerEpoch>;

pub type PtcWindowLength<P> =
    Prod<Sum<<P as Preset>::MinSeedLookahead, U2>, <P as Preset>::SlotsPerEpoch>;

pub type BuilderPendingPaymentsLength<P> = Prod<<P as Preset>::SlotsPerEpoch, U2>;

// This variable has been renamed a number of times and no longer even exists in `consensus-specs`,
// but it's still needed in our implementation.
pub type SyncSubcommitteeSize<P> = Quot<<P as Preset>::SyncCommitteeSize, SyncCommitteeSubnetCount>;

#[derive(Clone, Copy, Debug, Display, EnumString, DeserializeFromStr, SerializeDisplay)]
#[strum(serialize_all = "lowercase")]
#[cfg_attr(test, derive(PartialEq, Eq, Sequence, VariantNames))]
pub enum PresetName {
    Mainnet,
    Minimal,
    Medalla,
}

impl PresetName {
    #[must_use]
    pub fn phase0_preset(self) -> Phase0Preset {
        match self {
            Self::Mainnet => Phase0Preset::new::<Mainnet>(),
            Self::Minimal => Phase0Preset::new::<Minimal>(),
            Self::Medalla => Phase0Preset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn altair_preset(self) -> AltairPreset {
        match self {
            Self::Mainnet => AltairPreset::new::<Mainnet>(),
            Self::Minimal => AltairPreset::new::<Minimal>(),
            Self::Medalla => AltairPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn bellatrix_preset(self) -> BellatrixPreset {
        match self {
            Self::Mainnet => BellatrixPreset::new::<Mainnet>(),
            Self::Minimal => BellatrixPreset::new::<Minimal>(),
            Self::Medalla => BellatrixPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn capella_preset(self) -> CapellaPreset {
        match self {
            Self::Mainnet => CapellaPreset::new::<Mainnet>(),
            Self::Minimal => CapellaPreset::new::<Minimal>(),
            Self::Medalla => CapellaPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn deneb_preset(self) -> DenebPreset {
        match self {
            Self::Mainnet => DenebPreset::new::<Mainnet>(),
            Self::Minimal => DenebPreset::new::<Minimal>(),
            Self::Medalla => DenebPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub const fn electra_preset(self) -> ElectraPreset {
        match self {
            Self::Mainnet => ElectraPreset::new::<Mainnet>(),
            Self::Minimal => ElectraPreset::new::<Minimal>(),
            Self::Medalla => ElectraPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn fulu_preset(self) -> FuluPreset {
        match self {
            Self::Mainnet => FuluPreset::new::<Mainnet>(),
            Self::Minimal => FuluPreset::new::<Minimal>(),
            Self::Medalla => FuluPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn gloas_preset(self) -> GloasPreset {
        match self {
            Self::Mainnet => GloasPreset::new::<Mainnet>(),
            Self::Minimal => GloasPreset::new::<Minimal>(),
            Self::Medalla => GloasPreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub const fn heze_preset(self) -> HezePreset {
        match self {
            Self::Mainnet => HezePreset::new::<Mainnet>(),
            Self::Minimal => HezePreset::new::<Minimal>(),
            Self::Medalla => HezePreset::new::<Medalla>(),
        }
    }

    #[must_use]
    pub fn izar_preset(self) -> IzarPreset {
        match self {
            Self::Mainnet => IzarPreset::new::<Mainnet>(),
            Self::Minimal => IzarPreset::new::<Minimal>(),
            Self::Medalla => IzarPreset::new::<Medalla>(),
        }
    }

    fn default_config(self) -> Config {
        match self {
            Self::Mainnet => Config::mainnet(),
            Self::Minimal => Config::minimal(),
            Self::Medalla => Config::medalla(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct Phase0Preset {
    // > Misc
    #[serde(with = "serde_utils::string_or_native")]
    hysteresis_downward_multiplier: u64,
    #[serde(with = "serde_utils::string_or_native")]
    hysteresis_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    hysteresis_upward_multiplier: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_committees_per_slot: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_validators_per_committee: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    shuffle_round_count: u8,
    #[serde(with = "serde_utils::string_or_native")]
    target_committee_size: NonZeroU64,

    // > Gwei values
    #[serde(with = "serde_utils::string_or_native")]
    effective_balance_increment: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_effective_balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    min_deposit_amount: Gwei,

    // > Time parameters
    #[serde(with = "serde_utils::string_or_native")]
    epochs_per_eth1_voting_period: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_seed_lookahead: u64,
    #[serde(with = "serde_utils::string_or_native")]
    min_attestation_inclusion_delay: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    min_epochs_to_inactivity_penalty: u64,
    #[serde(with = "serde_utils::string_or_native")]
    min_seed_lookahead: u64,
    #[serde(with = "serde_utils::string_or_native")]
    slots_per_epoch: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    slots_per_historical_root: NonZeroU64,

    // > State list lengths
    #[serde(with = "serde_utils::string_or_native")]
    epochs_per_historical_vector: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    epochs_per_slashings_vector: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    historical_roots_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    validator_registry_limit: NonZeroU64,

    // > Reward and penalty quotients
    #[serde(with = "serde_utils::string_or_native")]
    base_reward_factor: u64,
    #[serde(with = "serde_utils::string_or_native")]
    inactivity_penalty_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    min_slashing_penalty_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    proportional_slashing_multiplier: u64,
    #[serde(with = "serde_utils::string_or_native")]
    proposer_reward_quotient: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    whistleblower_reward_quotient: NonZeroU64,

    // > Max operations per block
    #[serde(with = "serde_utils::string_or_native")]
    max_attestations: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attester_slashings: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_deposits: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_proposer_slashings: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_voluntary_exits: u64,
}

impl Phase0Preset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            // > Misc
            hysteresis_downward_multiplier: P::HYSTERESIS_DOWNWARD_MULTIPLIER,
            hysteresis_quotient: P::HYSTERESIS_QUOTIENT,
            hysteresis_upward_multiplier: P::HYSTERESIS_UPWARD_MULTIPLIER,
            max_committees_per_slot: P::MaxCommitteesPerSlot::non_zero(),
            max_validators_per_committee: P::MaxValidatorsPerCommittee::non_zero(),
            shuffle_round_count: P::SHUFFLE_ROUND_COUNT,
            target_committee_size: P::TARGET_COMMITTEE_SIZE,

            // > Gwei values
            effective_balance_increment: P::EFFECTIVE_BALANCE_INCREMENT,
            max_effective_balance: P::MAX_EFFECTIVE_BALANCE,
            min_deposit_amount: P::MIN_DEPOSIT_AMOUNT,

            // > Time parameters
            epochs_per_eth1_voting_period: P::EpochsPerEth1VotingPeriod::non_zero(),
            max_seed_lookahead: P::MAX_SEED_LOOKAHEAD,
            min_attestation_inclusion_delay: P::MIN_ATTESTATION_INCLUSION_DELAY,
            min_epochs_to_inactivity_penalty: P::MIN_EPOCHS_TO_INACTIVITY_PENALTY,
            min_seed_lookahead: P::MinSeedLookahead::U64,
            slots_per_epoch: P::SlotsPerEpoch::non_zero(),
            slots_per_historical_root: SlotsPerHistoricalRoot::<P>::non_zero(),

            // > State list lengths
            epochs_per_historical_vector: P::EpochsPerHistoricalVector::non_zero(),
            epochs_per_slashings_vector: P::EpochsPerSlashingsVector::non_zero(),
            historical_roots_limit: P::HistoricalRootsLimit::U64,
            validator_registry_limit: P::ValidatorRegistryLimit::non_zero(),

            // > Reward and penalty quotients
            base_reward_factor: P::BASE_REWARD_FACTOR,
            inactivity_penalty_quotient: P::INACTIVITY_PENALTY_QUOTIENT,
            min_slashing_penalty_quotient: P::MIN_SLASHING_PENALTY_QUOTIENT,
            proportional_slashing_multiplier: P::PROPORTIONAL_SLASHING_MULTIPLIER,
            proposer_reward_quotient: P::PROPOSER_REWARD_QUOTIENT,
            whistleblower_reward_quotient: P::WHISTLEBLOWER_REWARD_QUOTIENT,

            // > Max operations per block
            max_attestations: P::MaxAttestations::U64,
            max_attester_slashings: P::MaxAttesterSlashings::U64,
            max_deposits: P::MaxDeposits::U64,
            max_proposer_slashings: P::MaxProposerSlashings::U64,
            max_voluntary_exits: P::MaxVoluntaryExits::U64,
        }
    }

    #[must_use]
    pub const fn slots_per_epoch(&self) -> NonZeroU64 {
        self.slots_per_epoch
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct AltairPreset {
    // > Updated penalty values
    #[serde(with = "serde_utils::string_or_native")]
    inactivity_penalty_quotient_altair: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    min_slashing_penalty_quotient_altair: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    proportional_slashing_multiplier_altair: u64,

    // > Sync committee
    #[serde(with = "serde_utils::string_or_native")]
    epochs_per_sync_committee_period: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    sync_committee_size: NonZeroU64,

    // > Sync protocol
    #[serde(with = "serde_utils::string_or_native")]
    min_sync_committee_participants: usize,
    #[serde(with = "serde_utils::string_or_native")]
    update_timeout: NonZeroU64,
}

impl AltairPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            // > Updated penalty values
            inactivity_penalty_quotient_altair: P::INACTIVITY_PENALTY_QUOTIENT_ALTAIR,
            min_slashing_penalty_quotient_altair: P::MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR,
            proportional_slashing_multiplier_altair: P::PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR,

            // > Sync committee
            epochs_per_sync_committee_period: P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
            sync_committee_size: P::SyncCommitteeSize::non_zero(),

            // > Sync protocol
            min_sync_committee_participants: P::MIN_SYNC_COMMITTEE_PARTICIPANTS,
            update_timeout: P::SlotsPerEpoch::U64
                .saturating_mul(P::EPOCHS_PER_SYNC_COMMITTEE_PERIOD.get())
                .try_into()
                .expect("both factors are nonzero"),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct BellatrixPreset {
    // > Updated penalty values
    #[serde(with = "serde_utils::string_or_native")]
    inactivity_penalty_quotient_bellatrix: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    min_slashing_penalty_quotient_bellatrix: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    proportional_slashing_multiplier_bellatrix: u64,

    // > Execution
    #[serde(with = "serde_utils::string_or_native")]
    bytes_per_logs_bloom: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_bytes_per_transaction: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_extra_data_bytes: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_transactions_per_payload: u64,
}

impl BellatrixPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            // > Updated penalty values
            inactivity_penalty_quotient_bellatrix: P::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
            min_slashing_penalty_quotient_bellatrix: P::MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX,
            proportional_slashing_multiplier_bellatrix:
                P::PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,

            // > Execution
            bytes_per_logs_bloom: P::BytesPerLogsBloom::non_zero(),
            max_bytes_per_transaction: P::MaxBytesPerTransaction::U64,
            max_extra_data_bytes: P::MaxExtraDataBytes::U64,
            max_transactions_per_payload: P::MaxTransactionsPerPayload::U64,
        }
    }
}

#[expect(
    clippy::struct_field_names,
    reason = "Specification is written with terms starting with max_."
)]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct CapellaPreset {
    // > Max operations per block
    #[serde(with = "serde_utils::string_or_native")]
    max_bls_to_execution_changes: u64,

    // > Execution
    #[serde(with = "serde_utils::string_or_native")]
    max_withdrawals_per_payload: NonZeroU64,

    // > Withdrawals processing
    #[serde(with = "serde_utils::string_or_native")]
    max_validators_per_withdrawals_sweep: u64,
}

impl CapellaPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            // > Max operations per block
            max_bls_to_execution_changes: P::MaxBlsToExecutionChanges::U64,

            // > Execution
            max_withdrawals_per_payload: P::MaxWithdrawalsPerPayload::non_zero(),

            // > Withdrawals processing
            max_validators_per_withdrawals_sweep: P::MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct DenebPreset {
    // > Misc
    #[serde(with = "serde_utils::string_or_native")]
    field_elements_per_blob: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_blob_commitments_per_block: u64,
    #[serde(with = "serde_utils::string_or_native")]
    kzg_commitment_inclusion_proof_depth: u64,
}

impl DenebPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            // > Misc
            field_elements_per_blob: P::FieldElementsPerBlob::non_zero(),
            max_blob_commitments_per_block: P::MaxBlobCommitmentsPerBlock::U64,
            kzg_commitment_inclusion_proof_depth: P::KzgCommitmentInclusionProofDepth::U64,
        }
    }
}

// TODO: (feature/electra): review for NonZeroU64 types
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct ElectraPreset {
    #[serde(with = "serde_utils::string_or_native")]
    max_attestations_electra: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attester_slashings_electra: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_consolidation_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_deposit_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_effective_balance_electra: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    max_pending_deposits_per_epoch: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_pending_partials_per_withdrawals_sweep: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_withdrawal_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    min_activation_balance: Gwei,
    #[serde(with = "serde_utils::string_or_native")]
    min_slashing_penalty_quotient_electra: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    pending_deposits_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pending_consolidations_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    pending_partial_withdrawals_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    whistleblower_reward_quotient_electra: NonZeroU64,
}

impl ElectraPreset {
    #[must_use]
    pub const fn new<P: Preset>() -> Self {
        Self {
            max_attestations_electra: P::MaxAttestationsElectra::U64,
            max_attester_slashings_electra: P::MaxAttesterSlashingsElectra::U64,
            max_consolidation_requests_per_payload: P::MaxConsolidationRequestsPerPayload::U64,
            max_deposit_requests_per_payload: P::MaxDepositRequestsPerPayload::U64,
            max_effective_balance_electra: P::MAX_EFFECTIVE_BALANCE_ELECTRA,
            max_pending_deposits_per_epoch: P::MAX_PENDING_DEPOSITS_PER_EPOCH,
            max_pending_partials_per_withdrawals_sweep:
                P::MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP,
            max_withdrawal_requests_per_payload: P::MaxWithdrawalRequestsPerPayload::U64,
            min_activation_balance: P::MIN_ACTIVATION_BALANCE,
            min_slashing_penalty_quotient_electra: P::MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
            pending_deposits_limit: P::PendingDepositsLimit::U64,
            pending_consolidations_limit: P::PendingConsolidationsLimit::U64,
            pending_partial_withdrawals_limit: P::PendingPartialWithdrawalsLimit::U64,
            whistleblower_reward_quotient_electra: P::WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct FuluPreset {
    #[serde(with = "serde_utils::string_or_native")]
    kzg_commitments_inclusion_proof_depth: u64,
    #[serde(with = "serde_utils::string_or_native")]
    field_elements_per_cell: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    field_elements_per_ext_blob: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    cells_per_ext_blob: u64,
    #[serde(with = "serde_utils::string_or_native")]
    number_of_columns: u64,
}

impl FuluPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            kzg_commitments_inclusion_proof_depth: P::KzgCommitmentsInclusionProofDepth::U64,
            field_elements_per_cell: P::FieldElementsPerCell::non_zero(),
            field_elements_per_ext_blob: P::FieldElementsPerExtBlob::non_zero(),
            cells_per_ext_blob: P::CellsPerExtBlob::U64,
            number_of_columns: P::NumberOfColumns::U64,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct GloasPreset {
    #[serde(with = "serde_utils::string_or_native")]
    ptc_size: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    max_payload_attestations: u64,
    #[serde(with = "serde_utils::string_or_native")]
    builder_registry_limit: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    builder_pending_withdrawals_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_builders_per_withdrawals_sweep: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_builder_deposit_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_builder_exit_requests_per_payload: u64,
}

impl GloasPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            ptc_size: P::PtcSize::non_zero(),
            max_payload_attestations: P::MaxPayloadAttestation::U64,
            builder_registry_limit: P::BuilderRegistryLimit::non_zero(),
            builder_pending_withdrawals_limit: P::BuilderPendingWithdrawalsLimit::U64,
            max_builders_per_withdrawals_sweep: P::MAX_BUILDERS_PER_WITHDRAWALS_SWEEP,
            max_builder_deposit_requests_per_payload: P::MaxBuilderDepositRequestsPerPayload::U64,
            max_builder_exit_requests_per_payload: P::MaxBuilderExitRequestsPerPayload::U64,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct HezePreset {
    #[serde(with = "serde_utils::string_or_native")]
    max_validator_pq_registration_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_builder_pq_registration_requests_per_payload: u64,
}

impl HezePreset {
    #[must_use]
    pub const fn new<P: Preset>() -> Self {
        Self {
            max_validator_pq_registration_requests_per_payload:
                P::MaxValidatorPqRegistrationRequestsPerPayload::U64,
            max_builder_pq_registration_requests_per_payload:
                P::MaxBuilderPqRegistrationRequestsPerPayload::U64,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct IzarPreset {
    #[serde(with = "serde_utils::string_or_native")]
    ptc_size_izar: NonZeroU64,
    #[serde(with = "serde_utils::string_or_native")]
    attesting_set_epochs: u64,
    #[serde(with = "serde_utils::string_or_native")]
    attesting_set_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attestations_izar: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attestation_signatures_per_block: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attester_slashing_signatures_per_block: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_orbit_attestation_signatures_per_block: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_attester_slashings_izar: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_voluntary_exit_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_validator_preregistration_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    max_builder_preregistration_requests_per_payload: u64,
    #[serde(with = "serde_utils::string_or_native")]
    preregistrations_limit: u64,
    #[serde(with = "serde_utils::string_or_native")]
    preregistration_expiry_epochs: u64,
}

impl IzarPreset {
    #[must_use]
    pub fn new<P: Preset>() -> Self {
        Self {
            ptc_size_izar: P::PtcSizeIzar::non_zero(),
            attesting_set_epochs: ATTESTING_SET_EPOCHS,
            attesting_set_limit: P::AttestingSetLimit::U64,
            max_attestations_izar: P::MaxAttestationsIzar::U64,
            max_attestation_signatures_per_block: P::MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
            max_attester_slashing_signatures_per_block:
                P::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
            max_orbit_attestation_signatures_per_block:
                P::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
            max_attester_slashings_izar: P::MaxAttesterSlashingsIzar::U64,
            max_voluntary_exit_requests_per_payload: P::MaxVoluntaryExitRequestsPerPayload::U64,
            max_validator_preregistration_requests_per_payload:
                P::MaxValidatorPreregistrationRequestsPerPayload::U64,
            max_builder_preregistration_requests_per_payload:
                P::MaxBuilderPreregistrationRequestsPerPayload::U64,
            preregistrations_limit: P::PREREGISTRATIONS_LIMIT,
            preregistration_expiry_epochs: P::PREREGISTRATION_EXPIRY_EPOCHS,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::ops::Deref;

    // use strum::VariantNames as _;

    use crate::nonstandard::Phase;

    use super::*;

    // Ensure that `PresetName` has a variant for each `Preset` impl
    // and that all `Preset::NAME` implementations are distinct.
    #[test]
    fn preset_types_constants_variants_all_match() {
        let types = include_str!("preset.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("impl Preset for "))
            .filter_map(|line| line.strip_suffix(" {"))
            .map(str::to_lowercase);

        let constants = include_str!("preset.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("    const NAME: PresetName = PresetName::"))
            .filter_map(|line| line.strip_suffix(';'))
            .map(str::to_lowercase);

        let variants = PresetName::VARIANTS
            .iter()
            .map(Deref::deref)
            .map(str::to_owned);

        itertools::assert_equal(types, variants.clone());
        itertools::assert_equal(constants, variants);
    }

    #[test]
    fn preset_bases_are_consistent_with_default_configs() {
        for preset_name in enum_iterator::all::<PresetName>() {
            assert_eq!(preset_name.default_config().preset_base, preset_name);
        }
    }

    #[test]
    fn preset_struct_construction_does_not_panic() {
        for preset_name in enum_iterator::all::<PresetName>() {
            // Do not remove the type annotation.
            // It ensures that this test is up to date when new phases are added.
            let _: [&dyn Send; Phase::CARDINALITY] = [
                &preset_name.phase0_preset(),
                &preset_name.altair_preset(),
                &preset_name.bellatrix_preset(),
                &preset_name.capella_preset(),
                &preset_name.deneb_preset(),
                &preset_name.electra_preset(),
                &preset_name.fulu_preset(),
                &preset_name.gloas_preset(),
                &preset_name.heze_preset(),
                &preset_name.izar_preset(),
            ];
        }
    }
}
