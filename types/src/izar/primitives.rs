use ssz::{ContiguousVector, ProgressiveList};
use typenum::U33;
use xmss::{Bytes40, XmssSignature};

pub use crate::heze::primitives::{BuilderPqRegistrationRequests, ValidatorPqRegistrationRequests};

use crate::{
    izar::containers::{
        Attestation, AttesterSlashing, ProposerSlashing, SetSweepThresholdRequest,
        VoluntaryExitRequest,
    },
    phase0::primitives::ValidatorIndex,
    preset::Preset,
};

/// The root of a validator's VRF tree.
pub type VrfRoot = Bytes40;

/// The secret committed to by a leaf of a validator's VRF tree, followed by the leaf's Merkle
/// branch (`VRF_TREE_DEPTH + 1` entries).
pub type VrfProof = ContiguousVector<Bytes40, U33>;

/// The XMSS signatures of the participants of an attestation, in the order of their indices.
pub type XmssSignatures<P> = ProgressiveList<XmssSignature, <P as Preset>::MaxAttestersPerSlot>;

/// The validator indices of a core or an orbit.
pub type AttestingSetIndices<P> = ProgressiveList<ValidatorIndex, <P as Preset>::AttestingSetLimit>;

pub type Attestations<P> = ProgressiveList<Attestation<P>, <P as Preset>::MaxAttestationsIzar>;
pub type AttesterSlashings<P> =
    ProgressiveList<AttesterSlashing<P>, <P as Preset>::MaxAttesterSlashingsIzar>;
pub type ProposerSlashings<P> =
    ProgressiveList<ProposerSlashing, <P as Preset>::MaxProposerSlashings>;
pub type VoluntaryExitRequests<P> =
    ProgressiveList<VoluntaryExitRequest, <P as Preset>::MaxVoluntaryExitRequestsPerPayload>;
pub type SweepThresholdRequests<P> = ProgressiveList<
    SetSweepThresholdRequest,
    <P as Preset>::MaxSetSweepThresholdRequestsPerPayload,
>;
