use ssz::{ByteVector, ProgressiveList};
use typenum::{U40, U80};

use crate::{
    heze::containers::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
    preset::Preset,
};

pub type Bytes40 = ByteVector<U40>;
pub type Bytes80 = ByteVector<U80>;

pub type ValidatorPqRegistrationRequests<P> = ProgressiveList<
    ValidatorPqRegistrationRequest,
    <P as Preset>::MaxValidatorPqRegistrationRequestsPerPayload,
>;
pub type BuilderPqRegistrationRequests<P> = ProgressiveList<
    BuilderPqRegistrationRequest,
    <P as Preset>::MaxBuilderPqRegistrationRequestsPerPayload,
>;
