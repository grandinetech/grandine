//! Custom extractors for the [Eth Beacon Node API].
//!
//! The extractors provided by `axum` report errors in plain text with various status codes.
//! The [Eth Beacon Node API] requires errors to be reported in JSON with the 400 status code.
//!
//! [Eth Beacon Node API]: https://ethereum.github.io/beacon-APIs/

use core::marker::PhantomData;
use std::sync::Arc;

use anyhow::{Error as AnyhowError, Result};
use axum::{
    Json, RequestExt as _, RequestPartsExt as _,
    body::{Body, Bytes},
    extract::{FromRef, FromRequest, FromRequestParts, Path, rejection::MissingJsonContentType},
    http::{HeaderMap, Request, header::CONTENT_TYPE, request::Parts},
};
use axum_extra::{
    TypedHeader,
    extract::Query,
    headers::{ContentType, Mime},
};
use block_producer::ProposerData;
use builder_api::unphased::containers::SignedValidatorRegistrationV1;
use eth2_libp2p::PeerId;
use http_api_utils::{BlockId, StateId};
use p2p::{BeaconCommitteeSubscription, SyncCommitteeSubscription};
use serde::{
    Deserialize,
    de::{DeserializeOwned, DeserializeSeed},
};
use serde_json::Value;
use serde_with::{As, DisplayFromStr};
use ssz::SszRead;
use types::{
    altair::containers::SignedContributionAndProof,
    combined::{Attestation, AttesterSlashing, ProposerSlashing, SignedAggregateAndProof},
    config::Config,
    nonstandard::Phase,
    phase0::{
        containers::{AttesterSlashing as Phase0AttesterSlashing, SignedVoluntaryExit},
        primitives::{Epoch, H256, Slot, ValidatorIndex},
    },
    preset::Preset,
};

use crate::{
    builder_status::BuilderIdsAndStatusesBody,
    error::Error,
    validator_status::{ValidatorId, ValidatorIdsAndStatusesBody},
};

// This has multiple `FromRequest` impls to make error messages more specific.
// They all use `FromStr`, whereas the one for `Path` uses `DeserializeOwned`.
pub struct EthPath<T>(pub T);

impl<S: Sync> FromRequestParts<S> for EthPath<BlockId> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Path<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidBlockId)
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<StateId> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Path<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidStateId)
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<PeerId> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Path<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidPeerId)
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<ValidatorId> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Path<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidValidatorId)
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<Epoch> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<Path<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidEpoch)
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<(StateId, ValidatorId)> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Path((state_id, validator_id)) = parts
            .extract::<Path<(String, String)>>()
            .await
            .map_err(AnyhowError::new)?;

        let state_id = state_id
            .parse()
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidStateId)?;

        let validator_id = validator_id
            .parse()
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidValidatorId)?;

        Ok(Self((state_id, validator_id)))
    }
}

impl<S: Sync> FromRequestParts<S> for EthPath<(Slot, H256)> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Path((slot, beacon_block_root)) = parts
            .extract::<Path<(String, String)>>()
            .await
            .map_err(AnyhowError::new)?;

        let slot = slot
            .parse()
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidSlot)?;

        let beacon_block_root = beacon_block_root
            .parse()
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidBlockRoot)?;

        Ok(Self((slot, beacon_block_root)))
    }
}

pub struct EthQuery<T>(pub T);

impl<S: Sync, T: DeserializeOwned + 'static> FromRequestParts<S> for EthQuery<T> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract()
            .await
            .map(|Query(query)| Self(query))
            .map_err(Error::InvalidQuery)
    }
}

// This has multiple `FromRequest` impls to make error messages more specific.
pub struct EthJson<T>(pub T);

impl<S: Sync> FromRequest<S, Body> for EthJson<Box<ProposerSlashing>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(slashing)| Self(slashing))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Box<SignedVoluntaryExit>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(slashing)| Self(slashing))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync, P: Preset> FromRequest<S, Body> for EthJson<Box<Phase0AttesterSlashing<P>>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(slashing)| Self(slashing))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync, P: Preset> FromRequest<S, Body> for EthJson<Box<AttesterSlashing<P>>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        let phase = http_api_utils::extract_phase_from_headers(request.headers())
            .map_err(Error::InvalidRequestConsensusHeader)?;

        match phase {
            Phase::Phase0 | Phase::Altair | Phase::Bellatrix | Phase::Capella | Phase::Deneb => {
                request
                    .extract()
                    .await
                    .map(|Json(slashing)| Self(Box::new(AttesterSlashing::Phase0(slashing))))
            }
            Phase::Electra | Phase::Fulu => request
                .extract()
                .await
                .map(|Json(slashing)| Self(Box::new(AttesterSlashing::Electra(slashing)))),
            Phase::Gloas | Phase::Heze => request
                .extract()
                .await
                .map(|Json(slashing)| Self(Box::new(AttesterSlashing::Gloas(slashing)))),
            Phase::Izar => request
                .extract()
                .await
                .map(|Json(slashing)| Self(Box::new(AttesterSlashing::Izar(slashing)))),
        }
        .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync, P: Preset> FromRequest<S, Body> for EthJson<Vec<Arc<Attestation<P>>>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(attestation)| Self(attestation))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Vec<Value>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(values)| Self(values))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Vec<ValidatorIndex>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        #[derive(Deserialize)]
        struct Wrapper(#[serde(with = "As::<Vec<DisplayFromStr>>")] Vec<ValidatorIndex>);

        request
            .extract()
            .await
            .map(|Json(Wrapper(indices))| Self(indices))
            .map_err(Error::InvalidValidatorIndices)
    }
}

// The spec makes the body optional for endpoints taking a plain list of validator IDs.
// A missing body is treated like `[]`.
impl<S: Send + Sync> FromRequest<S, Body> for EthJson<Vec<ValidatorId>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        optional_json_body(request, state).await.map(Self)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<ValidatorIdsAndStatusesBody> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(ids_and_statuses)| Self(ids_and_statuses))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Send + Sync> FromRequest<S, Body> for EthJson<BuilderIdsAndStatusesBody> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        optional_json_body(request, state).await.map(Self)
    }
}

// Deserializes a JSON body, or returns the default value if the body is empty.
// A body that is present must be sent with a JSON `Content-Type`, as `Json` requires.
async fn optional_json_body<T: DeserializeOwned + Default, S: Send + Sync>(
    request: Request<Body>,
    state: &S,
) -> Result<T, Error> {
    let has_json_content_type = has_json_content_type(request.headers());

    let bytes = Bytes::from_request(request, state)
        .await
        .map_err(Error::InvalidBytesBody)?;

    if bytes.is_empty() {
        return Ok(T::default());
    }

    if !has_json_content_type {
        return Err(Error::InvalidJsonBody(
            MissingJsonContentType::default().into(),
        ));
    }

    serde_json::from_slice(&bytes).map_err(Error::InvalidJsonValue)
}

// The same check `Json` does.
fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Mime>().ok())
        .is_some_and(|mime| {
            mime.type_() == "application"
                && (mime.subtype() == "json" || mime.suffix().is_some_and(|name| name == "json"))
        })
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Vec<SyncCommitteeSubscription>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(subscription)| Self(subscription))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Vec<BeaconCommitteeSubscription>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(subscription)| Self(subscription))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync, P: Preset> FromRequest<S, Body> for EthJson<Vec<Arc<SignedAggregateAndProof<P>>>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(aggregate_and_proof)| Self(aggregate_and_proof))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync, P: Preset> FromRequest<S, Body> for EthJson<Vec<SignedContributionAndProof<P>>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(contribution_and_proof)| Self(contribution_and_proof))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<Vec<ProposerData>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(proposer_data)| Self(proposer_data))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Send + Sync> FromRequest<S, Body> for EthJson<Vec<SignedValidatorRegistrationV1>> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        if !has_json_content_type(request.headers()) {
            return Err(Error::InvalidJsonBody(
                MissingJsonContentType::default().into(),
            ));
        }

        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(Error::InvalidBytesBody)?;

        tokio::task::block_in_place(|| Json::from_bytes(&bytes))
            .map(|Json(registrations)| Self(registrations))
            .map_err(Error::InvalidJsonBody)
    }
}

pub struct EthJsonOrSsz<T, D>(pub T, pub PhantomData<D>);

impl<S, T, D> FromRequest<S, Body> for EthJsonOrSsz<T, D>
where
    Arc<Config>: FromRef<S>,
    S: Send + Sync,
    T: SszRead<Phase> + 'static,
    D: for<'de> DeserializeSeed<'de, Value = T> + From<Phase>,
{
    type Rejection = Error;

    async fn from_request(mut request: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        let TypedHeader(content_type) = request
            .extract_parts::<TypedHeader<ContentType>>()
            .await
            .map_err(Error::ContentTypeHeaderInvalid)?;

        let phase = http_api_utils::extract_phase_from_headers(request.headers())
            .map_err(Error::InvalidRequestConsensusHeader)?;

        if content_type == ContentType::octet_stream() {
            let bytes = Bytes::from_request(request, state)
                .await
                .map_err(Error::InvalidBytesBody)?;

            let data = T::from_ssz(&phase, bytes).map_err(Error::InvalidSszBody)?;

            return Ok(Self(data, PhantomData));
        }

        let Json(data): Json<Value> = request.extract().await.map_err(Error::InvalidJsonBody)?;

        let deserializer_from_phase: D = phase.into();
        let data = deserializer_from_phase
            .deserialize(data)
            .map_err(Error::InvalidJsonValue)?;

        Ok(Self(data, PhantomData))
    }
}

pub struct EthJsonOrSszWithOptionalPhase<T, D>(pub T, pub PhantomData<D>);

impl<S, T, D> FromRequest<S, Body> for EthJsonOrSszWithOptionalPhase<T, D>
where
    Arc<Config>: FromRef<S>,
    S: Send + Sync,
    T: SszRead<Phase> + DeserializeOwned + 'static,
    D: for<'de> DeserializeSeed<'de, Value = T> + From<Phase>,
{
    type Rejection = Error;

    async fn from_request(mut request: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        let TypedHeader(content_type) = request
            .extract_parts::<TypedHeader<ContentType>>()
            .await
            .map_err(Error::ContentTypeHeaderInvalid)?;

        if content_type == ContentType::octet_stream() {
            let phase = http_api_utils::extract_phase_from_headers(request.headers())
                .map_err(Error::InvalidRequestConsensusHeader)?;

            let bytes = Bytes::from_request(request, state)
                .await
                .map_err(Error::InvalidBytesBody)?;

            let data = T::from_ssz(&phase, bytes).map_err(Error::InvalidSszBody)?;

            return Ok(Self(data, PhantomData));
        }

        let phase = http_api_utils::try_extract_phase_from_headers(request.headers())?;

        let data = match phase {
            Some(phase) => {
                let Json(data): Json<Value> =
                    request.extract().await.map_err(Error::InvalidJsonBody)?;

                let deserializer_from_phase: D = phase.into();

                deserializer_from_phase
                    .deserialize(data)
                    .map_err(Error::InvalidJsonValue)?
            }
            None => {
                let Json(data) = request.extract().await.map_err(Error::InvalidJsonBody)?;
                data
            }
        };

        Ok(Self(data, PhantomData))
    }
}
