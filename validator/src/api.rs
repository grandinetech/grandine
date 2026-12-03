use core::{
    error::Error as StdError,
    fmt::{Debug, Formatter, Result as FmtResult},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Error as AnyhowError, Result, bail, ensure};
use axum::{
    Json, RequestExt as _, RequestPartsExt as _, Router,
    body::Body,
    extract::{
        FromRef, FromRequest, FromRequestParts, Path as RequestPath, State,
        rejection::JsonRejection,
    },
    http::{Request, StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use axum_extra::{
    TypedHeader,
    extract::{Query, QueryRejection},
    headers::{Authorization, authorization::Bearer},
};
use binary_utils::TracingHandle;
use bls::PublicKeyBytes;
use clock::Tick;
use constant_time_eq::constant_time_eq;
use directories::Directories;
use fork_choice_control::Wait;
use helper_functions::{accessors, error::Error as HelperError, misc, signing::SignForSingleFork};
use http_api_utils::{ApiError, ApiMetrics, post_log_level, post_trace_level};
use keymanager::{
    BuilderConfigError, BuilderConfigOptions, KeyManager, KeymanagerError,
    KeymanagerOperationStatus, ListedRemoteKey, RemoteKey, ResolvedBuilderConfig, ValidatingPubkey,
};
use logging::{debug_with_peers, info_with_peers};
use prometheus_metrics::Metrics;
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use signer::{Signer, SigningMessage};
use ssz::H256;
use std_ext::ArcExt as _;
use thiserror::Error;
use tower_http::cors::AllowOrigin;
use tracing::instrument;
use types::{
    bellatrix::primitives::Gas,
    nonstandard::ForkInfo,
    phase0::{
        containers::{SignedVoluntaryExit, VoluntaryExit},
        primitives::{Epoch, ExecutionAddress},
    },
    preset::Preset,
};

use zeroize::Zeroizing;

use crate::misc::{Chain, ChainSource};

const VALIDATOR_API_TOKEN_PATH: &str = "api-token.txt";
const VALIDATOR_API_DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct ValidatorApiConfig {
    pub address: SocketAddr,
    pub allow_origin: AllowOrigin,
    pub timeout: Duration,
    pub token_file: Option<PathBuf>,
}

impl Default for ValidatorApiConfig {
    fn default() -> Self {
        Self::with_address(Ipv4Addr::LOCALHOST, 5055)
    }
}

impl ValidatorApiConfig {
    #[must_use]
    pub fn with_address(ip_address: impl Into<IpAddr>, port: u16) -> Self {
        let address = (ip_address, port).into();

        let allowed_origin = format!("http://{address}")
            .try_into()
            .expect("http:// followed by a socket address should be a valid header value");

        Self {
            address,
            allow_origin: AllowOrigin::list([allowed_origin]),
            timeout: VALIDATOR_API_DEFAULT_TIMEOUT,
            token_file: None,
        }
    }
}

#[derive(Debug, Error)]
enum Error {
    #[error("fee recipient is not set for validator {pubkey:?}")]
    FeeRecipientNotSet { pubkey: PublicKeyBytes },
    #[error("internal error")]
    Internal(#[from] AnyhowError),
    #[error("invalid builder config")]
    InvalidBuilderConfig(#[source] AnyhowError),
    #[error("invalid JSON body")]
    InvalidJsonBody(#[source] JsonRejection),
    #[error("invalid fee recipient")]
    InvalidFeeRecipient(#[source] AnyhowError),
    #[error("invalid graffiti")]
    InvalidGraffiti(#[source] AnyhowError),
    #[error("invalid public key")]
    InvalidPublicKey(#[source] AnyhowError),
    #[error("invalid query string")]
    InvalidQuery(#[source] QueryRejection),
    #[error("authentication error")]
    Unauthorized,
    #[error("validator {pubkey:?} not found")]
    ValidatorNotFound { pubkey: PublicKeyBytes },
    #[error("validator {pubkey:?} is not managed by validator client")]
    ValidatorNotOwned { pubkey: PublicKeyBytes },
}

impl Serialize for Error {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.format_sources())
    }
}

#[derive(Serialize)]
struct ErrorResponse<'error> {
    message: &'error Error,
}

impl ApiError for Error {
    fn sources(&self) -> impl Iterator<Item = &dyn StdError> {
        let first: &dyn StdError = self;

        let skip_duplicates = || match self {
            Self::InvalidQuery(_) => first.source()?.source()?.source(),
            _ => first.source(),
        };

        let mut next = skip_duplicates();

        core::iter::once(first).chain(core::iter::from_fn(move || {
            let source = next?.source();
            core::mem::replace(&mut next, source)
        }))
    }
}

impl Error {
    const fn body(&self) -> ErrorResponse<'_> {
        ErrorResponse { message: self }
    }

    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidJsonBody(json_rejection) => json_rejection.status(),
            Self::InvalidBuilderConfig(_)
            | Self::InvalidFeeRecipient(_)
            | Self::InvalidGraffiti(_)
            | Self::InvalidPublicKey(_)
            | Self::InvalidQuery(_) => StatusCode::BAD_REQUEST,
            Self::FeeRecipientNotSet { pubkey: _ }
            | Self::ValidatorNotFound { pubkey: _ }
            | Self::ValidatorNotOwned { pubkey: _ } => StatusCode::NOT_FOUND,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
        }
    }
}

impl IntoResponse for Error {
    #[instrument(skip_all, level = "debug")]
    fn into_response(self) -> Response {
        let status_code = self.status_code();
        let body = Json(self.body()).into_response();
        (status_code, body).into_response()
    }
}

#[derive(Serialize)]
struct EthResponse<T> {
    data: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    slashing_protection: Option<String>,
}

impl<T> EthResponse<T> {
    const fn json(data: T) -> Self {
        Self {
            data,
            slashing_protection: None,
        }
    }

    fn slashing_protection(mut self, slashing_protection_json: String) -> Self {
        self.slashing_protection = Some(slashing_protection_json);
        self
    }

    fn into_json(self) -> Json<Self> {
        let Self {
            data,
            slashing_protection,
        } = self;

        let response_body = Self {
            data,
            slashing_protection,
        };

        Json(response_body)
    }
}

impl<T: Serialize> IntoResponse for EthResponse<T> {
    #[instrument(skip_all, level = "debug")]
    fn into_response(self) -> Response {
        let run = || {
            let response_body = self.into_json();
            Ok(response_body)
        };

        run().map_err(Error::Internal).into_response()
    }
}

// This has multiple `FromRequest` impls to make error messages more specific.
struct EthJson<T>(pub T);

impl<S: Sync> FromRequest<S, Body> for EthJson<BuilderConfigOptions> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(builder_config)| Self(builder_config))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<SetFeeRecipientQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<SetGasLimitQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<SetGraffitiQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<KeystoreImportQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<KeystoreDeleteQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<RemoteKeysImportQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

impl<S: Sync> FromRequest<S, Body> for EthJson<RemoteKeysDeleteQuery> {
    type Rejection = Error;

    async fn from_request(request: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        request
            .extract()
            .await
            .map(|Json(query)| Self(query))
            .map_err(Error::InvalidJsonBody)
    }
}

// This may have multiple `FromRequest` impls to make error messages more specific.
struct EthPath<T>(pub T);

impl<S: Sync> FromRequestParts<S> for EthPath<PublicKeyBytes> {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extract::<RequestPath<String>>()
            .await
            .map_err(AnyhowError::new)?
            .parse()
            .map(Self)
            .map_err(AnyhowError::new)
            .map_err(Error::InvalidPublicKey)
    }
}

struct EthQuery<T>(pub T);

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

#[derive(Clone)]
struct ValidatorApiState<P: Preset, W: Wait> {
    chain_source: Arc<ChainSource<P, W>>,
    keymanager: Arc<KeyManager>,
    signer: Arc<Signer>,
    token: Arc<ApiToken>,
    tracing_handle: Option<TracingHandle>,
}

impl<P: Preset, W: Wait> FromRef<ValidatorApiState<P, W>> for Arc<ChainSource<P, W>> {
    fn from_ref(state: &ValidatorApiState<P, W>) -> Self {
        state.chain_source.clone_arc()
    }
}

impl<P: Preset, W: Wait> FromRef<ValidatorApiState<P, W>> for Arc<KeyManager> {
    fn from_ref(state: &ValidatorApiState<P, W>) -> Self {
        state.keymanager.clone_arc()
    }
}

impl<P: Preset, W: Wait> FromRef<ValidatorApiState<P, W>> for Arc<Signer> {
    fn from_ref(state: &ValidatorApiState<P, W>) -> Self {
        state.signer.clone_arc()
    }
}

impl<P: Preset, W: Wait> FromRef<ValidatorApiState<P, W>> for Arc<ApiToken> {
    fn from_ref(state: &ValidatorApiState<P, W>) -> Self {
        state.token.clone_arc()
    }
}

impl<P: Preset, W: Wait> FromRef<ValidatorApiState<P, W>> for Option<TracingHandle> {
    fn from_ref(state: &ValidatorApiState<P, W>) -> Self {
        state.tracing_handle.clone()
    }
}

#[derive(Deserialize)]
struct SetFeeRecipientQuery {
    ethaddress: ExecutionAddress,
}

#[derive(Deserialize)]
struct SetGasLimitQuery {
    #[serde(with = "serde_utils::string_or_native")]
    gas_limit: Gas,
}

#[derive(Deserialize)]
struct SetGraffitiQuery {
    graffiti: String,
}

#[derive(Deserialize)]
struct KeystoreImportQuery {
    keystores: Vec<String>,
    passwords: Vec<Zeroizing<String>>,
    slashing_protection: Option<String>,
}

#[derive(Deserialize)]
struct KeystoreDeleteQuery {
    pubkeys: Vec<PublicKeyBytes>,
}

#[derive(Deserialize)]
struct RemoteKeysImportQuery {
    remote_keys: Vec<RemoteKey>,
}

#[derive(Deserialize)]
struct RemoteKeysDeleteQuery {
    pubkeys: Vec<PublicKeyBytes>,
}

#[derive(Serialize)]
struct ProposerConfigResponse {
    pubkey: PublicKeyBytes,
    #[serde(skip_serializing_if = "Option::is_none")]
    ethaddress: Option<ExecutionAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gas_limit: Option<Gas>,
    #[serde(skip_serializing_if = "Option::is_none")]
    graffiti: Option<String>,
}

#[derive(Deserialize)]
struct CreateVoluntaryExitQuery {
    epoch: Option<Epoch>,
}

/// Surface a proposer-config mutation failure: a missing entry means the validator is not managed
/// here, which the Keymanager API reports as 404 rather than an internal error.
fn proposer_config_error(pubkey: PublicKeyBytes, error: AnyhowError) -> Error {
    if matches!(
        error.downcast_ref::<KeymanagerError>(),
        Some(KeymanagerError::NotFound)
    ) {
        return Error::ValidatorNotFound { pubkey };
    }

    if matches!(
        error.downcast_ref::<KeymanagerError>(),
        Some(KeymanagerError::ZeroFeeRecipient)
    ) {
        return Error::InvalidFeeRecipient(error);
    }

    if matches!(
        error.downcast_ref::<HelperError>(),
        Some(HelperError::GraffitiTooLong)
    ) {
        return Error::InvalidGraffiti(error);
    }

    if error.is::<BuilderConfigError>() {
        return Error::InvalidBuilderConfig(error);
    }

    Error::Internal(error)
}

/// `GET /eth/v1/validator/{pubkey}/feerecipient`
async fn keymanager_list_fee_recipient(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<EthResponse<ProposerConfigResponse>, Error> {
    let fee_recipient = keymanager
        .proposer_configs()
        .configured_fee_recipient(pubkey)
        .ok_or(Error::FeeRecipientNotSet { pubkey })?;

    let response = ProposerConfigResponse {
        pubkey,
        ethaddress: Some(fee_recipient),
        gas_limit: None,
        graffiti: None,
    };

    Ok(EthResponse::json(response))
}

/// `POST /eth/v1/validator/{pubkey}/feerecipient`
async fn keymanager_set_fee_recipient(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
    EthJson(query): EthJson<SetFeeRecipientQuery>,
) -> Result<StatusCode, Error> {
    let SetFeeRecipientQuery { ethaddress } = query;

    keymanager
        .proposer_configs()
        .set_fee_recipient(pubkey, ethaddress)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /eth/v1/validator/{pubkey}/feerecipient`
async fn keymanager_delete_fee_recipient(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<StatusCode, Error> {
    keymanager
        .proposer_configs()
        .delete_fee_recipient(pubkey)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /eth/v1/validator/{pubkey}/gas_limit`
async fn keymanager_get_gas_limit<P: Preset, W: Wait>(
    State(chain_source): State<Arc<ChainSource<P, W>>>,
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<EthResponse<ProposerConfigResponse>, Error> {
    let epoch = misc::compute_epoch_at_slot::<P>(chain_source.slot()?);
    let configured = keymanager.proposer_configs().gas_limit(pubkey);
    let gas_limit = chain_source.chain_config.gas_limit(configured, epoch);

    let response = ProposerConfigResponse {
        pubkey,
        ethaddress: None,
        gas_limit: Some(gas_limit),
        graffiti: None,
    };

    Ok(EthResponse::json(response))
}

/// `POST /eth/v1/validator/{pubkey}/gas_limit`
async fn keymanager_set_gas_limit(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
    EthJson(query): EthJson<SetGasLimitQuery>,
) -> Result<StatusCode, Error> {
    let SetGasLimitQuery { gas_limit } = query;

    keymanager
        .proposer_configs()
        .set_gas_limit(pubkey, gas_limit)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /eth/v1/validator/{pubkey}/gas_limit`
async fn keymanager_delete_gas_limit(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<StatusCode, Error> {
    keymanager
        .proposer_configs()
        .delete_gas_limit(pubkey)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /eth/v1/validator/{pubkey}/builder_config`
async fn keymanager_get_builder_config(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<EthResponse<ResolvedBuilderConfig>, Error> {
    let builder_config = keymanager
        .proposer_configs()
        .resolved_builder_config(pubkey)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(EthResponse::json(builder_config))
}

/// `POST /eth/v1/validator/{pubkey}/builder_config`
async fn keymanager_set_builder_config(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
    EthJson(builder_config): EthJson<BuilderConfigOptions>,
) -> Result<StatusCode, Error> {
    keymanager
        .proposer_configs()
        .set_builder_config(pubkey, builder_config)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /eth/v1/validator/{pubkey}/builder_config`
async fn keymanager_delete_builder_config(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<StatusCode, Error> {
    keymanager
        .proposer_configs()
        .delete_builder_config(pubkey)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /eth/v1/validator/{pubkey}/graffiti`
async fn keymanager_get_graffiti(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<EthResponse<ProposerConfigResponse>, Error> {
    let graffiti = keymanager.proposer_configs().graffiti(pubkey)?;

    let response = ProposerConfigResponse {
        pubkey,
        ethaddress: None,
        gas_limit: None,
        graffiti: Some(graffiti),
    };

    Ok(EthResponse::json(response))
}

/// `POST /eth/v1/validator/{pubkey}/graffiti`
async fn keymanager_set_graffiti(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
    EthJson(query): EthJson<SetGraffitiQuery>,
) -> Result<StatusCode, Error> {
    let SetGraffitiQuery { graffiti } = query;

    keymanager
        .proposer_configs()
        .set_graffiti(pubkey, &graffiti)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /eth/v1/validator/{pubkey}/graffiti`
async fn keymanager_delete_graffiti(
    State(keymanager): State<Arc<KeyManager>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
) -> Result<StatusCode, Error> {
    keymanager
        .proposer_configs()
        .delete_graffiti(pubkey)
        .map_err(|error| proposer_config_error(pubkey, error))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /eth/v1/keystores`
async fn keymanager_list_validating_pubkeys(
    State(keymanager): State<Arc<KeyManager>>,
) -> Result<EthResponse<Vec<ValidatingPubkey>>, Error> {
    let pubkeys = keymanager.keystores().list_validating_pubkeys();

    Ok(EthResponse::json(pubkeys))
}

/// `POST /eth/v1/keystores`
async fn keymanager_import_keystores(
    State(keymanager): State<Arc<KeyManager>>,
    EthJson(query): EthJson<KeystoreImportQuery>,
) -> Result<EthResponse<Vec<KeymanagerOperationStatus>>, Error> {
    let KeystoreImportQuery {
        keystores,
        passwords,
        slashing_protection,
    } = query;

    let import_statuses = keymanager
        .keystores()
        .import(keystores, passwords, slashing_protection)
        .await?;

    Ok(EthResponse::json(import_statuses))
}

/// `DELETE /eth/v1/keystores`
async fn keymanager_delete_keystores(
    State(keymanager): State<Arc<KeyManager>>,
    EthJson(query): EthJson<KeystoreDeleteQuery>,
) -> Result<EthResponse<Vec<KeymanagerOperationStatus>>, Error> {
    let KeystoreDeleteQuery { pubkeys } = query;

    let (delete_statuses, slashing_protection) = keymanager.keystores().delete(pubkeys).await?;

    Ok(EthResponse::json(delete_statuses).slashing_protection(slashing_protection))
}

/// `GET /eth/v1/remotekeys`
async fn keymanager_list_remote_keys(
    State(keymanager): State<Arc<KeyManager>>,
) -> Result<EthResponse<Vec<ListedRemoteKey>>, Error> {
    let remote_keys = keymanager.remote_keys().list();

    Ok(EthResponse::json(remote_keys))
}

/// `POST /eth/v1/remotekeys`
async fn keymanager_import_remote_keys(
    State(keymanager): State<Arc<KeyManager>>,
    EthJson(query): EthJson<RemoteKeysImportQuery>,
) -> Result<EthResponse<Vec<KeymanagerOperationStatus>>, Error> {
    let RemoteKeysImportQuery { remote_keys } = query;

    let import_statuses = keymanager.remote_keys().import(remote_keys).await?;

    Ok(EthResponse::json(import_statuses))
}

/// `DELETE /eth/v1/remotekeys`
async fn keymanager_delete_remote_keys(
    State(keymanager): State<Arc<KeyManager>>,
    EthJson(query): EthJson<RemoteKeysDeleteQuery>,
) -> Result<EthResponse<Vec<KeymanagerOperationStatus>>, Error> {
    let RemoteKeysDeleteQuery { pubkeys } = query;

    let delete_statuses = keymanager.remote_keys().delete(&pubkeys)?;

    Ok(EthResponse::json(delete_statuses))
}

/// `POST /eth/v1/validator/{pubkey}/voluntary_exit`
async fn keymanager_create_voluntary_exit<P: Preset, W: Wait>(
    State(chain_source): State<Arc<ChainSource<P, W>>>,
    State(signer): State<Arc<Signer>>,
    EthPath(pubkey): EthPath<PublicKeyBytes>,
    EthQuery(query): EthQuery<CreateVoluntaryExitQuery>,
) -> Result<EthResponse<SignedVoluntaryExit>, Error> {
    let signer_snapshot = signer.load();

    if !signer_snapshot.has_key(pubkey) {
        return Err(Error::ValidatorNotOwned { pubkey });
    }

    let chain_config = &chain_source.chain_config;

    let (epoch, validator_index, fork_info) = match &chain_source.chain {
        Chain::Local(local) => {
            let state = local
                .controller
                .preprocessed_state_at_current_slot()
                .await?;
            let epoch = query
                .epoch
                .unwrap_or_else(|| accessors::get_current_epoch(&state));

            let validator_index = accessors::index_of_public_key(&state, &pubkey)
                .ok_or(Error::ValidatorNotFound { pubkey })?;

            (epoch, validator_index, ForkInfo::from_state(state.as_ref()))
        }
        Chain::Remote(remote_beacon_nodes) => {
            let current_epoch =
                Tick::current::<P>(chain_config, chain_source.genesis_time)?.epoch::<P>();
            let epoch = query.epoch.unwrap_or(current_epoch);
            let known_index = chain_source
                .own_validator_indices
                .load()
                .get(&pubkey)
                .copied()
                .flatten();

            // A key the duty loop has not resolved yet, such as one just imported, is asked about.
            let validator_index = match known_index {
                Some(validator_index) => validator_index,
                None => remote_beacon_nodes
                    .validator_indices(&[pubkey])
                    .await?
                    .get(&pubkey)
                    .copied()
                    .ok_or(Error::ValidatorNotFound { pubkey })?,
            };

            // Verifiers use the state's fork, not the exit's epoch.
            let fork_info = ForkInfo::at_epoch(
                chain_config,
                current_epoch,
                chain_source.genesis_validators_root,
            );

            (epoch, validator_index, fork_info)
        }
    };

    let voluntary_exit = VoluntaryExit {
        epoch,
        validator_index,
    };

    let signature = signer_snapshot
        .sign_without_slashing_protection(
            SigningMessage::<P>::VoluntaryExit(voluntary_exit),
            SignForSingleFork::<P>::signing_root_from_fork_info(
                &voluntary_exit,
                chain_config,
                fork_info,
            ),
            Some(fork_info),
            pubkey,
        )
        .await?;

    Ok(EthResponse::json(SignedVoluntaryExit {
        message: voluntary_exit,
        signature: signature.into(),
    }))
}

async fn authorize_token(
    State(token): State<Arc<ApiToken>>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, Error> {
    if !token.verify_token(auth.token()) {
        return Err(Error::Unauthorized);
    }

    let response = next.run(request).await;
    Ok(response)
}

pub async fn run_validator_api<P: Preset, W: Wait>(
    validator_api_config: ValidatorApiConfig,
    chain_source: Arc<ChainSource<P, W>>,
    directories: Arc<Directories>,
    keymanager: Arc<KeyManager>,
    signer: Arc<Signer>,
    metrics: Option<Arc<Metrics>>,
    tracing_handle: Option<TracingHandle>,
) -> Result<()> {
    let ValidatorApiConfig {
        address,
        allow_origin,
        timeout,
        token_file,
    } = validator_api_config;

    let token_file_path = token_file.map(TokenFilePath::User).unwrap_or_else(|| {
        TokenFilePath::Default(
            directories
                .validator_dir
                .clone()
                .expect("validator directory must be present to run Validator API")
                .join(VALIDATOR_API_TOKEN_PATH),
        )
    });

    let token = match ApiToken::load_or_build_from(&token_file_path) {
        Ok(token) => token,
        Err(error) => bail!(TokenLoadError::UnableToLoad {
            error,
            token_file_path,
        }),
    };

    info_with_peers!(
        "Validator API is listening on {address}, authorization token file: {token_file_path:?}",
    );

    let state = ValidatorApiState {
        chain_source,
        keymanager,
        token: Arc::new(token),
        signer,
        tracing_handle,
    };

    let router = eth_v1_keymanager_routes()
        .route("/eth/v2/debug/tracing/log_level", post(post_log_level))
        .route("/eth/v2/debug/tracing/trace_level", post(post_trace_level))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authorize_token,
        ))
        .with_state(state);

    let router = http_api_utils::extend_router_with_middleware::<Error>(
        router,
        Some(timeout),
        allow_origin,
        metrics.map(ApiMetrics::validator),
    );

    let listener = tokio::net::TcpListener::bind(&address).await?;

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(AnyhowError::new)
}

fn eth_v1_keymanager_routes<P: Preset, W: Wait>() -> Router<ValidatorApiState<P, W>> {
    Router::new()
        .route(
            "/eth/v1/validator/{pubkey}/feerecipient",
            get(keymanager_list_fee_recipient),
        )
        .route(
            "/eth/v1/validator/{pubkey}/feerecipient",
            post(keymanager_set_fee_recipient),
        )
        .route(
            "/eth/v1/validator/{pubkey}/feerecipient",
            delete(keymanager_delete_fee_recipient),
        )
        .route(
            "/eth/v1/validator/{pubkey}/gas_limit",
            get(keymanager_get_gas_limit),
        )
        .route(
            "/eth/v1/validator/{pubkey}/gas_limit",
            post(keymanager_set_gas_limit),
        )
        .route(
            "/eth/v1/validator/{pubkey}/gas_limit",
            delete(keymanager_delete_gas_limit),
        )
        .route(
            "/eth/v1/validator/{pubkey}/graffiti",
            get(keymanager_get_graffiti),
        )
        .route(
            "/eth/v1/validator/{pubkey}/graffiti",
            post(keymanager_set_graffiti),
        )
        .route(
            "/eth/v1/validator/{pubkey}/graffiti",
            delete(keymanager_delete_graffiti),
        )
        .route(
            "/eth/v1/validator/{pubkey}/builder_config",
            get(keymanager_get_builder_config),
        )
        .route(
            "/eth/v1/validator/{pubkey}/builder_config",
            post(keymanager_set_builder_config),
        )
        .route(
            "/eth/v1/validator/{pubkey}/builder_config",
            delete(keymanager_delete_builder_config),
        )
        .route(
            "/eth/v1/validator/{pubkey}/voluntary_exit",
            post(keymanager_create_voluntary_exit),
        )
        .route("/eth/v1/keystores", get(keymanager_list_validating_pubkeys))
        .route("/eth/v1/keystores", post(keymanager_import_keystores))
        .route("/eth/v1/keystores", delete(keymanager_delete_keystores))
        .route("/eth/v1/remotekeys", get(keymanager_list_remote_keys))
        .route("/eth/v1/remotekeys", post(keymanager_import_remote_keys))
        .route("/eth/v1/remotekeys", delete(keymanager_delete_remote_keys))
}

#[derive(Debug, Error)]
enum TokenLoadError {
    #[error("error while loading Validator API token from {token_file_path:?}: {error:?}")]
    UnableToLoad {
        error: AnyhowError,
        token_file_path: TokenFilePath,
    },
    #[error("the Validator API token must be at least 256 bits in length")]
    TokenTooShort,
}

enum TokenFilePath {
    Default(PathBuf),
    User(PathBuf),
}

impl Debug for TokenFilePath {
    fn fmt(&self, f: &mut Formatter) -> FmtResult {
        match self {
            Self::Default(path) => write!(f, "{}", path.display()),
            Self::User(path) => write!(f, "User specified token file: {}", path.display()),
        }
    }
}

#[cfg_attr(test, derive(Debug))]
struct ApiToken {
    bytes: Zeroizing<Vec<u8>>,
}

impl ApiToken {
    fn load_or_build_from(token_file_path: &TokenFilePath) -> Result<Self> {
        match token_file_path {
            TokenFilePath::Default(token_file_path) => {
                match Self::load(token_file_path.as_path()) {
                    Ok(auth) => Ok(auth),
                    Err(error) => {
                        debug_with_peers!(
                            "unable to read Validator API token from default path: {error:?}"
                        );

                        let token = Self::new();
                        token.store(token_file_path.as_path())?;
                        Ok(token)
                    }
                }
            }
            TokenFilePath::User(token_file_path) => Self::load(token_file_path.as_path()),
        }
    }

    pub fn new() -> Self {
        Self {
            // Initialize token with cryptographically random content
            // [`H256::random`]: https://docs.rs/ethereum-types/0.14.1/ethereum_types/struct.H256.html#method.random
            bytes: Zeroizing::new(H256::random().as_bytes().to_vec()),
        }
    }

    fn store(&self, token_file_path: &Path) -> Result<()> {
        fs_err::write(token_file_path, Zeroizing::new(hex::encode(&self.bytes)))?;
        Ok(())
    }

    fn load(token_file_path: &Path) -> Result<Self> {
        let token = fs_err::read_to_string(token_file_path)?;

        ensure!(token.len() >= 32, TokenLoadError::TokenTooShort);

        let bytes = Zeroizing::new(hex::decode(token)?);

        Ok(Self { bytes })
    }

    fn verify_token(&self, token: &str) -> bool {
        constant_time_eq(
            Zeroizing::new(hex::encode(&self.bytes)).as_bytes(),
            token.as_bytes(),
        )
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Refactoring worsens readability, which is more important in tests."
)]
#[cfg(test)]
mod tests {
    use anyhow::Result as AnyhowResult;
    use axum::extract::rejection::MissingJsonContentType;
    use itertools::Itertools as _;
    use serde_json::{Result, Value, json};
    use tempfile::{Builder, NamedTempFile};
    use test_case::test_case;

    use super::*;

    #[test_case(
        Error::ValidatorNotFound { pubkey: PublicKeyBytes::default() },
        json!({
            "message": "validator 0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 not found",
        })
    )]
    fn error_is_serialized_correctly(error: Error, expected_json: Value) -> Result<()> {
        let actual_json = serde_json::to_value(error.body())?;
        assert_eq!(actual_json, expected_json);
        Ok(())
    }

    #[test]
    fn zero_fee_recipient_is_a_bad_request() {
        let error = proposer_config_error(
            PublicKeyBytes::default(),
            KeymanagerError::ZeroFeeRecipient.into(),
        );

        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_api_token_load() -> AnyhowResult<()> {
        let token_file = token_file()?;
        let bytes = "c41a68e090dd1db0f4e6ffb9177fba2d1c5b6e737c6b2851dbff758fe4d5443e";

        fs_err::write(token_file.path(), bytes)?;

        let token = ApiToken::load(token_file.path())?;
        assert!(token.verify_token(bytes));

        Ok(())
    }

    #[test]
    fn test_api_token_load_non_existing_file() {
        assert!(
            ApiToken::load(Path::new("nonexisting-token.txt"))
                .expect_err("opening non-existing file should fail")
                .to_string()
                .contains("failed to open file `nonexisting-token.txt`")
        )
    }

    #[test]
    fn test_api_token_load_token_too_short() -> AnyhowResult<()> {
        let token_file = token_file()?;
        let bytes = "c41a68e090dd1db0f4e6";

        fs_err::write(token_file.path(), bytes)?;

        assert_eq!(
            ApiToken::load(token_file.path())
                .expect_err("tokens shorter than 256 bits should not be loaded")
                .to_string(),
            "the Validator API token must be at least 256 bits in length"
        );

        Ok(())
    }

    #[test]
    fn test_api_token_load_token_invalid_value() -> AnyhowResult<()> {
        let token_file = token_file()?;
        let bytes = "c41a68e090dd1db0f4e6ffb9177fba2d1c5b6e737c6b2851dbff758fe4d5443y";

        fs_err::write(token_file.path(), bytes)?;

        assert_eq!(
            ApiToken::load(token_file.path())
                .expect_err("invalid tokens should not be loaded")
                .to_string(),
            "Invalid character 'y' at position 63"
        );

        Ok(())
    }

    // Old versions of `axum::extract::rejection::JsonRejection` duplicate error sources.
    // The underlying bug in `axum-core` was fixed in <https://github.com/tokio-rs/axum/pull/2030>.
    // The fix was backported in <https://github.com/tokio-rs/axum/pull/2098> but not released.
    #[test]
    fn error_sources_does_not_yield_duplicates_from_json_rejection() {
        let error = Error::InvalidJsonBody(JsonRejection::from(MissingJsonContentType::default()));

        assert_eq!(
            error.sources().map(ToString::to_string).collect_vec(),
            [
                "invalid JSON body",
                "Expected request with `Content-Type: application/json`",
            ],
        );
    }

    fn token_file() -> AnyhowResult<NamedTempFile> {
        Ok(Builder::new().tempfile()?)
    }
}
