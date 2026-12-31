use core::fmt::Display;

use anyhow::Result;
use axum::{
    body::Body,
    http::{
        HeaderMap, HeaderValue,
        header::{ACCEPT, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
};
use logging::warn_with_peers;
use mediatype::{MediaType, MediaTypeList};
use mime::{APPLICATION_JSON, APPLICATION_OCTET_STREAM};
use serde::{Deserialize, Serialize};
use ssz::SszWrite;
use tracing::instrument;
use types::{bellatrix::primitives::Wei, nonstandard::Phase, phase0::primitives::H256};

use crate::{error::Error, misc::ETH_CONSENSUS_VERSION};

const ETH_CONSENSUS_BLOCK_VALUE: &str = "eth-consensus-block-value";
pub const ETH_BLOB_DATA_INCLUDED: &str = "eth-blob-data-included";
pub const ETH_EXECUTION_PAYLOAD_BLINDED: &str = "eth-execution-payload-blinded";
const ETH_EXECUTION_PAYLOAD_VALUE: &str = "eth-execution-payload-value";
pub const ETH_EXECUTION_PAYLOAD_INCLUDED: &str = "eth-execution-payload-included";
pub const ETH_BUILDER_URL: &str = "eth-builder-url";

#[derive(Default)]
pub struct AlwaysJson;

#[derive(Default)]
pub enum JsonOrSsz {
    #[default]
    Json,
    Ssz,
}

#[derive(Serialize, Deserialize)]
pub struct EthResponse<T, M = (), F = AlwaysJson> {
    data: T,

    // These are returned in both JSON body fields and headers.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consensus_block_value: Option<Wei>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_payload_blinded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_payload_value: Option<Wei>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_payload_included: Option<bool>,

    // These are returned only in JSON body fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    meta: Option<M>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependent_root: Option<H256>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_optimistic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finalized: Option<bool>,

    // These are returned only in headers.
    #[serde(skip)]
    builder_url: Option<HeaderValue>,

    #[serde(skip)]
    format: F,
}

impl<T: Serialize, M: Serialize> IntoResponse for EthResponse<T, M, AlwaysJson> {
    #[instrument(skip_all, level = "debug")]
    fn into_response(self) -> Response {
        let run = || {
            let response_headers = self.response_headers()?;
            let response_body = self.into_json()?;
            Ok((response_headers, response_body))
        };

        run().map_err(Error::Internal).into_response()
    }
}

impl<T: SszWrite + Serialize, M: Serialize> IntoResponse for EthResponse<T, M, JsonOrSsz> {
    #[instrument(skip_all, level = "debug")]
    fn into_response(self) -> Response {
        let run = || {
            let response_headers = self.response_headers()?;

            let response_body = match self.format {
                JsonOrSsz::Json => self.into_json()?,
                JsonOrSsz::Ssz => self.data.to_ssz()?.into_response(),
            };

            Ok((response_headers, response_body))
        };

        run().map_err(Error::Internal).into_response()
    }
}

impl<T, M, F> EthResponse<T, M, F> {
    const fn new(data: T, format: F) -> Self {
        Self {
            data,
            version: None,
            consensus_block_value: None,
            execution_payload_blinded: None,
            execution_payload_value: None,
            execution_payload_included: None,
            meta: None,
            dependent_root: None,
            execution_optimistic: None,
            finalized: None,
            builder_url: None,
            format,
        }
    }

    #[must_use]
    pub fn into_data(self) -> T {
        self.data
    }

    #[must_use]
    pub fn into_data_and_dependent_root(self) -> (T, Option<H256>) {
        (self.data, self.dependent_root)
    }

    #[must_use]
    pub fn into_data_and_execution_optimistic(self) -> (T, Option<bool>) {
        (self.data, self.execution_optimistic)
    }

    #[must_use]
    pub const fn version(mut self, phase: Phase) -> Self {
        self.version = Some(phase);
        self
    }

    #[must_use]
    pub const fn consensus_block_value(mut self, consensus_block_value: Option<Wei>) -> Self {
        self.consensus_block_value = consensus_block_value;
        self
    }

    #[must_use]
    pub const fn execution_payload_blinded(mut self, execution_payload_blinded: bool) -> Self {
        self.execution_payload_blinded = Some(execution_payload_blinded);
        self
    }

    #[must_use]
    pub const fn execution_payload_value(mut self, execution_payload_value: Wei) -> Self {
        self.execution_payload_value = Some(execution_payload_value);
        self
    }

    #[must_use]
    pub const fn execution_payload_included(mut self, execution_payload_included: bool) -> Self {
        self.execution_payload_included = Some(execution_payload_included);
        self
    }

    #[must_use]
    pub const fn dependent_root(mut self, dependent_root: H256) -> Self {
        self.dependent_root = Some(dependent_root);
        self
    }

    #[must_use]
    pub const fn execution_optimistic(mut self, execution_optimistic: bool) -> Self {
        self.execution_optimistic = Some(execution_optimistic);
        self
    }

    #[must_use]
    pub const fn finalized(mut self, finalized: bool) -> Self {
        self.finalized = Some(finalized);
        self
    }

    // `Display` is only used for logging, so a URL can be redacted there.
    #[must_use]
    pub fn builder_url(mut self, builder_url: Option<impl AsRef<str> + Display>) -> Self {
        // The block is more important than the header, so an unencodable URL is left out.
        self.builder_url = builder_url.and_then(|builder_url| {
            HeaderValue::from_str(builder_url.as_ref())
                .inspect_err(|error| {
                    warn_with_peers!("builder URL {builder_url} is not a valid header: {error}");
                })
                .ok()
        });

        self
    }

    fn response_headers(&self) -> Result<HeaderMap> {
        let mut response_headers = HeaderMap::new();

        if let Some(phase) = self.version {
            let header_value = phase.as_ref().try_into()?;
            response_headers.insert(ETH_CONSENSUS_VERSION, header_value);
        }

        if let Some(value) = self.consensus_block_value {
            let header_value = value.to_string().try_into()?;
            response_headers.insert(ETH_CONSENSUS_BLOCK_VALUE, header_value);
        }

        if let Some(blinded) = self.execution_payload_blinded {
            let header_value = HeaderValue::from_static(if blinded { "true" } else { "false" });
            response_headers.insert(ETH_EXECUTION_PAYLOAD_BLINDED, header_value);
        }

        if let Some(value) = self.execution_payload_value {
            let header_value = value.to_string().try_into()?;
            response_headers.insert(ETH_EXECUTION_PAYLOAD_VALUE, header_value);
        }

        if let Some(included) = self.execution_payload_included {
            let header_value = HeaderValue::from_static(if included { "true" } else { "false" });
            response_headers.insert(ETH_EXECUTION_PAYLOAD_INCLUDED, header_value);
        }

        if let Some(header_value) = self.builder_url.clone() {
            response_headers.insert(ETH_BUILDER_URL, header_value);
        }

        Ok(response_headers)
    }

    fn into_json(self) -> Result<Response>
    where
        T: Serialize,
        M: Serialize,
    {
        let Self {
            data,
            version,
            consensus_block_value,
            execution_payload_blinded,
            execution_payload_value,
            execution_payload_included,
            meta,
            dependent_root,
            execution_optimistic,
            finalized,
            builder_url,
            format: _,
        } = self;

        let response_body = EthResponse {
            data,
            version,
            consensus_block_value,
            execution_payload_blinded,
            execution_payload_value,
            execution_payload_included,
            meta,
            dependent_root,
            execution_optimistic,
            finalized,
            builder_url,
            format: AlwaysJson,
        };

        let body = sonic_rs::to_vec(&response_body)?;

        Response::builder()
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(Into::into)
    }
}

impl<T, F> EthResponse<T, (), F> {
    #[must_use]
    pub fn meta<M>(self, meta: M) -> EthResponse<T, M, F> {
        let Self {
            data,
            version,
            consensus_block_value,
            execution_payload_blinded,
            execution_payload_value,
            execution_payload_included,
            meta: _,
            dependent_root,
            execution_optimistic,
            finalized,
            builder_url,
            format,
        } = self;

        EthResponse {
            data,
            version,
            consensus_block_value,
            execution_payload_blinded,
            execution_payload_value,
            execution_payload_included,
            meta: Some(meta),
            dependent_root,
            execution_optimistic,
            finalized,
            builder_url,
            format,
        }
    }
}

impl<T> EthResponse<T, (), AlwaysJson> {
    pub const fn json(data: T) -> Self {
        Self::new(data, AlwaysJson)
    }
}

impl<T> EthResponse<T, (), JsonOrSsz> {
    // `axum` recommends using `axum::TypedHeader` instead of extracting all headers,
    // but the `headers` crate does not provide a type for the `Accept` header.
    // See <https://github.com/hyperium/headers/issues/53>.
    pub fn json_or_ssz(data: T, request_headers: &HeaderMap) -> Result<Self> {
        if let Some(accept_header) = request_headers.get(ACCEPT)
            && prefers_ssz(accept_header.to_str()?)?
        {
            return Ok(Self::new(data, JsonOrSsz::Ssz));
        }

        Ok(Self::new(data, JsonOrSsz::Json))
    }
}

// SSZ is cheaper to produce, so it is used if both formats have the same quality value.
fn prefers_ssz(accept_header: &str) -> Result<bool> {
    let mut json_quality = 0.0_f32;
    let mut ssz_quality = 0.0_f32;

    for media_type in MediaTypeList::new(accept_header) {
        let MediaType {
            ty, subty, params, ..
        } = media_type?;

        // The quality value defaults to 1. See:
        // <https://www.rfc-editor.org/rfc/rfc9110.html#name-quality-values>
        let quality = params
            .iter()
            .find(|(name, _)| name == "q")
            .and_then(|(_, value)| value.as_str().parse().ok())
            .unwrap_or(1.0);

        let essence = format!("{ty}/{subty}");

        if essence.eq_ignore_ascii_case(APPLICATION_JSON.as_ref()) {
            json_quality = json_quality.max(quality);
        } else if essence.eq_ignore_ascii_case(APPLICATION_OCTET_STREAM.as_ref()) {
            ssz_quality = ssz_quality.max(quality);
        }
    }

    Ok(ssz_quality > 0.0 && ssz_quality >= json_quality)
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    #[test_case("" => false)]
    #[test_case("*/*" => false)]
    #[test_case("application/json" => false)]
    #[test_case("application/octet-stream" => true)]
    #[test_case("application/octet-stream;q=1.0,application/json;q=0.9" => true)]
    #[test_case("application/json;q=0.9,application/octet-stream;q=1" => true)]
    #[test_case("application/json;q=1,application/octet-stream;q=0.9" => false)]
    #[test_case("application/octet-stream;q=0.9,application/json" => false)]
    #[test_case("application/octet-stream,application/json;q=0.9" => true)]
    #[test_case("application/json,application/octet-stream" => true)]
    #[test_case("application/octet-stream;q=1,application/json;q=1.0" => true)]
    #[test_case("application/octet-stream;q=0" => false)]
    fn json_or_ssz_follows_accept_header(accept: &'static str) -> bool {
        let headers = HeaderMap::from_iter([(ACCEPT, HeaderValue::from_static(accept))]);

        let response = EthResponse::json_or_ssz((), &headers).expect("Accept header is valid");

        matches!(response.format, JsonOrSsz::Ssz)
    }
}
