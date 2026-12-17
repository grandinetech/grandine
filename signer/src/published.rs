//! Published key caches: files of what PQ keys cost to build, one record per ERC-8517 account.
//!
//! A record has the bytes that [`PqKey::load`](crate::PqKey::load) saves for the key, at the
//! account's index in the file. It holds no secret. XMSS records are checked against the public key
//! in the keystore. VRF records are checked at the first and last slot only, so a bad one can cost
//! proposals, but nothing else.

use core::{
    fmt::{Display, Formatter, Result as FmtResult},
    str::FromStr,
    time::Duration,
};
use std::{
    collections::HashMap,
    io::{Read as _, Seek as _, SeekFrom},
    path::PathBuf,
    sync::{Arc, OnceLock},
};

use anyhow::{Context as _, Error, Result, anyhow, bail, ensure};
use fs_err::File;
use parking_lot::Mutex;
use reqwest::{Client, StatusCode, header};
use std_ext::ArcExt as _;
use tokio::runtime::{Builder, Runtime};
use types::redacting_url::RedactingUrl;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_ATTEMPTS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_millis(500);

// A request spends most of its time waiting for the server, and nodes tend to have consecutive
// accounts.
const ACCOUNTS_PER_REQUEST: u32 = 32;

// The error is a string because every account of the request reports it.
type Block = Arc<OnceLock<Result<Vec<u8>, String>>>;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KeyCacheSource {
    File(PathBuf),
    Http(RedactingUrl),
}

impl Display for KeyCacheSource {
    fn fmt(&self, formatter: &mut Formatter) -> FmtResult {
        match self {
            Self::File(path) => path.display().fmt(formatter),
            Self::Http(url) => url.fmt(formatter),
        }
    }
}

/// An HTTP(S) URL, a `file://` URL or a path.
impl FromStr for KeyCacheSource {
    type Err = Error;

    fn from_str(string: &str) -> Result<Self> {
        if !string.contains("://") {
            ensure!(!string.is_empty(), "the path is empty");
            return Ok(Self::File(string.into()));
        }

        let redacting_url = string.parse::<RedactingUrl>()?;
        let url = redacting_url.clone().into_url();

        match url.scheme() {
            "http" | "https" => Ok(Self::Http(redacting_url)),
            "file" => url
                .to_file_path()
                .map(Self::File)
                .map_err(|()| anyhow!("invalid file URL {redacting_url}")),
            scheme => bail!("unsupported URL scheme {scheme}"),
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct KeyCacheSources {
    pub xmss: Option<KeyCacheSource>,
    pub vrf: Option<KeyCacheSource>,
}

pub struct PublishedKeyCaches {
    pub(crate) sources: KeyCacheSources,
    client: Client,
    runtime: Runtime,
    blocks: Mutex<HashMap<(RedactingUrl, u64), Block>>,
}

impl PublishedKeyCaches {
    /// `None` without any source.
    pub fn new(sources: &KeyCacheSources, client: &Client) -> Result<Option<Self>> {
        if sources.xmss.is_none() && sources.vrf.is_none() {
            return Ok(None);
        }

        // Keys load before the application has a runtime.
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;

        Ok(Some(Self {
            sources: sources.clone(),
            client: client.clone(),
            runtime,
            blocks: Mutex::default(),
        }))
    }

    /// Blocks. Do not call from async code.
    pub(crate) fn record(
        &self,
        source: &KeyCacheSource,
        account: u32,
        size: usize,
    ) -> Result<Vec<u8>> {
        let length = u64::try_from(size)?;

        let start = u64::from(account)
            .checked_mul(length)
            .context("the record is out of range")?;

        match source {
            KeyCacheSource::File(path) => {
                let mut file = File::open(path)?;
                let mut bytes = vec![0; size];

                file.seek(SeekFrom::Start(start))?;
                file.read_exact(&mut bytes)?;

                Ok(bytes)
            }
            KeyCacheSource::Http(url) => {
                let offset = u64::from(account % ACCOUNTS_PER_REQUEST).saturating_mul(length);
                let block_start = start.saturating_sub(offset);
                let block_length = u64::from(ACCOUNTS_PER_REQUEST).saturating_mul(length);

                let block = self
                    .blocks
                    .lock()
                    .entry((url.clone(), block_start))
                    .or_default()
                    .clone_arc();

                block
                    .get_or_init(|| {
                        self.download(url, block_start, block_length)
                            .map_err(|error| format!("{error:?}"))
                    })
                    .as_ref()
                    .map_err(|error| anyhow!("{error}"))?
                    .get(offset.try_into()?..)
                    .and_then(|bytes| bytes.get(..size))
                    .map(<[u8]>::to_vec)
                    .context("the file has no such record")
            }
        }
    }

    // The file may end before the range does.
    fn download(&self, url: &RedactingUrl, start: u64, length: u64) -> Result<Vec<u8>> {
        let end = start.saturating_add(length).saturating_sub(1);

        let request = async || {
            let response = self
                .client
                .get(url.clone().into_url())
                .timeout(REQUEST_TIMEOUT)
                .header(header::RANGE, format!("bytes={start}-{end}"))
                .header(header::ACCEPT_ENCODING, "identity")
                .send()
                .await?;

            let status = response.status();

            // A server that ignores the range would send the whole file.
            ensure!(
                status == StatusCode::PARTIAL_CONTENT,
                "the range request returned {status}",
            );

            Ok(response.bytes().await?.to_vec())
        };

        self.runtime.block_on(async {
            for _ in 1..REQUEST_ATTEMPTS {
                if let Ok(bytes) = request().await {
                    return Ok(bytes);
                }

                tokio::time::sleep(RETRY_DELAY).await;
            }

            request().await
        })
    }
}

#[cfg(test)]
mod tests {
    use httpmock::{Method, MockServer};
    use test_case::test_case;

    use super::*;

    #[test_case("https://example.com/keys.xmss", true)]
    #[test_case("file:///tmp/keys.xmss", false)]
    #[test_case("/tmp/keys.xmss", false)]
    fn sources_are_urls_or_paths(string: &str, http: bool) -> Result<()> {
        let source = string.parse()?;

        assert_eq!(matches!(source, KeyCacheSource::Http(_)), http);

        if !http {
            assert_eq!(source, KeyCacheSource::File("/tmp/keys.xmss".into()));
        }

        Ok(())
    }

    #[test_case("")]
    #[test_case("ftp://example.com/keys.xmss")]
    fn other_sources_are_refused(string: &str) {
        string
            .parse::<KeyCacheSource>()
            .expect_err("the source is neither a file nor HTTP");
    }

    #[test]
    fn http_records_are_requested_in_blocks() -> Result<()> {
        let server = MockServer::start();

        // The file ends after account 33.
        let last_block = server.mock(|when, then| {
            when.method(Method::GET)
                .path("/keys")
                .header("range", "bytes=96-191");
            then.status(206).body([1, 2, 3, 4, 5, 6]);
        });
        let whole_file = server.mock(|when, then| {
            when.method(Method::GET)
                .path("/keys")
                .header("range", "bytes=0-95");
            then.status(200).body([0; 102]);
        });

        let source = server.url("/keys").parse::<KeyCacheSource>()?;
        let caches = PublishedKeyCaches::new(
            &KeyCacheSources {
                xmss: Some(source.clone()),
                vrf: None,
            },
            &Client::new(),
        )?
        .expect("there is a source");

        assert_eq!(caches.record(&source, 33, 3)?, [4, 5, 6]);
        assert_eq!(caches.record(&source, 32, 3)?, [1, 2, 3]);

        caches
            .record(&source, 34, 3)
            .expect_err("a record past the end of the file is refused");
        last_block.assert_calls(1);

        for account in 0..2 {
            caches
                .record(&source, account, 3)
                .expect_err("a response with the whole file is refused");
        }
        whole_file.assert_calls(REQUEST_ATTEMPTS);

        Ok(())
    }
}
