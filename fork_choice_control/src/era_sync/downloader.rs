use core::{iter, marker::PhantomData, num::NonZeroUsize, time::Duration};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use e2store::{EraFileName, EraReader, ReadError};
use execution_engine::NullExecutionEngine;
use fs_err::tokio as fs;
use futures::{Stream, StreamExt as _, TryStreamExt as _, future, stream};
use helper_functions::{misc, slot_report::NullSlotReport, verifier::NullVerifier};
use logging::{info_with_peers, warn_with_peers};
use pubkey_cache::PubkeyCache;
use regex::Regex;
use reqwest::Client;
use std_ext::ArcExt as _;
use tokio::{io::AsyncWriteExt as _, time::timeout};
use transition_functions::{
    combined,
    unphased::{ProcessSlots, StateRootPolicy},
};
use types::{
    config::Config,
    nonstandard::FinalizedCheckpoint,
    preset::Preset,
    redacting_url::RedactingUrl,
    traits::{BeaconState as _, SignedBeaconBlock as _},
};

const RETRY_DELAY: Duration = Duration::from_secs(5);
const MAX_RETRY_DELAY: Duration = Duration::from_mins(2);
const MAX_DOWNLOAD_ATTEMPTS: usize = 10;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_hours(24);
const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

pub struct EraDownloader<P: Preset> {
    config: Arc<Config>,
    client: Client,
    url: Option<RedactingUrl>,
    keep_downloaded: bool,
    concurrent_downloads: NonZeroUsize,
    provided_dir: Option<PathBuf>,
    download_dir: PathBuf,
    phantom: PhantomData<P>,
}

impl<P: Preset> EraDownloader<P> {
    #[must_use]
    pub(super) const fn new(
        config: Arc<Config>,
        client: Client,
        url: Option<RedactingUrl>,
        keep_downloaded: bool,
        concurrent_downloads: NonZeroUsize,
        provided_dir: Option<PathBuf>,
        download_dir: PathBuf,
    ) -> Self {
        Self {
            config,
            client,
            url,
            keep_downloaded,
            concurrent_downloads,
            provided_dir,
            download_dir,
            phantom: PhantomData,
        }
    }

    pub async fn launch(
        &self,
        start_era: u64,
        end_era: u64,
    ) -> Result<impl Stream<Item = Result<(Arc<EraFile<P>>, Arc<EraFile<P>>)>>> {
        let mut catalog = self.catalog().await?;

        let files = (start_era.saturating_sub(1)..=end_era)
            .map_while(move |era| catalog.remove(&era).map(|file| (era, file)));

        let config = self.config.clone_arc();
        let client = self.client.clone();

        let files = stream::iter(files)
            .map(move |(era, (path, url, delete))| {
                tokio::spawn(fetch(
                    config.clone_arc(),
                    client.clone(),
                    era,
                    path,
                    url,
                    delete,
                ))
            })
            .buffered(self.concurrent_downloads.get())
            .map(|joined| joined?.map(Arc::new));

        let pairs = files
            .scan(None, |previous, file| {
                future::ready(Some(file.map(|file| {
                    previous
                        .replace(file.clone_arc())
                        .map(|previous| (previous, file))
                })))
            })
            .try_filter_map(|pair| future::ready(Ok(pair)));

        Ok(pairs)
    }

    pub async fn anchor(&self, pubkey_cache: &PubkeyCache) -> Result<FinalizedCheckpoint<P>> {
        let mut catalog = self.catalog().await?;
        let mut newer = None;

        while let Some((era, source)) = catalog.pop_last() {
            if let Some((newer_era, (path, url, _))) = newer.take()
                && newer_era == era.saturating_add(1)
            {
                let (state_path, state_url, _) = source.clone();

                let state_file = fetch::<P>(
                    self.config.clone_arc(),
                    self.client.clone(),
                    era,
                    state_path,
                    state_url,
                    false,
                )
                .await?;

                let blocks_file = fetch::<P>(
                    self.config.clone_arc(),
                    self.client.clone(),
                    newer_era,
                    path,
                    url,
                    false,
                )
                .await?;

                info_with_peers!("replaying era {newer_era} to build an anchor");

                let mut state = Arc::new(state_file.reader().await?.state().await?);
                let mut reader = blocks_file.reader().await?;
                let mut blocks = Box::pin(reader.blocks());
                let mut anchor = None;

                while let Some(block) = blocks.try_next().await? {
                    let slot = block.message().slot();

                    if slot > state.latest_block_header().slot {
                        tokio::task::block_in_place(|| {
                            combined::custom_state_transition(
                                &self.config,
                                pubkey_cache,
                                state.make_mut(),
                                &block,
                                ProcessSlots::Always,
                                StateRootPolicy::Verify,
                                NullExecutionEngine,
                                NullVerifier,
                                NullSlotReport,
                            )
                        })?;
                    }

                    if misc::is_epoch_start::<P>(slot) {
                        anchor = Some(FinalizedCheckpoint {
                            block: Arc::new(block),
                            state: state.clone_arc(),
                        });
                    }
                }

                if let Some(anchor) = anchor {
                    return Ok(anchor);
                }
            }

            newer = Some((era, source));
        }

        bail!("no era file usable as anchor")
    }

    async fn catalog(&self) -> Result<BTreeMap<u64, (PathBuf, Option<RedactingUrl>, bool)>> {
        fs::create_dir_all(&self.download_dir).await?;

        let mut catalog = BTreeMap::new();

        let dirs = iter::once((&self.download_dir, !self.keep_downloaded))
            .chain(self.provided_dir.iter().map(|dir| (dir, false)));

        for (dir, delete) in dirs {
            let mut entries = fs::read_dir(dir).await?;

            while let Some(entry) = entries.next_entry().await? {
                let kind = entry.file_type().await?;
                let file_name = entry.file_name();

                if !kind.is_dir()
                    && let Some(file_name) = file_name.to_str()
                    && let Ok(name) = file_name.parse::<EraFileName>()
                    && name.network == self.config.config_name
                {
                    catalog.insert(name.era, (entry.path(), None, delete));
                }
            }
        }

        if let Some(url) = &self.url {
            let mut delay = RETRY_DELAY;
            let mut attempt: usize = 0;

            let index = loop {
                attempt = attempt.saturating_add(1);

                match self.fetch_index(url).await {
                    Ok(index) => break index,
                    Err(error) if attempt >= MAX_DOWNLOAD_ATTEMPTS => {
                        return Err(error).context("failed to download era index");
                    }
                    Err(error) => {
                        warn_with_peers!("failed to fetch era file listing: {error}");
                        tokio::time::sleep(delay).await;
                        delay = delay.saturating_mul(2).min(MAX_RETRY_DELAY);
                    }
                }
            };

            for (era, (path, url)) in index {
                catalog
                    .entry(era)
                    .or_insert((path, Some(url), !self.keep_downloaded));
            }
        }

        Ok(catalog)
    }

    async fn fetch_index(
        &self,
        url: &RedactingUrl,
    ) -> Result<BTreeMap<u64, (PathBuf, RedactingUrl)>> {
        let mut url = url.clone().into_url();

        if !url.path().ends_with('/') {
            url.set_path(&format!("{}/", url.path()));
        }

        let response = self.client.get(url).send().await?.error_for_status()?;

        let listing_url = response.url().clone();
        let listing = response.text().await?;
        let href_regex = Regex::new(r#"href="([^"]*)""#)?;
        let mut index = BTreeMap::new();

        for href in href_regex
            .captures_iter(&listing)
            .filter_map(|captures| captures.get(1))
            .map(|href| href.as_str())
        {
            let url = listing_url.join(href)?;

            if let Some(file_name) = url
                .path_segments()
                .and_then(|mut segments| segments.next_back())
                && let Ok(name) = file_name.parse::<EraFileName>()
                && name.network == self.config.config_name
            {
                index.insert(
                    name.era,
                    (
                        self.download_dir.join(file_name),
                        url.as_str().parse::<RedactingUrl>()?,
                    ),
                );
            }
        }

        Ok(index)
    }
}

async fn fetch<P: Preset>(
    config: Arc<Config>,
    client: Client,
    era: u64,
    path: PathBuf,
    url: Option<RedactingUrl>,
    delete: bool,
) -> Result<EraFile<P>> {
    if let Some(url) = url {
        let part_path = path.with_extension("era.part");
        let mut delay = RETRY_DELAY;
        let mut attempt: usize = 0;

        loop {
            attempt = attempt.saturating_add(1);

            let download = async {
                let request = client
                    .get(url.clone().into_url())
                    .timeout(DOWNLOAD_TIMEOUT)
                    .send();

                let mut response = timeout(DOWNLOAD_IDLE_TIMEOUT, request)
                    .await??
                    .error_for_status()?;

                let mut file = fs::File::create(&part_path).await?;

                while let Some(chunk) = timeout(DOWNLOAD_IDLE_TIMEOUT, response.chunk()).await?? {
                    file.write_all(&chunk).await?;
                }

                file.sync_all().await?;

                EraReader::<P>::open(&part_path, config.clone_arc()).await?;

                fs::rename(&part_path, &path).await?;

                anyhow::Ok(())
            };

            match download.await {
                Ok(()) => break,
                Err(error) if attempt >= MAX_DOWNLOAD_ATTEMPTS => {
                    return Err(error).context(format!("failed to download era {era}"));
                }
                Err(error) => {
                    warn_with_peers!("failed to download era {era}: {error}");
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2).min(MAX_RETRY_DELAY);
                }
            }
        }
    }

    Ok(EraFile {
        config,
        era,
        path,
        delete,
        phantom: PhantomData,
    })
}

pub struct EraFile<P: Preset> {
    config: Arc<Config>,
    era: u64,
    path: PathBuf,
    delete: bool,
    phantom: PhantomData<P>,
}

impl<P: Preset> EraFile<P> {
    #[must_use]
    pub const fn era(&self) -> u64 {
        self.era
    }

    pub async fn reader(&self) -> Result<EraReader<P>, ReadError> {
        EraReader::open(&self.path, self.config.clone_arc()).await
    }
}

impl<P: Preset> Drop for EraFile<P> {
    fn drop(&mut self) {
        if self.delete
            && let Err(error) = fs_err::remove_file(&self.path)
        {
            warn_with_peers!("failed to delete era file: {error}");
        }
    }
}
