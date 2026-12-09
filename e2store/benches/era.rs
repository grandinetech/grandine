use std::{
    env,
    io::{self, ErrorKind},
    path::Path,
    sync::Arc,
};

use anyhow::{Context as _, Result};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use e2store::EraReader;
use fs_err::tokio::{self as fs, File};
use futures::{StreamExt as _, TryStreamExt as _, stream};
use tokio::{io::AsyncWriteExt as _, runtime::Runtime};
use tokio_util::io::StreamReader;
use types::{config::Config, preset::Mainnet};

async fn download(era: String) -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("cache")
        .join(&era);

    match fs::metadata(&path).await {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let url =
        env::var("ERA_URL").with_context(|| format!("ERA_URL must be set to download {era}"))?;

    let output = reqwest::ClientBuilder::new()
        .build()?
        .get(format!("{url}/{era}"))
        .send()
        .await?;

    let mut file = File::create(&path).await?;

    let stream = output
        .bytes_stream()
        .map(|chunk| chunk.map_err(io::Error::other));
    let mut reader = StreamReader::new(stream);
    tokio::io::copy(&mut reader, &mut file).await?;
    file.flush().await?;

    Ok(())
}

fn era_file_read(c: &mut Criterion) {
    let eras = [
        "mainnet-00279-fccc599d.era",
        "mainnet-00470-17db03ab.era",
        "mainnet-00741-52aa7e72.era",
        "mainnet-00976-8c7535a1.era",
        "mainnet-01054-b0075cb6.era",
        "mainnet-01521-0e71ad4d.era",
        "mainnet-01750-095f5cd8.era",
    ]
    .map(String::from);

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("cache");
    let runtime = Runtime::new().expect("Tokio runtime should be created successfully");

    runtime
        .block_on(async {
            fs::create_dir_all(&dir).await?;

            stream::iter(eras.clone())
                .map(download)
                .buffer_unordered(4)
                .try_collect::<()>()
                .await
        })
        .expect("era files should be downloaded successfully");

    let mut group = c.benchmark_group("blocks");
    group.sample_size(10);
    for era in &eras {
        let path = dir.join(era);
        group.bench_function(era, |b| {
            b.to_async(&runtime).iter_batched(
                || (),
                |()| async {
                    let mut reader = EraReader::<Mainnet>::open(&path, Arc::new(Config::mainnet()))
                        .await
                        .expect("era file should open successfully");
                    reader
                        .blocks()
                        .try_collect::<Vec<_>>()
                        .await
                        .expect("blocks should be read successfully")
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();

    let mut group = c.benchmark_group("state");
    group.sample_size(10);
    for era in &eras {
        let path = dir.join(era);
        group.bench_function(era, |b| {
            b.to_async(&runtime).iter_batched(
                || (),
                |()| async {
                    let mut reader = EraReader::<Mainnet>::open(&path, Arc::new(Config::mainnet()))
                        .await
                        .expect("era file should open successfully");
                    reader
                        .state()
                        .await
                        .expect("state should be read successfully")
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, era_file_read);
criterion_main!(benches);
