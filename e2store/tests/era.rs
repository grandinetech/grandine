use std::{
    env,
    io::{self, ErrorKind},
    path::Path,
    sync::Arc,
};

use anyhow::{Context as _, Result};
use e2store::EraReader;
use futures::{StreamExt, TryStreamExt as _, stream};
use tokio::{
    fs::{self, File},
    io::AsyncWriteExt as _,
    sync::{Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::io::StreamReader;
use types::{config::Config, preset::Mainnet};

async fn download(era: String) -> Result<File> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("cache")
        .join(&era);

    match File::open(&path).await {
        Ok(f) => return Ok(f),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    };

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

    Ok(File::open(&path).await?)
}

#[tokio::test]
#[ignore = "downloads era files from ERA_URL"]
async fn era_file_roundtrip() -> Result<()> {
    let eras = [
        "mainnet-00000-4b363db9.era",
        "mainnet-00072-8c994e45.era",
        "mainnet-00145-324a9fd9.era",
        "mainnet-00217-529bb4d5.era",
        "mainnet-00290-f66bf737.era",
        "mainnet-00291-5cffd097.era",
        "mainnet-00359-5054fa14.era",
        "mainnet-00428-e89501d6.era",
        "mainnet-00497-6c371884.era",
        "mainnet-00566-19353898.era",
        "mainnet-00567-cd412b92.era",
        "mainnet-00614-01adaa2b.era",
        "mainnet-00662-7015d148.era",
        "mainnet-00710-3d5b2574.era",
        "mainnet-00758-a7552bde.era",
        "mainnet-00759-b17d8602.era",
        "mainnet-00832-59d05cb1.era",
        "mainnet-00906-061e9667.era",
        "mainnet-00979-cd58b1ff.era",
        "mainnet-01053-c4ee701c.era",
        "mainnet-01054-b0075cb6.era",
        "mainnet-01146-6959479b.era",
        "mainnet-01238-63d410bd.era",
        "mainnet-01330-32b046f2.era",
        "mainnet-01422-566301aa.era",
        "mainnet-01423-d22ac6b8.era",
        "mainnet-01469-cb46aff4.era",
        "mainnet-01515-11eb351b.era",
        "mainnet-01561-1c0d3738.era",
        "mainnet-01607-7189debe.era",
        "mainnet-01608-9c79809a.era",
        "mainnet-01686-db70d6ea.era",
        "mainnet-01764-3ae05be6.era",
        "mainnet-01842-564e4871.era",
        "mainnet-01921-999a6aa7.era",
    ]
    .map(String::from);

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("cache");

    match fs::create_dir(dir).await {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => panic!("{:?}", err),
    };

    let (sender, mut receiver) = mpsc::channel(8);

    let downloader = tokio::spawn(async move {
        let mut downloaded = stream::iter(eras).map(download).buffer_unordered(4);

        while let Some(result) = downloaded.next().await {
            let file = result.unwrap();
            if sender.send(file).await.is_err() {
                break;
            }
        }
    });

    let processing = Arc::new(Semaphore::new(4));
    let mut tasks = JoinSet::new();

    while let Some(file) = receiver.recv().await {
        let permit = processing.clone().acquire_owned().await?;
        tasks.spawn(async move {
            let mut reader = EraReader::<Mainnet, _>::new(file, Arc::new(Config::mainnet()))
                .await
                .unwrap();
            reader.blocks().await.try_collect::<Vec<_>>().await.unwrap();

            reader.state().await.unwrap();
            drop(permit);
        });
    }

    downloader.await.unwrap();
    tasks.join_all().await;

    Ok(())
}
