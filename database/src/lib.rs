use core::ops::{Bound, Range, RangeFrom, RangeToInclusive};
#[cfg(not(target_os = "zkvm"))]
use std::path::Path;
use std::{
    borrow::Cow,
    sync::{Arc, Mutex},
};
#[cfg(not(any(target_os = "windows", target_os = "zkvm")))]
use std::{io::Write as _, os::unix::fs::MetadataExt as _};

use anyhow::Result;
#[cfg(not(target_os = "zkvm"))]
use anyhow::{Context as _, ensure};
#[cfg(not(target_os = "zkvm"))]
use bytesize::ByteSize;
#[cfg(not(target_os = "zkvm"))]
use fs_err::PathExt as _;
#[cfg(not(target_os = "zkvm"))]
use futures::channel::mpsc::UnboundedSender;
use im::OrdMap;
#[cfg(not(target_os = "zkvm"))]
use itertools::Either;
#[cfg(not(target_os = "zkvm"))]
use libmdbx::{
    DatabaseFlags, Environment, EnvironmentFlags, Geometry, Info, ObjectLength, RO, Stat,
    Transaction, WriteFlags,
};
#[cfg(not(target_os = "zkvm"))]
use logging::{debug_with_peers, error_with_peers, info_with_peers};
use snap::raw::{Decoder, Encoder};
use std_ext::ArcExt as _;
use tap::Pipe as _;
#[cfg(not(target_os = "zkvm"))]
use thiserror::Error;
use unwrap_none::UnwrapNone as _;

#[cfg(not(target_os = "zkvm"))]
const GROWTH_STEP: ByteSize = ByteSize::mib(256);

#[cfg(not(target_os = "zkvm"))]
const MAX_NAMED_DATABASES: usize = 10;

#[cfg(not(any(target_os = "windows", target_os = "zkvm")))]
const META_PAGES: usize = 3;

pub trait PrefixableKey {
    const PREFIX: &'static str;

    #[must_use]
    fn has_prefix(bytes: &[u8]) -> bool {
        bytes.starts_with(Self::PREFIX.as_bytes())
    }
}

#[cfg(not(target_os = "zkvm"))]
#[derive(Debug)]
pub enum RestartMessage {
    StorageMapFull(libmdbx::Error),
}

#[cfg(not(target_os = "zkvm"))]
impl RestartMessage {
    pub fn send(self, tx: &UnboundedSender<Self>) {
        if let Err(message) = tx.unbounded_send(self) {
            debug_with_peers!(
                "send to restart service failed because the receiver was dropped: {message:?}"
            );
        }
    }
}

#[derive(Clone, Copy)]
pub enum DatabaseMode {
    ReadOnly,
    ReadWrite,
}

impl DatabaseMode {
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    #[must_use]
    pub const fn mode_permissions(self) -> u16 {
        match self {
            // <https://erthink.github.io/libmdbx/group__c__opening.html#gabb7dd3b10dd31639ba252df545e11768>
            // The UNIX permissions to set on created files. Zero value means to open existing, but do not create.
            Self::ReadOnly => 0,
            Self::ReadWrite => 0o600,
        }
    }

    #[must_use]
    #[cfg(target_os = "linux")]
    pub fn permissions(self) -> u32 {
        self.mode_permissions().into()
    }

    #[must_use]
    #[cfg(not(target_os = "linux"))]
    pub const fn permissions(self) -> u16 {
        self.mode_permissions()
    }
}

pub struct Database(DatabaseKind);

impl Database {
    #[cfg(not(target_os = "zkvm"))]
    pub fn persistent(
        name: &str,
        directory: impl AsRef<Path>,
        max_size: ByteSize,
        mode: DatabaseMode,
        restart_tx: Option<UnboundedSender<RestartMessage>>,
    ) -> Result<Self> {
        // If a database with the legacy name exists, keep using it.
        // Otherwise, create a new database with the specified name.
        // This check will not force existing users to resync.
        let legacy_name = directory.as_ref().to_str().ok_or(Error)?;

        if !mode.is_read_only() {
            fs_err::create_dir_all(&directory)?;
        }

        // TODO(Grandine Team): The call to `set_max_dbs` and `MAX_NAMED_DATABASES` should be
        //                      unnecessary if the default database is used.
        let environment = Environment::builder()
            .set_max_dbs(MAX_NAMED_DATABASES)
            .set_geometry(Geometry {
                size: Some(..usize::try_from(max_size.as_u64())?),
                growth_step: Some(isize::try_from(GROWTH_STEP.as_u64())?),
                shrink_threshold: None,
                page_size: None,
            })
            .open_with_permissions(directory.as_ref(), mode.permissions())?;

        let transaction = environment.begin_rw_txn()?;
        let existing_db = transaction.open_db(Some(legacy_name));

        let database_name = if existing_db.is_err() {
            debug_with_peers!("database: {legacy_name} with name {name}");
            if !mode.is_read_only() {
                transaction.create_db(Some(name), DatabaseFlags::default())?;
            }

            name
        } else {
            debug_with_peers!("legacy database: {legacy_name}");
            legacy_name
        }
        .to_owned();

        transaction.commit()?;

        Ok(Self(DatabaseKind::Persistent {
            database_name,
            environment,
            restart_tx,
        }))
    }

    #[cfg(not(target_os = "zkvm"))]
    pub fn compact(directory: impl AsRef<Path>) -> Result<()> {
        let directory = directory.as_ref();
        let data_file = directory.join("mdbx.dat");
        let compacted_file = directory.join("mdbx.dat.compact");
        let metadata_before = fs_err::symlink_metadata(&data_file)?;
        let size_before = metadata_before.len();

        ensure!(
            metadata_before.is_file(),
            "{} is not a regular file, compact the database it links to instead",
            data_file.display(),
        );

        #[cfg(not(target_os = "windows"))]
        ensure!(
            metadata_before.nlink() == 1,
            "{} has other hard links that would keep its space in use, remove them first",
            data_file.display(),
        );

        info_with_peers!(
            "compacting database {} ({})",
            directory.display(),
            ByteSize(size_before),
        );

        let environment = Environment::builder()
            .set_flags(EnvironmentFlags {
                exclusive: true,
                ..EnvironmentFlags::default()
            })
            .open_with_permissions(directory, DatabaseMode::ReadWrite.permissions())
            .with_context(|| {
                format!(
                    "failed to open database {} exclusively, is the node still running?",
                    directory.display(),
                )
            })?;

        if compacted_file.fs_err_try_exists()? {
            fs_err::remove_file(&compacted_file)?;
        }

        mdbx_copy::compacting_copy(&environment, &compacted_file)?;

        fs_err::set_permissions(&compacted_file, metadata_before.permissions())?;

        #[cfg(target_os = "windows")]
        drop(environment);

        #[cfg(not(target_os = "windows"))]
        let mut replaced_file = fs_err::OpenOptions::new().write(true).open(&data_file)?;

        let lock_file = directory.join("mdbx.lck");

        if lock_file.fs_err_try_exists()? {
            fs_err::remove_file(lock_file)?;
        }

        fs_err::rename(&compacted_file, &data_file)?;

        #[cfg(not(target_os = "windows"))]
        {
            fs_err::File::open(directory)?.sync_all()?;

            if replaced_file.metadata()?.nlink() == 0 {
                let page_size = usize::try_from(environment.stat()?.page_size())?;

                replaced_file.write_all(&vec![u8::MAX; page_size.saturating_mul(META_PAGES)])?;
            }

            drop(environment);
        }

        info_with_peers!(
            "compacted database {} from {} to {}",
            directory.display(),
            ByteSize(size_before),
            ByteSize(fs_err::metadata(&data_file)?.len()),
        );

        Ok(())
    }

    #[must_use]
    pub fn in_memory() -> Self {
        Self(DatabaseKind::InMemory {
            map: Mutex::default(),
        })
    }

    pub fn delete(&self, key: impl AsRef<[u8]>) -> Result<()> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_rw_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                if cursor.set::<()>(key.as_ref())?.is_some() {
                    cursor.del(WriteFlags::default())?;
                    transaction.commit()?;
                }
            }
            DatabaseKind::InMemory { map } => {
                map.lock()
                    .expect("in-memory database mutex is poisoned")
                    .remove(key.as_ref());
            }
        }

        Ok(())
    }

    pub fn delete_batch(&self, keys: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Result<()> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_rw_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                for key in keys {
                    if cursor.set::<()>(key.as_ref())?.is_some() {
                        cursor.del(WriteFlags::default())?;
                    }
                }

                transaction.commit()?;
            }
            DatabaseKind::InMemory { map } => {
                let mut map = map.lock().expect("in-memory database mutex is poisoned");

                for key in keys {
                    map.remove(key.as_ref());
                }
            }
        }

        Ok(())
    }

    pub fn delete_range(&self, range: Range<impl AsRef<[u8]>>) -> Result<()> {
        let start = range.start.as_ref();
        let end = range.end.as_ref();

        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_rw_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                let Some((mut key, ())) = cursor.set_range::<Cow<_>, _>(start)? else {
                    return Ok(());
                };

                while *key < *end {
                    cursor.del(WriteFlags::default())?;
                    match cursor.next::<Cow<_>, _>()? {
                        Some((new_key, ())) => key = new_key,
                        None => break,
                    }
                }

                transaction.commit()?;
            }
            DatabaseKind::InMemory { map } => {
                // Update the map atomically for consistency with `Database::put_batch`.
                // This should only make a difference if the method panics between mutations.
                // The mutex will be left poisoned either way.
                let mut map = map.lock().expect("in-memory database mutex is poisoned");
                let mut new_map = map.clone();

                let end_pair = map.get_key_value(end);
                let (below, _) = new_map.split(start);
                let (_, above) = new_map.split(end);

                new_map = below.union(above);

                if let Some((key, value)) = end_pair {
                    new_map
                        .insert(key.clone_arc(), value.clone_arc())
                        .expect_none("end_pair should have been discarded by OrdMap::split");
                }

                *map = new_map;
            }
        }

        Ok(())
    }

    pub fn contains_key(&self, key: impl AsRef<[u8]>) -> Result<bool> {
        let contains_key = match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;
                transaction
                    .get::<()>(database.dbi(), key.as_ref())?
                    .is_some()
            }
            DatabaseKind::InMemory { map } => map
                .lock()
                .expect("in-memory database mutex is poisoned")
                .contains_key(key.as_ref()),
        };

        Ok(contains_key)
    }

    pub fn contains_prefixed_key(&self, prefix: impl AsRef<[u8]>) -> Result<bool> {
        let prefix = prefix.as_ref();

        Ok(self
            .next_key(prefix)?
            .is_some_and(|key| key.starts_with(prefix)))
    }

    pub fn get(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>> {
        self.get_raw(key)?
            .map(|compressed| decompress(&compressed))
            .transpose()
    }

    /// Like [`Database::get`], but returns the value as present in the database, without
    /// decompressing it.
    pub fn get_raw(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                transaction.get::<Vec<u8>>(database.dbi(), key.as_ref())?
            }
            DatabaseKind::InMemory { map } => map
                .lock()
                .expect("in-memory database mutex is poisoned")
                .get(key.as_ref())
                .map(|value| value.to_vec()),
        }
        .pipe(Ok)
    }

    #[cfg(not(target_os = "zkvm"))]
    pub fn db_stats(&self) -> Result<Option<Stat>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                Some(transaction.db_stat(database.dbi())?)
            }
            DatabaseKind::InMemory { map: _ } => None,
        }
        .pipe(Ok)
    }

    #[cfg(not(target_os = "zkvm"))]
    pub fn env_info(&self) -> Result<Option<Info>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name: _,
                environment,
                restart_tx: _,
            } => Some(environment.info()?),
            DatabaseKind::InMemory { map: _ } => None,
        }
        .pipe(Ok)
    }

    #[cfg(not(target_os = "zkvm"))]
    pub fn free_bytes(&self) -> Result<Option<u64>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name: _,
                environment,
                restart_tx: _,
            } => {
                let page_size = environment.stat()?.page_size();
                let free_pages = environment.freelist()?;

                Some(u64::from(page_size).saturating_mul(free_pages.try_into()?))
            }
            DatabaseKind::InMemory { map: _ } => None,
        }
        .pipe(Ok)
    }

    pub fn iterate_all_keys_with_lengths(
        &self,
    ) -> Result<impl Iterator<Item = Result<(Vec<u8>, usize)>>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                core::iter::from_fn(move || cursor.next::<Vec<u8>, ObjectLength>().transpose())
                    .map(|result| {
                        let (key, ObjectLength(length)) = result?;
                        Ok((key, length))
                    })
                    .pipe(Either::Left)
            }
            DatabaseKind::InMemory { map } => {
                let map = map.lock().expect("in-memory database mutex is poisoned");

                let it = map
                    .clone()
                    .into_iter()
                    .map(|(key, value)| Ok((key.to_vec(), value.len())));

                #[cfg(not(target_os = "zkvm"))]
                {
                    it.pipe(Either::Right)
                }

                #[cfg(target_os = "zkvm")]
                {
                    it
                }
            }
        }
        .pipe(Ok)
    }

    pub fn iterator_ascending(
        &self,
        range: RangeFrom<impl AsRef<[u8]>>,
    ) -> Result<impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>> {
        self.iterator_ascending_raw(range)
            .map(|iterator| iterator.map(|result| decompress_pair(result?)))
    }

    /// Like [`Database::iterator_ascending`], but yields values as present in the database,
    /// without decompressing them.
    pub fn iterator_ascending_raw(
        &self,
        range: RangeFrom<impl AsRef<[u8]>>,
    ) -> Result<impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>> {
        let start = range.start.as_ref();

        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                cursor
                    .set_range::<Vec<u8>, Vec<u8>>(start)
                    .transpose()
                    .into_iter()
                    .chain(core::iter::from_fn(move || cursor.next().transpose()))
                    .map(|result| result.map_err(Into::into))
                    .pipe(Either::Left)
            }
            DatabaseKind::InMemory { map } => {
                let map = map.lock().expect("in-memory database mutex is poisoned");
                let start_pair = map.get_key_value(start);
                let (_, mut above) = map.split(start);

                if let Some((key, value)) = start_pair {
                    above
                        .insert(key.clone_arc(), value.clone_arc())
                        .expect_none("start_pair should have been discarded by OrdMap::split");
                }

                let it = above
                    .into_iter()
                    .map(|(key, value)| Ok((key.to_vec(), value.to_vec())));

                #[cfg(not(target_os = "zkvm"))]
                {
                    it.pipe(Either::Right)
                }

                #[cfg(target_os = "zkvm")]
                {
                    it
                }
            }
        }
        .pipe(Ok)
    }

    pub fn keys_ascending(
        &self,
        range: RangeFrom<impl AsRef<[u8]>>,
    ) -> Result<impl Iterator<Item = Result<Vec<u8>>>> {
        let start = range.start.as_ref();

        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;
                let mut cursor = transaction.cursor(database.dbi())?;

                cursor
                    .set_range::<Vec<u8>, ()>(start)
                    .transpose()
                    .into_iter()
                    .chain(core::iter::from_fn(move || cursor.next().transpose()))
                    .map(|result| result.map(|(key, ())| key).map_err(Into::into))
                    .pipe(Either::Left)
            }
            DatabaseKind::InMemory { map } => {
                let map = map.lock().expect("in-memory database mutex is poisoned");
                let start_pair = map.get_key_value(start);
                let (_, mut above) = map.split(start);

                if let Some((key, value)) = start_pair {
                    above
                        .insert(key.clone_arc(), value.clone_arc())
                        .expect_none("start_pair should have been discarded by OrdMap::split");
                }

                let it = above.into_iter().map(|(key, _)| Ok(key.to_vec()));

                #[cfg(not(target_os = "zkvm"))]
                {
                    it.pipe(Either::Right)
                }

                #[cfg(target_os = "zkvm")]
                {
                    it
                }
            }
        }
        .pipe(Ok)
    }

    pub fn iterator_descending(
        &self,
        range: RangeToInclusive<impl AsRef<[u8]>>,
    ) -> Result<impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>> {
        self.iterator_descending_raw(range)
            .map(|iterator| iterator.map(|result| decompress_pair(result?)))
    }

    /// Like [`Database::iterator_descending`], but yields values as present in the database,
    /// without decompressing them.
    pub fn iterator_descending_raw(
        &self,
        range: RangeToInclusive<impl AsRef<[u8]>>,
    ) -> Result<impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>> {
        let end = range.end.as_ref();

        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;
                let mut cursor = transaction.cursor(database.dbi())?;

                let first = if let Some((is_next, key, value)) = cursor.set_lowerbound(end)? {
                    if is_next {
                        cursor.prev()
                    } else {
                        Ok(Some((key, value)))
                    }
                } else {
                    cursor.last()
                };

                first
                    .transpose()
                    .into_iter()
                    .chain(core::iter::from_fn(move || cursor.prev().transpose()))
                    .map(|result| result.map_err(Into::into))
                    .pipe(Either::Left)
            }
            DatabaseKind::InMemory { map } => {
                let map = map.lock().expect("in-memory database mutex is poisoned");
                let end_pair = map.get_key_value(end);
                let (mut below, _) = map.split(end);

                if let Some((key, value)) = end_pair {
                    below
                        .insert(key.clone_arc(), value.clone_arc())
                        .expect_none("end_pair should have been discarded by OrdMap::split");
                }

                let it = below
                    .into_iter()
                    .rev()
                    .map(|(key, value)| Ok((key.to_vec(), value.to_vec())));

                #[cfg(not(target_os = "zkvm"))]
                {
                    it.pipe(Either::Right)
                }

                #[cfg(target_os = "zkvm")]
                {
                    it
                }
            }
        }
        .pipe(Ok)
    }

    pub fn put(&self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<()> {
        self.put_batch(vec![(key, value)])
    }

    pub fn put_batch(&self, pairs: Vec<(impl AsRef<[u8]>, impl AsRef<[u8]>)>) -> Result<()> {
        let compressed_pairs = pairs
            .into_iter()
            .map(|(key, value)| Ok((key, compress(value.as_ref())?)))
            .collect::<Result<Vec<_>>>()?;

        self.put_batch_raw(compressed_pairs)
    }

    pub fn put_batch_raw(&self, pairs: Vec<(impl AsRef<[u8]>, impl AsRef<[u8]>)>) -> Result<()> {
        if pairs.is_empty() {
            return Ok(());
        }

        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx,
            } => {
                let transaction = environment.begin_rw_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                for (key, value) in pairs {
                    transaction
                        .put(
                            database.dbi(),
                            key.as_ref(),
                            value.as_ref(),
                            WriteFlags::default(),
                        )
                        .map_err(|error| {
                            handle_write_error(database_name, error, restart_tx.as_ref())
                        })?;
                }

                transaction.commit().map_err(|error| {
                    handle_write_error(database_name, error, restart_tx.as_ref())
                })?;
            }
            DatabaseKind::InMemory { map } => {
                let mut map = map.lock().expect("in-memory database mutex is poisoned");

                for (key, value) in pairs {
                    map.insert(key.as_ref().into(), value.as_ref().into());
                }
            }
        }

        Ok(())
    }

    /// Returns the first key-value pair whose key is less than or equal to `key`.
    ///
    /// Behaves like [`im::OrdMap::get_prev`].
    ///
    /// [`im::OrdMap::get_prev`]: https://docs.rs/im/15.1.0/im/ordmap/struct.OrdMap.html#method.get_prev
    pub fn prev(&self, key: impl AsRef<[u8]>) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                if let Some((is_next, key, value)) =
                    cursor.set_lowerbound::<Vec<u8>, Cow<[u8]>>(key.as_ref())?
                {
                    if is_next {
                        cursor.prev()?.map(decompress_pair)
                    } else {
                        Some(Ok((key, decompress(&value)?)))
                    }
                } else {
                    cursor.last()?.map(decompress_pair)
                }
            }
            DatabaseKind::InMemory { map } => map
                .lock()
                .expect("in-memory database mutex is poisoned")
                // `im::OrdMap::get_prev` in im 15.1.0 can miss keys stored in inner B-tree nodes.
                .range::<_, [u8]>((Bound::Unbounded, Bound::Included(key.as_ref())))
                .next_back()
                .map(|(key, value)| Ok((key.to_vec(), decompress(value)?))),
        }
        .transpose()
    }

    /// Returns the first key-value pair whose key is greater than or equal to `key`.
    ///
    /// Behaves like [`im::OrdMap::get_next`].
    ///
    /// [`im::OrdMap::get_next`]: https://docs.rs/im/15.1.0/im/ordmap/struct.OrdMap.html#method.get_next
    pub fn next(&self, key: impl AsRef<[u8]>) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.next_raw(key)?
            .map(|(key, value)| Ok((key, decompress(&value)?)))
            .transpose()
    }

    /// Returns the first key-value pair whose key is greater than or equal to `key`.
    /// Returns value as present in database, without doing decompression first.
    ///
    /// Behaves like [`im::OrdMap::get_next`].
    ///
    /// [`im::OrdMap::get_next`]: https://docs.rs/im/15.1.0/im/ordmap/struct.OrdMap.html#method.get_next
    pub fn next_raw(&self, key: impl AsRef<[u8]>) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;
                let mut cursor = transaction.cursor(database.dbi())?;

                cursor.set_range::<Vec<u8>, Vec<u8>>(key.as_ref())?
            }
            DatabaseKind::InMemory { map } => map
                .lock()
                .expect("in-memory database mutex is poisoned")
                // `im::OrdMap::get_next` in im 15.1.0 can miss keys stored in inner B-tree nodes.
                .range::<_, [u8]>((Bound::Included(key.as_ref()), Bound::Unbounded))
                .next()
                .map(|(key, value)| (key.to_vec(), value.to_vec())),
        }
        .pipe(Ok)
    }

    /// Returns the first key that is greater than or equal to `key`.
    pub fn next_key(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                let mut cursor = transaction.cursor(database.dbi())?;

                cursor
                    .set_range::<Vec<u8>, ()>(key.as_ref())?
                    .map(|(found_key, ())| found_key)
            }
            DatabaseKind::InMemory { map } => map
                .lock()
                .expect("in-memory database mutex is poisoned")
                // `im::OrdMap::get_next` in im 15.1.0 can miss keys stored in inner B-tree nodes.
                .range::<_, [u8]>((Bound::Included(key.as_ref()), Bound::Unbounded))
                .next()
                .map(|(found_key, _)| found_key.to_vec()),
        }
        .pipe(Ok)
    }

    pub fn view(&self) -> Result<View> {
        match self.kind() {
            #[cfg(not(target_os = "zkvm"))]
            DatabaseKind::Persistent {
                database_name,
                environment,
                restart_tx: _,
            } => {
                let transaction = environment.begin_ro_txn()?;
                let database = transaction.open_db(Some(database_name))?;

                View(ViewKind::Persistent {
                    transaction,
                    database,
                })
            }
            DatabaseKind::InMemory { map } => View(ViewKind::InMemory {
                map: map
                    .lock()
                    .expect("in-memory database mutex is poisoned")
                    .clone(),
            }),
        }
        .pipe(Ok)
    }

    const fn kind(&self) -> &DatabaseKind {
        &self.0
    }
}

pub struct View(ViewKind);

impl View {
    pub fn next_raw(&self, key: impl AsRef<[u8]>) -> Result<Option<(&[u8], &[u8])>> {
        match &self.0 {
            #[cfg(not(target_os = "zkvm"))]
            ViewKind::Persistent {
                transaction,
                database,
            } => match transaction
                .cursor(database.dbi())?
                .set_range(key.as_ref())?
            {
                Some((Cow::Borrowed(key), Cow::Borrowed(value))) => Some((key, value)),
                Some(_) => unreachable!("read-only transactions return borrowed data"),
                None => None,
            },
            ViewKind::InMemory { map } => map
                // `im::OrdMap::get_next` in im 15.1.0 can miss keys stored in inner B-tree nodes.
                .range::<_, [u8]>((Bound::Included(key.as_ref()), Bound::Unbounded))
                .next()
                .map(|(key, value)| (&**key, &**value)),
        }
        .pipe(Ok)
    }
}

enum ViewKind {
    #[cfg(not(target_os = "zkvm"))]
    Persistent {
        transaction: Transaction<RO>,
        database: libmdbx::Database,
    },
    InMemory {
        map: InMemoryMap,
    },
}

impl From<InMemoryMap> for Database {
    fn from(map: InMemoryMap) -> Self {
        Self(DatabaseKind::InMemory {
            map: Mutex::new(map),
        })
    }
}

enum DatabaseKind {
    #[cfg(not(target_os = "zkvm"))]
    Persistent {
        // TODO(Grandine Team): It should be possible to remove `database_name` by using the default
        //                      database (`None`), but that would probably force users to resync.
        database_name: String,
        environment: Environment,
        restart_tx: Option<UnboundedSender<RestartMessage>>,
    },
    InMemory {
        // Various methods of `OrdMap` and `Database` clone the elements of this map,
        // so they should be cheaply cloneable. This disqualifies `Vec<u8>` and `Box<[u8]>`.
        //
        // Various methods of `Database` return keys in the form of `Vec<u8>` or `Cow<[u8]>`.
        // Converting between them and `Arc<[u8]>` is costly due to the reference count before data.
        // Returning `Arc<[u8]>` from the methods would require a conversion in the persistent case
        // because `libmdbx` cannot decode directly into `std::sync::Arc` or `triomphe::Arc`.
        //
        // `Bytes` can be cheaply converted to and from `Vec<u8>` if its capacity equals its length,
        // but `Database` cannot benefit from that with its current API.
        // Returning a `Vec<u8>` or `Cow<u8>` requires copying due to shared ownership.
        // Writing requires copying due to the signature of `Database::put`.
        //
        // Some versions of `libmdbx` (including the one from `reth-libmdbx`) can decode into
        // `lifetimed_bytes::Bytes`, which functions like `Cow<[u8]>`, but with the internal
        // representation of `Bytes`. `lifetimed_bytes::Bytes` is necessarily distinct from
        // `bytes::Bytes`, which makes it harder to use.
        map: Mutex<InMemoryMap>,
    },
}

#[cfg(not(target_os = "zkvm"))]
#[derive(Debug, Error)]
#[error("database directory path should be a valid Unicode string")]
struct Error;

pub type InMemoryMap = OrdMap<Arc<[u8]>, Arc<[u8]>>;

fn compress(data: &[u8]) -> Result<Vec<u8>> {
    Encoder::new().compress_vec(data).map_err(Into::into)
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    Decoder::new().decompress_vec(data).map_err(Into::into)
}

fn decompress_pair<K>((key, compressed_value): (K, Vec<u8>)) -> Result<(K, Vec<u8>)> {
    let value = decompress(&compressed_value)?;
    Ok((key, value))
}

#[cfg(not(target_os = "zkvm"))]
fn handle_write_error(
    database_name: &str,
    error: libmdbx::Error,
    restart_tx: Option<&UnboundedSender<RestartMessage>>,
) -> libmdbx::Error {
    if error == libmdbx::Error::MapFull {
        error_with_peers!("error while writing to {database_name} database: {error}");

        if let Some(restart_tx) = restart_tx {
            RestartMessage::StorageMapFull(error).send(restart_tx);
        }
    }

    error
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "windows"))]
    use std::io::Read as _;

    use tempfile::TempDir;
    use test_case::test_case;

    use super::*;

    type Constructor = fn() -> Result<Database>;

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_delete(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.delete("C")?;
        database.delete("D")?;

        assert_pairs_eq(
            database.iterator_ascending("A"..)?,
            [("A", "1"), ("B", "2"), ("E", "5")],
        )?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_delete_batch(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.delete_batch(["A", "C", "D"])?;

        assert_pairs_eq(
            database.iterator_ascending("A"..)?,
            [("B", "2"), ("E", "5")],
        )?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_delete_range_inclusive_exclusive(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.delete_range("B".."C")?;

        assert_pairs_eq(
            database.iterator_ascending("A"..)?,
            [("A", "1"), ("C", "3"), ("E", "5")],
        )?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_delete_range_between(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.delete_range("D".."F")?;

        assert_pairs_eq(
            database.iterator_ascending("A"..)?,
            [("A", "1"), ("B", "2"), ("C", "3")],
        )?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_contains_key(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert!(database.contains_key("A")?);
        assert!(database.contains_key("B")?);
        assert!(database.contains_key("C")?);
        assert!(!database.contains_key("D")?);
        assert!(database.contains_key("E")?);
        assert!(!database.contains_key("F")?);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_iterator_ascending(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert_pairs_eq(
            database.iterator_ascending("0"..)?,
            [("A", "1"), ("B", "2"), ("C", "3"), ("E", "5")],
        )?;

        assert_pairs_eq(
            database.iterator_ascending("A"..)?,
            [("A", "1"), ("B", "2"), ("C", "3"), ("E", "5")],
        )?;

        assert_pairs_eq(
            database.iterator_ascending("B"..)?,
            [("B", "2"), ("C", "3"), ("E", "5")],
        )?;

        assert_pairs_eq(
            database.iterator_ascending("C"..)?,
            [("C", "3"), ("E", "5")],
        )?;

        assert_pairs_eq(database.iterator_ascending("D"..)?, [("E", "5")])?;
        assert_pairs_eq(database.iterator_ascending("E"..)?, [("E", "5")])?;
        assert_pairs_eq(database.iterator_ascending("F"..)?, [])?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_iterator_descending(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert_pairs_eq(
            database.iterator_descending(..="F")?,
            [("E", "5"), ("C", "3"), ("B", "2"), ("A", "1")],
        )?;

        assert_pairs_eq(
            database.iterator_descending(..="E")?,
            [("E", "5"), ("C", "3"), ("B", "2"), ("A", "1")],
        )?;

        assert_pairs_eq(
            database.iterator_descending(..="D")?,
            [("C", "3"), ("B", "2"), ("A", "1")],
        )?;

        assert_pairs_eq(
            database.iterator_descending(..="C")?,
            [("C", "3"), ("B", "2"), ("A", "1")],
        )?;

        assert_pairs_eq(
            database.iterator_descending(..="B")?,
            [("B", "2"), ("A", "1")],
        )?;

        assert_pairs_eq(database.iterator_descending(..="A")?, [("A", "1")])?;
        assert_pairs_eq(database.iterator_descending(..="0")?, [])?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_all_keys_iterator_with_lengths(constructor: Constructor) -> Result<()> {
        let database = constructor()?;
        let values = database
            .iterate_all_keys_with_lengths()?
            .map(|result| {
                let (key, length) = result?;
                let key_string = core::str::from_utf8(key.as_ref())?;
                Ok((key_string.to_owned(), length))
            })
            .collect::<Result<Vec<_>>>()?;

        let compressed_len = compress(b"A")?.len();
        assert_eq!(compressed_len, 3);

        let expected = [
            ("A".to_owned(), compressed_len),
            ("B".to_owned(), compressed_len),
            ("C".to_owned(), compressed_len),
            ("E".to_owned(), compressed_len),
        ];

        assert_eq!(values, expected);

        Ok(())
    }

    // This covers a bug we introduced and fixed while implementing in-memory mode.
    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_iterators_do_not_modify_the_database(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert_pairs_eq(database.iterator_ascending("E"..)?, [("E", "5")])?;
        assert_pairs_eq(database.iterator_ascending("E"..)?, [("E", "5")])?;

        assert_pairs_eq(database.iterator_ascending("F"..)?, [])?;
        assert_pairs_eq(database.iterator_ascending("F"..)?, [])?;

        assert_pairs_eq(database.iterator_descending(..="A")?, [("A", "1")])?;
        assert_pairs_eq(database.iterator_descending(..="A")?, [("A", "1")])?;

        assert_pairs_eq(database.iterator_descending(..="0")?, [])?;
        assert_pairs_eq(database.iterator_descending(..="0")?, [])?;

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_multiple_of_the_same_key(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.put_batch(vec![("A", "1"), ("A", "2"), ("A", "3")])?;

        assert_eq!(database.get("A")?, Some(to_bytes("3")));

        Ok(())
    }

    // ```text
    // 0 A B C D E F
    //   │ │ ├─┘ ├─┘
    //   A B C   E
    // ```
    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_prev(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert!("0" < "A");

        assert_eq!(database.prev("0")?, None);
        assert_eq!(database.prev("A")?, Some(to_bytes_pair(("A", "1"))));
        assert_eq!(database.prev("B")?, Some(to_bytes_pair(("B", "2"))));
        assert_eq!(database.prev("C")?, Some(to_bytes_pair(("C", "3"))));
        assert_eq!(database.prev("D")?, Some(to_bytes_pair(("C", "3"))));
        assert_eq!(database.prev("E")?, Some(to_bytes_pair(("E", "5"))));
        assert_eq!(database.prev("F")?, Some(to_bytes_pair(("E", "5"))));

        Ok(())
    }

    // ```text
    // 0 A B C D E F
    // └─┤ │ │ └─┤
    //   A B C   E
    // ```
    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_next(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        assert!("0" < "A");

        assert_eq!(database.next("0")?, Some(to_bytes_pair(("A", "1"))));
        assert_eq!(database.next("A")?, Some(to_bytes_pair(("A", "1"))));
        assert_eq!(database.next("B")?, Some(to_bytes_pair(("B", "2"))));
        assert_eq!(database.next("C")?, Some(to_bytes_pair(("C", "3"))));
        assert_eq!(database.next("D")?, Some(to_bytes_pair(("E", "5"))));
        assert_eq!(database.next("E")?, Some(to_bytes_pair(("E", "5"))));
        assert_eq!(database.next("F")?, None);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn next_raw_returns_the_stored_value_without_decompressing_it(
        constructor: Constructor,
    ) -> Result<()> {
        let database = constructor()?;

        assert_eq!(database.next_raw("F")?, None);

        let (key, value) = database
            .next_raw("D")?
            .expect("E is the first key at or after D");

        assert_eq!(key, to_bytes("E"));
        assert_eq!(value, compress(b"5")?);
        assert_eq!(decompress(&value)?, to_bytes("5"));

        Ok(())
    }

    // `next_raw` used to hand out `libmdbx` page pointers that were only valid while the read
    // transaction it opened was alive, which it was not by the time the value reached the caller.
    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn next_raw_data_outlives_the_read_and_later_writes(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        let (key, value) = database.next_raw("A")?.expect("A is stored");

        // Enough data to make the database allocate and dirty new pages.
        database.put_batch(
            (0..1024)
                .map(|index| (format!("filler-{index}"), "x".repeat(1024)))
                .collect(),
        )?;

        database.delete_range("A".."F")?;

        assert_eq!(key, to_bytes("A"));
        assert_eq!(decompress(&value)?, to_bytes("1"));

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn a_view_reads_values_as_stored_and_does_not_see_later_writes(
        constructor: Constructor,
    ) -> Result<()> {
        let database = constructor()?;
        let view = database.view()?;

        database.delete_range("A".."F")?;

        let (key, value) = view
            .next_raw("D")?
            .expect("E is the first key at or after D");

        assert_eq!(key, to_bytes("E"));
        assert_eq!(value, compress(b"5")?);
        assert_eq!(view.next_raw("F")?, None);
        assert_eq!(database.next_raw("D")?, None);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn next_key_returns_the_first_key_at_or_after_the_given_one(
        constructor: Constructor,
    ) -> Result<()> {
        let database = constructor()?;

        assert_eq!(database.next_key("0")?, Some(to_bytes("A")));
        assert_eq!(database.next_key("A")?, Some(to_bytes("A")));
        assert_eq!(database.next_key("D")?, Some(to_bytes("E")));
        assert_eq!(database.next_key("F")?, None);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn next_key_data_outlives_the_read_and_later_writes(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        let key = database.next_key("B")?.expect("B is stored");

        database.put_batch(
            (0..1024)
                .map(|index| (format!("filler-{index}"), "x".repeat(1024)))
                .collect(),
        )?;

        database.delete_range("A".."F")?;

        assert_eq!(key, to_bytes("B"));

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn contains_prefixed_key_matches_only_keys_starting_with_the_prefix(
        constructor: Constructor,
    ) -> Result<()> {
        let database = constructor()?;

        database.put("prefix-1", "value")?;

        assert!(database.contains_prefixed_key("prefix")?);
        assert!(database.contains_prefixed_key("prefix-1")?);
        assert!(!database.contains_prefixed_key("prefix-2")?);
        assert!(!database.contains_prefixed_key("D")?);
        assert!(!database.contains_prefixed_key("F")?);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn keys_ascending_yields_keys_without_values(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        let keys = database
            .keys_ascending("B"..)?
            .collect::<Result<Vec<_>>>()?;

        assert_eq!(keys, [to_bytes("B"), to_bytes("C"), to_bytes("E")]);

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn put_batch_raw_stores_values_verbatim(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        database.put_batch_raw(vec![("A", compress(b"9")?)])?;

        assert_eq!(database.get("A")?, Some(to_bytes("9")));
        assert_eq!(
            database.next_raw("A")?,
            Some((to_bytes("A"), compress(b"9")?)),
        );

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn iterator_ascending_raw_yields_undecompressed_values(constructor: Constructor) -> Result<()> {
        let database = constructor()?;

        let pairs = database
            .iterator_ascending_raw("C"..)?
            .collect::<Result<Vec<_>>>()?;

        assert_eq!(
            pairs,
            [
                (to_bytes("C"), compress(b"3")?),
                (to_bytes("E"), compress(b"5")?),
            ],
        );

        Ok(())
    }

    #[test_case(build_persistent_database)]
    #[test_case(build_in_memory_database)]
    fn test_isolation(constructor: Constructor) -> Result<()> {
        let database = constructor()?;
        let iterator = database.iterator_ascending("A"..)?;

        database.delete_range("A".."F")?;

        assert_pairs_eq(iterator, [("A", "1"), ("B", "2"), ("C", "3"), ("E", "5")])?;

        Ok(())
    }

    #[test]
    fn test_compact() -> Result<()> {
        let directory = TempDir::new()?;
        let value = vec![0_u8; 4096];

        let last_page_before = {
            let database = Database::persistent(
                "test_db",
                directory.path(),
                ByteSize::mib(64),
                DatabaseMode::ReadWrite,
                None,
            )?;

            let pairs = (0_u32..1000)
                .map(|index| (index.to_be_bytes(), value.as_slice()))
                .collect();

            database.put_batch_raw(pairs)?;
            database.delete_range(10_u32.to_be_bytes()..1000_u32.to_be_bytes())?;

            database
                .env_info()?
                .expect("database is persistent")
                .last_pgno()
        };

        Database::compact(directory.path())?;

        let database = Database::persistent(
            "test_db",
            directory.path(),
            ByteSize::mib(64),
            DatabaseMode::ReadOnly,
            None,
        )?;

        let last_page_after = database
            .env_info()?
            .expect("database is persistent")
            .last_pgno();

        assert!(last_page_after < last_page_before / 10);

        let pairs = database
            .iterator_ascending_raw(0_u32.to_be_bytes()..)?
            .collect::<Result<Vec<_>>>()?;

        let expected_pairs = (0_u32..10)
            .map(|index| (index.to_be_bytes().to_vec(), value.clone()))
            .collect::<Vec<_>>();

        assert_eq!(pairs, expected_pairs);

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_compact_invalidates_replaced_file() -> Result<()> {
        let directory = TempDir::new()?;

        build_database_with_record(directory.path())?;

        let mut replaced_file = fs_err::File::open(directory.path().join("mdbx.dat"))?;

        Database::compact(directory.path())?;

        let mut header = [0; 4096];
        replaced_file.read_exact(&mut header)?;

        assert_eq!(header, [u8::MAX; 4096]);

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    #[test_case(|original, link| fs_err::hard_link(original, link))]
    #[test_case(|original, link| fs_err::os::unix::fs::symlink(original, link))]
    fn test_compact_refuses_linked_database(
        create_link: fn(&Path, &Path) -> std::io::Result<()>,
    ) -> Result<()> {
        let original_directory = TempDir::new()?;
        let directory = TempDir::new()?;

        build_database_with_record(original_directory.path())?;

        create_link(
            &original_directory.path().join("mdbx.dat"),
            &directory.path().join("mdbx.dat"),
        )?;

        Database::compact(directory.path()).expect_err("linked database should be refused");

        let database = Database::persistent(
            "test_db",
            directory.path(),
            ByteSize::mib(1),
            DatabaseMode::ReadOnly,
            None,
        )?;

        assert_eq!(database.get("key")?, Some(b"value".to_vec()));

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    fn build_database_with_record(directory: &Path) -> Result<()> {
        let database = Database::persistent(
            "test_db",
            directory,
            ByteSize::mib(1),
            DatabaseMode::ReadWrite,
            None,
        )?;

        database.put("key", "value")
    }

    fn build_persistent_database() -> Result<Database> {
        let database = Database::persistent(
            "test_db",
            TempDir::new()?,
            ByteSize::mib(1),
            DatabaseMode::ReadWrite,
            None,
        )?;

        populate_database(&database)?;
        Ok(database)
    }

    fn build_in_memory_database() -> Result<Database> {
        let database = Database::in_memory();
        populate_database(&database)?;
        Ok(database)
    }

    fn populate_database(database: &Database) -> Result<()> {
        // This indirectly tests `Database::put` and `Database::put_batch`.
        database.put_batch(vec![("A", "1"), ("B", "2"), ("C", "3")])?;
        database.put("E", "5")?;
        Ok(())
    }

    fn assert_pairs_eq<'strings>(
        actual_pairs: impl IntoIterator<Item = Result<(impl AsRef<[u8]>, impl AsRef<[u8]>)>>,
        expected_pairs: impl IntoIterator<Item = (&'strings str, &'strings str)>,
    ) -> Result<()> {
        let actual_pairs = to_string_pairs(actual_pairs)?;
        let expected_pairs = to_string_pairs(expected_pairs.into_iter().map(Ok))?;

        assert_eq!(actual_pairs, expected_pairs);

        Ok(())
    }

    fn to_string_pairs(
        pairs: impl IntoIterator<Item = Result<(impl AsRef<[u8]>, impl AsRef<[u8]>)>>,
    ) -> Result<Vec<(String, String)>> {
        pairs
            .into_iter()
            .map(|result| {
                let (key, value) = result?;
                let key_string = core::str::from_utf8(key.as_ref())?;
                let value_string = core::str::from_utf8(value.as_ref())?;
                Ok((key_string.to_owned(), value_string.to_owned()))
            })
            .collect()
    }

    fn to_bytes_pair((key, value): (&str, &str)) -> (Vec<u8>, Vec<u8>) {
        (to_bytes(key), to_bytes(value))
    }

    fn to_bytes(string: &str) -> Vec<u8> {
        string.as_bytes().to_vec()
    }
}
