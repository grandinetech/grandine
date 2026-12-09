# ERA sync

ERA files are a standard archival format for finalized beacon chain history. ERA sync builds an
[archive node](./historical_data.md) from these files instead of downloading the history from peers,
which makes it the fastest way to get a complete archive.

Start ERA sync on an empty database, with `--archive-storage`. It cannot be combined with
`--checkpoint-sync-url` or `--back-sync`. Grandine refuses to start ERA sync on a database that was
created another way, for example by checkpoint sync. It does not recognize databases from releases
before 3.0.0, so start those over with `--force-reset-beacon-db`. Remove that option after this
start, or the next start deletes the database again. Restarting a database that ERA sync created is
fine.

## Choose an ERA file source

The community list at [history-endpoints](https://eth-clients.github.io/history-endpoints/) lists
public ERA file hosts for mainnet, Sepolia and Hoodi. Use the beacon chain `era` files, not the
execution layer `era1` files.

`--era-sync-url` must point to the page that lists the `.era` files of your network.

Like checkpoint sync, ERA sync trusts its source. Use ERA files from a source you trust.

## Sync an archive node from ERA files

```bash
grandine \
  --network mainnet \
  --archive-storage \
  --era-sync-url https://ERA-HOST/ \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

Keep the ERA options on the command line until the log shows `era sync finished`. If the node
restarts, the import continues where it stopped.

The import goes forward from genesis, one era at a time. Until it finishes, historical states are
available only up to the last imported era.

By default, Grandine downloads 8 files at the same time. If downloads are slower than the import,
raise this with `--era-download-concurrency`. Lower it if the host limits the number of connections.

Downloaded files are deleted as soon as they are imported. To keep them, for example to build more
nodes from them, add `--keep-downloaded-eras`. Grandine then keeps them in `era_files` in the store
directory (by default `~/.grandine/mainnet/beacon/era_files`), and another node can use that
directory as its `--era-dir`. `--force-reset-beacon-db` does not delete this directory. To keep the
files when you run ERA sync again on the same node, pass `--keep-downloaded-eras` again.

## Use local ERA files

If you already have ERA files, for example from another node, pass their directory with `--era-dir`
instead of `--era-sync-url`:

```bash
grandine \
  --network mainnet \
  --archive-storage \
  --era-dir /path/to/era \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

Grandine does not modify the files in `--era-dir`. If your newest file is older than the block
window peers serve (`MIN_EPOCHS_FOR_BLOCK_REQUESTS`: about five months, about two months from Gloas
on), or some files are missing, pass `--era-sync-url` as well: Grandine downloads only the files it
does not find in the directory.

## Execution payloads and blobs

- With `--store-payloads`, the archive keeps the execution payloads from the ERA files and serves
  old full blocks by itself. Without it (the default), the archive is smaller, and the execution
  client must keep all post-Merge block bodies. Pass it from the first start, and keep it on every
  later start: payloads of eras imported without it are not added later, and a node started without
  it deletes the payloads it has stored. See
  [Execution payloads in an archive](./historical_data.md#execution-payloads-in-an-archive).
- From Gloas on, execution payloads are not part of beacon blocks, and ERA files do not contain
  them. `--store-payloads` keeps these payloads from the point where the node started onwards.
- ERA files do not contain blob or data column sidecars. The node has the sidecars from the point
  where it started onwards.

## Command line options

See [Command line reference](./cli_options.md) for the full list.

- `--era-sync-url` (default: none): page that lists the ERA files to download. Requires
  `--archive-storage`.
- `--era-dir` (default: none): directory with ERA files. Requires `--archive-storage`.
- `--keep-downloaded-eras` (default: off): keep downloaded ERA files. Requires `--era-sync-url`.
- `--era-import-concurrency` (default: half of the available CPUs): number of threads that import
  ERA files. Fewer threads use less memory. Requires `--era-sync-url` or `--era-dir`.
- `--era-download-concurrency` (default: `8`): number of ERA files downloaded at the same time.
  Requires `--era-sync-url`.
