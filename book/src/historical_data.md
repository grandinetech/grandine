# Back-sync and archive nodes

A beacon node that was started with [checkpoint sync](./checkpoint_sync.md) knows the chain only from
its checkpoint onwards. That is all a staking node needs. Some uses need more history:

- serving old blocks to block explorers, indexers or researchers,
- answering Beacon API queries for old states, for example balances at a past epoch,
- serving historical blocks to peers that sync from genesis.

Grandine covers these with the storage mode, which decides what the node keeps, and with two ways to
get the history from before the checkpoint: [ERA sync](./era_sync.md) and back-sync.

## What the node keeps

| Storage mode | Option | Blocks | States | Blob and data column sidecars |
|---|---|---|---|---|
| Prune | `--prune-storage` | Only the latest checkpoint block. | Only the latest checkpoint state. | Kept in memory only, not written to disk. |
| Standard (default) | none | Finalized blocks of roughly the last five months (`MIN_EPOCHS_FOR_BLOCK_REQUESTS`). | The states of that window: the state of any slot in it can be served. | The data availability window, 4,096 epochs (about 18 days) on mainnet. |
| Archive | `--archive-storage` | All finalized blocks. | All states: the state of any slot can be served. | Everything it receives, forever. |

`MIN_EPOCHS_FOR_BLOCK_REQUESTS` is 33,024 epochs (about 146 days) on mainnet. Peers are only required
to serve blocks from this window, and the standard mode keeps exactly that.

Execution payloads are not part of this table: by default Grandine stores finalized blocks without
payloads and asks the execution client for them when needed. See
[Storage and database](./storage.md#execution-payloads).

## Back-sync

Back-sync downloads blocks, and the blobs or data columns that are still available, backwards from
the checkpoint. Enable it with `--back-sync`:

```bash
grandine \
  --network mainnet \
  --checkpoint-sync-url https://CHECKPOINT-HOST \
  --back-sync \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

How far back it goes depends on the storage mode:

- **Standard mode:** back to the start of the `MIN_EPOCHS_FOR_BLOCK_REQUESTS` window. The node can
  then serve every block its peers may ask for.
- **Archive mode:** back to genesis. When the blocks are in, Grandine replays them from genesis to
  rebuild the historical states it keeps.

`--back-sync` conflicts with `--prune-storage`.

Back-sync starts once the node has caught up with the head, and pauses whenever the node falls
behind, so it never delays the forward sync. The node follows the head and serves validators while
back-sync runs. Its progress is visible in the log:

```text
starting back-sync from 12345664 to 7593984 slot
back-synced to 12339200 slot
…
back-sync completed
```

The progress is stored in the `sync` database, so back-sync resumes where it stopped after a
restart.

> **Note:** Back-sync is planned only when the node loads its anchor from a checkpoint sync server.
> Adding `--back-sync` to a node that restarts from an existing database has no effect. To enable it
> later, resync once with `--back-sync --checkpoint-sync-url URL --force-reset-beacon-db`. The node
> then deletes the whole beacon database, loads a new checkpoint and back-syncs from it to the start
> of the block request window, or to genesis in archive mode. Remove `--force-reset-beacon-db` after
> this start, or the next start deletes the database again.

### Why back-sync is slow

Back-sync is limited by how fast peers serve old blocks, and Grandine verifies every block it
receives. In archive mode, rebuilding the states afterwards means replaying every block since
genesis, which takes a long time on mainnet. Expect back-sync to take longer than the initial
checkpoint sync, and longer than syncing from genesis.

For an archive node, [ERA sync](./era_sync.md) is faster.

## Run an archive node

An archive node keeps all blocks and states from genesis to the head, and can serve the state of
any slot. On mainnet it needs about 350 GB of disk without `--store-payloads` (December 2026). There
are three ways to build one, in order of preference.

**1. ERA sync (recommended).** The fastest way. The node imports the history from ERA files in the
background. On mainnet this took about 12 hours on a 16-core (32-thread) machine with the ERA files
on a local disk, and used up to about 37 GiB of memory during the import:

```bash
grandine \
  --network mainnet \
  --archive-storage \
  --era-sync-url https://ERA-HOST/ \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

The import uses half of the available CPUs by default, and its memory use grows with the number of
threads. On machines with less memory, use fewer threads with `--era-import-concurrency`. See
[ERA sync](./era_sync.md).

**2. Sync from genesis.** Much slower than ERA sync, but it trusts no outside source: the node
verifies the whole chain itself, including every signature, and stores states as it goes forward. It
reaches the head only after it has synced the whole chain:

```bash
grandine \
  --network mainnet \
  --archive-storage \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

**3. Checkpoint sync and back-sync.** The slowest way to build the full history, but the node
follows the head within minutes and downloads the history from peers in the background:

```bash
grandine \
  --network mainnet \
  --archive-storage \
  --back-sync \
  --checkpoint-sync-url https://CHECKPOINT-HOST \
  --execution-endpoint http://127.0.0.1:8551 \
  --jwt-secret /path/to/jwt.hex
```

When the block download is finished, Grandine reconstructs the states:

```text
archiving back-synced states from 0 to 12345664
archiving back-sync data up to 1048576 slot
…
back-synced state archival completed (start_slot: 0, end_slot: 12345664)
```

> **Warning:** Choose the storage mode before the node syncs. Switching an existing standard node to
> `--archive-storage` keeps everything from that point on, but does not bring back history that the
> standard mode has already pruned. For a complete archive, start a fresh database.

Blob and data column sidecars are a special case. Peers only serve them for the data availability
window, about 18 days, and ERA files do not contain them. Back-sync fetches those that are still
available, and a node built with ERA sync has them from the point where it started. Either way, the
node keeps all sidecars it receives from then on. With PeerDAS, a node keeps only the data columns
it custodies. To keep all of them, also run as a supernode. See
[PeerDAS and blob data](./peerdas.md).

### State storage options

The defaults suit almost every node. Two options tune how states are stored and cached:

- `--state-hierarchy` (default: `25,13,10,7,5`) sets how often states are written to the database.
  More frequent states use more disk and make historical state queries faster. It is fixed when the
  database is created: Grandine refuses to start on a database created with another value. Read
  [State hierarchy](#state-hierarchy) before changing it.
- `--state-cache-sizes` (default: `10,20,40,40` in archive mode, `2,4,8,8` otherwise) sets how many
  historical states stay in memory after they are loaded. Lower the numbers to save memory, starting
  with the first two, or raise them when many API clients query historical states. Grandine warns at
  startup if the caches could use most of the system memory. These caches are separate from the
  state cache of recent states that `--max-epochs-to-retain-states-in-cache` controls.

### State hierarchy

Grandine does not store every state. `--state-hierarchy` lists exponents, and `E` means a state
every `2^E` slots. The first exponent sets how often a full state (a snapshot) is stored. The others
set layers of differences between states: with the default `25,13,10,7,5`, one every `2^13`,
`2^10`, `2^7` and `2^5` slots. To load a state, Grandine takes the snapshot, applies the
differences, then replays the blocks after the last stored state. Positions are counted from the
start of each fork, or from the checkpoint the node started from if that is later, so each of them
starts with a snapshot.

Keep the default. It is fixed when the database is created and balances disk use and query speed
well. If you change it anyway, follow two rules:

- Keep the first exponent at 25. `2^25` slots is about 12.7 years, longer than any fork has lasted,
  so the default already stores only the snapshot at the start of each fork. A larger value saves
  nothing. A smaller one stores more snapshots without making queries faster, and the first number
  of `--state-cache-sizes` must grow to keep them in memory.
- Keep the last exponent at 5 or lower, so that a state is stored at least every epoch (`2^5` = 32
  slots). Otherwise loading a state replays blocks across epoch boundaries, and epoch processing
  makes that much slower. Grandine also stores precomputed records for every epoch that answer
  many historical API queries without loading a state. They need a stored state in every epoch and
  are not written otherwise.

The other exponents can be chosen freely, but the default works well.

### Execution payloads in an archive

Grandine stores finalized blocks without their execution payloads unless you pass
`--store-payloads`. To serve old full blocks, it fetches the payloads from the execution client. An
archive node therefore needs an execution client that keeps all historical block bodies, or
`--store-payloads` so that Grandine keeps the payloads itself. The second option costs extra disk
space. Keep it on every start: a node started without it deletes the payloads it has stored. With
ERA sync, it covers imported blocks from before Gloas: see
[Execution payloads and blobs](./era_sync.md#execution-payloads-and-blobs).

Execution clients now implement history expiry (EIP-4444). Dropping pre-Merge blocks does not
affect Grandine, because those blocks have no execution payloads. Dropping post-Merge block bodies
does: some clients and prune modes keep only a recent window (for example, Erigon's default `full`
prune mode), and rolling expiry of bodies older than about a year is spreading. Defaults change
between releases, so check your execution client's documentation on history pruning and configure it
to keep all post-Merge bodies, or use `--store-payloads`:
[Geth](https://geth.ethereum.org/docs/fundamentals/historypruning),
[Nethermind](https://docs.nethermind.io/fundamentals/history-pruning),
[Besu](https://besu.hyperledger.org/public-networks/reference/cli/options),
[Erigon](https://docs.erigon.tech/),
[Reth](https://reth.rs/run/configuration#prune).

## Disk usage

Disk usage grows with the history you keep. The prune mode uses the least, the standard mode adds a
few months of blocks plus the sidecar window, and an archive node keeps everything: about 350 GB on
mainnet in December 2026, growing with the chain. See
[System requirements](./hardware_requirements.md) for current estimates and
[Storage and database](./storage.md) for how to check what the database holds.

## Command line options

See [Command line reference](./cli_options.md) for the full list.

- `--back-sync` (default: off): download history before the checkpoint. Conflicts with
  `--prune-storage`. The older spelling `--back_sync` is deprecated.
- `--archive-storage` (default: off): keep all blocks, states and sidecars. Conflicts with
  `--prune-storage`.
- `--prune-storage` (default: off): keep only the latest checkpoint block and state.
- `--era-sync-url`, `--era-dir`, `--keep-downloaded-eras`, `--era-import-concurrency`,
  `--era-download-concurrency`: build the history from ERA files. See [ERA sync](./era_sync.md).
- `--state-hierarchy` (default: `25,13,10,7,5`): how often states are stored. Fixed when the
  database is created.
- `--state-cache-sizes` (default: `10,20,40,40` in archive mode, `2,4,8,8` otherwise): number of
  historical states cached in memory.
- `--archival-epoch-interval`: deprecated and ignored. Use `--state-hierarchy`.
- `--store-payloads` (default: off): keep execution payloads of finalized blocks in the database.
- `--data-availability-window` (default: network setting): number of epochs to keep blob and data
  column sidecars in standard mode. Intended for testing. Conflicts with `--archive-storage` and
  `--prune-storage`.
- `--checkpoint-sync-url` (default: none): checkpoint to start from. See
  [Checkpoint sync](./checkpoint_sync.md).
- `--force-reset-beacon-db` (default: off): delete the whole beacon database at startup. Remove it
  after one start, or the next start deletes the database again.
