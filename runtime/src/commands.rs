use std::path::PathBuf;

use clap::Subcommand;
use strum::EnumString;
use types::phase0::primitives::Slot;
use xmss::{LeafIndex, XmssPublicKey};

#[derive(Copy, Clone, Debug, PartialEq, Eq, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum AppDatabase {
    Beacon,
    Sync,
}

#[derive(Debug, Clone, Subcommand)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum GrandineCommand {
    /// Show information about database records
    /// (example: grandine db-info --database sync)
    DbInfo {
        /// Type of the database
        #[clap(short, long)]
        database: AppDatabase,
        /// Path to a custom directory where database files are stored
        /// (example: grandine --network holesky db-info -d sync -p ~/.grandine/holesky/beacon/sync)
        #[clap(short, long)]
        path: Option<PathBuf>,
    },

    /// Show `beacon_fork_choice` database element sizes
    /// (example: grandine db-stats)
    DbStats {
        /// Path to a custom directory where `beacon_fork_choice` database files are stored
        #[expect(clippy::doc_markdown)]
        /// (example: grandine --network holesky db-stats -p ~/.grandine/holesky/beacon/beacon_fork_choice)
        #[clap(short, long)]
        path: Option<PathBuf>,
    },

    /// Export blocks and state to ssz files within slot range for debugging
    /// (example: grandine export --from 0 --to 5)
    Export {
        /// First slot to export (inclusive)
        #[clap(short, long, value_name = "SLOT")]
        from: Slot,
        /// Last slot to export (inclusive)
        #[clap(short, long, value_name = "SLOT")]
        to: Slot,
        /// Output directory (defaults to current directory)
        #[clap(short, long)]
        output_dir: Option<PathBuf>,
    },

    /// Replay blocks within slot range
    /// (example: grandine replay --from 0 --to 5)
    Replay {
        /// Replay start slot (inclusive)
        #[clap(short, long, value_name = "SLOT")]
        from: Slot,

        /// Replay end slot (inclusive)
        #[clap(short, long, value_name = "SLOT")]
        to: Slot,

        /// Input directory (defaults to current directory)
        #[clap(short, long)]
        input_dir: Option<PathBuf>,
    },

    /// Import/export slashing protection interchange file
    /// (example: grandine interchange import file.json)
    #[clap(subcommand)]
    Interchange(InterchangeCommand),
}

#[derive(Debug, Clone, Subcommand)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum InterchangeCommand {
    /// Import slashing protection interchange file
    /// (example: grandine interchange import file.json)
    Import { file_path: PathBuf },
    /// Export slashing protection interchange file
    /// (example: grandine interchange export file.json)
    Export { file_path: PathBuf },
    /// Import XMSS keys' leaf counters and slashing protection, exported with `export-xmss`
    /// (example: grandine interchange import-xmss file.json)
    ImportXmss { file_path: PathBuf },
    /// Move XMSS keys' leaf counters and slashing protection to a file.
    /// The keys cannot sign here anymore.
    /// (example: grandine interchange export-xmss file.json)
    ExportXmss { file_path: PathBuf },
    /// Make XMSS keys sign at the given leaf or later, also keys that have no leaf counter here.
    /// The keys must not have signed at that leaf or a later one, anywhere: signing at a leaf
    /// again exposes the key. Counters that are further ahead stay as they are.
    /// Keys moved away with `export-xmss` can sign here again, so no other signer may have them.
    /// (example: grandine interchange raise-xmss-leaf 5000 0x8f3a…)
    RaiseXmssLeaf {
        /// First leaf that the keys have not used. The first leaf of a key signed its registration
        #[clap(value_parser = clap::value_parser!(LeafIndex).range(1..))]
        leaf: LeafIndex,
        /// XMSS public keys, as their keystores have them
        #[clap(required = true)]
        public_keys: Vec<XmssPublicKey>,
    },
}
