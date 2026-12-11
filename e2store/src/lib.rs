mod codec;
mod error;
mod format;
mod reader;
mod record;
mod writer;

pub use error::{EraNameError, ReadError};
pub use format::{
    era::{EraFileName, EraReader, EraWriter},
    erc::{ErcFileName, ErcReader},
};
