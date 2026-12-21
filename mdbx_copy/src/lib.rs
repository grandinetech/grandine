use std::{ffi::CString, path::Path};

use anyhow::{Context as _, Result, ensure};
use libmdbx::{Environment, Error, ffi};

pub fn compacting_copy(environment: &Environment, destination: &Path) -> Result<()> {
    let destination = destination
        .to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", destination.display()))?;

    let destination = CString::new(destination)?;
    let code = environment.with_raw_env_ptr(|env| unsafe {
        ffi::mdbx_env_copy(env, destination.as_ptr(), ffi::MDBX_CP_COMPACT)
    });

    ensure!(code == ffi::MDBX_SUCCESS, Error::from_err_code(code));

    Ok(())
}
