//! Define an NV index.
//!
//! [`run`] prints nothing on success.

use rust_tpm::{
    Context, HashingAlgorithm, NvIndexAttributes, NvIndexHandle, NvPublicBuilder, Provision,
    Result as TpmResult, Tcti,
};

use crate::parse::parse_handle;

/// Defines an NV index of `size` bytes at `index` and returns an empty string.
/// A bad index or a rejected define is an error.
pub fn run<T: Tcti>(client: &mut Context<T>, index: &str, size: u16) -> TpmResult<String> {
    let idx = parse_handle(index)?;
    let public = NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(idx)?)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(size)
        .build()?;
    client.nv_define_space(Provision::Owner, None, public)?;
    Ok(String::new())
}
