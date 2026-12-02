//! Shared NV public builder for `cert ek nv-*` mock tests.

use rust_tpm::{NvIndexAttributes, NvIndexHandle, NvPublic, NvPublicBuilder};

pub fn nv_public(index: u32, size: u16, attrs: NvIndexAttributes) -> NvPublic {
    NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(index).unwrap())
        .with_name_alg(rust_tpm::HashingAlgorithm::Sha256)
        .with_data_size(size)
        .with_attributes(attrs)
        .build()
        .unwrap()
}
