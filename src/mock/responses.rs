//! TPM response byte builders for mock [`rust_tpm::Tcti`] CLI tests.

use rust_tpm::marshal::{encode_list, encode_sized, Encode};
use rust_tpm::types::ac::AcOutput;
use rust_tpm::types::constants::{
    TPM_ALG_ECDSA, TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY, TPM_ST_ATTEST_QUOTE,
    TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
};
use rust_tpm::types::{
    Attest, CapabilityData, CreationData, CreationTicket, Data, Digest, DigestList, DigestValues,
    EccParameter, EncryptedSecret, HashcheckTicket, HashingAlgorithm, IdObject, Iv, MaxBuffer,
    Name, Nonce, NvPublic, PcrSelectionList, Private, Public, PublicKeyRsa, ResponseCode,
    SensitiveData, Signature, TaggedHash, Unmarshal, VerifiedTicket,
};
use rust_tpm::Result;

fn header_bytes(tag: u16, size: u32, code: u32) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[0..2].copy_from_slice(&tag.to_be_bytes());
    out[2..6].copy_from_slice(&size.to_be_bytes());
    out[6..10].copy_from_slice(&code.to_be_bytes());
    out
}

/// `TPM_ST_SESSIONS` success with `n` empty response session auths (password sessions).
pub fn sessions_ok(n: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes()); // parameterSize
    for _ in 0..n {
        Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
        body.push(0u8);
        Digest::default().encode(&mut body);
    }
    Ok(pack_sessions(body))
}

/// Success response with an empty parameter area.
pub fn success_empty() -> Vec<u8> {
    header_bytes(TPM_ST_NO_SESSIONS, 10, ResponseCode::SUCCESS.raw()).to_vec()
}

pub(super) fn pack_sessions(mut body: Vec<u8>) -> Vec<u8> {
    let size = 10 + body.len() as u32;
    let mut out = header_bytes(TPM_ST_SESSIONS, size, ResponseCode::SUCCESS.raw()).to_vec();
    out.append(&mut body);
    out
}

pub(super) fn pack_no_sessions(mut body: Vec<u8>) -> Vec<u8> {
    let size = 10 + body.len() as u32;
    let mut out = header_bytes(TPM_ST_NO_SESSIONS, size, ResponseCode::SUCCESS.raw()).to_vec();
    out.append(&mut body);
    out
}

/// `TPM2_CreatePrimary` success (command used password session → `TPM_ST_SESSIONS`).
pub fn create_primary_sessions(handle: u32, public: &Public) -> Result<Vec<u8>> {
    let name = public.name()?;
    let ticket = CreationTicket::from_tpm_bytes(&[0x80, 0x21, 0x40, 0, 0, 1, 0, 0])?;

    let mut params = Vec::new();
    encode_sized(public, &mut params);
    encode_sized(&CreationData::default(), &mut params);
    Digest::default().encode(&mut params);
    ticket.encode(&mut params);
    name.encode(&mut params);

    let mut body = Vec::new();
    body.extend_from_slice(&handle.to_be_bytes());
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);

    Ok(pack_sessions(body))
}

/// Minimal `TPM2_Sign` / `TPM2_Quote` signature blob response (one auth session).
pub fn signature_sessions(sig: &Signature) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    sig.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_GetRandom` response bytes.
pub fn get_random(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(bytes);
    pack_no_sessions(body)
}

/// `TPM2_Hash` digest response (32-byte SHA-256) + null hashcheck ticket.
pub fn hash_digest(digest: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(digest.len() as u16).to_be_bytes());
    body.extend_from_slice(digest);
    HashcheckTicket::null().encode(&mut body);
    pack_no_sessions(body)
}

/// `TPM2_PCR_Read`-shaped response for SHA-256 bank (`pcr0`, `pcr1`, … in order).
pub fn pcr_read_sha256(digests: &[&[u8; 32]]) -> Result<Vec<u8>> {
    let indices: Vec<u8> = (0..digests.len() as u8).collect();
    let pcr_selection_out = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &indices)?;
    let mut digest_vec = Vec::with_capacity(digests.len());
    for d in digests {
        digest_vec.push(Digest::try_from(d.as_slice())?);
    }
    let pcr_values = DigestList::try_from(digest_vec)?;
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes());
    pcr_selection_out.encode(&mut body);
    pcr_values.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_ReadClock` minimal response.
pub fn read_clock(time: u64, clock: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&time.to_be_bytes());
    body.extend_from_slice(&clock.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(1u8);
    pack_no_sessions(body)
}

/// `TPM2_HMAC` digest-sized output (object authorization session).
pub fn hmac_out(bytes: &[u8]) -> Result<Vec<u8>> {
    sessions_digest(1, bytes)
}

fn minimal_quote_attest_bytes() -> Vec<u8> {
    let mut raw = TPM_GENERATED_VALUE.to_be_bytes().to_vec();
    raw.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    raw.extend_from_slice(&[0, 2, 0x40, 0x00]);
    raw.extend_from_slice(&[0, 1, 0xEE]);
    raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 1]);
    raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
    raw.extend_from_slice(&[0, 0, 0, 1, 0, 0x0b, 3, 1, 0, 0, 0, 1, 7]);
    raw
}

/// `TPM2_Quote` with a minimal quote attestation + `signature`.
pub fn quote_sessions(signature: &Signature) -> Result<Vec<u8>> {
    session_attest_signature(1, &minimal_quote_attest_bytes(), signature)
}

/// `TPM2_StartAuthSession` (unsalted) with `nonceTPM`.
pub fn start_auth_session_response(handle: u32) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&handle.to_be_bytes());
    Nonce::try_from(vec![1u8; 16])?.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_MakeCredential` minimal blob pair.
pub fn make_credential_minimal() -> Result<Vec<u8>> {
    let mut body = Vec::new();
    encode_sized(&IdObject::try_from(vec![0x09, 0x09])?, &mut body);
    encode_sized(&EncryptedSecret::try_from(vec![0x08, 0x08])?, &mut body);
    Ok(pack_no_sessions(body))
}

/// Session response carrying one digest parameter and `n` response authorizations.
pub fn sessions_digest(n_sessions: usize, digest_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    Digest::try_from(digest_bytes)?.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    for _ in 0..n_sessions {
        Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
        body.push(0u8);
        Digest::default().encode(&mut body);
    }
    Ok(pack_sessions(body))
}

fn minimal_certify_attest_bytes() -> Vec<u8> {
    let mut raw = TPM_GENERATED_VALUE.to_be_bytes().to_vec();
    raw.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
    raw.extend_from_slice(&[0, 2, 0x40, 0x00]);
    raw.extend_from_slice(&[0, 1, 0xEE]);
    raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 1]);
    raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
    raw.extend_from_slice(&[0, 1, 1, 0, 1, 2]);
    raw
}

/// Minimal ECDSA SHA-256 signature blob for mock sign/quote/certify paths.
pub fn ecdsa_sha256_signature() -> Signature {
    let h = HashingAlgorithm::Sha256;
    let p = |b: u8| EccParameter::try_from(vec![b; 32]).unwrap();
    Signature::Ecc {
        scheme: TPM_ALG_ECDSA,
        hash: h,
        r: p(1),
        s: p(2),
    }
}

/// `TPM2_Certify` with minimal certify info + `signature` (two authorizations).
pub fn certify_sessions(signature: &Signature) -> Result<Vec<u8>> {
    session_attest_signature(2, &minimal_certify_attest_bytes(), signature)
}

fn session_attest_signature(
    n_sessions: usize,
    attest_bytes: &[u8],
    signature: &Signature,
) -> Result<Vec<u8>> {
    let quoted = Attest::from_tpm_bytes(attest_bytes)?;
    let mut params = Vec::new();
    encode_sized(&quoted, &mut params);
    signature.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    for _ in 0..n_sessions {
        Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
        body.push(0u8);
        Digest::default().encode(&mut body);
    }
    Ok(pack_sessions(body))
}

/// `TPM2_NV_Read` payload in a password session response.
pub fn nv_read_payload(data: &[u8]) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    params.extend_from_slice(&(data.len() as u16).to_be_bytes());
    params.extend_from_slice(data);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_GetCapability` (`moreData` + `TPMS_CAPABILITY_DATA`).
pub fn get_capability(more_data: bool, data: &CapabilityData) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(u8::from(more_data));
    data.encode(&mut body);
    pack_no_sessions(body)
}

/// `TPM2_ReadPublic` with matching Name / Qualified Name.
pub fn read_public(public: &Public) -> Result<Vec<u8>> {
    let name = public.name()?;
    let mut body = Vec::new();
    encode_sized(public, &mut body);
    name.encode(&mut body);
    name.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_NV_ReadPublic` with matching Name.
pub fn nv_read_public(nv_public: &NvPublic) -> Result<Vec<u8>> {
    let name = nv_public.name()?;
    let mut body = Vec::new();
    encode_sized(nv_public, &mut body);
    name.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_Load` (password session) → handle + Name.
pub fn load_sessions(handle: u32, name: &Name) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    name.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&handle.to_be_bytes());
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_LoadExternal` (no auth) → handle + Name.
pub fn load_external(handle: u32, name: &Name) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&handle.to_be_bytes());
    name.encode(&mut body);
    pack_no_sessions(body)
}

/// `TPM2_Create` (password session) with empty private + given public.
pub fn create_sessions(public: &Public) -> Result<Vec<u8>> {
    let ticket = CreationTicket::from_tpm_bytes(&[0x80, 0x21, 0x40, 0, 0, 1, 0, 0])?;
    let mut params = Vec::new();
    Private::try_from(vec![0x01, 0x02])?.encode(&mut params);
    encode_sized(public, &mut params);
    encode_sized(&CreationData::default(), &mut params);
    Digest::default().encode(&mut params);
    ticket.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_Unseal` sensitive bytes (password session).
pub fn unseal_sessions(data: &[u8]) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    SensitiveData::try_from(data.to_vec())?.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_PCR_Event` digest list (password session).
pub fn pcr_event_sessions(values: &DigestValues) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    values.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_RSA_Encrypt` / bare `TPM2B_PUBLIC_KEY_RSA` (no sessions).
pub fn rsa_message(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    PublicKeyRsa::try_from(bytes.to_vec())?.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_RSA_Decrypt` ciphertext/plaintext (password session).
pub fn rsa_decrypt_sessions(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    PublicKeyRsa::try_from(bytes.to_vec())?.encode(&mut params);
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
    body.push(0u8);
    Digest::default().encode(&mut body);
    Ok(pack_sessions(body))
}

/// `TPM2_VerifySignature` null verified ticket.
pub fn verify_signature_ticket() -> Vec<u8> {
    let mut body = Vec::new();
    VerifiedTicket::null().encode(&mut body);
    pack_no_sessions(body)
}

/// `TPM2_PolicyGetDigest` / bare digest (no sessions).
pub fn policy_digest(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    Digest::try_from(bytes)?.encode(&mut body);
    Ok(pack_no_sessions(body))
}

pub(super) fn pack_sessions_params(params: Vec<u8>, n_sessions: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    for _ in 0..n_sessions {
        Nonce::try_from(vec![0u8; 16])?.encode(&mut body);
        body.push(0u8);
        Digest::default().encode(&mut body);
    }
    Ok(pack_sessions(body))
}

/// `TPM2_EncryptDecrypt` / `EncryptDecrypt2` (`outData`, `ivOut`).
pub fn encrypt_decrypt_sessions(out: &[u8], iv: &[u8], n_sessions: usize) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    MaxBuffer::try_from(out)?.encode(&mut params);
    Iv::try_from(iv)?.encode(&mut params);
    pack_sessions_params(params, n_sessions)
}

/// `TPM2_AC_GetCapability` (no sessions).
pub fn component_capability(more_data: bool, entries: &[(u32, u32)]) -> Vec<u8> {
    let outs: Vec<AcOutput> = entries
        .iter()
        .map(|&(tag, data)| AcOutput { tag, data })
        .collect();
    let mut body = Vec::new();
    more_data.encode(&mut body);
    encode_list(&outs, &mut body);
    pack_no_sessions(body)
}

/// `TPM2_AC_Send` → `TPMS_AC_OUTPUT`.
pub fn send_sessions(tag: u32, data: u32, n_sessions: usize) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    AcOutput { tag, data }.encode(&mut params);
    pack_sessions_params(params, n_sessions)
}

/// `TPM2_Duplicate` outputs.
pub fn duplicate_sessions(
    enc_key: &[u8],
    duplicate: &[u8],
    sym_seed: &[u8],
    n_sessions: usize,
) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    Data::try_from(enc_key)?.encode(&mut params);
    Private::try_from(duplicate)?.encode(&mut params);
    EncryptedSecret::try_from(sym_seed)?.encode(&mut params);
    pack_sessions_params(params, n_sessions)
}

/// `TPM2_Import` → `outPrivate`.
pub fn import_sessions(out_private: &[u8], n_sessions: usize) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    Private::try_from(out_private)?.encode(&mut params);
    pack_sessions_params(params, n_sessions)
}

/// `TPM2_Rewrap` outputs.
pub fn rewrap_sessions(
    out_duplicate: &[u8],
    out_sym_seed: &[u8],
    n_sessions: usize,
) -> Result<Vec<u8>> {
    let mut params = Vec::new();
    Private::try_from(out_duplicate)?.encode(&mut params);
    EncryptedSecret::try_from(out_sym_seed)?.encode(&mut params);
    pack_sessions_params(params, n_sessions)
}

/// `TPM2_FieldUpgradeData` with `TPM_ALG_NULL` digests.
pub fn field_upgrade_data_null() -> Result<Vec<u8>> {
    let null = TaggedHash::from_tpm_bytes(&[0, 0x10])?;
    let mut body = Vec::new();
    null.encode(&mut body);
    null.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// `TPM2_FirmwareRead` payload.
pub fn firmware_read_payload(data: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    MaxBuffer::try_from(data)?.encode(&mut body);
    Ok(pack_no_sessions(body))
}

/// Fixed-size error response (`TPM_ST_NO_SESSIONS`).
pub fn tpm_error_rc(code: u32) -> Vec<u8> {
    header_bytes(TPM_ST_NO_SESSIONS, 10, code).to_vec()
}

/// Truncated / size-mismatched response → `OutcomeUnknown`.
pub fn truncated_response() -> Vec<u8> {
    vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00]
}
