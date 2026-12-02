//! Shared argv parsing helpers.

use rust_tpm::Result as TpmResult;

pub(crate) fn hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// PCR list: `0,1,2` (default SHA-256), `sha256:0,1`, or `sha1:0+sha256:1`.
///
/// Banks are `sha1`, `sha256`, `sha384`, and `sha512` (case-insensitive).
/// The same bank repeated across `+` is merged; different banks stay separate
/// so a non-SHA-256 selection is not collapsed to a bare index list.
pub(crate) fn parse_pcr_list(s: &str) -> TpmResult<rust_tpm::PcrSelectionList> {
    let s = s.trim();
    if s.is_empty() {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "invalid PCR list",
        });
    }
    let mut banks: Vec<(rust_tpm::HashingAlgorithm, Vec<rust_tpm::PcrSlot>)> = Vec::new();
    for part in s.split('+') {
        let part = part.trim();
        if part.is_empty() {
            return Err(rust_tpm::Error::InvalidInput {
                reason: "empty bank in PCR selection",
            });
        }
        let (bank, idxs) = match part.split_once(':') {
            Some((bank, rest)) => (Some(bank.trim()), rest.trim()),
            None => (None, part),
        };
        let hash = match bank {
            Some(name) => parse_pcr_bank(name)?,
            None => rust_tpm::HashingAlgorithm::Sha256,
        };
        let mut slots = Vec::new();
        for x in idxs.split(',') {
            let x = x.trim();
            if x.is_empty() {
                return Err(rust_tpm::Error::InvalidInput {
                    reason: "missing index in PCR selection",
                });
            }
            let idx = x.parse::<u8>().map_err(|_| rust_tpm::Error::InvalidInput {
                reason: "invalid PCR list",
            })?;
            slots.push(rust_tpm::PcrSlot::try_from(idx)?);
        }
        if let Some(i) = banks.iter().position(|(h, _)| *h == hash) {
            banks[i].1.extend(slots);
        } else {
            banks.push((hash, slots));
        }
    }
    let mut builder = rust_tpm::PcrSelectionList::builder();
    for (hash, slots) in &banks {
        builder = builder.with_selection(*hash, slots);
    }
    Ok(builder.build()?)
}

fn parse_pcr_bank(name: &str) -> TpmResult<rust_tpm::HashingAlgorithm> {
    if name.eq_ignore_ascii_case("sha1") {
        Ok(rust_tpm::HashingAlgorithm::Sha1)
    } else if name.eq_ignore_ascii_case("sha256") {
        Ok(rust_tpm::HashingAlgorithm::Sha256)
    } else if name.eq_ignore_ascii_case("sha384") {
        Ok(rust_tpm::HashingAlgorithm::Sha384)
    } else if name.eq_ignore_ascii_case("sha512") {
        Ok(rust_tpm::HashingAlgorithm::Sha512)
    } else {
        Err(rust_tpm::Error::InvalidInput {
            reason: "unsupported PCR bank (sha1, sha256, sha384, sha512)",
        })
    }
}

pub(crate) fn parse_handle(s: &str) -> TpmResult<u32> {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(rest, 16).map_err(|_| rust_tpm::Error::InvalidInput {
            reason: "invalid handle",
        })
    } else {
        t.parse::<u32>().map_err(|_| rust_tpm::Error::InvalidInput {
            reason: "invalid handle",
        })
    }
}

pub(crate) fn parse_hex(s: &str) -> TpmResult<Vec<u8>> {
    let t = s.trim();
    if !t.len().is_multiple_of(2) {
        return Err(rust_tpm::Error::InvalidInput {
            reason: "hex length must be even",
        });
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or(rust_tpm::Error::InvalidInput {
                reason: "invalid hex",
            })?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or(rust_tpm::Error::InvalidInput {
                reason: "invalid hex",
            })?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

/// Comma-separated handles/command codes (`0x…` or decimal). Empty → empty list.
pub(crate) fn parse_u32_list(s: &str) -> TpmResult<Vec<u32>> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in t.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(parse_handle(part)?);
    }
    Ok(out)
}

/// Optional object/key handle; empty / `null` / `TPM_RH_NULL` → `None`.
pub(crate) fn parse_optional_handle(s: &str) -> TpmResult<Option<u32>> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("TPM_RH_NULL") {
        return Ok(None);
    }
    let h = parse_handle(t)?;
    if h == 0x4000_0007 {
        Ok(None)
    } else {
        Ok(Some(h))
    }
}

/// Parse CLI argv on a larger stack — flat `Commands` overwhelms the default thread stack.
pub fn try_parse_cli<I, T>(args: I) -> Result<crate::Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let handle = std::thread::Builder::new()
        .name("cli-parse".into())
        .stack_size(32 << 20)
        .spawn(move || {
            use clap::Parser;
            crate::Cli::try_parse_from(args)
        })
        .map_err(|e| {
            clap::Error::raw(
                clap::error::ErrorKind::Io,
                format!("failed to spawn cli-parse thread: {e}"),
            )
        })?;
    handle
        .join()
        .map_err(|_| clap::Error::raw(clap::error::ErrorKind::Io, "cli-parse thread panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_u32_list_and_optional_handle() {
        assert!(parse_u32_list("").unwrap().is_empty());
        assert_eq!(parse_u32_list("0x1,2").unwrap(), vec![0x1, 0x2]);
        assert!(parse_optional_handle("").unwrap().is_none());
        assert!(parse_optional_handle("null").unwrap().is_none());
        assert!(parse_optional_handle("TPM_RH_NULL").unwrap().is_none());
        assert_eq!(
            parse_optional_handle("0x80000001").unwrap(),
            Some(0x8000_0001)
        );
        assert!(parse_optional_handle("0x40000007").unwrap().is_none());
    }

    #[test]
    fn parse_handle_hex_and_decimal() {
        assert_eq!(parse_handle("0x80000001").unwrap(), 0x8000_0001);
        assert_eq!(parse_handle("123").unwrap(), 123);
        assert!(parse_handle("0xzz").is_err());
    }

    #[test]
    fn parse_hex_even_length() {
        assert_eq!(parse_hex("abcd").unwrap(), vec![0xab, 0xcd]);
        assert!(parse_hex("abc").is_err());
    }

    fn banks(list: &rust_tpm::PcrSelectionList) -> Vec<(rust_tpm::HashingAlgorithm, Vec<u8>)> {
        list.selections()
            .iter()
            .map(|s| (s.hash(), s.indices()))
            .collect()
    }

    #[test]
    fn parse_pcr_list_sha256_forms() {
        assert_eq!(
            banks(&parse_pcr_list("0,1,2").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha256, vec![0, 1, 2])]
        );
        assert_eq!(
            banks(&parse_pcr_list("sha256:0,1").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha256, vec![0, 1])]
        );
        assert_eq!(
            banks(&parse_pcr_list("SHA256:7").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha256, vec![7])]
        );
        assert_eq!(
            banks(&parse_pcr_list("sha256:0+sha256:1").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha256, vec![0, 1])]
        );
        assert_eq!(
            banks(&parse_pcr_list("sha384:0").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha384, vec![0])]
        );
        assert_eq!(
            banks(&parse_pcr_list("SHA1:1+sha512:2,3").unwrap()),
            vec![
                (rust_tpm::HashingAlgorithm::Sha1, vec![1]),
                (rust_tpm::HashingAlgorithm::Sha512, vec![2, 3]),
            ]
        );
        assert!(parse_pcr_list("sha3_256:0").is_err());
        assert!(parse_pcr_list("sm3:0").is_err());
        assert_eq!(
            banks(&parse_pcr_list("sha256:24,31").unwrap()),
            vec![(rust_tpm::HashingAlgorithm::Sha256, vec![24, 31])]
        );
        assert!(parse_pcr_list("32").is_err());
        assert!(parse_pcr_list("sha256:0+sha384:").is_err());
        assert!(parse_pcr_list("sha256:0+").is_err());
        assert!(parse_pcr_list("0,,1").is_err());
        assert!(parse_pcr_list("").is_err());
        assert!(parse_pcr_list("sha256:").is_err());
        assert!(parse_pcr_list("0,x").is_err());
    }
}
