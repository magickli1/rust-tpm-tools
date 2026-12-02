//! Execute offline TPM response code decode.

use rust_tpm::{decode_response_code, ResponseCode};

use crate::OutputFormat;

fn parse_code(s: &str) -> Result<u32, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| "invalid hex response code".into())
    } else {
        t.parse::<u32>()
            .map_err(|_| "invalid decimal response code".into())
    }
}

/// Decodes response code `code` (`0x…` or decimal) and returns one display line, or a JSON object when `json_detail` is set.
/// A value that is not a number is an error string. This does not open a TPM.
pub fn run_rcdecode(code: &str, format: OutputFormat, json_detail: bool) -> Result<String, String> {
    let raw = parse_code(code)?;
    if json_detail {
        let d = decode_response_code(raw);
        let v = serde_json::to_value(d).map_err(|e| e.to_string())?;
        return Ok(format!(
            "{}\n",
            serde_json::to_string(&v).map_err(|e| e.to_string())?
        ));
    }
    let line = format!("{}\n", ResponseCode::from_raw(raw));
    match format {
        OutputFormat::Json => Ok(format!(
            "{{\"line\":\"{}\"}}\n",
            line.trim_end().replace('"', "\\\"")
        )),
        OutputFormat::Human => Ok(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OutputFormat;

    #[test]
    fn decodes_known_rc() {
        let j = run_rcdecode("0x98e", OutputFormat::Json, true).unwrap();
        assert!(j.contains("\"format\""));
        let h = run_rcdecode("404", OutputFormat::Human, false).unwrap();
        assert!(!h.is_empty());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(run_rcdecode("0xgg", OutputFormat::Human, false).is_err());
    }
}
