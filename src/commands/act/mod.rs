//! Authenticated countdown timer.
//!
//! `actsettimeout::run` sets a timer's start timeout and prints nothing on success.

pub mod actsettimeout;

#[cfg(test)]
mod tests {
    use crate::{try_parse_cli, Commands};

    #[test]
    fn parses_act_set_timeout() {
        let cli = try_parse_cli([
            "rust-tpm-tool",
            "actsettimeout",
            "0x1400000",
            "--start-timeout",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            &cli.cmd,
            Commands::Actsettimeout {
                act,
                start_timeout: 5,
            } if act == "0x1400000"
        ));
    }
}
