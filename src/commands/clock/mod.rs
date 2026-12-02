//! TPM clock.
//!
//! `readclock::run` prints time, clock, reset and restart counts, and whether the clock is safe.

pub mod readclock;

#[cfg(test)]
mod tests {
    use rust_tpm::{Context, Tcti};

    use crate::{run_with_context, Commands, OutputFormat};

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    #[test]
    fn parses_readclock_and_tpm2_alias() {
        let cli = crate::parse::try_parse_cli(["rust-tpm-tool", "readclock"]).unwrap();
        assert_eq!(cli.cmd, Commands::Readclock);
        let err = crate::parse::try_parse_cli(["rust-tpm-tool", "tpm2_readclock"]).unwrap_err();
        assert!(matches!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        ));
    }

    #[test]
    fn readclock_mock_json_and_human() {
        let clock = crate::mock::read_clock(42, 99);
        let mut client = Context::with_tcti(MockTcti {
            responses: vec![clock.clone(), clock],
            i: 0,
        });
        let human = run_with_context(
            &mut client,
            &Commands::Readclock,
            OutputFormat::Human,
            false,
        )
        .unwrap();
        assert!(human.contains("TimeInfo"));
        assert!(human.contains("time: 42"));
        assert!(human.contains("clock_info: ClockInfo"));
        assert!(human.contains("clock: 99"));
        let json =
            run_with_context(&mut client, &Commands::Readclock, OutputFormat::Json, false).unwrap();
        assert!(json.contains("\"time\":42"));
        assert!(json.contains("\"clock_info\""));
        assert!(json.contains("\"clock\":99"));
        assert!(json.contains("\"reset_count\""));
        assert!(json.contains("\"safe\":true"));
    }
}
