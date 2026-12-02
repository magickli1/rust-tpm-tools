use super::common::{assert_dry_run_explain, cmd_dbg, run_argv, MockTcti};
use rust_tpm::{Context, PrimaryTemplate};
use rust_tpm_tools::{try_parse_cli, Commands, OutputFormat};
use std::path::PathBuf;

#[test]
fn parses_loadexternal() {
    let cli = try_parse_cli(["rust-tpm-tool", "loadexternal", "--public", "/tmp/ext.pub"]).unwrap();
    assert!(matches!(
        &cli.cmd,
        Commands::Loadexternal {
            hierarchy,
            public,
            private: None,
        } if hierarchy == "0x40000007" && public == &PathBuf::from("/tmp/ext.pub")
    ));
    assert!(cmd_dbg(&cli.cmd).contains("ext.pub"));
}

#[test]
fn dry_run_loadexternal() {
    assert_dry_run_explain(&[
        "--tcti",
        "swtpm:host=127.0.0.1,port=1",
        "--dry-run",
        "loadexternal",
        "--public",
        "/tmp/ext.pub",
    ]);
}

#[test]
fn mock_loadexternal() {
    let dir = tempfile::tempdir().unwrap();
    let pub_path = dir.path().join("ext.pub");
    let public = PrimaryTemplate::EccStorage.to_public().unwrap();
    std::fs::write(&pub_path, public.to_tpm2b_bytes()).unwrap();
    let name = public.name().unwrap();
    let load_ext = rust_tpm_tools::mock::load_external(0x8000_0020, &name);
    let flush = rust_tpm_tools::mock::success_empty();
    let mut client = Context::with_tcti(MockTcti::new(vec![load_ext, flush.clone(), flush]));
    let out = run_argv(
        &mut client,
        &[
            "rust-tpm-tool",
            "loadexternal",
            "--public",
            pub_path.to_str().unwrap(),
        ],
        OutputFormat::Human,
    )
    .unwrap();
    assert!(out.contains("handle=0x80000020"));
}
