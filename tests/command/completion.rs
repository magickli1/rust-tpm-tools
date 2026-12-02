use super::common::{assert_fail, assert_ok, run_offline};

#[test]
fn completion_bash_lists_core_commands() {
    let out = run_offline(&["completion", "bash"]);
    assert_ok(&out, "completion bash");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("rust-tpm-tool"), "script names binary");
    assert!(
        s.contains("createprimary"),
        "completion includes createprimary"
    );
    assert!(s.contains("getrandom"), "completion includes getrandom");
}

#[test]
fn completion_rejects_unknown_shell() {
    let out = run_offline(&["completion", "not-a-shell"]);
    assert_fail(&out, "completion bad shell");
}

#[test]
fn help_and_version_smoke() {
    let out = run_offline(&["--help"]);
    assert!(out.status.success(), "help status: {out:?}");
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(help.contains("Getting started"), "help: {help}");
    assert!(help.contains("getrandom"), "help: {help}");
    assert!(!help.contains("TPM2_"), "help: {help}");
    assert!(!help.contains("tpm2_"), "help: {help}");
    assert!(!help.contains("[alias"), "help: {help}");
    assert!(help.contains("--tcti"), "help: {help}");
    assert!(help.contains("--output"), "help: {help}");
    assert!(help.contains("--dry-run"), "help: {help}");
    assert!(help.contains("--yes"), "help: {help}");

    let out = run_offline(&["--version"]);
    assert!(out.status.success(), "version status: {out:?}");
    let ver = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!ver.trim().is_empty(), "version empty");
}

#[test]
fn rejected_legacy_flags() {
    assert_fail(
        &run_offline(&["--format", "human", "startup"]),
        "legacy --format",
    );
    assert_fail(&run_offline(&["--tpm", "swtpm", "startup"]), "legacy --tpm");
    assert_fail(&run_offline(&["complete", "bash"]), "legacy complete");
}
