//! Grouped top-level help. Clap 4 lists subcommands in one flat block, so the
//! overview is rendered here. `help --list` prints names only.

use std::fmt::Write as _;

use clap::CommandFactory;

/// What the short help paths should print.
pub(crate) enum HelpRequest {
    /// Grouped overview of common commands.
    Root,
    /// Every command name, one per line.
    List,
    /// Flags and usage for one command.
    Command(String),
}

struct Group {
    heading: &'static str,
    commands: &'static [&'static str],
}

/// Every command, in display order. `help --list` repeats the names alone.
const GROUPS: &[Group] = &[
    Group {
        heading: "Getting started",
        commands: &[
            "startup",
            "shutdown",
            "selftest",
            "getcap",
            "readclock",
            "hash",
            "clear",
            "rcdecode",
            "completion",
        ],
    },
    Group {
        heading: "Random",
        commands: &["getrandom", "stirrandom"],
    },
    Group {
        heading: "PCR",
        commands: &["pcrread", "pcrextend", "pcrreset", "pcrevent"],
    },
    Group {
        heading: "Keys and objects",
        commands: &[
            "key",
            "createek",
            "createak",
            "createprimary",
            "create",
            "load",
            "readpublic",
            "sign",
            "unseal",
            "quote",
            "evictcontrol",
            "loadexternal",
            "verifysignature",
            "rsaencrypt",
            "rsadecrypt",
            "hmac",
            "certify",
            "makecredential",
            "activatecredential",
        ],
    },
    Group {
        heading: "NV",
        commands: &[
            "nvdefine",
            "nvwrite",
            "nvread",
            "nvreadpublic",
            "nvundefine",
        ],
    },
    Group {
        heading: "Secret",
        commands: &["secret"],
    },
    Group {
        heading: "Certificates",
        commands: &["cert"],
    },
    Group {
        heading: "Event log",
        commands: &["eventlog"],
    },
    Group {
        heading: "Session",
        commands: &["startauthsession", "flushcontext"],
    },
    Group {
        heading: "Policy",
        commands: &["policypcr", "policyauthvalue", "policycphash"],
    },
    Group {
        heading: "Hierarchy",
        commands: &["hierarchycontrol", "dictionaryattacklockreset"],
    },
    Group {
        heading: "Symmetric",
        commands: &["encryptdecrypt", "encryptdecrypt2"],
    },
    Group {
        heading: "Attached components",
        commands: &["acgetcapability", "acsend", "actsettimeout"],
    },
    Group {
        heading: "Audit",
        commands: &[
            "setcommandcodeauditstatus",
            "ppcommands",
            "getcommandauditdigest",
            "getsessionauditdigest",
        ],
    },
    Group {
        heading: "Duplication",
        commands: &["duplicate", "import", "rewrap"],
    },
    Group {
        heading: "Field upgrade",
        commands: &["fieldupgradestart", "fieldupgradedata", "firmwareread"],
    },
];

/// Render help text for `req`.
pub(crate) fn render(req: HelpRequest) -> Result<String, String> {
    match req {
        HelpRequest::Root => Ok(root_help_text()),
        HelpRequest::List => Ok(command_list_text()),
        HelpRequest::Command(name) => command_help_text(&name),
    }
}

fn root_help_text() -> String {
    let mut cmd = crate::Cli::command();
    cmd.build();
    let mut out = String::new();
    if let Some(version) = cmd.get_version() {
        let _ = writeln!(out, "rust-tpm-tool {version}");
    } else {
        let _ = writeln!(out, "rust-tpm-tool");
    }
    if let Some(about) = cmd.get_about() {
        let about = about.to_string();
        if !about.is_empty() {
            let _ = writeln!(out, "{about}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Usage: rust-tpm-tool [OPTIONS] <COMMAND>");
    let _ = writeln!(out);
    let _ = writeln!(out, "Options:");
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if let Some(row) = format_option(arg) {
            flags.push(row);
        }
    }
    let flag_width = flags.iter().map(|(flag, _)| flag.len()).max().unwrap_or(0);
    for (flag, help) in &flags {
        let _ = writeln!(out, "  {flag:<flag_width$}  {help}");
    }
    let _ = writeln!(out);
    for group in GROUPS {
        let _ = writeln!(out, "{}:", group.heading);
        let width = group
            .commands
            .iter()
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        for name in group.commands {
            let about = short_about(&cmd, name);
            let _ = writeln!(out, "  {name:<width$}  {about}");
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(out, "Run `rust-tpm-tool help <COMMAND>` for flags.");
    let _ = writeln!(out, "Run `rust-tpm-tool help --list` for names only.");
    out
}

fn command_list_text() -> String {
    let cmd = crate::Cli::command();
    let mut seen = std::collections::BTreeSet::new();
    let mut names = Vec::new();
    for group in GROUPS {
        for name in group.commands {
            if seen.insert((*name).to_string()) {
                names.push((*name).to_string());
            }
        }
    }
    for sub in cmd.get_subcommands() {
        let name = sub.get_name();
        if seen.insert(name.to_string()) {
            names.push(name.to_string());
        }
    }
    let mut out = String::new();
    for name in names {
        let _ = writeln!(out, "{name}");
    }
    out
}

fn command_help_text(name: &str) -> Result<String, String> {
    let mut cmd = crate::Cli::command();
    cmd.build();
    match cmd.find_subcommand_mut(name) {
        Some(sub) => Ok(sub.render_long_help().to_string()),
        None => Err(format!("unrecognized command '{name}'")),
    }
}

fn short_about(cmd: &clap::Command, name: &str) -> String {
    cmd.find_subcommand(name)
        .and_then(|sub| sub.get_about())
        .map(|about| about.to_string())
        .unwrap_or_default()
}

fn format_option(arg: &clap::Arg) -> Option<(String, String)> {
    if arg.is_hide_set() {
        return None;
    }
    let mut flag = String::new();
    if let Some(short) = arg.get_short() {
        flag.push('-');
        flag.push(short);
    }
    if let Some(long) = arg.get_long() {
        if !flag.is_empty() {
            flag.push_str(", ");
        }
        flag.push_str("--");
        flag.push_str(long);
    }
    if flag.is_empty() {
        return None;
    }
    if arg.get_action().takes_values() {
        let value = arg
            .get_value_names()
            .and_then(|names| names.first())
            .map(|name| name.as_str())
            .unwrap_or("VALUE");
        let _ = write!(flag, " <{value}>");
    }
    let help = arg
        .get_help()
        .map(|text| text.to_string())
        .unwrap_or_default();
    let help = help.lines().next().unwrap_or("").trim().to_string();
    Some((flag, help))
}
