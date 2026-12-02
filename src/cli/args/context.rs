//! `-c` / `--context`: the object's native context file (this repo's format, not ESYS `.ctx`).

use std::path::PathBuf;

use clap::Args;

/// Context file a command **writes** (`createprimary`, `load`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ContextOutArg {
    /// Write the resulting object as a native context file (ContextSave).
    #[arg(short = 'c', long = "context")]
    pub context: Option<PathBuf>,
}

/// Object a command **reads** (`sign`): handle or native context file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ObjectArg {
    /// Object: handle (`0x…`/decimal) or native context file (`file:<path>` forces a file).
    #[arg(short = 'c', long = "context")]
    pub context: Option<String>,
}

/// Parent a command **reads** (`create`, `load`): handle or native context file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ParentArg {
    /// Parent: handle (`0x…`/decimal) or native context file (`file:<path>` forces a file).
    #[arg(short = 'C', long = "parent-context")]
    pub parent_context: Option<String>,
}
