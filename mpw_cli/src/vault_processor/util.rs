use std::path::Path;
use indicatif::{ProgressBar, ProgressStyle};
use mpw_core::path_manager::Search;
use mpw_core::vault::Vault;
use mpw_core::vault::VaultError;
use rustyline::error::ReadlineError;

pub fn list_candidates(
    vault: &Vault,
    search: Search,
    files: bool,
) -> Result<Vec<String>, ReadlineError> {
    if files {
        Ok(vault.list_files(false, search))
    } else {
        match vault.list_passwords(search) {
            Ok(pw_list) => Ok(pw_list),
            Err(VaultError::IoError(e)) => Err(ReadlineError::Io(e)),
            Err(VaultError::VaultLocked) => panic!("Vault is locked"),
            Err(e) => panic!("Unexpected error: {}", e.to_string()),
        }
    }
}

pub struct Progress {
    bar: ProgressBar,
}

impl Progress {
    pub fn new() -> Self {
        Progress {
            bar: ProgressBar::new(100).with_style(
                ProgressStyle::with_template("{bar} [{percent}% {elapsed}] {msg}").unwrap(),
            ),
        }
    }

    pub fn update(&mut self, file: &Path, curr: usize, total: usize) {
        self.bar.set_position((curr * 100 / total) as u64);
        self.bar
            .set_message(format!("Processing file '{}'", file.display()))
    }
}

