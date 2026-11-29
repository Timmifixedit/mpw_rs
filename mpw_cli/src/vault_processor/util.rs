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

pub fn create_progress_bar() -> ProgressBar {
    ProgressBar::new(100)
        .with_style(ProgressStyle::with_template("{bar} [{percent}% {elapsed}] {msg}").unwrap())
}
