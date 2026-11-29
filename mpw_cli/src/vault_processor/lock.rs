use crate::vault_processor::VaultState;
use crate::vault_processor::enc_dec::print_error;
use crate::vault_processor::handler::{Followup, Handler, Verbosity};
use crate::vault_processor::util::create_progress_bar;
use arboard::Clipboard;
use clap::Args;
use mpw_core::error::MpwError;
use mpw_core::vault::{Vault, VaultError};
use secure_string::SecureString;
use std::path::Path;
use std::process::exit;
use std::sync::atomic::AtomicBool;

#[derive(Debug, Args)]
#[command(about = "lock the vault", long_about = None)]
pub struct Lock {}

pub fn unlock(vault: &mut Vault, master_pw: SecureString) -> (VaultState, Followup) {
    type V = VaultError;
    match vault.unlock(master_pw) {
        Ok(_) => {
            println!("Successfully unlocked vault");
            (VaultState::Unlocked, Followup::None)
        }
        Err(err) => match err {
            V::Fatal(e) => {
                eprintln!("Fatal error: {e}");
                exit(1);
            }
            V::IoError(e) => {
                eprintln!("Fatal error: {e}");
                exit(1);
            }

            V::CoreError(e) => match e {
                MpwError::WrongPassword => {
                    println!("Wrong password");
                    (
                        VaultState::Locked,
                        Followup::Secret(Box::new(|vault, pw| unlock(vault, pw))),
                    )
                }
                e => {
                    eprintln!("Fatal error: {e}");
                    exit(1);
                }
            },

            V::VaultLocked
            | V::PasswordError(_)
            | V::InvalidParameter(_)
            | V::ItemSkipped(_)
            | V::PathManagerError(_) => {
                panic!("Unexpected error: {}", err);
            }
        },
    }
}

impl Handler for Lock {
    fn handle(
        self,
        vault: &mut Vault,
        clipboard: Option<&mut Clipboard>,
        cancel_token: &AtomicBool,
    ) -> (VaultState, Followup) {
        if clipboard.is_some()
            && let Err(err) = clipboard.unwrap().clear()
        {
            println!("Error clearing clipboard: {err}");
        }

        println!("File encryption in progress. Please wait...");
        let pb = create_progress_bar();
        let mut progress = |file: &Path, curr, total| {
            pb.set_position((curr * 100 / total) as u64);
            pb.set_message(format!("Encrypting file '{}'", file.display()))
        };
        if let Err(err) = vault.lock_with_progress(&mut progress, Some(cancel_token)) {
            print_error(err, Verbosity::Normal);
        }
        (
            VaultState::Locked,
            Followup::Secret(Box::new(|vault, pw| unlock(vault, pw))),
        )
    }
}
