use crate::file_name_completer::FilenameCompleter;
use crate::vault_processor::VaultState;
use crate::vault_processor::handler::{Followup, Handler, Verbosity};
use crate::vault_processor::util::{Progress, list_candidates};
use arboard::Clipboard;
use clap::Args;
use mpw_core::path_manager::Search;
use mpw_core::vault::{
    EncryptionNoOp, FILE_EXTENSION as FE, TmpFileHandle, Vault, VaultError, VaultErrorStack,
};
use rustyline::Context;
use rustyline::completion::{Completer, extract_word};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;

pub struct EncDecCompleter<'v> {
    vault: &'v Vault,
    file_completer: FilenameCompleter,
    decryption: bool,
}

impl<'v> EncDecCompleter<'v> {
    pub fn new(vault: &'v Vault, decryption: bool) -> Self {
        Self {
            vault,
            file_completer: FilenameCompleter::new(),
            decryption,
        }
    }
}

impl<'v> Completer for EncDecCompleter<'v> {
    type Candidate = String;
    fn complete(
        &self,
        line: &str,
        pos: usize,
        ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Self::Candidate>)> {
        let (start, word) = extract_word(line, pos, None, |c| c.is_whitespace());
        if !line.split_whitespace().any(|s| s == "-p" || s == "--path") {
            let candidates = list_candidates(self.vault, Search::StartsWith(word), true)?;
            return Ok((start, candidates));
        }
        self.file_completer.complete(line, pos, ctx).map(|(s, c)| {
            (
                s,
                c.into_iter()
                    .filter(|s| {
                        PathBuf::from(s).is_dir()
                            || self.decryption
                                == (PathBuf::from(s).extension().is_some_and(|e| e == FE))
                    })
                    .collect(),
            )
        })
    }
}

#[derive(Debug, Args)]
#[command(about = "encrypt file system entries", long_about = None)]
pub struct Enc {
    #[arg(required = true)]
    names: Vec<String>,

    #[arg(short, long, default_value = "false")]
    path: bool,

    #[arg(short, long, default_value = "normal")]
    verbose: Verbosity,

    #[arg(short, long, default_value = "false")]
    recursive: bool,
}

#[derive(Debug, Args)]
#[command(about = "decrypt file system entries", long_about = None)]
pub struct Dec {
    #[arg(required = true)]
    names: Vec<String>,

    #[arg(short, long, default_value = "false")]
    path: bool,

    #[arg(short, long, default_value = "normal")]
    verbose: Verbosity,

    #[arg(short, long, default_value = "false")]
    recursive: bool,
}

pub fn print_error(err: VaultErrorStack, verbose: Verbosity) {
    if verbose == Verbosity::Quiet {
        return;
    }

    for e in err.errors {
        match e {
            VaultError::VaultLocked
            | VaultError::PasswordError(_)
            | VaultError::InvalidParameter(_) => {
                panic!("unexpected error {e:?}")
            }

            VaultError::Fatal(_) => {
                eprintln!("Critical error: {e}")
            }

            VaultError::PathManagerError(_) => println!("{e}"),

            VaultError::ItemSkipped(err) => match err {
                EncryptionNoOp::NotEncrypted(_) | EncryptionNoOp::AlreadyEncrypted(_) => {
                    if verbose == Verbosity::All {
                        println!("{err}");
                    }
                }

                EncryptionNoOp::ProtectedItem(_) | EncryptionNoOp::VaultItem { .. } => {
                    if verbose >= Verbosity::Normal {
                        println!("{err}");
                    }
                }
                EncryptionNoOp::OperationCancelled => {
                    println!("Operation cancelled by user");
                }
            },

            VaultError::IoError(_) | VaultError::CoreError(_) => {
                if verbose >= Verbosity::Normal {
                    println!("{e}");
                }
            }
        }
    }
}

/// Background worker that receives `TmpFileHandle`s and finalizes them sequentially.
/// This allows filesystem sync/rename/delete operations to run in parallel with vault crypto operations.
struct FinalizerWorker {
    tx: mpsc::Sender<TmpFileHandle>,
    _handle: thread::JoinHandle<()>,
}

impl FinalizerWorker {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel::<TmpFileHandle>();
        let handle = thread::spawn(move || {
            while let Ok(file_handle) = rx.recv() {
                if let Err(e) = file_handle.finalize() {
                    eprintln!("Failed to finalize file: {}", e);
                }
            }
        });
        Self {
            tx,
            _handle: handle,
        }
    }

    fn sender(&self) -> mpsc::Sender<TmpFileHandle> {
        self.tx.clone()
    }
}

trait FsHandler {
    fn process_file(
        &self,
        vault: &mut Vault,
        path: &Path,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack>;
    fn process_dir(
        &self,
        vault: &mut Vault,
        path: &Path,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack>;
    fn process_name(
        &self,
        vault: &mut Vault,
        name: &str,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack>;
    fn get_names(&self) -> &[String];
    fn is_path(&self) -> bool;
    fn get_verbosity(&self) -> Verbosity;
    fn is_recursive(&self) -> bool;
    fn get_name(&self) -> &str;

    fn process(&self, vault: &mut Vault, cancel_token: &AtomicBool) -> (VaultState, Followup) {
        let worker = FinalizerWorker::new();
        let finalizer = worker.sender();

        let mut process = |name| {
            if self.is_path() {
                let path = Path::new(name);
                if path.is_dir() && !self.is_recursive() {
                    println!("{name} is a directory. Use the recursive flag");
                    return Ok(());
                }
                if path.is_dir() {
                    self.process_dir(vault, path, cancel_token, &finalizer)
                } else {
                    self.process_file(vault, path, cancel_token, &finalizer)
                }
            } else {
                self.process_name(vault, name, cancel_token, &finalizer)
            }
        };

        println!("File {}ion in progress. Please wait...", self.get_name());
        for name in self.get_names() {
            if let Err(err) = process(name) {
                print_error(err, self.get_verbosity());
            }
        }

        (VaultState::Unlocked, Followup::None)
    }
}

impl FsHandler for Enc {
    fn process_file(
        &self,
        vault: &mut Vault,
        path: &Path,
        _cancel_token: &AtomicBool,
        _: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        vault.encrypt_file(path).map(|_| ()).map_err(|e| e.into())
    }

    fn process_dir(
        &self,
        vault: &mut Vault,
        path: &Path,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        let mut pb = Progress::new();
        let finalizer = finalizer.clone();
        vault.encrypt_directory(
            path,
            Some(move |h| finalizer.send(h).unwrap()),
            Some(|p: &Path, c, t| pb.update(p, c, t)),
            Some(cancel_token),
        )
    }

    fn process_name(
        &self,
        vault: &mut Vault,
        name: &str,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        let mut pb = Progress::new();
        let finalizer = finalizer.clone();
        vault.encrypt_by_name(
            name,
            Some(move |h| finalizer.send(h).unwrap()),
            Some(|p: &Path, c, t| pb.update(p, c, t)),
            Some(cancel_token),
        )
    }

    fn get_names(&self) -> &[String] {
        self.names.as_slice()
    }
    fn is_path(&self) -> bool {
        self.path
    }
    fn get_verbosity(&self) -> Verbosity {
        self.verbose.clone()
    }
    fn is_recursive(&self) -> bool {
        self.recursive
    }
    fn get_name(&self) -> &str {
        "encrypt"
    }
}

impl FsHandler for Dec {
    fn process_file(
        &self,
        vault: &mut Vault,
        path: &Path,
        _cancel_token: &AtomicBool,
        _: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        vault.decrypt_file(path).map(|_| ()).map_err(|e| e.into())
    }

    fn process_dir(
        &self,
        vault: &mut Vault,
        path: &Path,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        let mut pb = Progress::new();
        let finalizer = finalizer.clone();
        vault.decrypt_directory(
            path,
            Some(move |h| finalizer.send(h).unwrap()),
            Some(|p: &Path, c, t| pb.update(p, c, t)),
            Some(cancel_token),
        )
    }

    fn process_name(
        &self,
        vault: &mut Vault,
        name: &str,
        cancel_token: &AtomicBool,
        finalizer: &mpsc::Sender<TmpFileHandle>,
    ) -> Result<(), VaultErrorStack> {
        let mut pb = Progress::new();
        let finalizer = finalizer.clone();
        vault.decrypt_by_name(
            name,
            Some(move |h| finalizer.send(h).unwrap()),
            Some(|p: &Path, c, t| pb.update(p, c, t)),
            Some(cancel_token),
        )
    }

    fn get_names(&self) -> &[String] {
        self.names.as_slice()
    }
    fn is_path(&self) -> bool {
        self.path
    }
    fn get_verbosity(&self) -> Verbosity {
        self.verbose.clone()
    }
    fn is_recursive(&self) -> bool {
        self.recursive
    }
    fn get_name(&self) -> &str {
        "decrypt"
    }
}

impl Handler for Enc {
    fn handle(
        self,
        vault: &mut Vault,
        _: Option<&mut Clipboard>,
        cancel_token: &AtomicBool,
    ) -> (VaultState, Followup) {
        self.process(vault, cancel_token)
    }
}

impl Handler for Dec {
    fn handle(
        self,
        vault: &mut Vault,
        _: Option<&mut Clipboard>,
        cancel_token: &AtomicBool,
    ) -> (VaultState, Followup) {
        self.process(vault, cancel_token)
    }
}
