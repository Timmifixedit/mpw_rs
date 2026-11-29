mod add;
mod completers;
mod handler;
mod list;
mod load;
mod mv;
mod remove;

use crate::command_processor::CommandProcessor;
use crate::print_if_error;
use crate::vault_loader::completers::CompleterImpl;
use crate::vault_processor::VaultProcessor;
use add::Add;
use clap::{Parser, Subcommand};
use handler::{Followup, Handler, SecretHandler};
use list::List;
use load::Load;
use mpw_core::config::get_config_path;
use mpw_core::path_manager::PathManager;
use mv::Move;
use remove::Remove;
use rustyline::Context;
use rustyline::completion::Completer;
use secure_string::SecureString;
use std::fmt::{Display, Formatter};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub enum LoaderState {
    Select,
    Loaded(VaultProcessor),
    Secret,
}

impl Display for LoaderState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            LoaderState::Select => write!(f, "Select"),
            LoaderState::Loaded(_) => write!(f, "Loaded"),
            LoaderState::Secret => write!(f, "Secret"),
        }
    }
}

#[derive(Debug, Subcommand)]
enum LoaderCommand {
    #[command(name = "add")]
    Add(Add),
    #[command(name = "rm")]
    Remove(Remove),
    #[command(name = "ls")]
    List(List),
    #[command(name = "load")]
    Load(Load),
    #[command(name = "mv")]
    Move(Move),
}

#[derive(Debug, Parser)]
#[command(no_binary_name = true)]
#[cfg(not(feature = "clap_colors"))]
#[command(color = clap::ColorChoice::Never)]
struct LoaderCli {
    #[command(subcommand)]
    cmd: LoaderCommand,
}

#[derive(Debug, Parser)]
#[command(no_binary_name = true)]
#[cfg(feature = "clap_colors")]
#[command(color = clap::ColorChoice::Auto)]
struct LoaderCli {
    #[command(subcommand)]
    cmd: LoaderCommand,
}

impl Handler for LoaderCommand {
    fn handle(
        self,
        entries: &mut PathManager,
        cancel_token: &Arc<AtomicBool>,
    ) -> (LoaderState, Followup) {
        match self {
            LoaderCommand::Add(args) => args.handle(entries, cancel_token),
            LoaderCommand::Remove(args) => args.handle(entries, cancel_token),
            LoaderCommand::List(args) => args.handle(entries, cancel_token),
            LoaderCommand::Load(args) => args.handle(entries, cancel_token),
            LoaderCommand::Move(args) => args.handle(entries, cancel_token),
        }
    }
}

impl Handler for LoaderCli {
    fn handle(
        self,
        entries: &mut PathManager,
        cancel_token: &Arc<AtomicBool>,
    ) -> (LoaderState, Followup) {
        self.cmd.handle(entries, cancel_token)
    }
}

pub struct VaultLoader {
    entries: PathManager,
    process_secret: Option<SecretHandler>,
    state: LoaderState,
    cancel_token: Arc<AtomicBool>,
}

impl VaultLoader {
    pub fn set_followup(&mut self, followup: Followup) {
        match followup {
            Followup::Secret(s) => {
                self.process_secret = Some(s);
            }
            Followup::None => {}
        }
    }
}

impl VaultLoader {
    pub fn new(cancel_token: Arc<AtomicBool>) -> VaultLoader {
        let mut entries = get_config_path().map_or_else(
            |err| {
                eprintln!(
                    "Could not get config path: '{}'. You won't be able to save your vault locations", err
                );
                PathManager::default()
            },
            |path| {
                PathManager::load(&path).unwrap_or_else(|e| {
                    eprintln!("Could not load config file: {}", e);
                    PathManager::default()
                })
            },
        );

        let mut state = LoaderState::Select;
        let mut secret_handler = Followup::None;
        if let Some(default_vault) = entries.get_default() {
            let load = Load::new(default_vault);
            (state, secret_handler) = load.handle(&mut entries, &cancel_token);
        }

        VaultLoader {
            entries,
            process_secret: match secret_handler {
                Followup::Secret(handler) => Some(handler),
                Followup::None => None,
            },
            state,
            cancel_token,
        }
    }
}

impl Drop for VaultLoader {
    fn drop(&mut self) {
        let serialized = self.entries.to_json().expect("Serialization failed");
        let config = get_config_path().ok();
        if config.is_none() {
            eprintln!("Could not save config file");
            return;
        }

        print_if_error!(
            {
                let mut file = std::fs::File::create(config.unwrap())?;
                file.write_all(serialized.as_bytes())?;
                Ok::<_, std::io::Error>(())
            },
            "Could not save config file: "
        );
    }
}

impl Completer for VaultLoader {
    type Candidate = String;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Self::Candidate>)> {
        if let LoaderState::Loaded(vp) = &self.state {
            return vp.complete(line, pos, ctx);
        }

        CompleterImpl::new(&self.entries).complete(line, pos, ctx)
    }
}

impl CommandProcessor for VaultLoader {
    fn process_command(&mut self, command: &str) {
        if let LoaderState::Secret = self.state {
            panic!("Invalid state {}", self.state);
        }

        if let LoaderState::Loaded(vp) = &mut self.state {
            vp.process_command(command);
            return;
        }

        let args = match shlex::split(command) {
            Some(args) => args,
            None => {
                println!("Invalid command syntax. Did you forget a quote?");
                return;
            }
        };

        let parsed = match LoaderCli::try_parse_from(args) {
            Ok(cli) => cli,
            Err(e) => {
                e.print().expect("Failed to print error");
                return;
            }
        };

        let (state, followup) = parsed.handle(&mut self.entries, &self.cancel_token);
        self.state = state;
        self.set_followup(followup);
    }

    fn process_raw(&mut self, command: &str) {
        if let LoaderState::Loaded(vp) = &mut self.state {
            vp.process_raw(command);
            return;
        }

        panic!("Invalid state {}", self.state);
    }

    fn process_secret(&mut self, secret: SecureString) {
        if let LoaderState::Loaded(vp) = &mut self.state {
            vp.process_secret(secret);
            return;
        }

        if let LoaderState::Secret = self.state {
            let handler = self.process_secret.take().expect("No secret handler set");
            let (state, followup) = handler(secret);
            self.state = state;
            self.set_followup(followup);
        } else {
            panic!("Invalid state {}", self.state);
        }
    }

    fn require_secret(&self) -> bool {
        match &self.state {
            LoaderState::Select => false,
            LoaderState::Loaded(vp) => vp.require_secret(),
            LoaderState::Secret => true,
        }
    }

    fn require_raw(&self) -> bool {
        match &self.state {
            LoaderState::Loaded(vp) => vp.require_raw(),
            _ => false,
        }
    }

    fn handle_cancel(&mut self) {
        match &mut self.state {
            LoaderState::Select => {}
            LoaderState::Loaded(vp) => {
                vp.handle_cancel();
                if vp.is_locked() {
                    self.state = LoaderState::Select;
                    self.process_secret = None;
                }
            }
            LoaderState::Secret => {
                self.state = LoaderState::Select;
                self.process_secret = None;
            }
        }
    }

    fn handle_shutdown(&mut self) {
        if let LoaderState::Loaded(vp) = &mut self.state {
            vp.handle_shutdown();
        }

        self.state = LoaderState::Select;
    }
}
