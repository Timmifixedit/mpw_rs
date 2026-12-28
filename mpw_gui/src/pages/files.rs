use crate::controls::entry_list::{EntryList, Event, visible_if_selected};
use crate::controls::file_progress::FileProgress;
use crate::controls::file_progress_panel::{FileProgressList, progress_message};
use crate::controls::list_box::ItemId;
use crate::controls::path_entry_details::PathEntryDetails;
use crate::controls::{entry_list, file_progress, file_progress_panel, path_entry_details};
use crate::dialogs::base::DialogStack;
use crate::dialogs::confirmation::{ConfirmationDialog, DialogResult};
use crate::pages::page::PageMessage;
use crate::util::path_manager_entry::PathManagerEntry;
use crate::util::vault_handler::VaultHandler;
use crate::{dialogs, no_op};
use file_progress::Progress;
use iced::widget::{column, container};
use iced::{Element, Length, Task};
use mpw_core::vault::{TmpFileHandle, Vault, VaultErrorStack};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone)]
pub enum Message {
    List(entry_list::Message),
    Details(path_entry_details::Message),
    Progress(file_progress_panel::Message),
}

enum ConfirmationAction {
    None,
    Update(ItemId, PathManagerEntry),
    Remove(ItemId, String),
}

enum FileOp {
    Encrypt,
    Decrypt,
    Release,
    Update(PathBuf),
}

impl FileOp {
    fn run<F, P>(
        self,
        vault: &mut Vault,
        name: &str,
        finalizer: Option<F>,
        progress: Option<P>,
        cancel_token: Option<&AtomicBool>,
    ) -> Result<(), VaultErrorStack>
    where
        F: FnMut(TmpFileHandle),
        P: FnMut(&Path, usize, usize),
    {
        match self {
            FileOp::Encrypt => vault.encrypt_by_name(name, finalizer, progress, cancel_token),
            FileOp::Decrypt => vault.decrypt_by_name(name, finalizer, progress, cancel_token),
            FileOp::Release => vault.remove_fs_entry(name, finalizer, progress, cancel_token),
            FileOp::Update(new_path) => {
                vault.update_fs_entry(name, new_path, finalizer, progress, cancel_token)
            }
        }
    }

    fn description(&self, job_name: &str) -> String {
        match self {
            FileOp::Encrypt => format!("Encrypting {}", job_name),
            FileOp::Decrypt => format!("Decrypting {}", job_name),
            FileOp::Release => format!("Releasing {}", job_name),
            FileOp::Update(_) => format!("Releasing previous items of {}", job_name),
        }
    }
}

pub struct FilesPage {
    vault_handler: VaultHandler,
    file_list: EntryList<PathManagerEntry>,
    file_info: PathEntryDetails,
    progress_panel: FileProgressList,
    confirmation_action: ConfirmationAction,
}

impl FilesPage {
    pub fn new(vault_handler: VaultHandler) -> Self {
        let file_list =
            vault_handler.blocking_operation(|v| {
                EntryList::new(v.get_file_list().iter().map(move |(name, path)| {
                    PathManagerEntry::new(name.clone(), path.clone(), false)
                }))
            });
        Self {
            vault_handler,
            file_list,
            file_info: PathEntryDetails::new(),
            progress_panel: FileProgressList::default(),
            confirmation_action: ConfirmationAction::None,
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let details_panel = |item_selected| {
            column![
                container(visible_if_selected(
                    self.file_info.view(false).map(Message::Details)
                )(item_selected))
                .height(Length::FillPortion(1)),
                container(self.progress_panel.view().map(Message::Progress))
                    .height(Length::FillPortion(2)),
            ]
            .into()
        };

        let list_column = self.file_list.view(details_panel, Message::List);
        container(list_column)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    pub fn update(&mut self, message: Message) -> PageMessage<Message> {
        match message {
            Message::List(msg) => match self.file_list.update(msg) {
                Event::ItemSelected(id) => {
                    if let Some(entry) = self.file_list.get_item(id).cloned() {
                        self.file_info.update_from_info(entry);
                    }
                }
                Event::DraftSelected(_) => {
                    self.file_info.update_from_info(PathManagerEntry::default());
                }
                Event::RemoveRequested(id) => {
                    let entry = self.file_list.get_item(id).expect("no selected item");
                    let msg = format!(
                        "Removing '{}' will decrypt '{}'. Do you want to proceed?",
                        entry.name,
                        entry.path.display()
                    );
                    self.confirmation_action = ConfirmationAction::Remove(id, entry.name.clone());
                    return ConfirmationDialog::new_request(msg, false);
                }
                Event::None => {}
            },
            Message::Details(msg) => {
                if self.file_info.update(msg) {
                    let (id, original) = self.file_list.selected_item().expect("no selected Item");
                    if original == &PathManagerEntry::default() {
                        self.vault_handler.blocking_operation_mut(|v| {
                            v.add_fs_entry(
                                self.file_info.get_path().to_path_buf(),
                                self.file_info.get_name().to_string(),
                            )
                        })?;

                        self.file_list.update_entry(id, self.file_info.to_entry());
                        return no_op!();
                    }

                    let original = original.clone();
                    let is_rename = original.name != self.file_info.get_name();
                    let is_path_change = original.path != self.file_info.get_path();
                    self.vault_handler.blocking_operation(|v| {
                        v.get_file_list().check_data(
                            if is_rename {
                                Some(self.file_info.get_name())
                            } else {
                                None
                            },
                            if is_path_change {
                                Some(self.file_info.get_path())
                            } else {
                                None
                            },
                        )
                    })?;
                    if is_rename {
                        self.vault_handler.blocking_operation_mut(|v| {
                            v.rename_fs_entry(&original.name, self.file_info.get_name().to_string())
                        })?;
                        self.file_list.update_entry(id, self.file_info.to_entry());
                    }

                    if is_path_change {
                        self.confirmation_action =
                            ConfirmationAction::Update(id, self.file_info.to_entry());
                        return ConfirmationDialog::new_request(
                            format!(
                                "You are changing the protected item. This will decrypt '{}'",
                                original.path.display()
                            ),
                            false,
                        );
                    }
                }
            }
            Message::Progress(msg) => {
                return self
                    .progress_panel
                    .update(msg)
                    .map_or(no_op!(), |err| Err(err));
            }
        }
        no_op!()
    }

    fn spawn_file_task(&mut self, entry_name: String, operation: FileOp) -> Task<Message> {
        let job_id = self
            .progress_panel
            .new_job(operation.description(&entry_name));
        let name_clone = entry_name.clone();
        self.vault_handler.run_heavy_task_with_progress(
            move |v, progress| {
                let mut handles = Vec::new();
                let res = operation.run(
                    v,
                    &entry_name,
                    Some(|h| handles.push(h)),
                    Some(|p: &Path, c, t| {
                        progress.send_replace(Progress::Update(FileProgress::new(p, c, t)));
                    }),
                    None, // TODO
                );
                let mut errors = res.err().unwrap_or_default();
                for h in handles {
                    let _ = errors.add_if_error(h.finalize());
                }
                progress.send_replace(Progress::Finished(if errors.empty() {
                    Ok(())
                } else {
                    Err(errors.into())
                }));
            },
            Some(&name_clone),
            move |prgrs| Message::Progress(progress_message(job_id, prgrs)),
        )
    }

    pub fn react_to_dialog(&mut self, res: DialogResult) -> Task<Message> {
        let action = std::mem::replace(&mut self.confirmation_action, ConfirmationAction::None);
        if matches!(res, DialogResult::Yes) {
            match action {
                ConfirmationAction::None => Task::none(),
                ConfirmationAction::Update(id, new_entry) => {
                    let new_path = new_entry.path.clone();
                    let name = new_entry.name.clone();
                    self.file_list.update_entry(id, new_entry);
                    self.spawn_file_task(name, FileOp::Update(new_path))
                }
                ConfirmationAction::Remove(id, name) => {
                    self.file_list.remove_entry(id);
                    self.spawn_file_task(name, FileOp::Release)
                }
            }
        } else {
            Task::none()
        }
    }
}
