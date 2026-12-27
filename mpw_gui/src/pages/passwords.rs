use crate::controls::entry_list::{EntryList, Event, visible_if_selected};
use crate::controls::list_box::ItemId;
use crate::controls::pw_details::PasswordDetails;
use crate::controls::{entry_list, pw_details};
use crate::dialogs::base::DialogStack;
use crate::dialogs::confirmation::{ConfirmationDialog, DialogResult};
use crate::dialogs::message::MessageDialog;
use crate::pages::page::PageMessage;
use crate::util::vault_handler::VaultHandler;
use crate::{dialogs, no_op};
use iced::widget::container;
use iced::{Element, Length, Task};
use mpw_core::path_manager::Search;
use secure_string::SecureString;

#[derive(Clone)]
pub enum Message {
    List(entry_list::Message),
    PwInfo(pw_details::Message),
    PwRetrieved(Result<(String, SecureString, Option<String>), MessageDialog>),
    PwUpdated(Result<(ItemId, String), MessageDialog>),
    PwDeleted(Result<(), MessageDialog>),
    PwListRetrieved(Result<Vec<String>, MessageDialog>),
}

#[derive(Debug, Clone)]
enum ConfirmedAction {
    Update(ItemId, String),
    Remove(ItemId, String),
    None,
}

pub struct Passwords {
    vault_handler: VaultHandler,
    pw_list: EntryList<String>,
    pw_info: PasswordDetails,
    confirmation_action: ConfirmedAction,
}

impl Passwords {
    pub fn new(vault_handler: VaultHandler) -> (Self, Task<Result<Vec<String>, MessageDialog>>) {
        let task = vault_handler.run_task(
            |v| {
                v.list_passwords(Search::None)
                    .map(|v| v.into())
                    .map_err(|e| e.into())
            },
            None,
            |res| res,
        );
        (
            Passwords {
                vault_handler,
                pw_list: EntryList::new(vec![]),
                pw_info: PasswordDetails::new(),
                confirmation_action: ConfirmedAction::None,
            },
            task,
        )
    }

    pub fn view(&self) -> Element<'_, Message> {
        let list_column = self.pw_list.view(
            visible_if_selected(self.pw_info.view().map(Message::PwInfo)),
            Message::List,
        );
        container(list_column)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    pub fn update(&mut self, message: Message) -> PageMessage<Message> {
        match message {
            Message::List(msg) => match self.pw_list.update(msg) {
                Event::ItemSelected(id) => {
                    if let Some(name) = self.pw_list.get_item(id) {
                        if name == "" {
                            self.pw_info.update_info("".into(), "".into(), "".into());
                        } else {
                            return Ok((
                                None,
                                dialogs![],
                                self.spawn_retrieve_pw_task(name.clone()),
                            ));
                        }
                    }
                }
                Event::DraftSelected(_) => {
                    self.pw_info.update_info("".into(), "".into(), "".into());
                }
                Event::RemoveRequested(id) => {
                    if let Some(name) = self.pw_list.get_item(id) {
                        if name == "" {
                            self.pw_list.remove_entry(id);
                        } else {
                            self.confirmation_action = ConfirmedAction::Remove(id, name.clone());
                            return ConfirmationDialog::new_request(
                                format!("Do you really want to delete the password '{name}'?"),
                                false,
                            );
                        }
                    }
                }
                Event::None => {}
            },
            Message::PwRetrieved(res) => {
                let (name, pw, login) = res?;
                self.pw_info
                    .update_info(name, pw, login.unwrap_or_default());
            }
            Message::PwInfo(msg) => {
                let (pw_updated, task) = self.pw_info.update(msg);
                let mut task = task.map(Message::PwInfo);
                let mut dialog = DialogStack::default();
                if pw_updated && let Some((id, name)) = self.pw_list.selected_item() {
                    if name == "" {
                        task = task.chain(self.spawn_update_pw_task(id, name.into()));
                    } else {
                        self.confirmation_action = ConfirmedAction::Update(id, name.into());
                        dialog.push(
                            ConfirmationDialog::new(
                                "Please confirm that you want to update the password.".into(),
                                false,
                            )
                            .into(),
                        );
                    }
                }

                return Ok((None, dialog, task));
            }
            Message::PwUpdated(res) => {
                let (id, new_name) = res?;
                self.pw_list.update_entry(id, new_name);
            }
            Message::PwDeleted(res) => {
                res?;
            }
            Message::PwListRetrieved(res) => {
                self.pw_list.set_content(res?);
            }
        }
        no_op!()
    }

    fn spawn_retrieve_pw_task(&self, name: String) -> Task<Message> {
        self.vault_handler.run_task(
            move |v| {
                let (pw, login) = v.retrieve_password(&name)?;
                Ok((name, pw, login))
            },
            None,
            Message::PwRetrieved,
        )
    }

    fn spawn_update_pw_task(&self, id: ItemId, orig_name: String) -> Task<Message> {
        let is_new_pw = orig_name == "";
        let new_name = self.pw_info.get_name().to_string();
        let pw = self.pw_info.get_pw().clone();
        let vault_handler = self.vault_handler.clone();
        let login = if self.pw_info.get_login().is_empty() {
            None
        } else {
            Some(self.pw_info.get_login().to_string())
        };
        Task::perform(
            async move {
                if orig_name != new_name && !is_new_pw {
                    vault_handler
                        .run_async(
                            |v| v.rename_password(&orig_name, &new_name),
                            Some(&orig_name),
                        )
                        .await?;
                }

                vault_handler
                    .run_async(
                        |v| v.write_password(&new_name, pw, login, !is_new_pw),
                        Some(&new_name),
                    )
                    .await?;
                Ok((id, new_name))
            },
            Message::PwUpdated,
        )
    }

    fn spawn_remove_pw_task(&mut self, id: ItemId, name: String) -> Task<Message> {
        let name_clone = name.clone();
        let task = self.vault_handler.run_task(
            move |v| v.delete_password(&name_clone).map_err(|e| e.into()),
            Some(&name),
            Message::PwDeleted,
        );
        self.pw_list.remove_entry(id);
        task
    }

    pub fn handle_escape(&mut self) {
        self.pw_list.unselect();
        self.pw_info.clear();
    }

    pub fn handle_shutdown(&mut self) {
        self.pw_list.unselect();
        self.pw_info.clear();
    }

    pub fn handle_ctrl_c(&mut self) -> PageMessage<Message> {
        use iced::clipboard;
        if self.pw_list.selected_item().is_none() {
            return no_op!();
        }

        Ok((
            None,
            dialogs![],
            clipboard::write(self.pw_info.get_pw().unsecure().to_string()).chain(
                clipboard::write_primary(self.pw_info.get_login().to_string()), // TODO Windows??
            ),
        ))
    }

    pub fn react_to_dialog(&mut self, res: DialogResult) -> Task<Message> {
        let action = std::mem::replace(&mut self.confirmation_action, ConfirmedAction::None);
        if matches!(res, DialogResult::Yes) {
            match action {
                ConfirmedAction::Update(id, name) => self.spawn_update_pw_task(id, name),
                ConfirmedAction::Remove(id, name) => self.spawn_remove_pw_task(id, name),
                ConfirmedAction::None => Task::none()
            }
        } else {
            Task::none()
        }
    }
}
