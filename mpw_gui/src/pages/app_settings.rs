use crate::controls::entry_list::{EntryList, Event};
use crate::controls::list_box::ItemId;
use crate::controls::vault_details;
use crate::controls::vault_details::VaultDetailsView;
use crate::controls::entry_list;
use crate::dialogs::base::DialogStack;
use crate::dialogs::confirmation::{ConfirmationDialog, DialogResult};
use crate::dialogs::message::{MessageDialog, MessageType};
use crate::pages::login::LoginPage;
use crate::pages::page::{Page, PageMessage};
use crate::{dialogs, no_op, pages};
use iced::Element;
use iced::Task;
use iced::widget::{button, column, container};
use iced::Length;
use mpw_core::config::get_config_path;
use mpw_core::path_manager::PathManager;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone)]
pub enum Message {
    List(entry_list::Message),
    DetailView(vault_details::Message),
    SaveCompleted(Result<(), MessageDialog>),
    ClosePressed,
    Focus(pages::login::Message),
}

pub struct AppSettingsPage {
    vault_entries: Arc<RwLock<PathManager>>,
    config_file_mutex: Arc<Mutex<()>>,
    vaults: EntryList,
    vault_item_detail: VaultDetailsView,
}

impl AppSettingsPage {
    pub fn new(vault_entries: PathManager) -> Self {
        let vaults = EntryList::new(vault_entries.names().map(|s| s.to_string()));
        Self {
            vault_entries: Arc::new(vault_entries.into()),
            config_file_mutex: Arc::new(().into()),
            vaults,
            vault_item_detail: VaultDetailsView::new(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let list_column = self.vaults.view(
            self.vault_item_detail.view().map(Message::DetailView),
            Message::List,
        );
        container(column![
            container(list_column)
                .width(Length::Fill)
                .height(Length::Fill),
            container(button("Done").on_press(Message::ClosePressed)).padding(10)
        ])
        .into()
    }

    fn save_entries(&mut self) -> Task<Message> {
        let vault_entries = self.vault_entries.clone();
        let mutex = self.config_file_mutex.clone();
        Task::perform(
            async move {
                let path = get_config_path()
                    .map_err(|msg| MessageDialog::new(msg, MessageType::Error))?
                    .as_path()
                    .to_owned();
                let _guard = mutex.lock().expect("config file lock poisoned");
                vault_entries
                    .read()
                    .expect("path manager lock poisoned")
                    .save(&path)
                    .map_err(|err| MessageDialog::new(err.to_string(), MessageType::Error))
            },
            Message::SaveCompleted,
        )
    }

    pub fn update(&mut self, message: Message) -> PageMessage<Message> {
        match message {
            Message::List(msg) => {
                match self.vaults.update(msg) {
                    Event::ItemSelected(_, name) => {
                        self.vault_item_detail.update_info(
                            name.clone(),
                            self.vault_entries
                                .read()
                                .expect("path manager lock poisoned")
                                .get(&name)
                                .unwrap_or(Path::new(""))
                                .to_owned(),
                            self.vault_entries
                                .read()
                                .expect("path manager lock poisoned")
                                .is_default(&name),
                        );
                    }
                    Event::DraftSelected(_) => {
                        self.vault_item_detail
                            .update_info("".into(), "".into(), false);
                    }
                    Event::RemoveRequested(id, name) => {
                        return if name == "" {
                            Ok((None, dialogs![], self.remove_entry(id)))
                        } else {
                            ConfirmationDialog::new_request(
                                //TODO id
                                format!("Remove vault entry '{name}'?").into(),
                                false,
                            )
                        };
                    }
                    Event::None => {}
                }
            }
            Message::ClosePressed => {
                let (page, error, task) = LoginPage::new();
                return Ok((Some(Page::Login(page)), error, task.map(Message::Focus)));
            }
            Message::DetailView(msg) => {
                if self.vault_item_detail.update(msg) {
                    let (id, orig_name) = self.vaults.selected_item().expect("No selected item");
                    if orig_name == self.vault_item_detail.get_name() {
                        self.vault_entries
                            .write()
                            .expect("path manager lock poisoned")
                            .update(orig_name, self.vault_item_detail.get_path().into())?;
                        self.vault_entries
                            .write()
                            .expect("path manager lock poisoned")
                            .update_default(orig_name, self.vault_item_detail.is_default())?;
                    } else {
                        self.vault_entries
                            .write()
                            .expect("path manager lock poisoned")
                            .add(
                                self.vault_item_detail.get_name().to_string(),
                                self.vault_item_detail.get_path().into(),
                                self.vault_item_detail.is_default(),
                            )?;
                        self.vault_entries
                            .write()
                            .expect("path manager lock poisoned")
                            .remove(orig_name);
                        self.vaults
                            .update_entry(id, self.vault_item_detail.get_name().to_string());
                    }
                    return Ok((None, dialogs![], self.save_entries()));
                }
            }
            Message::SaveCompleted(res) => {
                res?;
            }
            Message::Focus(_) => {}
        }
        no_op!()
    }

    pub fn handle_escape(&mut self) {
        self.vaults.unselect();
    }

    fn remove_entry(&mut self, id: ItemId) -> Task<Message> {
        let need_write = self
            .vaults
            .get_item(id)
            .is_some_and(|name| !name.is_empty());
        if let Some(name) = self.vaults.get_item(id) {
            self.vault_entries
                .write()
                .expect("path manager lock poisoned")
                .remove(name);
        }

        self.vaults.remove_entry(id);
        if need_write {
            self.save_entries()
        } else {
            Task::none()
        }
    }

    pub fn react_to_dialog(&mut self, res: DialogResult) -> Task<Message> {
        if matches!(res, DialogResult::Yes)
            && let Some((id, _)) = self.vaults.selected_item()
        //TODO
        {
            self.remove_entry(id)
        } else {
            Task::none()
        }
    }
}
