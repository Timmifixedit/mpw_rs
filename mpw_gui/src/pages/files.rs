use crate::controls::entry_list::{EntryList, Event, visible_if_selected};
use crate::controls::file_progress_panel::FileProgressList;
use crate::controls::path_entry_details::PathEntryDetails;
use crate::controls::{entry_list, file_progress_panel, path_entry_details};
use crate::dialogs::base::DialogStack;
use crate::pages::page::PageMessage;
use crate::util::path_manager_entry::PathManagerEntry;
use crate::util::vault_handler::VaultHandler;
use crate::{dialogs, no_op};
use iced::widget::{column, container};
use iced::{Element, Length, Task};

#[derive(Debug, Clone)]
pub enum Message {
    List(entry_list::Message),
    Details(path_entry_details::Message),
    Progress(file_progress_panel::Message),
}

pub struct FilesPage {
    vault_handler: VaultHandler,
    file_list: EntryList<PathManagerEntry>,
    file_info: PathEntryDetails,
    progress_panel: FileProgressList,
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
                Event::RemoveRequested(_) => {}
                Event::None => {}
            },
            Message::Details(msg) => match self.file_info.update(msg) {
                true => {}
                false => {}
            },
            Message::Progress(msg) => {
                return self
                    .progress_panel
                    .update(msg)
                    .map_or(no_op!(), |err| Err(err));
            }
        }
        no_op!()
    }
}
