use crate::controls::file_progress;
use crate::controls::file_progress::{Event, FileProgressPanel};
use crate::controls::list_box::ItemId;
use crate::dialogs::message::MessageDialog;
use iced::Element;
use iced::widget::{column, scrollable};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub enum Message {
    Panel(ItemId, file_progress::Message),
}

#[derive(Default)]
pub struct FileProgressList {
    jobs: BTreeMap<ItemId, FileProgressPanel>,
}

impl FileProgressList {
    pub fn view(&self) -> Element<'_, Message> {
        scrollable(
            column(
                self.jobs
                    .iter()
                    .map(|(id, panel)| panel.view().map(|msg| Message::Panel(*id, msg))),
            )
            .spacing(10),
        )
        .into()
    }

    pub fn update(&mut self, message: Message) -> Option<MessageDialog> {
        match message {
            Message::Panel(id, msg) => {
                if !self.jobs.contains_key(&id) {
                    return None;
                }

                match self.jobs.get_mut(&id).unwrap().update(msg) {
                    Event::None => None,
                    Event::RequestClose(err) => {
                        self.jobs.remove(&id);
                        err
                    }
                }
            }
        }
    }

    pub fn new_job(&mut self, job_name: String) -> ItemId {
        let id = ItemId::unique();
        self.jobs.insert(id, FileProgressPanel::new(job_name));
        id
    }
}

pub fn progress_message(id: ItemId, progress: file_progress::Progress) -> Message {
    Message::Panel(id, file_progress::Message::ProgressReported(progress))
}
