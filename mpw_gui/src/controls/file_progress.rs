use crate::dialogs::message::{MessageDialog, MessageDialogContent, MessageType};
use iced::Element;
use iced::widget::container::bordered_box;
use iced::widget::{button, column, container, progress_bar, space, text};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum Message {
    ProgressReported(Progress),
    CancelPressed,
    ClosePressed,
}

#[derive(Debug, Clone)]
pub enum Progress {
    Update(FileProgress),
    Finished(Result<(), MessageDialogContent>),
}

impl Default for Progress {
    fn default() -> Self {
        Self::Update(FileProgress::default())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileProgress {
    current_file: PathBuf,
    n_completed: usize,
    total: usize,
}

impl FileProgress {
    pub fn new(path: &Path, n_completed: usize, total: usize) -> Self {
        Self {
            current_file: path.to_path_buf(),
            n_completed,
            total,
        }
    }
}

enum Status {
    Running,
    Finished(bool, String),
}

pub enum Event {
    None,
    RequestClose(Option<MessageDialog>),
}

pub struct FileProgressPanel {
    pub job_name: String,
    progress: FileProgress,
    status: Status,
    error: Option<MessageDialog>,
}

impl FileProgressPanel {
    pub fn new(job_name: String) -> Self {
        Self {
            job_name,
            progress: FileProgress::default(),
            status: Status::Running,
            error: None,
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        container(
            column![
                text(&self.job_name),
                progress_bar(
                    0.0..=100.0,
                    self.progress.n_completed as f32 / self.progress.total as f32 * 100.0
                ),
                match &self.status {
                    Status::Running => text(self.progress.current_file.to_string_lossy()),
                    Status::Finished(_, status) => text(format!("Finished {status}")),
                },
                match &self.status {
                    Status::Running => container(button("Cancel").on_press(Message::CancelPressed)),
                    Status::Finished(is_err, _) => container(
                        button(if *is_err { "Info" } else { "Close" })
                            .on_press(Message::ClosePressed)
                    ),
                    _ => container(space()),
                }
            ]
            .spacing(10)
            .padding(10),
        )
        .style(bordered_box)
        .into()
    }

    pub fn update(&mut self, message: Message) -> Event {
        match message {
            Message::ProgressReported(progress) => match progress {
                Progress::Update(p) => {
                    self.progress = p;
                    Event::None
                }
                Progress::Finished(res) => match res {
                    Ok(_) => {
                        self.status = Status::Finished(false, "".into());
                        Event::RequestClose(None)
                    }
                    Err(dialog) => {
                        let text = match dialog.m_type {
                            MessageType::Info => "successfully",
                            MessageType::Warning => "with warnings",
                            MessageType::Error => "with errors",
                        };
                        self.status = Status::Finished(true, text.into());
                        self.error = Some(dialog.into());
                        Event::None
                    }
                },
            },
            Message::CancelPressed => Event::RequestClose(None),
            Message::ClosePressed => Event::RequestClose(self.error.clone()),
        }
    }
}
