use crate::controls::list_box;
use crate::controls::list_box::{ItemId, ListBox};
use iced::widget::{button, container, row, space, text_input};
use iced::{Alignment, Element, Length};

#[derive(Debug, Clone)]
pub enum Message {
    ListBox(list_box::Message),
    AddPressed,
    RemovePressed,
    SearchChanged(String),
}

pub enum Event {
    ItemSelected(ItemId),
    DraftSelected(ItemId),
    RemoveRequested(ItemId),
    None,
}

pub struct EntryList<T: AsRef<str> + Default> {
    items: ListBox<T>,
    search: String,
}

impl<T: AsRef<str> + Default> EntryList<T> {
    pub fn new(items: impl IntoIterator<Item = T>) -> Self {
        Self {
            items: ListBox::new(items),
            search: String::new(),
        }
    }

    pub fn view<'a, M: Clone + 'a>(
        &'a self,
        details: impl FnOnce(bool) -> Element<'a, M>,
        message_wrapper: fn(Message) -> M,
    ) -> Element<'a, M> {
        container(
            iced::widget::column![
                container(
                    row![
                        text_input("Search", &self.search)
                            .width(Length::Fixed(300.0))
                            .on_input(move |s| message_wrapper(Message::SearchChanged(s))),
                        button("Add").on_press(message_wrapper(Message::AddPressed)),
                        button("Remove").on_press(message_wrapper(Message::RemovePressed))
                    ]
                    .spacing(10)
                )
                .align_x(Alignment::Start),
                row![
                    container(
                        self.items
                            .view(Some(|name: &str| name
                                .to_lowercase()
                                .contains(&self.search.to_lowercase())))
                            .map(move |msg| message_wrapper(Message::ListBox(msg)))
                    )
                    .width(Length::FillPortion(2)),
                    container(details(self.items.selected_item().is_some()))
                ]
                .spacing(20)
                .align_y(Alignment::Start)
            ]
            .spacing(10),
        )
        .padding(10)
        .into()
    }

    fn select_new(&mut self, id: ItemId) {
        self.search = "".into();
        self.items.select(id);
    }

    pub fn update(&mut self, message: Message) -> Event {
        match message {
            Message::ListBox(msg) => {
                self.items.update(msg);
                self.items
                    .selected_item()
                    .map_or(Event::None, |(id, name)| Event::ItemSelected(id))
            }
            Message::AddPressed => {
                let id = self
                    .items
                    .get_empty()
                    .unwrap_or_else(|| self.items.add_item(T::default()));
                self.select_new(id);
                Event::DraftSelected(id)
            }
            Message::RemovePressed => self
                .items
                .selected_item()
                .map_or_else(|| Event::None, |(id, name)| Event::RemoveRequested(id)),
            Message::SearchChanged(search) => {
                self.search = search;
                Event::None
            }
        }
    }

    pub fn selected_item(&self) -> Option<(ItemId, &T)> {
        self.items.selected_item()
    }

    pub fn update_entry(&mut self, id: ItemId, item: T) {
        self.items.update_entry(id, item);
    }

    pub fn unselect(&mut self) {
        self.items.unselect();
    }

    pub fn get_item(&self, id: ItemId) -> Option<&T> {
        self.items.get_item(id)
    }

    pub fn remove_entry(&mut self, id: ItemId) {
        self.items.remove_entry(id);
    }

    pub fn set_content(&mut self, content: Vec<T>) {
        self.items.set_content(content);
    }
}

pub fn visible_if_selected<'a, M: 'a>(
    element: Element<'a, M>,
) -> impl FnOnce(bool) -> Element<'a, M> {
    move |visible| {
        if visible {
            container(element)
        } else {
            container(space()).width(Length::FillPortion(1))
        }
        .into()
    }
}
