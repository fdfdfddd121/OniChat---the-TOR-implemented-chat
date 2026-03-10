mod bridge;
mod app;
mod screens;
mod theme;

use iced::{Application, Settings};

fn main() -> iced::Result {
    app::OniChat::run(Settings {
        window: iced::window::Settings {
            size: (920, 660),
            min_size: Some((700, 500)),
            ..Default::default()
        },
        ..Default::default()
    })
}