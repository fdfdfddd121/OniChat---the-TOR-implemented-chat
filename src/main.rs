mod bridge;
mod app;
mod screens;
mod theme;

use crate::app::OniChat;

fn main() -> iced::Result {
	iced::application(OniChat::new, OniChat::update, OniChat::view)
		.title(OniChat::title)
		.theme(OniChat::theme)
		.subscription(OniChat::subscription)
		.resizable(true)
		.run()
}