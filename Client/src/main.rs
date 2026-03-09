mod client;
mod gui;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let client = client::Client::new(); // או כל דרך לאתחל את ה-client שלך

    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "OniChat GUI",
        options,
        Box::new(|_cc| Box::new(gui::MyApp { client })),
    )
}