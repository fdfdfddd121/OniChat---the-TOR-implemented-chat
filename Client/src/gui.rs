use eframe::egui;
use tokio::runtime::Runtime;
use crate::client::Client; // הקוד של ה-Client שלך

pub struct MyApp {
    client: Client,
    rt: Runtime,                 // runtime כדי להריץ async בפנים
    log_messages: Vec<String>,    // שורות טקסט שיופיעו במסך
}

impl MyApp {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            rt: Runtime::new().unwrap(),
            log_messages: Vec::new(),
        }
    }

    // פונקציה להוספת שורה ללוג
    fn log(&mut self, text: impl Into<String>) {
        self.log_messages.push(text.into());
        if self.log_messages.len() > 20 {
            self.log_messages.remove(0);
        }
    }

    // פונקציה לרוץ async בתוך ה-runtime
    fn spawn_async<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = self.rt.handle().clone();
        handle.spawn(fut);
    }
}

impl eframe::App for MyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("OniChat GUI");

            // כפתורים
            if ui.button("1. Login").clicked() {
                let log = ctx.clone();
                self.spawn_async(async move {
                    println!("Login clicked");
                    // כאן תוכל לקרוא לפונקציה שלך מה־Client
                });
                self.log("Login clicked");
            }

            if ui.button("2. Register").clicked() {
                self.spawn_async(async {
                    println!("Register clicked");
                });
                self.log("Register clicked");
            }

            if ui.button("3. Get nodes list").clicked() {
                self.spawn_async(async {
                    println!("Get nodes list clicked");
                });
                self.log("Get nodes list clicked");
            }

            if ui.button("4. Create Circuit").clicked() {
                self.spawn_async(async {
                    println!("Create Circuit clicked");
                });
                self.log("Create Circuit clicked");
            }

            if ui.button("5. Extend Circuit").clicked() {
                self.spawn_async(async {
                    println!("Extend Circuit clicked");
                });
                self.log("Extend Circuit clicked");
            }

            if ui.button("6. Delete Circuit").clicked() {
                self.spawn_async(async {
                    println!("Delete Circuit clicked");
                });
                self.log("Delete Circuit clicked");
            }

            if ui.button("7. Change User Details").clicked() {
                self.spawn_async(async {
                    println!("Change Details clicked");
                });
                self.log("Change Details clicked");
            }

            if ui.button("8. Exit").clicked() {
                std::process::exit(0);
            }

            ui.separator();

            ui.label("Log:");
            for msg in self.log_messages.iter() {
                ui.label(msg);
            }
        });
    }
}

// פונקציה להרצת האפליקציה
pub fn run_gui(client: Client) -> eframe::Result<()> {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "OniChat GUI",
        options,
        Box::new(|_cc| Box::new(MyApp::new(client))),
    )
}