use iced::widget::container::Appearance;
use iced::widget::{image, Space};
use iced::{
	alignment, executor, widget::{
		button, column, container, row, scrollable, text, text_input,
		Column, Image, Rule
	}, Application, Color, Command, Element,
	Length,
	Subscription, Theme,
};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

use crate::bridge::{self, GuiCmd, GuiEvent};
use crate::screens::*;
use crate::theme;

// ── Top-level message ─────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum Msg {
    Login(LoginMsg),
    Chat(ChatMsg),
    Settings(SettingsMsg),
    Event(GuiEvent),
    DismissError,
    Tick,   // drives the mpsc polling subscription
}

// ── Application state ─────────────────────────────────────────────────────────

pub struct OniChat {
    screen:   Screen,
    username: String,
    token:    String,
    banner:   Option<(bool, String)>,  // (is_error, text)

    cmd_tx:  mpsc::UnboundedSender<GuiCmd>,
    evt_rx:  Arc<Mutex<mpsc::UnboundedReceiver<GuiEvent>>>,

    login:    LoginState,
    chat:     ChatState,
    settings: SettingsState,
}

// ── Application impl ──────────────────────────────────────────────────────────

impl Application for OniChat {
    type Executor = executor::Default;
    type Message  = Msg;
    type Theme    = Theme;
    type Flags    = ();

    fn new(_: ()) -> (Self, Command<Msg>) {
        let (cmd_tx, evt_rx) = bridge::spawn();
        (
            Self {
                screen:   Screen::Login,
                username: String::new(),
                token:    String::new(),
                banner:   None,
                cmd_tx,
                evt_rx: Arc::new(Mutex::new(evt_rx)),
                login:    LoginState::default(),
                chat:     ChatState::default(),
                settings: SettingsState::default(),
            },
            Command::none(),
        )
    }

    fn title(&self) -> String { "OniChat — Secure Messenger".into() }
	fn update(&mut self, message: Msg) -> Command<Msg> {
	    match message {
	        Msg::Tick => {
	            // Drain all pending events from the channel each frame
	            let rx = Arc::clone(&self.evt_rx);
	            return Command::perform(
	                async move {
	                    let mut rx = rx.lock().await;
	                    let mut events = vec![];
	                    while let Ok(evt) = rx.try_recv() {
	                        events.push(evt);
	                    }
	                    events
	                },
	                |events| {
	                    // We can only return one Msg; batch via a vec trick.
	                    // iced 0.10 doesn't have Command::batch for closures,
	                    // so we smuggle a Vec inside a single Msg.
	                    Msg::Event(if events.is_empty() {
	                        GuiEvent::None
	                    } else {
	                        GuiEvent::Batch(events)
	                    })
	                },
	            );
	        }
	
	        Msg::Event(GuiEvent::Batch(events)) => {
	            for evt in events {
	                let cmd = self.handle_event(evt);
	                // side-effects only; commands ignored in batch for simplicity
	                drop(cmd);
	            }
	        }
	
	        Msg::Event(evt) => { return self.handle_event(evt); }
	
	        Msg::DismissError => { self.banner = None; }
	
	        Msg::Login(msg) => {
	            if let Some(cmd) = self.update_login(msg) {
	                let _ = self.cmd_tx.send(cmd);
	            }
	        }
	
	        Msg::Chat(msg) => {
	            match msg {
	                ChatMsg::GoSettings => { self.screen = Screen::Settings; }
	                other => {
	                    if let Some(cmd) = self.update_chat(other) {
	                        let _ = self.cmd_tx.send(cmd);
	                    }
	                }
	            }
	        }
	
	        Msg::Settings(msg) => {
	            match msg {
	                SettingsMsg::Back => { self.screen = Screen::Chat; }
	                other => {
	                    if let Some(cmd) = self.update_settings(other) {
	                        let _ = self.cmd_tx.send(cmd);
	                    }
	                }
	            }
	        }
	    }
	    Command::none()
	}

    // ── Update ────────────────────────────────────────────────────────────────
	
	fn view(&self) -> Element<Msg> {
	    let screen_view: Element<Msg> = match self.screen {
	        Screen::Login    => self.view_login(),
	        Screen::Chat     => self.view_chat(),
	        Screen::Settings => self.view_settings(),
	    };
	
	    // Optional banner at the top
	    let body: Element<Msg> = if let Some((is_err, msg)) = &self.banner {
	        let bg = if *is_err { theme::ERROR } else { theme::SUCCESS };
	        let banner = container(
	            row![
	                text(msg.clone()).size(13).style(Color::WHITE),
	                Space::with_width(Length::Fill),
	                button(text("ΧⅹⅩXx⨯").size(11))
	                    .on_press(Msg::DismissError)
	                    .style(iced::theme::Button::Text),
	            ]
	                .padding(10)
	                .spacing(6)
	        )
	            .style(iced::theme::Container::Custom(Box::new(BannerStyle(bg))))
	            .width(Length::Fill);
	
	        column![banner, screen_view].into()
	    } else {
	        screen_view
	    };
	
	    body
	}

    // ── Subscription: poll the channel every ~16ms ────────────────────────────
	
	fn theme(&self) -> Theme  { Theme::Light }

    // ── View ──────────────────────────────────────────────────────────────────
	
	fn subscription(&self) -> Subscription<Msg> {
	    iced::time::every(std::time::Duration::from_millis(16))
	        .map(|_| Msg::Tick)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Event handling
// ═══════════════════════════════════════════════════════════════════════════════

impl OniChat {
    fn handle_event(&mut self, evt: GuiEvent) -> Command<Msg> {
        match evt {
            GuiEvent::Connected => {
                self.banner = Some((false, "Connected to OniChat client.".into()));
            }
            GuiEvent::ConnectionFailed(e) => {
                self.banner = Some((true, format!("Cannot connect to client: {e}")));
            }
            GuiEvent::LoginOk { token, .. } => {
                self.token = token;
                // קבע username לפי איזה tab היה פעיל
                self.username = if self.login.tab == LoginTab::Login {
                    self.login.login_user.clone()
                } else {
                    self.login.reg_user.clone()
                };
                self.login.loading = false;
                self.login.error   = None;
                self.screen        = Screen::Chat;
                self.settings.new_username = self.username.clone();
                let _ = self.cmd_tx.send(GuiCmd::GetServices);
            }
            GuiEvent::SignupOk { token, .. } => {
                self.token    = token;
                self.username = self.login.reg_user.clone();
                self.login.loading = false;
                self.login.error   = None;
                self.screen        = Screen::Chat;
                self.settings.new_username = self.username.clone();
                let _ = self.cmd_tx.send(GuiCmd::GetServices);
            }
            GuiEvent::LoginDeny { reason } => {
                self.login.loading = false;
                self.login.error   = Some(reason);
            }
            GuiEvent::SignupDeny { reason } => {
                self.login.loading = false;
                self.login.error   = Some(reason);
            }
            GuiEvent::ServicesList(services) => {
                self.chat.services = services;
            }
            GuiEvent::ConnectOk { circuit_id, peer } => {
                self.chat.add_conv(circuit_id, peer);
            }
            GuiEvent::ConnectFail(reason) => {
                self.chat.connect_status = Some(format!("Failed: {reason}"));
            }
            GuiEvent::MsgReceived { circuit_id, sender, text } => {
                let time = chrono::Local::now().format("%H:%M").to_string();
                self.chat.push_msg(circuit_id, ChatMessage {
                    from_me: false,
                    sender,
                    text,
                    time,
                });
	            if let Some(selected) = self.chat.selected {
		            if selected != circuit_id {
			            self.chat.increase_messages(circuit_id);
		            }
	            }
            }
            GuiEvent::ChangeOk => {
                self.settings.status = Some((true, "Details updated successfully!".into()));
            }
            GuiEvent::ChangeDeny(reason) => {
                self.settings.status = Some((false, format!("Error: {reason}")));
            }
            GuiEvent::ClientError(e) => {
                self.banner = Some((true, e));
            }
            GuiEvent::None | GuiEvent::Batch(_) => {}
        }
        Command::none()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// LOGIN screen update + view
// ═══════════════════════════════════════════════════════════════════════════════

impl OniChat {
    fn update_login(&mut self, msg: LoginMsg) -> Option<GuiCmd> {
        match msg {
            LoginMsg::TabLogin    => { self.login.tab = LoginTab::Login;    self.login.error = None; None }
            LoginMsg::TabRegister => { self.login.tab = LoginTab::Register; self.login.error = None; None }
            LoginMsg::LoginUserChanged(v) => { self.login.login_user = v; None }
            LoginMsg::LoginPassChanged(v) => { self.login.login_pass = v; None }
            LoginMsg::RegUserChanged(v)   => { self.login.reg_user   = v; None }
            LoginMsg::RegPassChanged(v)   => { self.login.reg_pass   = v; None }
            LoginMsg::RegConfirmChanged(v)=> { self.login.reg_confirm = v; None }
            LoginMsg::SubmitLogin => {
                if self.login.login_user.is_empty() || self.login.login_pass.is_empty() {
                    self.login.error = Some("Username and password are required.".into());
                    return None;
                }
                self.login.error   = None;
                self.login.loading = true;
                Some(GuiCmd::Login {
                    username: self.login.login_user.clone(),
                    password: self.login.login_pass.clone(),
                })
            }
            LoginMsg::SubmitRegister => {
                if self.login.reg_user.is_empty() || self.login.reg_pass.is_empty() {
                    self.login.error = Some("All fields are required.".into());
                    return None;
                }
                if self.login.reg_pass != self.login.reg_confirm {
                    self.login.error = Some("Passwords do not match.".into());
                    return None;
                }
                self.login.error   = None;
                self.login.loading = true;
                Some(GuiCmd::Signup {
                    username: self.login.reg_user.clone(),
                    password: self.login.reg_pass.clone(),
                    confirm:  self.login.reg_confirm.clone(),
                })
            }
        }
    }

    fn view_login(&self) -> Element<Msg> {
        let s = &self.login;

        // ── Title ──────────────────────────────────────────────────────────
	    let logo:Image<image::Handle> = image(image::Handle::from_memory(include_bytes!("../ONI.png").to_vec())).height(Length::Fixed(120.0)).width(Length::Fixed(120.0));
        let title = text("OniChat")
            .size(40)
            .style(theme::ACCENT)
            .horizontal_alignment(alignment::Horizontal::Center);
        let subtitle = text("Anonymous • Encrypted • Tor-Routed")
            .size(13)
            .style(theme::TEXT_MUTED)
            .horizontal_alignment(alignment::Horizontal::Center);

        // ── Tab bar ────────────────────────────────────────────────────────
        let tab_login = button(
            text("Login").size(14)
                .horizontal_alignment(alignment::Horizontal::Center)
        )
            .width(Length::FillPortion(1))
            .padding([9, 0])
            .on_press(Msg::Login(LoginMsg::TabLogin))
            .style(if s.tab == LoginTab::Login {
	            iced::theme::Button::Custom(Box::new(PrimaryButton))
            } else {
	            iced::theme::Button::Custom(Box::new(SecondaryButton))
            });

        let tab_reg = button(
            text("Register").size(14)
                .horizontal_alignment(alignment::Horizontal::Center)
        )
            .width(Length::FillPortion(1))
            .padding([9, 0])
            .on_press(Msg::Login(LoginMsg::TabRegister))
            .style(if s.tab == LoginTab::Register {
	            iced::theme::Button::Custom(Box::new(PrimaryButton))
            } else {
	            iced::theme::Button::Custom(Box::new(SecondaryButton))
            });

        let tabs = row![tab_login, tab_reg].spacing(4);

        // ── Form fields ────────────────────────────────────────────────────
        let form: Element<Msg> = match s.tab {
            LoginTab::Login => {
                let user_input = field_col(
                    "Username",
                    text_input("your username", &s.login_user)
                        .on_input(|v| Msg::Login(LoginMsg::LoginUserChanged(v)))
                        .on_submit(Msg::Login(LoginMsg::SubmitLogin))
                        .padding(11).size(14),
                );
                let pass_input = field_col(
                    "Password",
                    text_input("••••••••", &s.login_pass)
                        .password()
                        .on_input(|v| Msg::Login(LoginMsg::LoginPassChanged(v)))
                        .on_submit(Msg::Login(LoginMsg::SubmitLogin))
                        .padding(11).size(14),
                );
                let btn_label = if s.loading { "Connecting…" } else { "Login" };
                let submit = button(
                    text(btn_label).size(15)
                        .horizontal_alignment(alignment::Horizontal::Center)
                )
                    .width(Length::Fill)
                    .padding([13, 0])
                    .on_press(Msg::Login(LoginMsg::SubmitLogin))
	                .style(iced::theme::Button::Custom(Box::new(PrimaryButton)));
                column![user_input, pass_input, Space::with_height(6), submit]
                    .spacing(12).into()
            }
            LoginTab::Register => {
                let user_input = field_col(
                    "Username",
                    text_input("choose a username", &s.reg_user)
                        .on_input(|v| Msg::Login(LoginMsg::RegUserChanged(v)))
                        .padding(11).size(14),
                );
                let pass_input = field_col(
                    "Password",
                    text_input("••••••••", &s.reg_pass)
                        .password()
                        .on_input(|v| Msg::Login(LoginMsg::RegPassChanged(v)))
                        .padding(11).size(14),
                );
                let confirm_input = field_col(
                    "Confirm Password",
                    text_input("••••••••", &s.reg_confirm)
                        .password()
                        .on_input(|v| Msg::Login(LoginMsg::RegConfirmChanged(v)))
                        .on_submit(Msg::Login(LoginMsg::SubmitRegister))
                        .padding(11).size(14),
                );
                let btn_label = if s.loading { "Creating account…" } else { "Create Account" };
                let submit = button(
                    text(btn_label).size(15)
                        .horizontal_alignment(alignment::Horizontal::Center)
                )
                    .width(Length::Fill)
                    .padding([13, 0])
                    .on_press(Msg::Login(LoginMsg::SubmitRegister))
	                .style(iced::theme::Button::Custom(Box::new(PrimaryButton)));
                column![user_input, pass_input, confirm_input, Space::with_height(6), submit]
                    .spacing(12).into()
            }
        };

        // ── Error ──────────────────────────────────────────────────────────
        let error: Element<Msg> = if let Some(err) = &s.error {
            text(err.clone()).size(13).style(theme::ERROR).into()
        } else {
            Space::with_height(0).into()
        };

        // ── Card ───────────────────────────────────────────────────────────
        let card = container(
            column![logo, title, subtitle, Space::with_height(20),
                    tabs, Rule::horizontal(1), Space::with_height(14),
                    form, error]
                .spacing(10)
                .padding(38)
                .max_width(430)
                .align_items(alignment::Alignment::Center)
        )
            .style(iced::theme::Container::Custom(Box::new(CardStyle)));

        container(card)
            .width(Length::Fill).height(Length::Fill)
            .center_x().center_y()
            .style(iced::theme::Container::Custom(Box::new(BgStyle)))
            .into()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// CHAT screen update + view
// ═══════════════════════════════════════════════════════════════════════════════

impl OniChat {
    fn update_chat(&mut self, msg: ChatMsg) -> Option<GuiCmd> {
        match msg {
            ChatMsg::Select(id) => {
                self.chat.selected = Some(id);
	            self.chat.reset_messages_notif(id);
                Some(GuiCmd::GetMsgs { circuit_id: id })
            }
            ChatMsg::InputChanged(v) => { self.chat.input = v; None }
            ChatMsg::Send => {
                let id   = self.chat.selected?;
                let text = self.chat.input.trim().to_string();
                if text.is_empty() { return None; }
                self.chat.input.clear();
                // Optimistic local insert
	            println!("Sending '{}', to id {}", text, id);
                let time = chrono::Local::now().format("%H:%M").to_string();
                self.chat.push_msg(id, ChatMessage {
                    from_me: true,
                    sender:  self.username.clone(),
                    text:    text.clone(),
                    time,
                });
                Some(GuiCmd::SendMsg { circuit_id: id, text })
            }
            ChatMsg::ShowConnect    => { self.chat.show_connect = true;  None }
            ChatMsg::HideConnect    => { self.chat.show_connect = false; None }
            ChatMsg::ConnectTo(idx) => {
                self.chat.connect_status = Some("Connecting… this may take a moment.".into());
                Some(GuiCmd::ConnectTo { service_index: idx })
            }
            ChatMsg::RefreshServices => Some(GuiCmd::GetServices),
            ChatMsg::GoSettings      => None, // handled in App::update
        }
    }

    fn view_chat(&self) -> Element<Msg> {
        let sidebar = self.view_sidebar();
        let main    = if self.chat.show_connect {
            self.view_connect_panel()
        } else {
            self.view_messages()
        };
        row![sidebar, main].width(Length::Fill).height(Length::Fill).into()
    }

    fn view_sidebar(&self) -> Element<Msg> {
        // ── Header ─────────────────────────────────────────────────────────
	    let logo:Image<image::Handle> = image(image::Handle::from_memory(include_bytes!("../ONI.png").to_vec())).height(Length::Fixed(120.0)).width(Length::Fixed(120.0));
	    let header = row![logo,
		    column![
            text(&self.username).size(15).style(theme::TEXT),
            text("end-to-end encrypted").size(10).style(theme::TEXT_MUTED),
		    ].spacing(2)
	    ]
	    .spacing(10)
        .padding([16, 16, 10, 16]);

        // ── Action buttons ─────────────────────────────────────────────────
        let new_btn = button(
            row![text("＋").size(13), text("  New Chat").size(13)]
        )
            .on_press(Msg::Chat(ChatMsg::ShowConnect))
	        .style(iced::theme::Button::Custom(Box::new(PrimaryButton)))
	        .width(Length::Fill)
            .padding([8, 12]);

        let settings_btn = button(
            row![text("⚙").size(13), text("  Settings").size(13)]
        )
            .on_press(Msg::Chat(ChatMsg::GoSettings))
	        .style(iced::theme::Button::Custom(Box::new(SecondaryButton)))
	        .width(Length::Fill)
            .padding([8, 12]);

        // ── Conversation list ──────────────────────────────────────────────
        let conv_list: Element<Msg> = if self.chat.conversations.is_empty() {
            container(
                text("No chats yet.\nPress + New Chat")
                    .size(12).style(theme::TEXT_MUTED)
                    .horizontal_alignment(alignment::Horizontal::Center)
            )
                .padding([24, 12])
                .into()
        } else {
            let items: Vec<Element<Msg>> = self.chat.conversations.iter().map(|conv| {
                let selected = self.chat.selected == Some(conv.circuit_id);
                let preview  = conv.messages.last()
                    .map(|m| truncate(&m.text, 26))
                    .unwrap_or_else(|| "No messages yet".into());
	            
	            let badge: Element<'_, Msg> = if conv.new_messages > 0 {
		            let display = if conv.new_messages > 99 {
			            "99+".to_string()
		            }
		            else {
			            conv.new_messages.to_string()
		            };
		            container(
			            text(display).size(10).style(iced::theme::Text::Color(Color::WHITE))
		            ).padding([2, 6]).style(iced::theme::Container::Custom(Box::new(BadgeStyle))).into()
	            } else {
		            Space::with_width(Length::Shrink).into()
	            };
	            
                let item =
                row![
	                column![
                    text(conv.peer_username.clone()).size(14).style(theme::TEXT),
                    text(preview).size(11).style(theme::TEXT_MUTED),
                ]
	                .width(Length::Fill),
	                badge
                ]
	                .align_items(alignment::Alignment::Center)
	                .padding([10, 14])
                    .width(Length::Fill);

                button(item)
                    .on_press(Msg::Chat(ChatMsg::Select(conv.circuit_id)))
                    .style(if selected {
	                    iced::theme::Button::Custom(Box::new(SecondaryButton))
                    } else {
                        iced::theme::Button::Text
                    })
                    .width(Length::Fill)
                    .into()
            }).collect();

            scrollable(Column::with_children(items).spacing(2))
                .height(Length::Fill)
                .into()
        };

        let sidebar_col = column![
            header,
            Rule::horizontal(1),
            column![new_btn, settings_btn].spacing(4).padding([8, 8]),
            Rule::horizontal(1),
            conv_list,
        ]
            .height(Length::Fill);

        container(sidebar_col)
            .width(220)
            .height(Length::Fill)
            .style(iced::theme::Container::Custom(Box::new(SidebarStyle)))
            .into()
    }

    fn view_messages(&self) -> Element<Msg> {
        // ── No conversation selected ───────────────────────────────────────
        let Some(circuit_id) = self.chat.selected else {
	        let logo:Image<image::Handle> = image(image::Handle::from_memory(include_bytes!("../ONI.png").to_vec())).height(Length::Fixed(80.0)).width(Length::Fixed(80.0));
	        return container(
                column![
	                logo,
                    Space::with_height(12),
                    text("Select a conversation or start a new one.")
                        .size(15).style(theme::TEXT_MUTED)
                        .horizontal_alignment(alignment::Horizontal::Center),
                ]
                    .align_items(alignment::Alignment::Center)
                    .spacing(8)
            )
                .center_x().center_y()
                .width(Length::Fill).height(Length::Fill)
                .into();
        };

        let conv = self.chat.conversations.iter().find(|c| c.circuit_id == circuit_id);
        let peer = conv.map(|c| c.peer_username.as_str()).unwrap_or("Unknown");

        // ── Header bar ─────────────────────────────────────────────────────
        let header = container(
            column![
                text(peer).size(16).style(theme::TEXT),
                text("Tor circuit — end-to-end encrypted")
                    .size(11).style(theme::TEXT_MUTED),
            ]
                .spacing(2)
                .padding([14, 18])
        )
            .width(Length::Fill)
            .style(iced::theme::Container::Custom(Box::new(CardStyle)));

        // ── Message bubbles ────────────────────────────────────────────────
        let bubbles: Vec<Element<Msg>> = conv
            .map(|c| c.messages.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|m| {
                let time_text = text(m.time.clone())
                    .size(10)
                    .style(if m.from_me {
                        Color { a: 0.65, ..Color::WHITE }
                    } else {
                        theme::TEXT_MUTED
                    });

                let bubble_content = column![
                    text(m.text.clone()).size(14).style(
                        if m.from_me { Color::WHITE } else { theme::TEXT }
                    ),
                    time_text,
                ]
                    .spacing(3);

                let bubble = container(bubble_content)
                    .padding([9, 14])
                    .max_width(370)
                    .style(iced::theme::Container::Custom(
                        if m.from_me { Box::new(BubbleMeStyle) }
                        else         { Box::new(BubbleThemStyle) }
                    ));

                if m.from_me {
                    row![Space::with_width(Length::Fill), bubble]
                        .padding([3, 14]).into()
                } else {
                    column![
                        text(m.sender.clone()).size(11).style(theme::TEXT_MUTED),
                        bubble,
                    ]
                        .spacing(2).padding([3, 14]).into()
                }
            })
            .collect();

        let msg_area = scrollable(
            Column::with_children(bubbles)
                .spacing(8)
                .padding([12, 0])
                .width(Length::Fill)
        )
            .height(Length::Fill);

        // ── Input bar ──────────────────────────────────────────────────────
        let input_bar = container(
            row![
                text_input("Type a message…", &self.chat.input)
                    .on_input(|v| Msg::Chat(ChatMsg::InputChanged(v)))
                    .on_submit(Msg::Chat(ChatMsg::Send))
                    .padding(12).size(14)
                    .width(Length::Fill),
                button(text("Send").size(14))
                    .on_press(Msg::Chat(ChatMsg::Send))
				.style(iced::theme::Button::Custom(Box::new(PrimaryButton)))
	            .padding([12, 22]),
            ]
                .spacing(8)
                .align_items(alignment::Alignment::Center)
                .padding([10, 16])
        )
            .width(Length::Fill)
            .style(iced::theme::Container::Custom(Box::new(CardStyle)));

        column![header, msg_area, input_bar]
            .width(Length::Fill).height(Length::Fill)
            .into()
    }

    fn view_connect_panel(&self) -> Element<Msg> {
        let back = button(text("← Back").size(13))
            .on_press(Msg::Chat(ChatMsg::HideConnect))
            .style(iced::theme::Button::Text);

        let refresh = button(text("⟳  Refresh").size(13))
            .on_press(Msg::Chat(ChatMsg::RefreshServices))
	        .style(iced::theme::Button::Custom(Box::new(SecondaryButton)))
	        .padding([6, 12]);

        let status: Element<Msg> = match &self.chat.connect_status {
            Some(s) => text(s.clone()).size(13).style(theme::TEXT_MUTED).into(),
            None    => Space::with_height(0).into(),
        };

        let list: Element<Msg> = if self.chat.services.is_empty() {
            text("No online users found. Try refreshing.")
                .size(13).style(theme::TEXT_MUTED)
                .horizontal_alignment(alignment::Horizontal::Center)
                .into()
        } else {
            let rows: Vec<Element<Msg>> = self.chat.services.iter().map(|svc| {
                container(
                    row![
                        column![
                            text(svc.username.clone()).size(14).style(theme::TEXT),
                            text(svc.address.clone()).size(11).style(theme::TEXT_MUTED),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        button(text("Connect").size(13))
                            .on_press(Msg::Chat(ChatMsg::ConnectTo(svc.index)))
						.style(iced::theme::Button::Custom(Box::new(PrimaryButton)))
	                    .padding([7, 16]),
                    ]
                        .align_items(alignment::Alignment::Center)
                        .spacing(8)
                        .padding([12, 16])
                )
                    .width(Length::Fill)
                    .style(iced::theme::Container::Custom(Box::new(CardStyle)))
                    .into()
            }).collect();

            scrollable(Column::with_children(rows).spacing(8))
                .height(Length::Fill)
                .into()
        };

        container(
            column![
                row![back, Space::with_width(Length::Fill), refresh]
                    .align_items(alignment::Alignment::Center),
                Space::with_height(8),
                text("Connect to a User").size(22).style(theme::TEXT),
                status,
                Space::with_height(12),
                list,
            ]
                .spacing(8)
                .padding(24)
                .width(Length::Fill)
                .height(Length::Fill)
        )
            .width(Length::Fill).height(Length::Fill)
            .into()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// SETTINGS screen update + view
// ═══════════════════════════════════════════════════════════════════════════════

impl OniChat {
    fn update_settings(&mut self, msg: SettingsMsg) -> Option<GuiCmd> {
        match msg {
            SettingsMsg::UsernameChanged(v) => { self.settings.new_username = v; None }
            SettingsMsg::PassChanged(v)     => { self.settings.new_pass     = v; None }
            SettingsMsg::ConfirmChanged(v)  => { self.settings.new_confirm  = v; None }
            SettingsMsg::Back => None,  // handled in App::update
            SettingsMsg::Submit => {
                if !self.settings.new_pass.is_empty()
                    && self.settings.new_pass != self.settings.new_confirm
                {
                    self.settings.status = Some((false, "Passwords do not match.".into()));
                    return None;
                }
                self.settings.status = Some((false, "Saving…".into()));
                Some(GuiCmd::ChangeDetails {
                    username: self.settings.new_username.clone(),
                    password: self.settings.new_pass.clone(),
                    token:    self.token.clone(),
                })
            }
        }
    }

    fn view_settings(&self) -> Element<Msg> {
        let s = &self.settings;

        let back = button(text("← Back to Chat").size(13))
            .on_press(Msg::Settings(SettingsMsg::Back))
            .style(iced::theme::Button::Text);

        let title = text("Account Settings").size(26).style(theme::TEXT);

        let user_field = field_col(
            "New Username",
            text_input("Leave blank to keep current", &s.new_username)
                .on_input(|v| Msg::Settings(SettingsMsg::UsernameChanged(v)))
                .padding(11).size(14),
        );
        let pass_field = field_col(
            "New Password",
            text_input("Leave blank to keep current", &s.new_pass)
                .password()
                .on_input(|v| Msg::Settings(SettingsMsg::PassChanged(v)))
                .padding(11).size(14),
        );
        let confirm_field = field_col(
            "Confirm New Password",
            text_input("Repeat new password", &s.new_confirm)
                .password()
                .on_input(|v| Msg::Settings(SettingsMsg::ConfirmChanged(v)))
                .on_submit(Msg::Settings(SettingsMsg::Submit))
                .padding(11).size(14),
        );

        let status: Element<Msg> = match &s.status {
            Some((ok, msg)) => text(msg.clone()).size(13)
                .style(if *ok { theme::SUCCESS } else { theme::ERROR })
                .into(),
            None => Space::with_height(0).into(),
        };

        let save = button(
            text("Save Changes").size(15)
                .horizontal_alignment(alignment::Horizontal::Center)
        )
            .width(Length::Fill)
            .padding([13, 0])
            .on_press(Msg::Settings(SettingsMsg::Submit))
	        .style(iced::theme::Button::Custom(Box::new(PrimaryButton)));
        // Security info card
        let info = container(
            column![
                text("🔒  Security").size(13).style(theme::TEXT),
                Space::with_height(4),
                text("All messages are routed through a multi-hop onion circuit \
                      and encrypted end-to-end with AES-256-GCM. \
                      Your circuit keys are derived with HKDF and authenticated \
                      by RSA node certificates.")
                    .size(12).style(theme::TEXT_MUTED),
            ]
                .spacing(4)
                .padding(16)
        )
            .width(Length::Fill)
            .style(iced::theme::Container::Custom(Box::new(CardStyle)));

        let form = column![
            back,
            Space::with_height(14),
            title,
            text("Update your credentials below.").size(13).style(theme::TEXT_MUTED),
            Rule::horizontal(1),
            Space::with_height(4),
            user_field,
            pass_field,
            confirm_field,
            status,
            save,
            Space::with_height(20),
            info,
        ]
            .spacing(14)
            .padding(32)
            .max_width(520)
            .align_items(alignment::Alignment::Center);

        container(form)
            .width(Length::Fill).height(Length::Fill)
            .center_x()
            .style(iced::theme::Container::Custom(Box::new(BgStyle)))
            .into()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════════

fn field_col<'a>(label: &'a str, input: iced::widget::TextInput<'a, Msg>) -> Element<'a, Msg> {
    column![
        text(label).size(12).style(theme::TEXT_MUTED),
        input,
    ]
        .spacing(4)
        .into()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { return s.to_string(); }
    let end = s.char_indices().nth(max).map(|(i, _)| i).unwrap_or(s.len());
    format!("{}…", &s[..end])
}

// ═══════════════════════════════════════════════════════════════════════════════
// Container / style helpers
// ═══════════════════════════════════════════════════════════════════════════════

macro_rules! simple_style {
    ($name:ident, bg = $bg:expr, border_r = $r:expr, border_c = $bc:expr, border_w = $bw:expr) => {
        struct $name;
        impl iced::widget::container::StyleSheet for $name {
            type Style = Theme;
            fn appearance(&self, _: &Theme) -> iced::widget::container::Appearance {
                iced::widget::container::Appearance {
                    background: Some($bg.into()),
                    border_radius: $r.into(),
                    border_width: $bw,
                    border_color: $bc,
                    ..Default::default()
                }
            }
        }
    };
}

simple_style!(BgStyle,       bg = theme::BG,           border_r = 0.0,  border_c = theme::BG,     border_w = 0.0);
simple_style!(CardStyle,     bg = theme::SURFACE,       border_r = 10.0, border_c = theme::BORDER,  border_w = 1.0);
simple_style!(SidebarStyle,  bg = theme::SIDEBAR,       border_r = 0.0,  border_c = theme::BORDER,  border_w = 0.0);
simple_style!(BubbleMeStyle, bg = theme::BUBBLE_ME,     border_r = 14.0, border_c = theme::BUBBLE_ME, border_w = 0.0);
simple_style!(BubbleThemStyle, bg = theme::BUBBLE_THEM, border_r = 14.0, border_c = theme::BUBBLE_THEM, border_w = 0.0);

struct BannerStyle(Color);
impl container::StyleSheet for BannerStyle {
    type Style = Theme;
    fn appearance(&self, _: &Theme) -> Appearance {
        Appearance {
            background: Some(self.0.into()),
            ..Default::default()
        }
    }
}

struct BadgeStyle;

impl container::StyleSheet for BadgeStyle {
	type Style = Theme;
	fn appearance(&self, _style: &Self::Style) -> Appearance {
		Appearance{
			background: Some(Color::from_rgb8(124, 58,237).into()),
			border_radius: 10.0.into(),
			text_color: Some(Color::WHITE),
			..Default::default()
		}
	}
}

struct SecondaryButton;

impl button::StyleSheet for SecondaryButton {
	type Style = Theme;
	
	fn active(&self, _: &Theme) -> button::Appearance {
		button::Appearance {
			background: Some(Color::from_rgb8(42, 47, 55).into()), // #2A2F37
			border_radius: 8.0.into(),
			text_color: Color::from_rgb8(229, 231, 235), // #E5E7EB
			..Default::default()
		}
	}
	
	fn hovered(&self, _th: &Theme) -> button::Appearance {
		button::Appearance {
			background: Some(Color::from_rgb8(167, 139, 250).into()), // ACCENT_LIGHT
			text_color: Color::WHITE,
			..self.active(_th)
		}
	}
}

struct PrimaryButton;

impl button::StyleSheet for PrimaryButton {
	type Style = Theme;
	
	fn active(&self, _: &Theme) -> button::Appearance {
		button::Appearance {
			background: Some(Color::from_rgb8(124, 58, 237).into()), // #7C3AED
			border_radius: 8.0.into(),
			text_color: Color::WHITE,
			..Default::default()
		}
	}
	
	fn hovered(&self, _th: &Theme) -> button::Appearance {
		button::Appearance {
			background: Some(Color::from_rgb8(167, 139, 250).into()),
			..self.active(_th)
		}
	}
}