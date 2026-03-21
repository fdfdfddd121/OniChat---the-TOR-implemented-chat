// ── Screen enum ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum Screen {
    Login,
    Chat,
    Settings,
}

// ═══════════════════════════════════════════════════════════════════════════════
// LOGIN SCREEN
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Default)]
pub struct LoginState {
    pub tab:              LoginTab,
    pub login_user:       String,
    pub login_pass:       String,
    pub reg_user:         String,
    pub reg_pass:         String,
    pub reg_confirm:      String,
    pub error:            Option<String>,
    pub loading:          bool,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub enum LoginTab { #[default] Login, Register }

#[derive(Debug, Clone)]
pub enum LoginMsg {
    TabLogin,
    TabRegister,
    LoginUserChanged(String),
    LoginPassChanged(String),
    RegUserChanged(String),
    RegPassChanged(String),
    RegConfirmChanged(String),
    SubmitLogin,
    SubmitRegister,
}

// ═══════════════════════════════════════════════════════════════════════════════
// CHAT SCREEN
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Default, Clone)]
pub struct Conversation {
    pub circuit_id:    usize,
    pub peer_username: String,
	pub new_messages: usize,
    pub messages:      Vec<ChatMessage>,
}

#[derive(Debug, Default, Clone)]
pub struct ChatMessage {
    pub from_me: bool,
    pub sender:  String,
    pub text:    String,
    pub time:    String,
}

#[derive(Debug, Default)]
pub struct ChatState {
    pub conversations:    Vec<Conversation>,
    pub selected:         Option<usize>,  // circuit_id
    pub input:            String,
    pub services:         Vec<crate::bridge::ServiceInfo>,
    pub show_connect:     bool,
    pub connect_status:   Option<String>,
}

impl ChatState {
    pub fn selected_conv_mut(&mut self) -> Option<&mut Conversation> {
        let id = self.selected?;
        self.conversations.iter_mut().find(|c| c.circuit_id == id)
    }
    pub fn selected_conv(&self) -> Option<&Conversation> {
        let id = self.selected?;
        self.conversations.iter().find(|c| c.circuit_id == id)
    }
    pub fn add_conv(&mut self, circuit_id: usize, peer: String) {
        if !self.conversations.iter().any(|c| c.circuit_id == circuit_id) {
            self.conversations.push(Conversation {
                circuit_id,
                peer_username: peer,
	            new_messages: 0,
                messages: vec![],
            });
        }
        self.selected      = Some(circuit_id);
        self.show_connect  = false;
        self.connect_status = None;
    }
	
	pub fn remove_conv(&mut self, circuit_id: usize) {
		if !self.conversations.is_empty(){
			if self.conversations.iter().find(|c| c.circuit_id == circuit_id).is_some() {
				self.conversations.retain(|c| c.circuit_id != circuit_id);
				self.selected = None;
			}
		}
	}
	
    pub fn push_msg(&mut self, circuit_id: usize, msg: ChatMessage) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.circuit_id == circuit_id) {
            c.messages.push(msg);
        }
    }
	pub fn increase_messages(&mut self, circuit_id: usize) {
		if let Some(c) = self.conversations.iter_mut().find(|c| c.circuit_id == circuit_id) {
			c.new_messages += 1;
		}
	}
	pub fn reset_messages_notif(&mut self, circuit_id: usize) {
		if let Some(c) = self.conversations.iter_mut().find(|c| c.circuit_id == circuit_id) {
			c.new_messages = 0;
		}
	}
}

#[derive(Debug, Clone)]
pub enum ChatMsg {
    Select(usize),
	Delete(usize),
    InputChanged(String),
    Send,
    ShowConnect,
    HideConnect,
    ConnectTo(usize),
    RefreshServices,
    GoSettings,
}

// ═══════════════════════════════════════════════════════════════════════════════
// SETTINGS SCREEN
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Default)]
pub struct SettingsState {
    pub new_username: String,
    pub new_pass:     String,
    pub new_confirm:  String,
    pub status:       Option<(bool, String)>,  // (is_ok, text)
}

#[derive(Debug, Clone)]
pub enum SettingsMsg {
    UsernameChanged(String),
    PassChanged(String),
    ConfirmChanged(String),
    Submit,
    Back,
}
