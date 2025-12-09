//copy of main sir_dir
pub mod message_codes
{
	pub const TYPE_ERROR: u8 = 0;
	pub const LOGIN_REQ: u8 = 1;
	pub const LOGIN_OK: u8 = 2;
	pub const LOGIN_DENY: u8 = 3;

	pub const SIGNUP_REQ: u8 = 4;
	pub const SIGNUP_DENY: u8 = 5;
}

pub enum Messages
{
	NotAMessage,
	LoginReq(LoginReqMassage),
	LoginOk(LoginOkMassage),
	LoginDeny(LoginDenyMassage),

	SignupReq(SignupReqMassage),
	SignupDeny(SignupDenyMassage),
}

pub struct LoginReqMassage
{
	pub username: String,
	pub password: String,
}
impl LoginReqMassage {
	pub fn new(username: String, password: String) -> LoginReqMassage {
		LoginReqMassage{username, password}
	}
}
pub struct LoginOkMassage
{
	pub token: String, //right now is obsolete
}
impl LoginOkMassage {
	pub fn new(token: String) -> LoginOkMassage {
		LoginOkMassage{token}
	}
}
pub struct LoginDenyMassage
{
	pub error: String,
}

impl LoginDenyMassage
{
	pub fn new(error: String) -> LoginDenyMassage {
		LoginDenyMassage{error}
	}
}


pub struct SignupReqMassage
{
	pub username: String,
	pub password: String,
	pub password_confirmation: String,
}

impl SignupReqMassage {
	pub fn new(username: String, password: String, password_confirmation: String) -> SignupReqMassage {
		SignupReqMassage { username, password, password_confirmation }
	}
}

pub struct SignupDenyMassage
{
	pub error: String,
}

impl SignupDenyMassage
{
	pub fn new(error: String) -> SignupDenyMassage {SignupDenyMassage{error}}
}

pub fn deserialize_message(message: Vec<u8>) -> Messages {
	const HEADER_IDX: usize = 0;

	let header_code = message[HEADER_IDX];

	match header_code {
		message_codes::LOGIN_REQ => {
			let user_size = message[HEADER_IDX + 1] as usize;
			let pass_size = message[HEADER_IDX + 2] as usize;

			let username = String::from_utf8(
				message[HEADER_IDX + 3..HEADER_IDX + 3 + user_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});

			let password = String::from_utf8(
				message[HEADER_IDX + 3 + user_size..HEADER_IDX + 3 + user_size + pass_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});

			Messages::LoginReq(LoginReqMassage::new(username, password))
		},
		message_codes::LOGIN_DENY => {
			let error_msg = String::from_utf8(message[HEADER_IDX + 1..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginDeny(LoginDenyMassage::new(error_msg))
		},
		message_codes::LOGIN_OK => {
			let token = String::from_utf8(message[HEADER_IDX + 1..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginOk(LoginOkMassage::new(token))
		},
		message_codes::SIGNUP_REQ => {
			let user_size = message[HEADER_IDX + 1] as usize;
			let pass_size = message[HEADER_IDX + 2] as usize;
			let pass_conf_size = message[HEADER_IDX + 3] as usize;

			let username = String::from_utf8(
				message[HEADER_IDX + 4..HEADER_IDX + 4 + user_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});

			let password = String::from_utf8(
				message[HEADER_IDX + 4 + user_size..HEADER_IDX + 4 + user_size + pass_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});

			let password_confirmation = String::from_utf8(
				message[HEADER_IDX + 4 + user_size + pass_size..HEADER_IDX + 4 + user_size + pass_size + pass_conf_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});

			Messages::SignupReq(SignupReqMassage::new(username, password, password_confirmation))
		},
		message_codes::SIGNUP_DENY => {
			let error_msg = String::from_utf8(message[HEADER_IDX + 1..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::SignupDeny(SignupDenyMassage::new(error_msg))
		}
		_ => Messages::NotAMessage,
	}
}

pub fn serialize_message(message: &Messages) -> Vec<u8>
{
	let mut serialized: Vec<u8> = Vec::new();
	let header_code = match message {
		Messages::NotAMessage => {
			message_codes::TYPE_ERROR
		},
		Messages::LoginReq(_) => {
			message_codes::LOGIN_REQ
		},
		Messages::LoginOk(_) => {
			message_codes::LOGIN_OK
		},
		Messages::LoginDeny(_) => {
			message_codes::LOGIN_DENY
		},
		Messages::SignupReq(_) => {
			message_codes::SIGNUP_REQ
		}
		Messages::SignupDeny(_) => {
			message_codes::SIGNUP_DENY
		}
	};

	serialized.push(header_code);
	match message {
		Messages::NotAMessage => {},
		Messages::LoginOk(message_spec) => {
			let mut token = Vec::from(&message_spec.token[..]);
			serialized.append(&mut token);
		},
		Messages::LoginDeny(message_spec) => {
			let mut error = Vec::from(&message_spec.error[..]);
			serialized.append(&mut error);
		},
		Messages::LoginReq(message_spec) => {
			let user_size = message_spec.username.len();
			let pass_size = message_spec.password.len();
			let mut username = Vec::from(&message_spec.username[..]);
			let mut password = Vec::from(&message_spec.password[..]);
			serialized.push(user_size as u8);
			serialized.push(pass_size as u8);
			serialized.append(&mut username);
			serialized.append(&mut password);
		},
		Messages::SignupReq(message_spec) => {
			let user_size = message_spec.username.len();
			let pass_size = message_spec.password.len();
			let pass_conf_size = message_spec.password_confirmation.len();
			let mut username = Vec::from(&message_spec.username[..]);
			let mut password = Vec::from(&message_spec.password[..]);
			let mut password_confirmation = Vec::from(&message_spec.password_confirmation[..]);
			serialized.push(user_size as u8);
			serialized.push(pass_size as u8);
			serialized.push(pass_conf_size as u8);
			serialized.append(&mut username);
			serialized.append(&mut password);
			serialized.append(&mut password_confirmation);
		},
		Messages::SignupDeny(message_spec) => {
			let mut error = Vec::from(&message_spec.error[..]);
			serialized.append(&mut error);
		},

	}
	let size: Vec<u8> = serialized.len().to_be_bytes().to_vec();
	serialized.splice(0..0, size.iter().cloned());
	serialized
}