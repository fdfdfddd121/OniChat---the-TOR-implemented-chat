
pub mod message_codes
{
	pub const TYPE_ERROR: u8 = 0;
	pub const LOGIN_REQ: u8 = 1;
	pub const LOGIN_OK: u8 = 2;
	pub const LOGIN_DENY: u8 = 3;
}

pub enum Messages
{
	NotAMessage,
	LoginReq(LoginReqMassage),
	LoginOk(LoginOkMassage),
	LoginDeny(LoginDenyMassage),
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
impl LoginDenyMassage {
	pub fn new(error: String) -> LoginDenyMassage {
		LoginDenyMassage{error}
	}
}

//turns a byte vector into a message of any type
pub fn deserialize_message(message: Vec<u8>) -> Messages
{
	const HEADER_SIZE: usize = 3;
	const HEADER_CODE_IDX : usize = 0;
	let header_code = message[HEADER_CODE_IDX];
	match header_code {
		message_codes::LOGIN_REQ => {
			const HEADER_NAME_SIZE_IDX : usize = 1;
			const HEADER_PASS_SIZE_IDX : usize = 2;
			let user_size = message[HEADER_NAME_SIZE_IDX] as usize;
			let pass_size = message[HEADER_PASS_SIZE_IDX] as usize;
			let username = String::from_utf8(message[HEADER_SIZE..user_size+HEADER_SIZE].to_vec()).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			let password = String::from_utf8(message[user_size+HEADER_SIZE..pass_size+user_size+HEADER_SIZE].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginReq(LoginReqMassage::new(username, password))
		},
		message_codes::LOGIN_DENY => {
			let message = String::from_utf8(message[HEADER_SIZE..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginDeny(LoginDenyMassage::new(message))
		},
		message_codes::LOGIN_OK =>{
			let token = String::from_utf8(message[HEADER_SIZE..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginOk(LoginOkMassage::new(token))
		},
		_ => {
			Messages::NotAMessage
		}
	}
}

//turns a message of any type into a byte vector
pub fn serialize_message(message: &Messages) -> Vec<u8>
{
	let mut serialized: Vec<u8> = Vec::new();
	let header_code = match message {
		Messages::LoginReq(_) => {
			message_codes::LOGIN_REQ
		},
		Messages::LoginOk(_) => {
			message_codes::LOGIN_OK
		},
		Messages::LoginDeny(_) => {
			message_codes::LOGIN_DENY
		},
		Messages::NotAMessage => {
			message_codes::TYPE_ERROR
		}};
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
	}
	let size: Vec<u8> = serialized.len().to_be_bytes().to_vec();
	serialized.splice(0..0, size.iter().cloned());
	serialized
}