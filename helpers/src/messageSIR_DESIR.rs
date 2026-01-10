
pub mod message_codes
{
	pub const TYPE_ERROR: u8 = 0;
	pub const LOGIN_REQ: u8 = 1;
	pub const LOGIN_OK: u8 = 2;
	pub const LOGIN_DENY: u8 = 3;
	pub const SIGNUP_REQ: u8 = 4;
	pub const SIGNUP_DENY: u8 = 5;
	pub const ADD_NODE: u8 = 6;
	pub const NODE_FAIL: u8 = 7;
	pub const CHECK_NODE: u8 = 8;
	pub const NODE_ALIVE: u8 = 9;
	pub const GET_NODES: u8 = 10;
	pub const NODES_LIST: u8 = 11;
}

pub enum Messages
{
	NotAMessage,
	LoginReq(LoginReqMassage),
	LoginOk(LoginOkMassage),
	LoginDeny(LoginDenyMassage),
	SignupReq(SignupReqMassage),
	SignupDeny(SignupDenyMassage),
	AddNode(AddNodeMessage),
	NodeFail(NodeFailMessage),
	CheckNode(CheckNodeMessage),
	NodeAlive(NodeAliveMessage),
	GetNodes,
	NodesList(NodesListMessage),
}

pub struct NodesListMessage {
	pub nodes: Vec<String>,
}

impl NodesListMessage {
	pub fn new(nodes: Vec<String>) -> NodesListMessage {
		NodesListMessage { nodes }
	}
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

pub struct AddNodeMessage
{
	pub address: String,
	pub node_type: String,
}

impl AddNodeMessage{
	pub fn new(address: String, node_type: String) -> AddNodeMessage {
		AddNodeMessage{address, node_type}
	}
}

pub struct NodeFailMessage
{
	pub error: String,
}
impl NodeFailMessage {
	pub fn new(error: String) -> NodeFailMessage {
		NodeFailMessage{error}
	}
}

pub struct CheckNodeMessage{
	pub ping: u8,
}
impl CheckNodeMessage {
	pub fn new(ping: u8) -> CheckNodeMessage {
		CheckNodeMessage{ping}
	}
}

pub struct NodeAliveMessage{
	pub pong: u8,
}
impl NodeAliveMessage {
	pub fn new(pong: u8) -> NodeAliveMessage {
		NodeAliveMessage{pong}
	}
}

//turns a byte vector into a message of any type
pub fn deserialize_message(message: Vec<u8>) -> Messages
{
	const HEADER_CODE_IDX : usize = 0;
	let header_code = message[HEADER_CODE_IDX];
	match header_code {
		message_codes::LOGIN_REQ => {
			const HEADER_NAME_SIZE_IDX : usize = 1;
			const HEADER_PASS_SIZE_IDX : usize = 2;
			const HEADER_SIZE: usize = 3;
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
			const HEADER_SIZE : usize = 1;
			let message = String::from_utf8(message[HEADER_SIZE..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginDeny(LoginDenyMassage::new(message))
		},
		message_codes::LOGIN_OK =>{
			const HEADER_SIZE : usize = 1;
			let token = String::from_utf8(message[HEADER_SIZE..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::LoginOk(LoginOkMassage::new(token))
		},
		message_codes::SIGNUP_REQ => {
			let user_size = message[HEADER_CODE_IDX + 1] as usize;
			let pass_size = message[HEADER_CODE_IDX + 2] as usize;
			let pass_conf_size = message[HEADER_CODE_IDX + 3] as usize;
			
			let username = String::from_utf8(
				message[HEADER_CODE_IDX + 4..HEADER_CODE_IDX + 4 + user_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			
			let password = String::from_utf8(
				message[HEADER_CODE_IDX + 4 + user_size..HEADER_CODE_IDX + 4 + user_size + pass_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			
			let password_confirmation = String::from_utf8(
				message[HEADER_CODE_IDX + 4 + user_size + pass_size..HEADER_CODE_IDX + 4 + user_size + pass_size + pass_conf_size].to_vec()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			
			Messages::SignupReq(SignupReqMassage::new(username, password, password_confirmation))
		},
		message_codes::SIGNUP_DENY => {
			let error_msg = String::from_utf8(message[HEADER_CODE_IDX + 1..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::SignupDeny(SignupDenyMassage::new(error_msg))
		}
		message_codes::ADD_NODE => {
			const HEADER_ADDRESS_SIZE_IDX : usize = 1;
			const HEADER_TYPE_SIZE_IDX : usize = 2;
			const HEADER_SIZE: usize = 3;
			
			let address_size = message[HEADER_ADDRESS_SIZE_IDX] as usize;
			let type_size = message[HEADER_TYPE_SIZE_IDX] as usize;
			let address = String::from_utf8(message[HEADER_SIZE..address_size+HEADER_SIZE].to_vec()).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			let node_type = String::from_utf8(message[address_size+HEADER_SIZE..type_size+address_size+HEADER_SIZE].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::AddNode(AddNodeMessage::new(address, node_type))
		},
		message_codes::NODE_FAIL => {
			const HEADER_SIZE : usize = 1;
			let message = String::from_utf8(message[HEADER_SIZE..].to_vec()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			Messages::NodeFail(NodeFailMessage::new(message))
		},
		message_codes::CHECK_NODE => {
			const HEADER_SIZE : usize = 1;
			let ping = message[HEADER_SIZE];
			Messages::CheckNode(CheckNodeMessage::new(ping))
		}
		message_codes::NODE_ALIVE => {
			const HEADER_SIZE : usize = 1;
			let pong = message[HEADER_SIZE];
			Messages::NodeAlive(NodeAliveMessage::new(pong))
		}
		message_codes::GET_NODES => {
			Messages::GetNodes
		}
		message_codes::NODES_LIST => {
			let count = message[1] as usize;
			let mut idx = 2;
			let mut nodes = Vec::new();

			for _ in 0..count {
				let len = message[idx] as usize;
				idx += 1;
				let addr = String::from_utf8(
					message[idx..idx + len].to_vec()
				).unwrap_or_default();
				idx += len;
				nodes.push(addr);
			}

			Messages::NodesList(NodesListMessage::new(nodes))
		}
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
		Messages::SignupReq(_) => {
			message_codes::SIGNUP_REQ
		}
		Messages::SignupDeny(_) => {
			message_codes::SIGNUP_DENY
		}
		Messages::AddNode(_) => {
			message_codes::ADD_NODE
		},
		Messages::NodeFail(_) => {
			message_codes::NODE_FAIL
		},
		Messages::CheckNode(_) => {
			message_codes::CHECK_NODE
		},
		Messages::NodeAlive(_) =>{
			message_codes::NODE_ALIVE
		},
		Messages::NotAMessage => {
			message_codes::TYPE_ERROR
		}
		Messages::GetNodes => message_codes::GET_NODES,Messages::NodesList(_) => message_codes::NODES_LIST,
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
		Messages::AddNode(message_spec) => {
			let address_size = message_spec.address.len();
			let type_size = message_spec.node_type.len();
			let mut address = Vec::from(&message_spec.address[..]);
			let mut node_type = Vec::from(&message_spec.node_type[..]);
			serialized.push(address_size as u8);
			serialized.push(type_size as u8);
			serialized.append(&mut address);
			serialized.append(&mut node_type);
		},
		Messages::NodeFail(message_spec) => {
			let mut error = Vec::from(&message_spec.error[..]);
			serialized.append(&mut error);
		},
		Messages::CheckNode(message_spec) => {
			serialized.push(message_spec.ping);
		}
		Messages::NodeAlive(message_spec) => {
			serialized.push(message_spec.pong);
		}
		Messages::GetNodes => {
			// no payload
		}
		Messages::NodesList(message_spec) => {
			serialized.push(message_spec.nodes.len() as u8);
			for node in &message_spec.nodes {
				serialized.push(node.len() as u8);
				serialized.extend_from_slice(node.as_bytes());
			}
		}
	}
	let size: Vec<u8> = serialized.len().to_be_bytes().to_vec();
	serialized.splice(0..0, size.iter().cloned());
	serialized
}