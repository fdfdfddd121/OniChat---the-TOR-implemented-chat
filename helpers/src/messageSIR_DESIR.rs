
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
	pub const CREATE_CIRCUIT : u8 = 12;
	pub const OK_CIRCUIT: u8 = 13;
	pub const EXTEND_CIRCUIT: u8 = 14;
	pub const OK_EXTEND_CIRCUIT: u8 = 15;
	pub const DELETE_CIRCUIT: u8 = 16;
	pub const OK_DELETE_CIRCUIT: u8 = 17;
}

#[derive(Debug)]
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
	GetNodes(GetNodesMessage),
	NodesList(NodesListMessage),
	CreateCircuit(CreateCircuitMessage),
	OkCircuit(OkCircuitMessage),
	ExtendCircuit(ExtendCircuitMessage),
	OkExtendCircuit(OkExtendCircuitMessage),
	DeleteCircuit(DeleteCircuitMessage),
	OkDeleteCircuit(OkDeleteCircuitMessage)
}
#[derive(Clone, Debug)]
pub struct Node{
	pub address: String,
	pub node_type: String,
}
impl Node {
	pub fn new(address: String, node_type: String) -> Node {
		Node{address, node_type}
	}
}
impl PartialEq for Node{
	fn eq(&self, other: &Self) -> bool {
		(self.address == other.address) && (self.node_type == other.node_type)
	}
}

#[derive(Debug)]
pub struct NodesListMessage {
	pub nodes: Vec<Node>,
}

impl NodesListMessage {
	pub fn new(nodes: Vec<Node>) -> NodesListMessage {
		NodesListMessage { nodes }
	}
}

#[derive(Debug)]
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
#[derive(Debug)]
pub struct LoginOkMassage
{
	pub token: String, //right now is obsolete
}
impl LoginOkMassage {
	pub fn new(token: String) -> LoginOkMassage {
		LoginOkMassage{token}
	}
}
#[derive(Debug)]
pub struct LoginDenyMassage
{
	pub error: String,
}
impl LoginDenyMassage {
	pub fn new(error: String) -> LoginDenyMassage {
		LoginDenyMassage{error}
	}
}

#[derive(Debug)]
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

#[derive(Debug)]
pub struct SignupDenyMassage
{
	pub error: String,
}

impl SignupDenyMassage
{
	pub fn new(error: String) -> SignupDenyMassage {SignupDenyMassage{error}}
}

#[derive(Debug)]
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

#[derive(Debug)]
pub struct NodeFailMessage
{
	pub error: String,
}
impl NodeFailMessage {
	pub fn new(error: String) -> NodeFailMessage {
		NodeFailMessage{error}
	}
}

#[derive(Debug)]
pub struct CheckNodeMessage{
	pub ping: u8,
}
impl CheckNodeMessage {
	pub fn new(ping: u8) -> CheckNodeMessage {
		CheckNodeMessage{ping}
	}
}

#[derive(Debug)]
pub struct NodeAliveMessage{
	pub pong: u8,
}
impl NodeAliveMessage {
	pub fn new(pong: u8) -> NodeAliveMessage {
		NodeAliveMessage{pong}
	}
}

#[derive(Debug)]
pub struct GetNodesMessage {
	pub token: String,
}

impl GetNodesMessage {
	pub fn new(token: String) -> Self
	{
		Self { token }
	}
}

#[derive(Debug)]
pub struct CreateCircuitMessage {
	pub circ_id: usize,
}
impl CreateCircuitMessage {
	pub fn new(circ_id: usize) -> CreateCircuitMessage {
		CreateCircuitMessage {circ_id}
	}
}

#[derive(Debug)]
pub struct OkCircuitMessage{
	pub status: u8,
}
impl OkCircuitMessage {
	pub fn new(status: u8) -> OkCircuitMessage {
		OkCircuitMessage{status}
	}
}

#[derive(Debug)]
pub struct ExtendCircuitMessage{
	pub address: String,
	pub circ_id: usize,
}
impl ExtendCircuitMessage {
	pub fn new(address: String, from: usize) -> ExtendCircuitMessage {
		ExtendCircuitMessage{address, circ_id: from}
	}
}

#[derive(Debug)]
pub struct OkExtendCircuitMessage{
	pub status: u8,
}
impl OkExtendCircuitMessage {
	pub fn new(status: u8) -> OkExtendCircuitMessage {
		OkExtendCircuitMessage{status}
	}
}

#[derive(Debug)]
pub struct DeleteCircuitMessage{
	pub circ_id: usize,
}
impl DeleteCircuitMessage {
	pub fn new(from: usize) -> DeleteCircuitMessage {
		DeleteCircuitMessage{circ_id: from}
	}
}

#[derive(Debug)]
pub struct OkDeleteCircuitMessage{
	pub status: u8,
}
impl OkDeleteCircuitMessage {
	pub fn new(status: u8) -> OkDeleteCircuitMessage {
		OkDeleteCircuitMessage{status}
	}
}

//turns a byte vector into a message of any type
pub fn deserialize_message(message: Vec<u8>) -> Messages
{
	const HEADER_CODE_IDX : usize = 0;
	const USIZE_SIZE : usize = 8;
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
			const HEADER_SIZE: usize = 1;
			let token = String::from_utf8(message[HEADER_SIZE..].to_vec())
				.unwrap_or_default();
			Messages::GetNodes(GetNodesMessage::new(token))
		}
		message_codes::NODES_LIST => {
			let mut nodes = Vec::new();
			let vec_length = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			let mut i = USIZE_SIZE;
			for _ in 0.. vec_length {
				let address_length = usize::from_be_bytes(message[i+1..=i+USIZE_SIZE].try_into().unwrap());
				i = i+USIZE_SIZE;
				let address = String::from_utf8(message[i+1..=i+address_length].try_into().unwrap()).unwrap_or_else(|e|{String::new()});
				i += address_length;
				let type_length = usize::from_be_bytes(message[i + 1..=USIZE_SIZE + i].try_into().unwrap());
				i = i+USIZE_SIZE;
				let types = String::from_utf8(message[i + 1..=i + type_length].try_into().unwrap()).unwrap_or_else(|e|{String::new()});
				i += type_length;
				nodes.push(Node::new(address, types));
			}

			Messages::NodesList(NodesListMessage::new(nodes))
		}
		message_codes::CREATE_CIRCUIT => {
			let id = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			Messages::CreateCircuit(CreateCircuitMessage::new(id))
		}
		message_codes::OK_CIRCUIT => {
			let status = message[1];
			Messages::OkCircuit(OkCircuitMessage::new(status))
		}
		message_codes::EXTEND_CIRCUIT => {
			let circ_id_from = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			let address = String::from_utf8(message[USIZE_SIZE+1..].try_into().unwrap()).unwrap_or_else(|e|{String::new()});
			Messages::ExtendCircuit(ExtendCircuitMessage::new(address,circ_id_from))
		}
		message_codes::OK_EXTEND_CIRCUIT => {
			let status = message[1];
			Messages::OkExtendCircuit(OkExtendCircuitMessage::new(status))
		}
		message_codes::DELETE_CIRCUIT => {
			let circ_id_from = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			Messages::DeleteCircuit(DeleteCircuitMessage::new(circ_id_from))
		}
		message_codes::OK_DELETE_CIRCUIT => {
			let status = message[1];
			Messages::OkDeleteCircuit(OkDeleteCircuitMessage::new(status))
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
		Messages::GetNodes { .. } => {
			message_codes::GET_NODES
		},
		Messages::NodesList(_) => {
			message_codes::NODES_LIST
		},
		Messages::CreateCircuit(_) => {
			message_codes::CREATE_CIRCUIT
		},
		Messages::OkCircuit(_) => {
			message_codes::OK_CIRCUIT
		},
		Messages::ExtendCircuit(_) => {
			message_codes::EXTEND_CIRCUIT
		},
		Messages::OkExtendCircuit(_) => {
			message_codes::OK_EXTEND_CIRCUIT
		},
		Messages::DeleteCircuit(_) => {
			message_codes::DELETE_CIRCUIT
		},
		Messages::OkDeleteCircuit(_) => {
			message_codes::OK_DELETE_CIRCUIT
		},
		Messages::NotAMessage => {
			message_codes::TYPE_ERROR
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
		},
		Messages::NodeAlive(message_spec) => {
			serialized.push(message_spec.pong);
		},
		Messages::GetNodes(message_spec) => {
			let mut token = message_spec.token.as_bytes().to_vec();
			serialized.append(&mut token);
		}
		Messages::NodesList(message_spec) => {
			let length = message_spec.nodes.len();
			serialized.append(&mut length.to_be_bytes().to_vec());
			for node in &message_spec.nodes {
				let address = node.address.as_bytes();
				let address_len = address.len();
				serialized.append(address_len.to_be_bytes().to_vec().as_mut());
				serialized.append(address.to_vec().as_mut());
				
				let types = node.node_type.as_bytes();
				let types_len = types.len();
				serialized.append(types_len.to_be_bytes().to_vec().as_mut());
				serialized.append(types.to_vec().as_mut());
			}
		},
		Messages::CreateCircuit(message_spec) => {
			serialized.append(message_spec.circ_id.to_be_bytes().to_vec().as_mut());
		},
		Messages::OkCircuit(message_spec) => {
			serialized.push(message_spec.status);
		},
		Messages::ExtendCircuit(message_spec) => {
			serialized.append(message_spec.circ_id.to_be_bytes().to_vec().as_mut());
			serialized.append(&mut message_spec.address.as_bytes().to_vec());
		},
		Messages::OkExtendCircuit(message_spec) => {
			serialized.push(message_spec.status);
		},
		Messages::DeleteCircuit(message_spec) => {
			serialized.append(message_spec.circ_id.to_be_bytes().to_vec().as_mut());
		}
		Messages::OkDeleteCircuit(message_spec) => {
			serialized.push(message_spec.status);
		}
	}
	let size: Vec<u8> = serialized.len().to_be_bytes().to_vec();
	serialized.splice(0..0, size.iter().cloned());
	serialized
}