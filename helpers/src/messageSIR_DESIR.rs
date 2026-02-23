use num_traits::ToBytes;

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

	pub const CHANGE_DETAILS_REQ: u8 = 18;
	pub const CHANGE_DETAILS_OK: u8 = 19;
	pub const CHANGE_DETAILS_DENY: u8 = 20;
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
	OkDeleteCircuit(OkDeleteCircuitMessage),
	ChangeDetailsReq(ChangeDetailsReqMessage),
	ChangeDetailsOk(ChangeDetailsOkMessage),
	ChangeDetailsDeny(ChangeDetailsDenyMessage),
}


#[derive(Debug)]
pub struct ChangeDetailsReqMessage {
	pub token: String,
	pub new_username: String,
	pub new_password: String,
}

impl ChangeDetailsReqMessage {
	pub fn new(token: String, new_username: String, new_password: String) -> Self {
		Self { token, new_username, new_password }
	}
}

#[derive(Debug)]
pub struct ChangeDetailsOkMessage {
	pub status: u8,
}

impl ChangeDetailsOkMessage {
	pub fn new(status: u8) -> Self {
		Self { status }
	}
}

#[derive(Debug)]
pub struct ChangeDetailsDenyMessage {
	pub error: String,
}

impl ChangeDetailsDenyMessage {
	pub fn new(error: String) -> Self {
		Self { error }
	}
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
	pub public_secret: Vec<u8>,
	pub salt: Vec<u8>,
}
impl CreateCircuitMessage {
	pub fn new(circ_id: usize, public_secret:Vec<u8>, salt:Vec<u8>) -> CreateCircuitMessage {
		CreateCircuitMessage {circ_id, public_secret, salt}
	}
}

#[derive(Debug)]
pub struct OkCircuitMessage{
	pub status: u8,
	pub public_secret: Vec<u8>,
	pub certificate: Vec<u8>,
}
impl OkCircuitMessage {
	pub fn new(status: u8, public_secret:Vec<u8>, certificate:Vec<u8>) -> OkCircuitMessage {
		OkCircuitMessage{status, public_secret, certificate}
	}
}

#[derive(Debug)]
pub struct ExtendCircuitMessage{
	pub address: String,
	pub circ_id: usize,
	pub public_secret: Vec<u8>,
	pub salt: Vec<u8>,
}
impl ExtendCircuitMessage {
	pub fn new(address: String, from: usize, public_secret: Vec<u8>, salt:Vec<u8>) -> ExtendCircuitMessage {
		ExtendCircuitMessage{address, circ_id: from, public_secret, salt}
	}
}

#[derive(Debug)]
pub struct OkExtendCircuitMessage{
	pub status: u8,
	pub public_secret: Vec<u8>,
	pub certificate: Vec<u8>,
}
impl OkExtendCircuitMessage {
	pub fn new(status: u8, public_secret: Vec<u8>, certificate:Vec<u8>) -> OkExtendCircuitMessage {
		OkExtendCircuitMessage{status, public_secret, certificate}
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
			const HEADER_SIZE: usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			
			let username = String::from_utf8(fields[0].clone()).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			let password = String::from_utf8(fields[1].clone()).unwrap_or_else(|e|{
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
			println!("buf: {:?}", &message[1..]);
			let fields = pop_with_usize_len(&message[1..], 3);
			let username = String::from_utf8(
				fields[0].clone()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			
			let password = String::from_utf8(
				fields[1].clone()
			).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			
			let password_confirmation = String::from_utf8(
				fields[2].clone()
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
			const HEADER_SIZE: usize = 1;
			
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			
			let address = String::from_utf8(fields[0].clone()).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			let node_type = String::from_utf8(fields[1].clone()).unwrap_or_else(|e|{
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
			let vec_length = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			let mut i = USIZE_SIZE + 1; // start after the vec length
			
			let mut nodes = Vec::with_capacity(vec_length);
			
			for _ in 0..vec_length {
				// slice the remaining bytes starting at i
				let remaining = &message[i..];
				
				// pop the two fields (address, type)
				let fields = pop_with_usize_len(remaining, 2);
				
				let address = String::from_utf8(fields[0].clone()).unwrap_or_default();
				let node_type = String::from_utf8(fields[1].clone()).unwrap_or_default();
				
				nodes.push(Node::new(address, node_type));
				
				// advance for each field we have
				i += fields.iter().map(|f| f.len() + USIZE_SIZE).sum::<usize>();
			}
			
			Messages::NodesList(NodesListMessage::new(nodes))
		}

		message_codes::CREATE_CIRCUIT => {
			let fields = pop_with_usize_len(&message[1..], 3);
			let id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let public_secret = fields[1].clone();
			Messages::CreateCircuit(CreateCircuitMessage::new(id, public_secret, fields[2].clone()))
		}
		message_codes::OK_CIRCUIT => {
			let status = message[1];
			let fields = pop_with_usize_len(&message[2..], 2);
			Messages::OkCircuit(OkCircuitMessage::new(status, fields[0].clone(),fields[1].clone()))
		}
		message_codes::EXTEND_CIRCUIT => {
			let fields = pop_with_usize_len(&message[1..], 4);
			let circ_id_from = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let address = String::from_utf8(fields[1].clone()).unwrap_or_else(|e|{String::new()});
			Messages::ExtendCircuit(ExtendCircuitMessage::new(address,circ_id_from,fields[2].clone(),fields[3].clone()))
		}
		message_codes::OK_EXTEND_CIRCUIT => {
			let status = message[1];
			let fields = pop_with_usize_len(&message[2..], 2);
			Messages::OkExtendCircuit(OkExtendCircuitMessage::new(status, fields[0].clone(),fields[1].clone()))
		}
		message_codes::DELETE_CIRCUIT => {
			let circ_id_from = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			Messages::DeleteCircuit(DeleteCircuitMessage::new(circ_id_from))
		}
		message_codes::OK_DELETE_CIRCUIT => {
			let status = message[1];
			Messages::OkDeleteCircuit(OkDeleteCircuitMessage::new(status))
		}
		message_codes::CHANGE_DETAILS_REQ => {
			let fields = pop_with_usize_len(&message[1..], 3);

			let token = String::from_utf8(fields[0].clone()).unwrap_or_default();
			let username = String::from_utf8(fields[1].clone()).unwrap_or_default();
			let password = String::from_utf8(fields[2].clone()).unwrap_or_default();

			Messages::ChangeDetailsReq(
				ChangeDetailsReqMessage::new(token, username, password)
			)
		},
		message_codes::CHANGE_DETAILS_OK => {
			let status = message[1];
			Messages::ChangeDetailsOk(
				ChangeDetailsOkMessage::new(status)
			)
		},

		message_codes::CHANGE_DETAILS_DENY => {
			let error_msg = String::from_utf8(message[1..].to_vec())
				.unwrap_or_default();
			Messages::ChangeDetailsDeny(
				ChangeDetailsDenyMessage::new(error_msg)
			)
		},
		_ => {
			Messages::NotAMessage
		}
	}
}

//gets the data according to convention
fn pop_with_usize_len(buf: &[u8], field_count: usize) -> Vec<Vec<u8>> {
	let mut out = Vec::with_capacity(field_count);
	let mut offset = 0;
	
	for _ in 0..field_count {
		// read the next `usize` bytes as the length
		let len_bytes = &buf[offset..offset + size_of::<usize>()];
		let len = usize::from_be_bytes(len_bytes.try_into().unwrap());
		offset += size_of::<usize>();
		
		// then read the actual field
		let end = offset + len;
		out.push(buf[offset..end].to_vec());
		offset = end;
	}
	
	out // Vec of fields + bytes consumed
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
		Messages::ChangeDetailsReq(_) => {
			message_codes::CHANGE_DETAILS_REQ
		},
		Messages::ChangeDetailsOk(_) => {
			message_codes::CHANGE_DETAILS_OK
		},
		Messages::ChangeDetailsDeny(_) => {
			message_codes::CHANGE_DETAILS_DENY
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
			push_with_custom_len(&mut serialized, &[message_spec.username.as_ref(), message_spec.password.as_ref()]);
		},
		Messages::SignupReq(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.username.as_ref(), message_spec.password.as_ref(), message_spec.password_confirmation.as_ref()]);
		},
		Messages::SignupDeny(message_spec) => {
			let mut error = Vec::from(&message_spec.error[..]);
			serialized.append(&mut error);
		},
		Messages::AddNode(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.address.as_ref(), message_spec.node_type.as_ref()]);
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
				push_with_custom_len(&mut serialized, &[node.address.as_ref(), node.node_type.as_ref()]);
			}
		},
		Messages::CreateCircuit(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref(),message_spec.public_secret.as_ref(), message_spec.salt.as_ref()]);
		},
		Messages::OkCircuit(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.public_secret.as_ref(),message_spec.certificate.as_ref()]);
		},
		Messages::ExtendCircuit(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref(), message_spec.address.as_ref(),message_spec.public_secret.as_ref(), message_spec.salt.as_ref()]);
		},
		Messages::OkExtendCircuit(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.public_secret.as_ref(),message_spec.certificate.as_ref()]);
		},
		Messages::DeleteCircuit(message_spec) => {
			serialized.append(message_spec.circ_id.to_be_bytes().to_vec().as_mut());
		},
		Messages::OkDeleteCircuit(message_spec) => {
			serialized.push(message_spec.status);
		},
		Messages::ChangeDetailsReq(message_spec) => {
			push_with_custom_len(&mut serialized, &[
				message_spec.token.as_ref(),
				message_spec.new_username.as_ref(),
				message_spec.new_password.as_ref(),
			]);
		},

		Messages::ChangeDetailsOk(message_spec) => {
			serialized.push(message_spec.status);
		},

		Messages::ChangeDetailsDeny(message_spec) => {
			serialized.extend_from_slice(message_spec.error.as_bytes());
		},
	}
	let size: Vec<u8> = serialized.len().to_be_bytes().to_vec();
	serialized.splice(0..0, size.iter().cloned());
	serialized
}

//pushes the data by convention
fn push_with_custom_len(buf: &mut Vec<u8>, fields: &[&[u8]]) {
	for field in fields {
		let len = field.len();
		buf.extend_from_slice(&len.to_be_bytes());
		buf.extend_from_slice(field);
	}
}


