use num_bigint::BigUint;
use num_traits::ToBytes;
use crate::RSA::PublicKey;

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
	pub const ADD_HIDDEN_SERVICE: u8 = 18;
	pub const OK_HIDDEN_SERVICE: u8 = 19;
	pub const GET_HIDDEN_SERVICES: u8 = 20;
	pub const HIDDEN_SERVICES_LIST: u8 = 21;
	pub const REMOVE_HIDDEN_SERVICE: u8 = 22;
	pub const OK_REMOVE_HIDDEN_SERVICE: u8 = 23;
	pub const SERVICE_REPORT: u8 = 24;
	pub const OK_SERVICE_REPORT: u8 = 25;
	pub const MAKE_RENDEZVOUS: u8 = 26;
	pub const OK_RENDEZVOUS: u8 = 27;
	pub const LINK_RENDEZVOUS: u8 = 28;
	pub const OK_LINK_RENDEZVOUS: u8 = 29;
	pub const E2EE : u8 = 30;
	pub const OK_E2EE: u8 = 31;
	pub const SEND_MSG: u8 = 32;
	pub const TOR_WRAPPER: u8 = 33;
	pub const ENCRYPTED_PACKET: u8 = 34;

	pub const CHANGE_DETAILS_REQ: u8 = 35;
	pub const CHANGE_DETAILS_OK: u8 = 36;
	pub const CHANGE_DETAILS_DENY: u8 = 37;
	pub const CONNECT_TO: u8 = 38;
	pub const CONNECTED: u8 = 39;
	pub const GUI_MSG: u8 = 40;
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
	AddHiddenService(AddHiddenServiceMessage),
	OkHiddenService(OkHiddenServiceMessage),
	GetHiddenServices(GetHiddenServicesMessage),
	HiddenServicesList(HiddenServicesListMessage),
	RemoveHiddenService(RemoveHiddenServiceMessage),
	OkRemoveService(OkRemoveServiceMessage),
	ServiceReport(ServiceReportMessage),
	OkServiceReport(OkServiceReportMessage),
	MakeRendezvous(MakeRendezvousMessage),
	OkRendezvous(OkRendezvousMessage),
	LinkRendezvous(LinkRendezvousMessage),
	OkLinkRendezvous(OkLinkRendezvousMessage),
	E2EE(E2EEMessage),
	OkE2EE(OkE2EEMessage),
	SendMsg(SendMsgMessage),
	TorWrapper(TorWrapperMessage),
	EncryptedPacket(EncryptedPacketMessage),
	ChangeDetailsReq(ChangeDetailsReqMessage),
	ChangeDetailsOk(ChangeDetailsOkMessage),
	ChangeDetailsDeny(ChangeDetailsDenyMessage),
	ConnectTo(ConnectToMessage),
	Connected(ConnectedMessage),
	GuiMsg(GuiMsgMessage),
}

#[derive(Debug)]
pub struct GuiMsgMessage {
	pub message: String,
	pub circ_id: usize,
	pub username: String,
}
impl GuiMsgMessage {
	pub fn new(message: String, circ_id: usize, username: String) -> GuiMsgMessage {
		GuiMsgMessage {message, circ_id, username}
	}
}

#[derive(Debug)]
pub struct ConnectedMessage {
	pub circ_id: usize,
	pub username: String,
}

impl ConnectedMessage {
	pub fn new(circ_id: usize, username: String) -> ConnectedMessage {
		ConnectedMessage{circ_id, username}
	}
}

#[derive(Debug)]
pub struct ConnectToMessage {
	pub serv_idx: usize
}

impl ConnectToMessage {
	pub fn new(serv_idx: usize) -> ConnectToMessage {
		ConnectToMessage { serv_idx }
	}
}

#[derive(Debug)]
pub struct TorWrapperMessage {
	pub circ_id: usize,
	pub message: Box<Messages>,
}

impl TorWrapperMessage {
	pub fn new(circ_id: usize, message: Box<Messages>) -> TorWrapperMessage {
		TorWrapperMessage { circ_id, message }
	}
}

#[derive(Debug)]
pub struct SendMsgMessage {
	pub message: String,

}


#[derive(Debug)]
pub struct ChangeDetailsReqMessage {
	pub token: String,
	pub new_username: String,
	pub new_password: String,
}

impl SendMsgMessage {
	pub fn new(message: String) -> Self {
		Self { message }
	}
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
	pub rsakey: PublicKey,
}
impl Node {
	pub fn new(address: String, node_type: String, rsakey: PublicKey) -> Node {
		Node{address, node_type, rsakey}
	}
}
impl PartialEq for Node{
	fn eq(&self, other: &Self) -> bool {
		(self.address == other.address) && (self.node_type == other.node_type)
	}
}

#[derive(Clone, Debug)]
pub struct HService{
	pub address: String,
	pub username: String,
	pub circuit_id: usize,
}
impl HService {
	pub fn new(address: String, username: String, circuit_id: usize) -> HService {
		HService{address, username, circuit_id}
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
	pub public_key: PublicKey
}

impl AddNodeMessage{
	pub fn new(address: String, node_type: String, public_key: PublicKey) -> AddNodeMessage {
		AddNodeMessage{address, node_type, public_key}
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
	pub ping: u64,
}
impl CheckNodeMessage {
	pub fn new(ping: u64) -> CheckNodeMessage {
		CheckNodeMessage{ping}
	}
}

#[derive(Debug)]
pub struct NodeAliveMessage{
	pub pong: u64,
}
impl NodeAliveMessage {
	pub fn new(pong: u64) -> NodeAliveMessage {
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
	pub is_client: bool,
	pub public_secret: Vec<u8>,
	pub salt: Vec<u8>,
}
impl CreateCircuitMessage {
	pub fn new(circ_id: usize, is_client: bool, public_secret: Vec<u8>, salt: Vec<u8>) -> Self {
		CreateCircuitMessage{circ_id, is_client, public_secret, salt}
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
	pub circ_id: usize,
	pub public_secret: Vec<u8>,
	pub certificate: Vec<u8>,
}
impl OkExtendCircuitMessage {
	pub fn new(status: u8, circ_id: usize, public_secret: Vec<u8>, certificate: Vec<u8>) -> Self {
		OkExtendCircuitMessage{status, circ_id, public_secret, certificate}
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

#[derive(Debug)]
pub struct AddHiddenServiceMessage {
	pub circ_id: usize,
	pub address: String,
	pub username: String,
}

impl AddHiddenServiceMessage {
	pub fn new(circ_id: usize, address: String, username: String) -> AddHiddenServiceMessage {
		AddHiddenServiceMessage {circ_id, address, username}
	}
}

#[derive(Debug)]
pub struct OkHiddenServiceMessage{
	pub status: u8,
	pub circ_id: usize,
}
impl OkHiddenServiceMessage {
	pub fn new(status: u8, circ_id: usize) -> OkHiddenServiceMessage {
		OkHiddenServiceMessage{status, circ_id}
	}
}

#[derive(Debug)]
pub struct GetHiddenServicesMessage {
	pub token: String,
}
impl GetHiddenServicesMessage {
	pub fn new(token: String) -> GetHiddenServicesMessage {
		GetHiddenServicesMessage{token}
	}
}

#[derive(Debug)]
pub struct HiddenServicesListMessage{
	pub services: Vec<HService>,
}
impl HiddenServicesListMessage {
	pub fn new(services: Vec<HService>) -> HiddenServicesListMessage {
		HiddenServicesListMessage{services}
	}
}

#[derive(Debug)]
pub struct RemoveHiddenServiceMessage {
	pub circ_id: usize,
	pub username: String,
}
impl RemoveHiddenServiceMessage {
	pub fn new(circ_id: usize, username: String) -> RemoveHiddenServiceMessage {
		RemoveHiddenServiceMessage{circ_id, username}
	}
}

#[derive(Debug)]
pub struct OkRemoveServiceMessage {
	pub status: u8,
	pub circ_id: usize,
}
impl OkRemoveServiceMessage {
	pub fn new(status: u8, circ_id: usize) -> OkRemoveServiceMessage {
		OkRemoveServiceMessage{status, circ_id}
	}
}

#[derive(Debug)]
pub struct ServiceReportMessage{
	pub rendezvous_id:usize,
	pub circ_id: usize,
	pub service_id: usize,
	pub address: String,
	pub message: Vec<u8>,
	pub username: String,
}
impl ServiceReportMessage {
	pub fn new(rendezvous_id:usize,circ_id: usize, service_id: usize, address: String, message: Vec<u8>, username: String) -> ServiceReportMessage {
		ServiceReportMessage{rendezvous_id,circ_id, service_id, address, message, username, }
	}
}

#[derive(Debug)]
pub struct OkServiceReportMessage{
	pub status: u8,
	pub rendezvous_id:usize,
	pub message: Vec<u8>,
	pub service_id: usize
}
impl OkServiceReportMessage {
	pub fn new(status: u8, rendezvous_id: usize, message: Vec<u8>, service_id: usize) -> OkServiceReportMessage {
		OkServiceReportMessage{status, rendezvous_id, message, service_id}
	}
}

#[derive(Debug)]
pub struct MakeRendezvousMessage {
	pub circ_id: usize,
}
impl MakeRendezvousMessage {
	pub fn new(circ_id: usize) -> MakeRendezvousMessage {
		MakeRendezvousMessage{circ_id}
	}
}

#[derive(Debug)]
pub struct OkRendezvousMessage{
	pub status: u8,
	pub circ_id: usize,
	pub pending_id: usize,
}
impl OkRendezvousMessage {
	pub fn new(status: u8, circ_id: usize, pending_id: usize) -> OkRendezvousMessage {
		OkRendezvousMessage{status, circ_id, pending_id}
	}
}

#[derive(Debug)]
pub struct LinkRendezvousMessage{
	pub circ_id: usize,
	pub link_circ_id: usize,
}
impl LinkRendezvousMessage {
	pub fn new(circ_id: usize, link_circ_id: usize) -> LinkRendezvousMessage {
		LinkRendezvousMessage{circ_id, link_circ_id}
	}
}

#[derive(Debug)]
pub struct OkLinkRendezvousMessage{
	pub status: u8,
	pub circ_id: usize,
}
impl OkLinkRendezvousMessage {
	pub fn new(status: u8, circ_id: usize) -> OkLinkRendezvousMessage {
		OkLinkRendezvousMessage{status, circ_id}
	}
}

#[derive(Debug)]
pub struct E2EEMessage {
	pub public_secret:Vec<u8>,
	pub salt:Vec<u8>,
}
impl E2EEMessage {
	pub fn new(public_secret:Vec<u8>, salt:Vec<u8>) -> E2EEMessage {
		E2EEMessage{public_secret, salt}
	}
}

#[derive(Debug)]
pub struct OkE2EEMessage {
	pub public_secret:Vec<u8>,
}
impl OkE2EEMessage {
	pub fn new(public_secret:Vec<u8>) -> OkE2EEMessage {
		OkE2EEMessage{public_secret}
	}
}

#[derive(Debug)]
pub struct EncryptedPacketMessage {
	pub nonce: Vec<u8>,
	pub tag: Vec<u8>,
	pub data: Vec<u8>,
}
impl EncryptedPacketMessage {
	pub fn new(nonce: Vec<u8>, tag: Vec<u8>, data: Vec<u8>) -> EncryptedPacketMessage {
		EncryptedPacketMessage{nonce, tag, data}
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
		},
		message_codes::ADD_NODE => {
			const HEADER_SIZE: usize = 1;
			
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 4);
			
			let address = String::from_utf8(fields[0].clone()).unwrap_or_else(|e| {
				println!("{e:?}");
				String::new()
			});
			let node_type = String::from_utf8(fields[1].clone()).unwrap_or_else(|e|{
				println!("{e:?}");
				String::new()
			});
			let e = BigUint::from_bytes_be(&fields[2]);
			let n = BigUint::from_bytes_be(&fields[3]);
			Messages::AddNode(AddNodeMessage::new(address, node_type, PublicKey{e,n}))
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
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			let ping = u64::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::CheckNode(CheckNodeMessage::new(ping))
		},
		message_codes::NODE_ALIVE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			let pong = u64::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::NodeAlive(NodeAliveMessage::new(pong))
		},
		message_codes::GET_NODES => {
			const HEADER_SIZE: usize = 1;
			let token = String::from_utf8(message[HEADER_SIZE..].to_vec())
				.unwrap_or_default();
			Messages::GetNodes(GetNodesMessage::new(token))
		},
		message_codes::NODES_LIST => {
			let vec_length = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			let mut i = USIZE_SIZE + 1; // start after the vec length
			
			let mut nodes = Vec::with_capacity(vec_length);
			
			for _ in 0..vec_length {
				// slice the remaining bytes starting at i
				let remaining = &message[i..];
				
				// pop the two fields (address, type)
				let fields = pop_with_usize_len(remaining, 4);
				
				let address = String::from_utf8(fields[0].clone()).unwrap_or_default();
				let node_type = String::from_utf8(fields[1].clone()).unwrap_or_default();
				let e = BigUint::from_bytes_be(&fields[2]);
				let n = BigUint::from_bytes_be(&fields[3]);
				nodes.push(Node::new(address, node_type, PublicKey{e,n}));
				
				// advance for each field we have
				i += fields.iter().map(|f| f.len() + USIZE_SIZE).sum::<usize>();
			}
			
			Messages::NodesList(NodesListMessage::new(nodes))
		},
		message_codes::CREATE_CIRCUIT => {
			let is_client = message[1] != 0;
			let fields = pop_with_usize_len(&message[2..], 3);
			let id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let public_secret = fields[1].clone();
			Messages::CreateCircuit(CreateCircuitMessage::new(id,is_client,public_secret, fields[2].clone()))
		},
		message_codes::OK_CIRCUIT => {
			let status = message[1];
			let fields = pop_with_usize_len(&message[2..], 2);
			Messages::OkCircuit(OkCircuitMessage::new(status, fields[0].clone(),fields[1].clone()))
		},
		message_codes::EXTEND_CIRCUIT => {
			let fields = pop_with_usize_len(&message[1..], 4);
			let circ_id_from = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let address = String::from_utf8(fields[1].clone()).unwrap_or_else(|_e|{String::new()});
			Messages::ExtendCircuit(ExtendCircuitMessage::new(address,circ_id_from,fields[2].clone(),fields[3].clone()))
		},
		message_codes::OK_EXTEND_CIRCUIT => {
			let status = message[1];
			let fields = pop_with_usize_len(&message[2..], 3);
			let circ_id = usize::from_be_bytes(fields[2].clone().try_into().unwrap());
			Messages::OkExtendCircuit(OkExtendCircuitMessage::new(status, circ_id,fields[0].clone(),fields[1].clone()))
		},
		message_codes::DELETE_CIRCUIT => {
			let circ_id_from = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			Messages::DeleteCircuit(DeleteCircuitMessage::new(circ_id_from))
		},
		message_codes::OK_DELETE_CIRCUIT => {
			let status = message[1];
			Messages::OkDeleteCircuit(OkDeleteCircuitMessage::new(status))
		},
		message_codes::ADD_HIDDEN_SERVICE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 3);
			let username = String::from_utf8(fields[0].clone()).unwrap_or_else(|_e|{String::new()});
			let address = String::from_utf8(fields[1].clone()).unwrap_or_else(|_e|{String::new()});
			let circ_id = usize::from_be_bytes(fields[2].clone().try_into().unwrap());
			Messages::AddHiddenService(AddHiddenServiceMessage::new(circ_id,address,username))
		},
		message_codes::OK_HIDDEN_SERVICE => {
			let fields = pop_with_usize_len(&message[2..],1);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::OkHiddenService(OkHiddenServiceMessage::new(message[1],circ_id))
		},
		message_codes::GET_HIDDEN_SERVICES => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			Messages::GetHiddenServices(GetHiddenServicesMessage::new(String::try_from(fields[0].clone()).unwrap()))
		},
		message_codes::HIDDEN_SERVICES_LIST => {
			let vec_length = usize::from_be_bytes(message[1..=USIZE_SIZE].try_into().unwrap());
			let mut i = USIZE_SIZE + 1;
			let mut services = Vec::with_capacity(vec_length);
			for _ in 0..vec_length {
				let remaining = &message[i..];
				let fields = pop_with_usize_len(remaining, 3);
				let username = String::from_utf8(fields[0].clone()).unwrap_or_else(|_e|{String::new()});
				let address = String::from_utf8(fields[1].clone()).unwrap_or_else(|_e|{String::new()});
				let circ_id = usize::from_be_bytes(fields[2].clone().try_into().unwrap());
				services.push(HService::new(address, username, circ_id));
				i += fields.iter().map(|f| f.len() + USIZE_SIZE).sum::<usize>();
			}
			Messages::HiddenServicesList(HiddenServicesListMessage::new(services))
		},
		message_codes::REMOVE_HIDDEN_SERVICE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			let username = String::from_utf8(fields[0].clone()).unwrap_or_else(|_e|{String::new()});
			let circ_id = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			Messages::RemoveHiddenService(RemoveHiddenServiceMessage::new(circ_id, username))
		},
		message_codes::OK_REMOVE_HIDDEN_SERVICE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[2..], 1);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::OkRemoveService(OkRemoveServiceMessage::new(message[HEADER_SIZE].clone(),circ_id))
		},
		message_codes::SERVICE_REPORT => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 6);
			let message = fields[0].clone();
			let circ_id_from = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			let username = String::from_utf8(fields[2].clone()).unwrap_or_else(|_e|{String::new()});
			let address = String::from_utf8(fields[3].clone()).unwrap_or_else(|_e|{String::new()});
			let service_id = usize::from_be_bytes(fields[4].clone().try_into().unwrap());
			let rendezvous_id = usize::from_be_bytes(fields[5].clone().try_into().unwrap());
			Messages::ServiceReport(ServiceReportMessage::new(rendezvous_id,circ_id_from,service_id,address,message,username))
		},
		message_codes::OK_SERVICE_REPORT => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[2..], 3);
			let service_id = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			let rendezvous_id = usize::from_be_bytes(fields[2].clone().try_into().unwrap());
			Messages::OkServiceReport(OkServiceReportMessage::new(message[HEADER_SIZE].clone(),rendezvous_id,fields[0].clone(),service_id))
		},
		message_codes::MAKE_RENDEZVOUS => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::MakeRendezvous(MakeRendezvousMessage::new(circ_id))
		},
		message_codes::OK_RENDEZVOUS => {
			let status = message[1];
			let fields = pop_with_usize_len(&message[2..], 2);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let pending_id = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			Messages::OkRendezvous(OkRendezvousMessage::new(status,circ_id,pending_id))
		},
		message_codes::LINK_RENDEZVOUS => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let link_circ_id = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			Messages::LinkRendezvous(LinkRendezvousMessage::new(circ_id,link_circ_id))
		},
		message_codes::OK_LINK_RENDEZVOUS => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[2..], 1);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let status = message[HEADER_SIZE];
			Messages::OkLinkRendezvous(OkLinkRendezvousMessage::new(status,circ_id))
		},
		message_codes::E2EE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			Messages::E2EE(E2EEMessage::new(fields[0].clone(),fields[1].clone()))
		},
		message_codes::OK_E2EE => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			Messages::OkE2EE(OkE2EEMessage::new(fields[0].clone()))
		},
		message_codes::SEND_MSG => {
			const HEADER_SIZE: usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			let msg = String::from_utf8(fields[0].clone()).unwrap_or_else(|_e|{String::new()});
			Messages::SendMsg(SendMsgMessage::new(msg))
		},
		message_codes::TOR_WRAPPER => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);

			let circ_id =
				usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			
			let message = deserialize_message(fields[1].clone());
			Messages::TorWrapper(
				TorWrapperMessage::new(circ_id, Box::from(message))
			)
		},
		message_codes::ENCRYPTED_PACKET => {
			let fields = pop_with_usize_len(&message[1..], 3);
			Messages::EncryptedPacket(EncryptedPacketMessage::new(fields[1].clone(),fields[0].clone(),fields[2].clone()))
		},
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
		
		message_codes::CONNECT_TO => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 1);
			let serv_idx = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			Messages::ConnectTo(ConnectToMessage::new(serv_idx))
		},
		
		message_codes::CONNECTED => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 2);
			let circ_id = usize::from_be_bytes(fields[0].clone().try_into().unwrap());
			let username = String::from_utf8(fields[1].clone()).unwrap_or_default();
			Messages::Connected(ConnectedMessage::new(circ_id, username))
		},
		
		message_codes::GUI_MSG => {
			const HEADER_SIZE : usize = 1;
			let fields = pop_with_usize_len(&message[HEADER_SIZE..], 3);
			let message = String::from_utf8(fields[0].clone()).unwrap_or_else(|_e|{String::new()});
			let circ_id = usize::from_be_bytes(fields[1].clone().try_into().unwrap());
			let username = String::from_utf8(fields[2].clone()).unwrap_or_default();
			Messages::GuiMsg(GuiMsgMessage::new(message, circ_id, username))
		}
		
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
		Messages::SendMsg(_) => {
			message_codes::SEND_MSG
		},
		Messages::TorWrapper(_) => {
			message_codes::TOR_WRAPPER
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
		},
		Messages::AddHiddenService(_) => {
			message_codes::ADD_HIDDEN_SERVICE
		},
		Messages::OkHiddenService(_) => {
			message_codes::OK_HIDDEN_SERVICE
		},
		Messages::GetHiddenServices(_) => {
			message_codes::GET_HIDDEN_SERVICES
		},
		Messages::HiddenServicesList(_) => {
			message_codes::HIDDEN_SERVICES_LIST
		},
		Messages::RemoveHiddenService(_) => {
			message_codes::REMOVE_HIDDEN_SERVICE
		},
		Messages::OkRemoveService(_) => {
			message_codes::OK_REMOVE_HIDDEN_SERVICE
		},
		Messages::ServiceReport(_) => {
			message_codes::SERVICE_REPORT
		},
		Messages::OkServiceReport(_) => {
			message_codes::OK_SERVICE_REPORT
		},
		Messages::MakeRendezvous(_) => {
			message_codes::MAKE_RENDEZVOUS
		},
		Messages::OkRendezvous(_) => {
			message_codes::OK_RENDEZVOUS
		},
		Messages::LinkRendezvous(_) => {
			message_codes::LINK_RENDEZVOUS
		},
		Messages::OkLinkRendezvous(_) => {
			message_codes::OK_LINK_RENDEZVOUS
		},
		Messages::E2EE(_) => {
			message_codes::E2EE
		},
		Messages::OkE2EE(_) => {
			message_codes::OK_E2EE
		},
		Messages::EncryptedPacket(_) => {
			message_codes::ENCRYPTED_PACKET
		},
		Messages::ConnectTo(_) => {
			message_codes::CONNECT_TO
		},
		Messages::Connected(_) => {
			message_codes::CONNECTED
		},
		Messages::GuiMsg(_) => {
			message_codes::GUI_MSG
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
			push_with_custom_len(&mut serialized, &[message_spec.address.as_ref(), message_spec.node_type.as_ref(), message_spec.public_key.e.to_be_bytes().as_ref(),message_spec.public_key.n.to_be_bytes().as_ref()]);
		},
		Messages::NodeFail(message_spec) => {
			let mut error = Vec::from(&message_spec.error[..]);
			serialized.append(&mut error);
		},
		Messages::CheckNode(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.ping.to_be_bytes().as_ref()]);
		},
		Messages::NodeAlive(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.pong.to_be_bytes().as_ref()]);
		},
		Messages::GetNodes(message_spec) => {
			let mut token = message_spec.token.as_bytes().to_vec();
			serialized.append(&mut token);
		}
		Messages::NodesList(message_spec) => {
			let length = message_spec.nodes.len();
			serialized.append(&mut length.to_be_bytes().to_vec());
			for node in &message_spec.nodes {
				push_with_custom_len(&mut serialized, &[node.address.as_ref(), node.node_type.as_ref(), node.rsakey.e.to_be_bytes().as_ref(), node.rsakey.n.to_be_bytes().as_ref()]);
			}
		},
		Messages::CreateCircuit(message_spec) => {
			serialized.push(message_spec.is_client as u8);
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
			push_with_custom_len(&mut serialized, &[message_spec.public_secret.as_ref(),message_spec.certificate.as_ref(), message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::DeleteCircuit(message_spec) => {
			serialized.append(message_spec.circ_id.to_be_bytes().to_vec().as_mut());
		},
		Messages::OkDeleteCircuit(message_spec) => {
			serialized.push(message_spec.status);
		},
		Messages::AddHiddenService(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.username.as_ref(), message_spec.address.as_ref(),message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::OkHiddenService(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::GetHiddenServices(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.token.as_ref()]);
		},
		Messages::HiddenServicesList(message_spec) => {
			let length = message_spec.services.len();
			serialized.append(&mut length.to_be_bytes().to_vec());
			for service in &message_spec.services {
				push_with_custom_len(&mut serialized, &[service.username.as_ref(), service.address.as_ref(),service.circuit_id.to_be_bytes().as_ref()]);
			}
		},
		Messages::RemoveHiddenService(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.username.as_ref(), message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::OkRemoveService(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref()])
		},
		Messages::ServiceReport(message_spec) => {
			push_with_custom_len(&mut serialized, &[&message_spec.message,message_spec.circ_id.to_be_bytes().as_ref(),
				message_spec.username.as_ref(),message_spec.address.as_ref(),
				message_spec.service_id.to_be_bytes().as_ref(), message_spec.rendezvous_id.to_be_bytes().as_ref()]);
		},
		Messages::OkServiceReport(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[&message_spec.message,message_spec.service_id.to_be_bytes().as_ref(), message_spec.rendezvous_id.to_be_bytes().as_ref()]);
		},
		Messages::MakeRendezvous(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::OkRendezvous(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref(), message_spec.pending_id.to_be_bytes().as_ref()]);
		},
		Messages::LinkRendezvous(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref(),message_spec.link_circ_id.to_be_bytes().as_ref()]);
		},
		Messages::OkLinkRendezvous(message_spec) => {
			serialized.push(message_spec.status);
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref()]);
		},
		Messages::E2EE(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.public_secret.as_ref(), message_spec.salt.as_ref()]);
		},
		Messages::OkE2EE(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.public_secret.as_ref()]);
		},
		Messages::SendMsg(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.message.as_ref(),])
		},
		Messages::TorWrapper(msg) => {
			push_with_custom_len(
				&mut serialized,
				&[
					msg.circ_id.to_be_bytes().as_ref(),
					&serialize_message(msg.message.as_ref())[size_of::<usize>()..]
				]
			);
		},
		Messages::EncryptedPacket(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.tag.as_ref(), message_spec.nonce.as_ref(), message_spec.data.as_ref()]);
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
		Messages::ConnectTo(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.serv_idx.to_be_bytes().as_ref()]);
		},
		Messages::Connected(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.circ_id.to_be_bytes().as_ref(), message_spec.username.as_ref()]);
		},
		Messages::GuiMsg(message_spec) => {
			push_with_custom_len(&mut serialized, &[message_spec.message.as_ref(), message_spec.circ_id.to_be_bytes().as_ref(), message_spec.username.as_ref()]);
		}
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


