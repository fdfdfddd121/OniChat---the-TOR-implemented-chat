use helpers::messageSIR_DESIR::Messages::{NotAMessage, OkHiddenService, OkRemoveService, TorWrapper};
use helpers::AES::KEY_BYTES;
use helpers::RSA::KeyPair;
use helpers::{messageSIR_DESIR::Messages::OkDeleteCircuit, messageSIR_DESIR::*, Diffie_Hellman, AES, RSA};
use num_bigint::BigUint;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::HashMap;
use std::io;
use std::io::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::net::TcpStream;
use tokio::spawn;
use tokio::sync::Mutex;
use tokio::time::timeout;

const ADDRESS: &str = "0.0.0.0:38666";
const SERVER: &str = "server:38550";

const NODE_PORT: u16 = 38666;
const CLIENT_PORT: u16 = 38420;

const SIZE: usize = size_of::<usize>();


pub struct Connection{
	stream_address: SocketAddr,
	count: usize,
}

impl Connection{
	pub fn new(stream_address:SocketAddr)->Self{
		Connection{stream_address,count:1}
	}
	pub fn decrease(&mut self){
		self.count -= 1;
	}
	
	pub fn increase(&mut self){
		self.count += 1;
	}
}

pub struct Node{
	node_type: String,
	address: String,
	rsakey: KeyPair,
	circuits: Mutex<HashMap<(usize,usize),Option<(usize,usize)>>>, //from: circuit id, connection id, to: circuit id, connection id
	key_table: Mutex<HashMap<(usize,usize),Vec<u8>>>,
	connections: Mutex<HashMap<usize, Connection>>, //connection id, connection
	addresses: Mutex<HashMap<String,usize>>,
	service_table: Mutex<HashMap<usize,(usize,usize)>>, //reference table from circuit id to circuit, connection
}

impl Node {
	pub fn new(node_type: &str, address: &str) -> Node {
		Self{node_type: node_type.to_string(),
			address: address.to_string(),
			circuits: HashMap::new().into(),
			key_table: Mutex::new(HashMap::new()),
			connections: HashMap::new().into(),
			addresses: HashMap::new().into(),
			service_table: Mutex::new(HashMap::new()),
			rsakey: RSA::generate_keypair()
		}
	}
	//runs the node
	pub async fn run(self: Arc<Self>)
	{
		while !Arc::clone(&self).add_to_node_repository().await { tokio::time::sleep(Duration::from_secs(1)).await; }
		
		let listener = net::TcpListener::bind(ADDRESS.to_string()).await.unwrap();
		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let node = Arc::clone(&self);
			spawn(async move {
				println!("new connection");
				if let Err(e) = node.handle_connection(stream).await {
					eprintln!("{e:?}");
				}
			});
		}
	}
	
	//tries to add the node to the repository
	async fn add_to_node_repository(self: Arc<Self>) -> bool {
		let mut connection = TcpStream::connect(SERVER).await.unwrap(); //add node to server and if return fail end
		let message = AddNodeMessage { address: self.address.to_string(), node_type: self.node_type.to_string(), public_key:self.rsakey.public.clone() };
		let final_message = serialize_message(&Messages::AddNode(message));
		connection.write_all(&final_message).await.unwrap();
		let read = match timeout(Duration::from_secs(2), Self::read_message(&Arc::new(Mutex::new(connection)))).await { //wait to get an error
			Ok(result) => result.unwrap_or_else(|| {
				eprintln!("failed to read??");
				NotAMessage
			}),
			Err(_) => {
				eprintln!("Read timed out");
				NotAMessage
			}
		};
		if let Messages::NodeFail(_) = read {
			return false;
		}
		true
	}
	
	//handles a connection to the node
	async fn handle_connection(self: Arc<Self>, conn: TcpStream) -> io::Result<()> {
		let connection_ip = conn.peer_addr()?.ip().to_string();
		let connection_id = self.get_stream_id(&connection_ip.clone()).await;
		let address_exists = {
			let addresses = self.addresses.lock().await;
			addresses.contains_key(&connection_ip)
		};
		if !address_exists{ self.addresses.lock().await.insert(connection_ip.clone(), connection_id.clone());
			println!("insert id: new address {connection_ip} -> ConnectionID {connection_id}");
		}
		let stream_arc = Arc::new(Mutex::new(conn));
		
		loop {
			let message = match Self::read_message(&stream_arc).await {
				Some(value) => value,
				None => break,
			};
			println!("{:?}", message);
			match message {
				Messages::CheckNode(checker) => { //return if alive
					Self::still_alive(&stream_arc, checker).await?;
					break;
				}
				Messages::CreateCircuit(circ) => {
					println!("create circuit asked");
					self.create_circuit(connection_id, &stream_arc, circ).await?;
				}
				Messages::DeleteCircuit(delete) => {
					println!("delete circuit asked");
					self.delete_circuit(&connection_id, &connection_ip, &stream_arc, delete).await;
					break;
				}
				TorWrapper(tor) => {
					println!("tor wrapper asked");
					self.handle_tor(&stream_arc, connection_id, tor).await?;
				}
				_ => {
					let respond = NotAMessage;
					let mut locked_stream = stream_arc.lock().await;
					locked_stream.write_all(&*serialize_message(&respond)).await?;
					drop(locked_stream);
					break;
				}
			}
		}
		println!("connection closed {}", connection_ip);
		Ok(())
	}
	
	async fn handle_tor(self: &Arc<Self>, stream_arc: &Arc<Mutex<TcpStream>>, connection_id: usize, tor: TorWrapperMessage) -> Result<(),Error> {
		
		let maybe_key = {
			self.key_table.lock().await
			    .get(&(tor.circ_id, connection_id))
			    .cloned()
		};
		
		let message: Messages = if let Messages::EncryptedPacket(encrypted) = *tor.message {
			if let Some(key) = maybe_key {
				let decrypted = AES::auth_decrypt(
					&key,
					&encrypted.nonce,
					encrypted.data.as_ref(),
					&Vec::new(),
					&encrypted.tag,
				);
				deserialize_message(decrypted)
			} else {
				// No key for this direction just forward it
				Messages::EncryptedPacket(encrypted)
			}
		} else {
			*tor.message
		};
		
		let circuit_end = {
			let circuits = self.circuits.lock().await;
			circuits
				.get(&(tor.circ_id, connection_id))
				.map(|v| v.is_none())
				.unwrap_or(true) // or false depending on your logic
		};
		
		match message {
			Messages::CreateCircuit(circ) => {
				println!("create circuit asked");
				self.create_circuit(connection_id, &stream_arc, circ).await?;
			}
			Messages::ExtendCircuit(extend) => {
				println!("extend circuit asked");
				self.extend_circuit(&connection_id, tor.circ_id, extend).await;
			}
			Messages::AddHiddenService(add) => {
				println!("add hidden service");
				self.add_service(connection_id, tor.circ_id, add).await?;
			}
			Messages::RemoveHiddenService(remove) => {
				println!("remove hidden service");
				self.delete_service(connection_id, tor.circ_id, remove).await?;
			}
			Messages::ServiceReport(report) => {
				if circuit_end {
					println!("service report asked");
					self.service_report(connection_id, report).await?;
				}
				else {
					println!("propagate report asked");
					self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::ServiceReport(report)))).await?;
				}
			}
			Messages::OkServiceReport(ok) => {
				if circuit_end {
					println!("ok report asked");
					self.ok_service_report(connection_id, ok).await?;
				}
				else{
					println!("propagate report asked");
					self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::OkServiceReport(ok)))).await?;
				}
			}
			Messages::MakeRendezvous(make) => {
				println!("make rendezvous asked");
				self.make_rendezvous(connection_id, tor.circ_id, make).await?;
			}
			Messages::LinkRendezvous(link) => {
				println!("link rendezvous asked");
				self.link_rendezvous(connection_id, tor.circ_id, link).await?;
			}
			TorWrapper(tor) => {
				println!("tor wrapper asked");
				self.tor_wrapper(connection_id, tor).await?;
			}
			Messages::OkExtendCircuit(ok) => {
					println!("extend circuit asked");
					self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::OkExtendCircuit(ok)))).await?;
			}
			OkHiddenService(ok) => {
				println!("ok hidden service");
				self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(OkHiddenService(ok)))).await?;
			}
			OkRemoveService(remove) => {
				println!("ok remove service");
				self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(OkRemoveService(remove)))).await?;
			}
			Messages::OkRendezvous(ren) => {
				println!("ok rendezvous asked");
				self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::OkRendezvous(ren)))).await?;
			}
			Messages::OkLinkRendezvous(link) => {
				println!("ok link rendezvous asked");
				self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::OkLinkRendezvous(link)))).await?;
			}
			Messages::EncryptedPacket(encrypted) => {
				println!("encrypted packet asked");
				self.tor_wrapper(connection_id, TorWrapperMessage::new(tor.circ_id, Box::from(Messages::EncryptedPacket(encrypted)))).await?;
			}
			_ => {
				println!("junk asked");
				let respond = NotAMessage;
				let mut locked_stream = stream_arc.lock().await;
				locked_stream.write_all(&*serialize_message(&respond)).await?;
				drop(locked_stream);
			}
		}
		Ok(())
	}
	
	async fn tor_wrapper(self: &Arc<Self>, connection_id: usize, mut tor: TorWrapperMessage) -> Result<(),Error>
	{
		let circuit_id = tor.circ_id;
		let circuit_end = {
			let circuits = self.circuits.lock().await;
			circuits
				.get(&(circuit_id, connection_id))
				.map(|v| v.is_none())
				.unwrap_or(true) // or false depending on your logic
		};
		if circuit_end {
			{
				println!("cant send incomplete route");
			}
		} else {
			println!("propagating message asked");
			if let Some(next_conn) = self.get_next_con(&connection_id, &circuit_id).await
			{
				let forward_circuit_id = next_conn.0;
				let forward_connection_id = next_conn.1;
				let mut next_stream = self.get_next_stream(&forward_connection_id).await;

				tor.circ_id = forward_circuit_id;
				{
					next_stream.write_all(&serialize_message(&TorWrapper(tor))).await.expect("couldnt write");
				}
			}
		}
		Ok(())
	}
	
	async fn link_rendezvous(self: &Arc<Self>, connection_id: usize, circuit_id: usize ,link: LinkRendezvousMessage) -> Result<(), Error> {
		let circ_id = link.circ_id;
		if !self.node_type.contains('R')
		{
			println!("not rendezvous but end");
			let response = Messages::OkLinkRendezvous(OkLinkRendezvousMessage::new(0, circ_id));
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(response))));
				locked_stream.write_all(&response).await?;
			}
		} else {
			println!("am rendezvous");
			if circuit_id != link.link_circ_id && self.service_table.lock().await.contains_key(&link.link_circ_id.clone()){
				println!("have link and not twins");
				let circuits_exist = {
					let circuits = self.circuits.lock().await;
					circuits.contains_key(&(circuit_id, connection_id)) && circuits.contains_key(&self.service_table.lock().await.get(&link.link_circ_id).unwrap())
				};
				if !circuits_exist {
					println!("circuit no exists");
					self.debug_node_state().await;
					let response = Messages::OkLinkRendezvous(OkLinkRendezvousMessage::new(0, circ_id));
					{
						let mut locked_stream = self.get_next_stream(&connection_id).await;
						let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(response))));
						locked_stream.write_all(&response).await?;
					}
				}
				else {
					println!("circuit exists");
					{
						let mut circuits = self.circuits.lock().await;
						*circuits.get_mut(&(circuit_id, connection_id)).unwrap() = Some(self.service_table.lock().await.get(&link.link_circ_id).unwrap().clone());
						*circuits.get_mut(&self.service_table.lock().await.get(&link.link_circ_id).unwrap()).unwrap() = Some((circuit_id, connection_id));
					}
					let response = Messages::OkLinkRendezvous(OkLinkRendezvousMessage::new(1, circ_id));
					{
						let mut locked_stream = self.get_next_stream(&connection_id).await;
						let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(response))));
						locked_stream.write_all(&response).await?;
					}
				}
			}
			else {
				println!("not link or are twins");
				self.debug_node_state().await;
				let response = Messages::OkLinkRendezvous(OkLinkRendezvousMessage::new(2, circ_id));
				{
					let mut locked_stream = self.get_next_stream(&connection_id).await;
					let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(response))));
					locked_stream.write_all(&response).await?;
				}
			}
		}
		Ok(())
	}
	
	async fn make_rendezvous(self: &Arc<Self>, connection_id: usize, circuit_id: usize ,make: MakeRendezvousMessage) -> Result<(), Error> {
		let circ_id = make.circ_id;
		if !self.node_type.contains('R')
		{
			let response = Messages::OkRendezvous(OkRendezvousMessage::new(0, 0, circ_id));
			{
				let mut locked_stream =  self.get_next_stream(&connection_id).await;
				let response = serialize_message(&response);
				locked_stream.write_all(&response).await?;
			}
		} else {
			self.service_table.lock().await.insert(circuit_id,(circuit_id, connection_id));
			let response = Messages::OkRendezvous(OkRendezvousMessage::new(1, circuit_id, circ_id));
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(response))));
				locked_stream.write_all(&response).await?;
			}
		}
		Ok(())
	}
	
	async fn ok_service_report(self: &Arc<Self>, connection_id: usize, report: OkServiceReportMessage) -> Result<(), Error> {
		println!("am I service");
		if self.node_type.contains('S')
		{
			println!("yes I am");
			if self.service_table.lock().await.contains_key(&report.service_id) {
				println!("I have the service");
				let (target_circ, target_conn) = {
					let table = self.service_table.lock().await;
					*table.get(&report.service_id).unwrap()
				};
				println!("got id's");
				let mut send = self.get_next_stream(&target_conn).await;
				println!("gonna lock");
				{
					println!("ip {:?}", send.peer_addr());
					println!("sending to client");
					send.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(target_circ, Box::from(Messages::OkServiceReport(OkServiceReportMessage::new(report.status, report.rendezvous_id, report.message, report.service_id)))))).as_slice()).await?;
				}
			}
		}
		else {
			println!("last node but not service, sending back ok");
			let response = NotAMessage;
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				locked_stream.write_all(&serialize_message(&response)).await?;
			}
		}
		Ok(())
	}
	
	async fn service_report(self: &Arc<Self>, connection_id: usize, report: ServiceReportMessage) -> Result<(), Error> {
		println!("am I service");
		if self.node_type.contains('S')
		{
			println!("yes I am");
			if self.service_table.lock().await.contains_key(&report.service_id) {
				println!("I have the service");
				let (target_circ, target_conn) = {
					let table = self.service_table.lock().await;
					*table.get(&report.service_id).unwrap()
				};
				println!("got id's");
				let mut send = self.get_next_stream(&target_conn).await;
				println!("gonna lock");
				{
					println!("ip {:?}", send.peer_addr());
					println!("sending to client");
					send.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(target_circ, Box::from(Messages::ServiceReport(ServiceReportMessage::new(report.rendezvous_id, target_circ, report.service_id, report.address, report.message, report.username)))))).as_slice()).await?;
				}
			}
		}
		else {
			println!("last node but not service, sending back");
			let response = NotAMessage; // or proper failure message
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				locked_stream.write_all(&serialize_message(&response)).await?;
			}
		}
		Ok(())
	}
	
	async fn delete_service(self: &Arc<Self>, connection_id: usize, circuit_id: usize ,remove: RemoveHiddenServiceMessage) -> Result<(), Error> {
		let circ_id = remove.circ_id;
		if !self.node_type.contains('S')
		{
			let response = OkRemoveService(OkRemoveServiceMessage::new(2, circ_id));
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id,Box::new(response))));
				locked_stream.write_all(&response).await?;
			}
		} else {
			if self.service_table.lock().await.contains_key(&circuit_id.clone()) {
				self.service_table.lock().await.remove(&circuit_id.clone());
				let response = OkRemoveService(OkRemoveServiceMessage::new(1, circ_id));
				{
					let mut locked_stream = self.get_next_stream(&connection_id).await;
					let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id,Box::new(response))));
					locked_stream.write_all(&response).await?;
				}
				
				let mut server = TcpStream::connect(SERVER).await?; //add node to server and if return fail end
				let message = Messages::RemoveHiddenService(remove);
				server.write_all(serialize_message(&message).as_slice()).await?;
				let message = Self::read_message(&Arc::new(Mutex::new(server))).await.unwrap_or_else(|| NotAMessage);
				if let OkRemoveService(ok) = message && ok.status == 1 {
					self.service_table.lock().await.insert(circuit_id, (circuit_id, connection_id));
					let response = OkRemoveService(OkRemoveServiceMessage::new(1, circ_id));
					{
						let mut locked_stream = self.get_next_stream(&connection_id).await;
						let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::new(response))));
						locked_stream.write_all(&response).await?;
					}
				}
				else {
					let response = OkRemoveService(OkRemoveServiceMessage::new(0, circ_id));
					{
						let mut locked_stream = self.get_next_stream(&connection_id).await;
						locked_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::new(response))))).await?;
					}
				}
			} else {
				let response = OkRemoveService(OkRemoveServiceMessage::new(0, circ_id));
				{
					let mut locked_stream = self.get_next_stream(&connection_id).await;
					let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id,Box::new(response))));
					locked_stream.write_all(&response).await?;
				}
			}
		}
		Ok(())
	}
	
	async fn add_service(self: &Arc<Self>, connection_id: usize, circuit_id: usize ,add: AddHiddenServiceMessage) -> Result<(), Error> {
		let circ_id = add.circ_id;
		if !self.node_type.contains('S')
		{
			let response = OkHiddenService(OkHiddenServiceMessage::new(2, circ_id));
			{
				let mut locked_stream = self.get_next_stream(&connection_id).await;
				locked_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::new(response))))).await?;
			}
		} else {
			let mut server = TcpStream::connect(SERVER).await?; //add node to server and if return fail end
			let message = Messages::AddHiddenService(AddHiddenServiceMessage::new(circuit_id,add.address, add.username));
			server.write_all(serialize_message(&message).as_slice()).await?;
			let message = Self::read_message(&Arc::new(Mutex::new(server))).await.unwrap_or_else(|| NotAMessage);
			if let OkHiddenService(ok) = message && ok.status == 1 {
				self.service_table.lock().await.insert(circuit_id, (circuit_id, connection_id));
				let response = OkHiddenService(OkHiddenServiceMessage::new(1, circ_id));
				{
					let mut locked_stream = self.get_next_stream(&connection_id).await;
					let response = serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::new(response))));
					locked_stream.write_all(&response).await?;
				}
			}
			else {
				let response = Messages::OkHiddenService(OkHiddenServiceMessage::new(0, circ_id));
				{
					let mut locked_stream = self.get_next_stream(&connection_id).await;
					locked_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::new(response))))).await?;
				}
			}
		}
			Ok(())
	}
	
	//deletes the circuit asked
	async fn delete_circuit(self: &Arc<Self>, connection_id: &usize, connection_ip: &String, stream_arc: &Arc<Mutex<TcpStream>>, delete: DeleteCircuitMessage) {
		let circuit_id = delete.circ_id;
		let circuit_end = {
			let circuits = self.circuits.lock().await;
			circuits
				.get(&(circuit_id, *connection_id))
				.map(|v| v.is_none())
				.unwrap_or(true) // or false depending on your logic
		};
		if circuit_end {
			{
				let mut stream_locked = stream_arc.lock().await;
				stream_locked.write_all(&serialize_message(&OkDeleteCircuit(OkDeleteCircuitMessage::new(1)))).await.expect("failed to write");
			}
			self.circuits.lock().await.remove(&(circuit_id, *connection_id));
			if self.service_table.lock().await.contains_key(&circuit_id.clone()) {
				self.service_table.lock().await.remove(&circuit_id.clone());
			}
				self.delete_connection(&connection_id, &connection_ip).await;
			return;
		} else {
			println!("propagating delete circuit asked");
			if let Some(next_conn) = self.get_next_con(&connection_id, &circuit_id).await
			{
				let forward_circuit_id = next_conn.0;
				let forward_connection_id = next_conn.1;
				let mut next_stream = self.get_next_stream(&forward_connection_id).await;
				let forward_connection_ip = next_stream.peer_addr().unwrap().ip().to_string();
				{
					{
						next_stream.write_all(&serialize_message(&Messages::DeleteCircuit(DeleteCircuitMessage::new(forward_circuit_id)))).await.expect("couldnt write");
					}
					
					let response_msg = Self::read_message(&Arc::new(Mutex::new(next_stream))).await.expect("couldnt read");
					println!("from next {:?}", response_msg);
					if let OkDeleteCircuit(ok) = response_msg && ok.status == 1 {
						{
							let mut stream_locked = stream_arc.lock().await;
							stream_locked.write_all(&serialize_message(&OkDeleteCircuit(ok))).await.expect("couldnt write");
						}
						self.circuits.lock().await.remove(&(circuit_id, *connection_id));
						self.circuits.lock().await.remove(&(forward_circuit_id, forward_connection_id));
						self.delete_connection(&connection_id, &connection_ip).await;
						self.delete_connection(&forward_connection_id, &forward_connection_ip).await;
						return;
					} else {
						println!("failed to delete circuit asked");
						{
							let mut stream_locked = stream_arc.lock().await;
							stream_locked.write_all(&serialize_message(&OkDeleteCircuit(OkDeleteCircuitMessage::new(0)))).await.expect("failed to write");
						}
						return;
					}
				}
			}
		}
	}
	
	//decreases the connections count and removes the connection if empty
	async fn delete_connection(self: &Arc<Self>, connection_id: &usize, connection_ip: &String) {
		let mut connections = self.connections.lock().await;
		
		if let Some(conn) = connections.get_mut(connection_id) {
			conn.decrease();
			if conn.count == 0 {
				connections.remove(connection_id);
				drop(connections);
				self.addresses.lock().await.remove(connection_ip);
				return;
			}
		}

	}
	
	//extends a circuit by its identifiers
	async fn extend_circuit(self: &Arc<Self>, connection_id: &usize, circuit_id: usize ,extend: ExtendCircuitMessage) {
		let address:SocketAddr = extend.address.parse().expect("failed to parse address");
		
		let circuit_exists = {
			let circuits = self.circuits.lock().await;
			circuits.contains_key(&(circuit_id, *connection_id))
		};
		let circ_id = extend.circ_id;
		println!("extend_circuit: checking CircuitID {circuit_id}, ConnectionID {connection_id}, exists? {circuit_exists}");
		if !circuit_exists {
			println!("circuit not found");
			self.debug_node_state().await;
			{
				let mut locked_stream = self.get_next_stream(connection_id).await;
				locked_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(Messages::OkExtendCircuit(OkExtendCircuitMessage::new(0, circ_id, Vec::new(), Vec::new()))))))).await.expect("couldnt write");
			}
			return;
		}
		let can_extend = {
			let circuits = self.circuits.lock().await;
			circuits.get(&(circuit_id, *connection_id)).unwrap().is_none()
		};
		if can_extend {
			println!("trying to extend circuit");
			let new_circuit_id = self.get_circuit_id().await;
			let have_ip = {
				let addresses = self.addresses.lock().await;
				addresses.contains_key(&address.ip().to_string())
			};
			let address_id = self.get_stream_id(&address.ip().to_string()).await;
			if !have_ip
			{
				self.addresses.lock().await.insert(address.ip().to_string(), address_id.clone());
			}
			let mut stream2 = if self.connections.lock().await.contains_key(&address_id) {
				let mut connections = self.connections.lock().await;
				let connection = connections.get_mut(&address_id).unwrap();
				connection.increase();
				let address = connection.stream_address.clone();
				TcpStream::connect(&address).await.expect("failed to connect")
			} else {
				let stream = TcpStream::connect(address.clone()).await.unwrap();
				let mut node_addr = stream.peer_addr().unwrap().clone();
				node_addr.set_port(NODE_PORT);
				self.connections.lock().await.insert(address_id.clone(), Connection::new(node_addr));
				stream
			};
			
			{
				stream2.write_all(&*serialize_message(&Messages::CreateCircuit(CreateCircuitMessage { circ_id: new_circuit_id, is_client:false , public_secret: extend.public_secret, salt: extend.salt }))).await.expect("couldnt write");
			}
			let message = Self::read_message(&Arc::new(Mutex::new(stream2))).await.unwrap_or_else(|| NotAMessage);
			println!("{:?}", message);
			
			if let Messages::OkCircuit(ok) = message
			{
				if ok.status != 1 {
					println!("can't extend circuit");
				} else {
					let mut circuits = self.circuits.lock().await;
					*circuits.get_mut(&(circuit_id, *connection_id)).unwrap() = Some((new_circuit_id, address_id));
					circuits.insert((new_circuit_id, address_id), Some((circuit_id, *connection_id)));
					{
						let mut locked_stream = self.get_next_stream(connection_id).await;
						locked_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(Messages::OkExtendCircuit(OkExtendCircuitMessage::new(1,circ_id ,ok.public_secret, ok.certificate))))))).await.expect("couldnt write");
					}
					println!(" circuit extended ok");
				}
			} else {
				println!("communication error with node");
			}
			return;
		}
	}
	
	async fn get_next_stream(self: &Arc<Self>, forward_connection_id: &usize) -> TcpStream {
		let connections = self.connections.lock().await;
		let address = connections.get(&forward_connection_id).unwrap().stream_address.clone();
		TcpStream::connect(&address).await.expect("failed to connect")
	}
	
	async fn get_next_con(self: &Arc<Self>, connection_id: &usize, circuit_id: &usize) -> Option<(usize, usize)> {
		let circuits = self.circuits.lock().await;
		circuits.get(&(*circuit_id, *connection_id)).copied().flatten()
	}
	
	//creates an id for the circuit
	async fn get_circuit_id(self: &Arc<Self>) -> usize {
		let mut rng = StdRng::from_rng(&mut rand::rng());
		let new_circuit_id = loop
		{
			let candidate = usize::from_ne_bytes(rng.random());
			let id_free = {
				let circuits = self.circuits.lock().await;
				circuits.keys().all(|circuit| circuit.0 != candidate)
			};
			if id_free
			{
				break candidate;
			}
		};
		new_circuit_id
	}
	
	//creates an id for the stream
	async fn get_stream_id(self: &Arc<Self>, address: &str) -> usize {
		
		let mut rng = StdRng::from_rng(&mut rand::rng());
		let ip_exists = {
			let addresses = self.addresses.lock().await;
			addresses.contains_key(address)
		};
		let connection_id =
			if !ip_exists {
				loop
				{
					let candidate = usize::from_ne_bytes(rng.random());
					let id_free = {
						let connections = self.connections.lock().await;
						connections.keys().all(|id| *id != candidate)
					};
					if id_free
					{
						break candidate;
					}
				}
			}else {
				let addresses = self.addresses.lock().await;
				addresses.get(address).unwrap().clone()
			};
		println!("get_stream_id: existing address {address} -> ConnectionID {connection_id}");
		connection_id
	}
	
	//creates a circuit
	async fn create_circuit(self: &Arc<Self>, mut connection_id: usize, stream_arc: &Arc<Mutex<TcpStream>>, circ: CreateCircuitMessage) -> Result<(), Error> {
		let circuit_id = circ.circ_id;
		let addr = {
			let locked_stream = stream_arc.lock().await;
			locked_stream.peer_addr()?
		};
		let ip = {
			let locked_stream = stream_arc.lock().await;
			locked_stream.peer_addr()?.ip().to_string()
		};
		println!("create_circuit: called with CircuitID {circuit_id}, ConnectionID {connection_id}, IP {ip}");
		if self.addresses.lock().await.contains_key(&ip) {
			connection_id = self.addresses.lock().await.get(&ip).unwrap().clone();
			println!("create_circuit: updated ConnectionID from addresses -> {connection_id}");
		}
		if self.connections.lock().await.contains_key(&connection_id) //if stream already has a circuit just increase the count
		{
			println!("create_circuit: existing connection -> increment count");
			self.connections.lock().await.get_mut(&connection_id).unwrap().increase();
		} else
		{
			println!("create_circuit: new connection -> insert ConnectionID {connection_id}");
			if circ.is_client
			{
				let mut client_addr = addr.clone();
				client_addr.set_port(CLIENT_PORT);
				self.connections.lock().await.insert(connection_id,Connection::new(client_addr));
			}
			else{
				let mut node_addr = addr.clone();
				node_addr.set_port(NODE_PORT);
			self.connections.lock().await.insert(connection_id, Connection::new(node_addr.clone()));
			}
		}
		let private_secret = Diffie_Hellman::generate_private_secret();
		let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
		let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()),&BigUint::from_bytes_be(&circ.public_secret.clone()));
		let info = "node ip ".to_owned() + self.address.as_str() + " forward";
		let aes_key_for = AES::HKDF(&shared_secret, &circ.salt, info.into_bytes().as_ref(), KEY_BYTES);
		println!("AES: {aes_key_for:?} of ip: {0}", self.address);
		self.key_table.lock().await.insert((circuit_id,connection_id), aes_key_for.clone());
		
		self.circuits.lock().await.insert((circuit_id, connection_id), None);
		println!("create_circuit: circuit inserted ({circuit_id}, {connection_id})");
		self.debug_node_state().await;
		let message_for_cert = serialize_message(&Messages::OkCircuit(OkCircuitMessage::new(1, public_secret.clone(), Vec::new())));
		
		let mut hasher = Sha256::new();
		println!("SIGN BYTES: {:?}", message_for_cert);
		hasher.update(message_for_cert);
		let digest = hasher.finalize();
		
		let num_cert = RSA::encrypt_decrypt_certificate(&BigUint::from_bytes_be(&digest.to_vec()), &self.rsakey.private.clone());
		let certificate = num_cert.to_bytes_be();
		println!("SIGN HASH: {:?}", digest);
		let mut locked_stream = stream_arc.lock().await;
		locked_stream.write_all(&*serialize_message(&Messages::OkCircuit(OkCircuitMessage::new(1,public_secret,certificate)))).await?;
		println!("created circuit");
		Ok(())
	}
	
	//sends server node is alive
	async fn still_alive(stream_arc: &Arc<Mutex<TcpStream>>, checker: CheckNodeMessage) -> Result<(), Error> {
		let answer_int = checker.ping;
		println!("alive: {}", answer_int);
		let response = Messages::NodeAlive(NodeAliveMessage::new(answer_int));
		let mut locked_stream = stream_arc.lock().await;
		let response = serialize_message(&response);
		locked_stream.write_all(&response).await?;
		Ok(())
	}
	
	//reads the message of a stream
	async fn read_message(stream_arc: &Arc<Mutex<TcpStream>>) -> Option<Messages> {
		let mut buffer = vec![0u8; SIZE];
		if let Some(value) = Self::read_data(stream_arc, &mut buffer).await {
			return value;
		}
		let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
		if message_size <= 1 << 30usize { //check if message is from protocol
			buffer = vec![0u8; message_size];
		} else {
			buffer = vec![0u8; 2048];
		}
		if let Some(value) = Self::read_data(stream_arc, &mut buffer).await {
			return value;
		}
		println!("MESSAGE SIZE READ: {}", message_size);
		println!("RAW BYTES: {:?}", buffer);
		let message = deserialize_message(buffer.clone());
		Some(message)
	}
	
	//reads the data from a stream
	async fn read_data(stream_arc: &Arc<Mutex<TcpStream>>, mut buffer: &mut Vec<u8>) -> Option<Option<Messages>> {
		let mut locked_stream = stream_arc.lock().await;
		if locked_stream.read_exact(&mut buffer).await.is_err() {
			println!("Error reading from stream");
			return Some(None); // client disconnected
		}
		None
	}
	async fn debug_node_state(self: &Arc<Self>) {
		let circuits = self.circuits.lock().await;
		let connections = self.connections.lock().await;
		let addresses = self.addresses.lock().await;
		let service = self.service_table.lock().await;
		println!("--- NODE STATE ---");
		println!("Circuits:");
		for ((circuit_id, conn_id), next) in circuits.iter() {
			println!("  CircuitID: {circuit_id}, ConnectionID: {conn_id}, Next: {:?}", next);
		}
		println!("Connections:");
		for (conn_id, conn) in connections.iter() {
			println!("  ConnectionID: {conn_id}, Addr: {}, Count: {}", conn.stream_address, conn.count);
		}
		println!("Addresses:");
		for (addr, conn_id) in addresses.iter() {
			println!("  Addr: {addr}, ConnectionID: {conn_id}");
		}
		println!("Services:");
		for (link_id, (circuit_id, connection_id)) in service.iter() {
			println!("  LinkID{link_id}  CircuitID: {circuit_id}, ConnectionID: {connection_id}");
		}
		println!("-----------------");
	}
	
}