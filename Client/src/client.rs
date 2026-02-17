use helpers::messageSIR_DESIR::Messages::GetHiddenServices;
use helpers::AES::KEY_BYTES;
use helpers::RSA::PublicKey;
use helpers::{messageSIR_DESIR::Messages::NotAMessage, messageSIR_DESIR::*, Diffie_Hellman, AES};
use num_bigint::BigUint;
use rand;
use rand::rngs::StdRng;
use rand::{rng, seq::IteratorRandom, Rng, RngExt, SeedableRng};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::sync::Arc;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Mutex};

pub struct Client {
	nodes: Arc<Mutex<Vec<Node>>>,
	services: Arc<Mutex<Vec<HService>>>,
	favored_guard: Arc<Mutex<Option<Node>>>,
	hidden_service: Arc<Mutex<Option<usize>>>,
	pending_ok_reports: Arc<Mutex<HashMap<usize, oneshot::Sender<OkServiceReportMessage>>>>,
	conversations: Arc<Mutex<HashMap<usize, TcpStream>>>,
	circuit_table: Arc<Mutex<HashMap<usize, Vec<(Node,BigUint)>>>>,
	username: Arc<Mutex<String>>,
	token: Arc<Mutex<String>>,
}


const SERVER_ADDRESS: &'static str = "server:38550";
const LOGIN_OPTION: u8 = SIGNUP_OPTION - 1;
const SIGNUP_OPTION: u8 = CONNECT_TO_CLIENT - 1;
const CONNECT_TO_CLIENT: u8 = DELETE_CIRCUIT_OPTION - 1;
const DELETE_CIRCUIT_OPTION: u8 = EXIT_OPTION - 1;
const EXIT_OPTION: u8 = 5;
const NUMBER_OF_NODES: usize = 2;

impl Client {
	
	pub fn new() -> Self {
		Self {
			nodes: Arc::new(Mutex::new(Vec::new())),
			services: Arc::new(Mutex::new(Vec::new())),
			favored_guard: Arc::new(Mutex::new(None)),
			hidden_service: Arc::new(Mutex::new(None)),
			conversations: Arc::new(Mutex::new(HashMap::new())),
			circuit_table: Arc::new(Mutex::new(HashMap::new())),
			pending_ok_reports: Arc::new(Mutex::new(HashMap::new())),
			username: Arc::new(Mutex::new(String::new())),
			token: Arc::new(Mutex::new(String::new())),
		}
	}

	
	//runs the client and gets input
    pub async fn start(self: Arc<Self>) -> io::Result<()> {
		tokio::spawn({
			let client = Arc::clone(&self);
			async move {
				client.service_reader().await;
			}
		});
        loop {
            // menu
            println!("--- Menu ---");
            println!("1. login");
            println!("2. Register");
            println!("3. Connect to user");
	        println!("6. Delete Circuit");
            println!("7. Exit");
            println!("Enter your choice:");

            let mut choice = String::new();
            std::io::stdin().read_line(&mut choice)?;
            let choice: u8 = choice.trim().parse().unwrap_or(0);

            match choice {
                LOGIN_OPTION => {
                    println!("login selected");
	                self.login().await?;
                }

                SIGNUP_OPTION => {
                    println!("Register selected");
	                self.signup().await?;
                }

                CONNECT_TO_CLIENT => {
                    println!("Connect to client selected");
	                let choice = self.choose_service().await;
	                if choice == usize::MAX
	                {
		                println!("Invalid choice");
		                continue;
	                }
	                let service = {
		                let services = self.services.lock().await;
		                services[choice].clone()
	                };
	                println!("service selected: {:?}", service);
	                println!("building to client");
	                self.build_circuit(service).await?;
                }
	            
	            DELETE_CIRCUIT_OPTION => {
		            println!("DELETE circuit");
	            }
	            
                EXIT_OPTION => {
                    println!("Bye!");
                    break;
                }

                _ => println!("Invalid choice"),
            }
        }

        Ok(())
    }
	
	// async fn delete_all(&mut self) -> io::Result<()> {
	// 	for conver in self.conversations.keys().cloned() {
	// 		self.delete_circuit(conver);
	// 	}
	// 	self.nodes.clear();
	// 	self.services.clear();
	// 	Ok(())
	// }
	
	async fn delete_circuit(self: &Arc<Self>, circuit_id:usize) -> Result<(), Error> {
		let mut stream = {
			let mut conversations = self.conversations.lock().await;
			conversations.remove(&circuit_id).unwrap()
		};
		stream.write_all(&*serialize_message(&Messages::DeleteCircuit(DeleteCircuitMessage::new(circuit_id)))).await?;
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		self.conversations.lock().await.insert(circuit_id, stream);
		if let Messages::OkDeleteCircuit(ok) = message
		{
			if ok.status != 1 {
				println!("can't delete circuit");
			} else {
				println!(" circuit deleted");
				self.circuit_table.lock().await.remove(&circuit_id);
				self.conversations.lock().await.remove(&circuit_id);
				if self.hidden_service.lock().await.is_some() && self.hidden_service.lock().await.unwrap() == circuit_id {
					let mut hidden = self.hidden_service.lock().await;
					*hidden = None;
				}
			}
		} else {
			println!("communication error with node");
		}
		Ok(())
	}
	
	async fn extend_circuit(self: &Arc<Self>, node:Node, circuit_id:usize) -> Result<(), Error> {
		let private_secret = Diffie_Hellman::generate_private_secret();
		let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
		let mut salt: Vec<u8> = Vec::new();
		let mut rng = StdRng::from_rng(&mut rand::rng());
		rng.fill_bytes(&mut salt);
		
		let mut stream = {
			let mut conversations = self.conversations.lock().await;
			conversations.remove(&circuit_id).unwrap()
		};
		stream.write_all(&*serialize_message(&Messages::ExtendCircuit(ExtendCircuitMessage::new(node.address.clone(), circuit_id.clone(), public_secret.clone(), salt.clone())))).await?;
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		self.conversations.lock().await.insert(circuit_id, stream);
		if let Messages::OkExtendCircuit(ok) = message
		{
			if ok.status != 1 {
				println!("can't extend circuit");
			} else {
				println!(" circuit extended");
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&ok.public_secret.clone()));
				let info = "node ip ".to_owned() + node.address.as_str() + " forward";
				let aes_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				println!("AES: {aes_key_for:?} ip {0}", node.address);
				let mut circuit_table = self.circuit_table.lock().await;
				circuit_table.get_mut(&circuit_id).unwrap().push((node, BigUint::from_bytes_be(&aes_key_for.clone())));
			}
		} else {
			println!("communication error with node");
		}
		Ok(())
	}
	
	async fn create_circuit(self: &Arc<Self>, node: &Node) -> Result<usize, Error> {
		let mut stream = TcpStream::connect(node.address.clone()).await?;
		let mut rng = StdRng::from_rng(&mut rand::rng());
		let mut id;
		loop
		{
			id = usize::from_ne_bytes(rng.random());
			let conversations = self.conversations.lock().await;
			if !conversations.contains_key(&id)
			{
				break;
			}
		}
		let private_secret = Diffie_Hellman::generate_private_secret();
		let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
		let mut salt: Vec<u8> = Vec::new();
		rng.fill_bytes(&mut salt);
		stream.write_all(&*serialize_message(&Messages::CreateCircuit(CreateCircuitMessage { circ_id: id, public_secret: public_secret.to_vec(), salt: salt.clone() }))).await?;
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		if let Messages::OkCircuit(ok) = message
		{
			if ok.status != 1 {
				println!("can't create circuit");
			} else {
				println!(" circuit made ok");
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&ok.public_secret.clone()));
				let info = "node ip ".to_owned() + node.address.as_str() + " forward";
				let aes_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				self.conversations.lock().await.insert(id, stream);
				self.circuit_table.lock().await.insert(id, {
					let mut circ: Vec<(Node, BigUint)> = Vec::new();
					println!("AES: {aes_key_for:?} of ip: {0}", node.address);
					circ.push((node.clone(), BigUint::from_bytes_be(&aes_key_for.clone())));
					circ
				});
				return Ok(id);
			}
		} else {
			println!("communication error with node");
		}
		Err(Error::new(ErrorKind::Other, "failed to create circuit"))
	}
	
	async fn build_circuit(self: &Arc<Self>, service:HService) -> Result<(), Error>{
		println!("[BUILD] acquiring nodes lock");
		let end = self.get_rand_end().await;
		println!("[BUILD] nodes lock acquired");
		
		println!("[BUILD] creating circuit to end {}", end.address);
		let circuit_id = self.circuit_to_end(&end).await?;
		println!("[BUILD] circuit created with id {}", circuit_id);
		let snapshot = {
			let circuit_table = self.circuit_table.lock().await;
			circuit_table.get(&circuit_id).unwrap().clone()
		};
		let nodes_snap = {
			let nodes = self.nodes.lock().await;
			nodes.clone()
		};
		let rendezvous = nodes_snap.iter().filter(|node| {
			node.node_type.contains('R') && !snapshot.iter().any(|node_key| node_key.0 == **node)
		}).cloned().choose(&mut rand::rng()).unwrap();
		println!("[BUILD] extending circuit with node {:?}", rendezvous.address);
		self.extend_circuit(rendezvous.clone(), circuit_id).await?;
		println!("[BUILD] extend_circuit done");
		let message = Messages::MakeRendezvous(MakeRendezvousMessage::new(circuit_id));
		let mut stream = {
			let mut conversations = self.conversations.lock().await;
			conversations.remove(&circuit_id)
		}.unwrap();
		stream.write_all(&*serialize_message(&message)).await?;
		let response:Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		self.conversations.lock().await.insert(circuit_id, stream);
		
		if let Messages::OkRendezvous(ok) = response
		{
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			let service_node = self.nodes.lock().await.iter().find(|node| {node.address == service.address}).unwrap().clone();
			let end = self.get_rand_end().await;
			let send_id = self.circuit_to_end(&end).await?;
			self.extend_circuit(service_node,send_id).await?;
			let private_secret = Diffie_Hellman::generate_private_secret();
			let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
			let mut salt: Vec<u8> = Vec::new();
			rng().fill_bytes(&mut salt);
			println!("[BUILD] sending service");
			let message = Messages::ServiceReport(ServiceReportMessage::new(ok.circ_id,send_id, service.circuit_id,rendezvous.address.clone() ,serialize_message(&Messages::E2EE(E2EEMessage::new(public_secret, salt.clone()))),self.username.lock().await.clone()));
			let mut service_stream = {
				let mut conversations = self.conversations.lock().await;
				conversations.remove(&send_id).unwrap() };
			service_stream.write_all(&serialize_message(&message)).await?;
			self.conversations.lock().await.insert(send_id, service_stream);
			println!("[BUILD] deleting route to service");
			self.delete_circuit(send_id).await?;
			println!("[BUILD] printing circuits made");
			self.print_circuits().await;
			
			let (tx, rx) = oneshot::channel();
			println!("[BUILD] inserting pending sender for circ {}", circuit_id);
			self.pending_ok_reports
			    .lock()
			    .await
			    .insert(circuit_id, tx);
			println!("[BUILD] waiting for OkServiceReport on circ {}", circuit_id);
			let ok = rx.await.unwrap();
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			let data = deserialize_message(ok.message);
			println!("[BUILD] received OkServiceReport for circ {}", ok.circ_id);
			
			#[allow(non_snake_case)] if let Messages::OkE2EE(ok_E2EE) = data {
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()),&BigUint::from_bytes_be(&ok_E2EE.public_secret.clone()));
				let info = "E2EE ".to_owned() + &self.username.lock().await.clone() + " " + &service.username;
				let aes = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				self.circuit_table.lock().await.get_mut(&circuit_id).unwrap().insert(0, (Node::new(String::new(), String::new(), PublicKey{e:BigUint::new(Vec::new()),n:BigUint::new(Vec::new())}), BigUint::from_bytes_be(&aes.clone())));
			}
		}
		Ok(())
	}
	async fn add_service(self: &Arc<Self>, username: &str) -> Result<(), Error> {
		if self.nodes.lock().await.len() == 0 {
			return Err(Error::new(ErrorKind::Other,"NO NODES FOR SERVICE"));
		}
		let service = self.nodes.lock().await.iter().filter(|&n| n.node_type.contains('S')).cloned().choose(&mut rand::rng()).expect("can't add service");
		let circ_id = self.circuit_to_end(&service).await?;
		let mut stream = {
			let mut conversations = self.conversations.lock().await;
			conversations.remove(&circ_id).unwrap() };
		let message = Messages::AddHiddenService(AddHiddenServiceMessage::new(circ_id,service.address.clone(), username.to_string()));
		stream.write_all(&serialize_message(&message)).await?;
		let response:Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		self.conversations.lock().await.insert(circ_id, stream);
		if let Messages::OkHiddenService(ok) = response {
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			let mut hidden_service = self.hidden_service.lock().await;
			*hidden_service = Some(circ_id);
		}
	Ok(())
	}
	
	async fn remove_service(self: &Arc<Self>, username: &str) -> Result<(), Error> {
		let hidden_id = {
			let hidden_service = self.hidden_service.lock().await;
			hidden_service.clone().unwrap()
		};
		let mut stream = {
			let mut conversations = self.conversations.lock().await;
			conversations.remove(&hidden_id).unwrap()
		};
		let message = Messages::RemoveHiddenService(RemoveHiddenServiceMessage::new(hidden_id,username.to_string()));
		stream.write_all(&serialize_message(&message)).await?;
		let response:Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		self.conversations.lock().await.insert(hidden_id, stream);
		if let Messages::OkRemoveService(ok) = response {
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			self.delete_circuit(hidden_id).await?;
			return Ok(());
		}
		Err(Error::new(ErrorKind::Other, "failed to remove service"))
	}
	
	async fn service_reader(self: &Arc<Self>)
	{
		println!("starting service reader");
		loop {
			let hidden_opt = { self.hidden_service.lock().await.clone() };
			if hidden_opt.is_none() {
				tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
				continue;
			}
			break;
		}
		// loop {
		// 	if self.hidden_service.lock().await.is_none() {
		// 		break;
		// 	}
		// 	let hidden_id = {
		// 		let hidden_service = self.hidden_service.lock().await;
		// 		hidden_service.clone().unwrap()
		// 	};
		// 	let mut stream = {
		// 		let mut conversations = self.conversations.lock().await;
		// 		conversations.remove(&hidden_id).unwrap()
		// 	};
		// 	println!("[READER] reading from circuit {}", hidden_id);
		// 	let message:Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		// 	println!("[READER] received message: {:?}", message);
		// 	if let Messages::OkServiceReport(ok) = message {
		// 		if ok.status != 1 {
		// 			continue;
		// 		}
		// 		let sender_update = {
		// 			let mut pending = self.pending_ok_reports.lock().await;
		// 			pending.remove(&ok.circ_id)
		// 		};
		// 		if let Some(sender_update) = sender_update {
		// 			println!("[READER] resolving pending OkServiceReport for circ {}", ok.circ_id);
		// 			let _ = sender_update.send(ok);
		// 		}
		// 		else {
		// 			println!("[READER] resolving pending OkServiceReport for circ {}", ok.circ_id);
		// 		}
		// 	}
		// 	else if let Messages::ServiceReport(service_report) = message {
		// 		println!("[Reader] resolving link");
		// 		self.link_to_report(service_report).await.expect("failed to link");
		// 	}
		// }
	}
	
	async fn link_to_report(self: &Arc<Self>, report:ServiceReportMessage) -> Result<(), Error>
	{
		let e2ee_message = deserialize_message(report.message);
		if let Messages::E2EE(e2ee) = e2ee_message {
			let end = self.get_rand_end().await;
			let circuit_id = self.create_circuit(&end).await?;
			let rendezvous = {
				let mut nodes = self.nodes.lock().await;
				nodes.iter().find(|&n| n.node_type.contains('R') && n.address == report.address).unwrap().clone()
			};
			self.extend_circuit(rendezvous, circuit_id).await?;
			let message = Messages::LinkRendezvous(LinkRendezvousMessage::new(circuit_id, report.circ_id));
			let mut stream = {
				let mut conversations = self.conversations.lock().await;
				conversations.remove(&circuit_id).unwrap()
			};
			stream.write_all(&serialize_message(&message)).await?;
			let response: Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
			self.conversations.lock().await.insert(circuit_id, stream);
			if let Messages::OkLinkRendezvous(ok) = response {
				let service = {
					let services = self.services.lock().await;
					services.iter().find(|service| service.address == report.address).unwrap().clone()
				};
				let end = self.get_rand_end().await;
				let service_id = self.create_circuit(&end).await?;
				let service_node = {
					let nodes = self.nodes.lock().await;
					nodes.iter().find(|&node| { node.node_type.contains('S') && node.address == service.address }).cloned().unwrap()
				};
				self.extend_circuit(service_node, service_id).await?;
				let mut service_stream = {
					let mut conversations = self.conversations.lock().await;
					conversations.remove(&service_id).unwrap()
				};
				if ok.status != 1 {
					let message = Messages::OkServiceReport(OkServiceReportMessage::new(0, 0, Vec::new()));
					service_stream.write_all(&serialize_message(&message)).await?;
					self.conversations.lock().await.insert(service_id, service_stream);
					return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
				}
				
				let private_secret = Diffie_Hellman::generate_private_secret();
				let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
				let salt = e2ee.salt.clone();
				let message = Messages::OkServiceReport(OkServiceReportMessage::new(
					1, report.circ_id, serialize_message(&Messages::OkE2EE(OkE2EEMessage::new(public_secret.clone())))));
				service_stream.write_all(&serialize_message(&message)).await?;
				self.conversations.lock().await.insert(service_id, service_stream);
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&e2ee.public_secret.clone()));
				let info = "E2EE ".to_owned() + &service.username + " " + &self.username.lock().await.clone();
				let aes_key = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				println!("[LINK] made aes key: {:?}", aes_key);
				self.circuit_table.lock().await.get_mut(&circuit_id).unwrap().insert(0, (Node::new(String::new(), String::new(), PublicKey{e:BigUint::new(Vec::new()),n:BigUint::new(Vec::new())}), BigUint::from_bytes_be(&aes_key.clone())));
			}
		}
		Err(Error::new(ErrorKind::Other, "failed to link circuit"))
	}
	
	async fn get_rand_end(&self) -> Node {
		let fav_guard = self.favored_guard.lock().await.clone();
		
		self.nodes
		    .lock()
		    .await
		    .iter()
		    .filter(|node| {
			    node.node_type.contains('E') &&
				    match &fav_guard {
					    Some(g) => *node != g,
					    None => true,
				    }
		    })
		    .cloned()
		    .choose(&mut rand::rng())
		    .unwrap()
	}

	
	async fn circuit_to_end(self: &Arc<Self>, end:&Node) -> Result<usize, Error>{
		if self.nodes.lock().await.len() > 0 {
			let circuit_id: usize;
			if self.favored_guard.lock().await.is_none() {
				let guard = self.nodes.lock().await.iter()
					.filter(|node| node.node_type.contains('G') && *node != end)
					.cloned().choose(&mut rand::rng()).unwrap();
				let mut fav_guard = self.favored_guard.lock().await;
				*fav_guard = Some(guard.clone());
				circuit_id = self.create_circuit(&guard).await?;
			} else {
				let fav_guard = self.favored_guard.lock().await.clone().unwrap();
				circuit_id = self.create_circuit(&fav_guard).await?;
			}
			let fav_guard = self.favored_guard.lock().await.clone().unwrap();
			if fav_guard != *end {
				while self.circuit_table.lock().await.get(&circuit_id).unwrap().len() < NUMBER_OF_NODES {
					let snapshot = {
						let circuit_table = self.circuit_table.lock().await;
						circuit_table.get(&circuit_id).unwrap().clone()
					};
					let middle = self.nodes
					                 .lock().await.iter()
					                 .filter(|node| {
						                 node.node_type.contains('M')
							                 && !snapshot
							                         .iter()
							                         .any(|(n, _)| n == *node) && *node != end
					                 })
					                 .cloned()
					                 .choose(&mut rand::rng())
					                 .unwrap();
					self.extend_circuit(middle, circuit_id).await?;
				}
				self.extend_circuit(end.clone(), circuit_id).await?;
				return Ok(circuit_id)
			}
			else{
				self.delete_circuit(circuit_id).await?;
			}
		}
		Err(Error::new(ErrorKind::Other, "failed to circuit to end: no nodes to make circuit"))
	}
	
	async fn get_nodes(self: &Arc<Self>) -> Result<(), Error> {
		let message = serialize_message(&Messages::GetNodes(GetNodesMessage::new(self.token.lock().await.clone())));
		
		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		println!("[GETNODES] getting from server");
		stream.write_all(&message).await?;
		
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		println!("[GETNODES] read from server: {:?}", message);
		if let Messages::NodesList(list) = message
		{
			println!("--- Nodes list ---");
			{
				let mut nodes = self.nodes.lock().await;
				*nodes = list.nodes.clone();
			}
			self.print_nodes().await;
		}
		Ok(())
	}
	async fn get_services(self: &Arc<Self>) -> Result<(), Error> {
		let message = serialize_message(&GetHiddenServices(GetHiddenServicesMessage::new(self.token.lock().await.clone())));
		
		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&message).await?;
		
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		if let Messages::HiddenServicesList(list) = message
		{
			println!("--- Services list ---");
			{
				let mut services = self.services.lock().await;
				let username = self.username.lock().await.clone();
				*services = list.services.clone();
				// find the index while holding the same lock
				if let Some(pos) = services.iter().position(|s| s.username == username) {
					println!("Found pos: {:?}", pos);
					services.remove(pos);
				}
			}

			self.print_services().await;
		}
		Ok(())
	}
	
	async fn signup(self: &Arc<Self>) -> Result<(), Error> {
		println!("Enter your username:");
		let mut username = String::new();
		std::io::stdin().read_line(&mut username)?;
		let username = username.trim();
		let mut password;
		let mut confirm_password;
		loop
		{
			println!("Enter your password:");
			password = String::new();
			std::io::stdin().read_line(&mut password)?;
			password = password.trim().parse().unwrap();
			if !password.is_empty() {
				break;
			}
		}
		loop
		{
			println!("Confirm your password:");
			confirm_password = String::new();
			std::io::stdin().read_line(&mut confirm_password)?;
			confirm_password = confirm_password.trim().parse().unwrap();
			if !confirm_password.is_empty() && password.eq(&confirm_password) {
				break;
			}
		}
		let final_message = self.create_signup_message(username.to_string(), password.to_string(), confirm_password.to_string());
		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&final_message).await?;
		let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		if let Messages::LoginOk(login) = message
		{
			println!("registered in successfully");
			{
				let mut token = self.token.lock().await;
				let mut self_username = self.username.lock().await;
				*token = login.token;
				*self_username = username.to_string();
			}
			self.get_nodes().await?;
			self.add_service(&username).await?;
			self.get_services().await?;
		} else if let Messages::SignupDeny(signup) = message
		{
			let mut token = self.token.lock().await;
			*token = signup.error;
		}
		self.print_circuits().await;
		Ok(())
	}
	
	async fn login(self: &Arc<Self>) -> Result<(), Error> {
		println!("Enter username: ");
		let mut username = String::new();
		std::io::stdin().read_line(&mut username)?;
		let username = username.trim();
		println!("Enter password: ");
		let mut password = String::new();
		std::io::stdin().read_line(&mut password)?;
		let password = password.trim();
		
		let final_message = self.create_login_message(username.to_string(), password.to_string()); // get the final message
		
		// send the message to the server
		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&final_message).await?;
		let message: Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
		if let Messages::LoginOk(login) = message
		{
			println!("login successful");
			{
				let mut token = self.token.lock().await;
				let mut self_username = self.username.lock().await;
				println!("lock successful");
				*token = login.token;
				println!("set token");
				*self_username = username.to_string();
				println!("set username");
			}
			self.get_nodes().await?;
			self.add_service(&username).await?;
			self.get_services().await?;
		} else if let Messages::LoginDeny(login) = message
		{
			let mut token = self.token.lock().await;
			*token = login.error;
		}
		self.print_circuits().await;
		Ok(())
	}
	
	//gets the user's chosen service
	async fn choose_service(self: &Arc<Self>) -> usize {
		self.get_services().await.expect("failed to refresh services");
		loop {
			if(self.services.lock().await.is_empty())
			{
				break usize::MAX;
			}
			println!("Choose service from list:");
			self.print_services().await;
			
			let mut chosen = String::new();
			std::io::stdin().read_line(&mut chosen).expect("failed to get input");
			let choice: usize = match chosen.trim().parse() {
				Ok(num) => num,
				Err(_) => {
					println!("Invalid input");
					continue;
				}
			};
			
			let services_len = self.services.lock().await.len();
			if choice == 0 || choice > services_len {
				println!("Invalid choice");
				continue;
			}
			
			return choice - 1;
		}

	}
	
	//creates a byte vector for a login message from a given username and password
    pub fn create_login_message(self: &Arc<Self>, username: String, password: String) -> Vec<u8>
    {
        let message = Messages::LoginReq(LoginReqMassage { username, password });
        let serialized_message = serialize_message(&message);

        serialized_message // return the final message
    }
	
	//creates a byte vector for a signup message from a given username, password and password confirmation
	fn create_signup_message(self: &Arc<Self>, username: String, password: String, confirmation: String) -> Vec<u8> {
		let message = Messages::SignupReq(SignupReqMassage{username, password, password_confirmation: confirmation});
		let serialized_message = serialize_message(&message);
		serialized_message // return the final message
	}
	
	//prints the nodes saved
	async fn print_nodes(self: &Arc<Self>) {
		let mut i = 1;
		for node in self.nodes.lock().await.iter() {
			println!("{}: {} of types {}", i, node.address, node.node_type);
			i += 1;
		}
	}
	//prints the services saved
	async fn print_services(self: &Arc<Self>) {
		let mut i = 1;
		let services_snapshot = self.services.lock().await.clone();
		for service in services_snapshot.iter() {
			println!("{}: {} for {} at circ {}", i, service.address, service.username, service.circuit_id);
			i += 1;
		}
	}
	//prints the circuits saved
	async fn print_circuits(self: &Arc<Self>) {
		let mut i = 1;
		let mut keys: Vec<_> = self.conversations.lock().await.keys().cloned().collect();
		keys.sort();
		for key in keys {
			let circuit = {
				let circuits = self.circuit_table.lock().await;
				circuits.get(&key).unwrap().clone()
			};
			println!("{}: circuit {} starts with ip {}", i,key, circuit.first().unwrap().0.address);
			for node in circuit {
				print!("node : {:?} with key: {} ->  ", node.0, node.1);
			}
			println!();
			i += 1;
		}
	}
	
	//now it handles all reads from streams
    pub async fn read_from_stream(stream: &mut TcpStream) -> Messages
    {
        let mut buffer = vec![0u8; size_of::<usize>()];
        let _ = stream.read_exact(&mut buffer).await.unwrap();
	    let size = usize::from_be_bytes(buffer.to_vec().try_into().unwrap());
        if size > 0
        {
	        buffer.resize(size, 0);
	        let _ = stream.read_exact(&mut buffer).await.unwrap();
	        let message = deserialize_message(buffer.to_vec());
            println!("Raw buffer: {:?}", &buffer[..size]);
	        println!("deserialized: {:?}", message);
            if let Messages::LoginOk(login) = message
            {
	            return Messages::LoginOk(login)
            }
            else if let Messages::LoginDeny(login) = message
            {
	            return Messages::LoginDeny(login)
            }
            else if let Messages::SignupDeny(signup) = message
            {
	            return Messages::SignupDeny(signup)
            }
            else if let Messages::NodesList(list) = message {
	            return Messages::NodesList(list)
            }
	        else if let Messages::OkCircuit(ok) = message{
		        return Messages::OkCircuit(ok)
	        }
	        else if let Messages::OkExtendCircuit(ok) = message{
		        return Messages::OkExtendCircuit(ok)
	        }
	        else if let Messages::OkDeleteCircuit(ok) = message{
			        return Messages::OkDeleteCircuit(ok)
	        }
	        else if let Messages::ServiceReport(report) = message{
		        return Messages::ServiceReport(report)
	        }
	        else if let Messages::OkServiceReport(ok) = message{
		        return Messages::OkServiceReport(ok)
	        }
	        else if let Messages::OkRemoveService(ok) = message{
		        return Messages::OkRemoveService(ok)
	        }
	        else if let Messages::OkHiddenService(ok) = message{
		        return Messages::OkHiddenService(ok)
	        }
	        else if let Messages::HiddenServicesList(list) = message{
		        return Messages::HiddenServicesList(list)
	        }
	        else if let Messages::OkRendezvous(ok) = message{
		        return Messages::OkRendezvous(ok)
	        }
	        else if let Messages::OkLinkRendezvous(ok) = message{
		        return Messages::OkLinkRendezvous(ok)
	        }
            else
            {
                println!("Something went wrong with the reading");
            }
        }
	    NotAMessage
    }
}
