use helpers::messageSIR_DESIR::Messages::{DeleteCircuit, EncryptedPacket, GetHiddenServices, TorWrapper};
use helpers::AES::KEY_BYTES;
use helpers::RSA::PublicKey;
use helpers::{messageSIR_DESIR::Messages::NotAMessage, messageSIR_DESIR::*, Diffie_Hellman, AES, RSA};
use num_bigint::BigUint;
use rand;
use rand::rngs::StdRng;
use rand::{rng, seq::IteratorRandom, Rng, RngExt, SeedableRng};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::time::Duration;
use chrono::{DateTime, Local};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::select;
use tokio::sync::{oneshot, Mutex, Notify};
use tokio::time::timeout;

const LISTEN_ADDRESS: &str = "0.0.0.0:38420";

#[derive(Clone)]
struct Message {
	text: String,
	sender: String,
	time: DateTime<Local>,
}

impl Display for Message {
	fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
		write!(f, "at {} {}: {}", self.time, self.sender, self.text)
	}
}

impl Message {
	fn new(text: String, sender: String) -> Message {
		Message{text, sender, time: Local::now()}
	}
}


pub struct Client {
	nodes: Arc<Mutex<Vec<Node>>>,
	services: Arc<Mutex<Vec<HService>>>,
	favored_guard: Arc<Mutex<Option<Node>>>,
	hidden_service: Arc<Mutex<Option<usize>>>,
	pending_responses: Arc<Mutex<HashMap<usize, oneshot::Sender<Messages>>>>,
	conversations: Arc<Mutex<HashMap<usize, String>>>,
	circuit_table: Arc<Mutex<HashMap<usize, Vec<(Node,Vec<u8>,Vec<u8>)>>>>, //node aes nonce
	messages: Arc<Mutex<HashMap<String, Vec<Message>>>>,
	username: Arc<Mutex<String>>,
	token: Arc<Mutex<String>>,
	shutdown: Arc<Notify>,
	gui_reader: Arc<Mutex<Option<OwnedReadHalf>>>,
	gui_writer: Arc<Mutex<Option<OwnedWriteHalf>>>,
}


const SERVER_ADDRESS: &'static str = "server:38550";
const NUMBER_OF_NODES: usize = 2;
const LOGIN_OPTION: u8 = SIGNUP_OPTION - 1;
const SIGNUP_OPTION: u8 = CONNECT_TO_CLIENT - 1;
const CONNECT_TO_CLIENT: u8 = SEND_MESSAGE_OPTION - 1;
const SEND_MESSAGE_OPTION: u8 = PRINT_MESSAGES_OPTION - 1;
const PRINT_MESSAGES_OPTION: u8 = CHANGE_DETAILS_OPTION - 1;
const CHANGE_DETAILS_OPTION: u8 = EXIT_OPTION - 1;
const EXIT_OPTION: u8 = 7;

fn get_listen_address() -> String {
	let port = std::env::var("LISTEN_PORT").unwrap_or("40000".into());
	format!("0.0.0.0:{}", port)
}

impl Client {

	pub fn new() -> Self {
		Self {
			nodes: Arc::new(Mutex::new(Vec::new())),
			services: Arc::new(Mutex::new(Vec::new())),
			favored_guard: Arc::new(Mutex::new(None)),
			hidden_service: Arc::new(Mutex::new(None)),
			conversations: Arc::new(Mutex::new(HashMap::new())),
			circuit_table: Arc::new(Mutex::new(HashMap::new())),
			messages: Arc::new(Mutex::new(HashMap::new())),
			pending_responses: Arc::new(Mutex::new(HashMap::new())),
			username: Arc::new(Mutex::new(String::new())),
			token: Arc::new(Mutex::new(String::new())),
			shutdown: Arc::new(Notify::new()),
			gui_reader: Arc::new(Mutex::new(None)),
			gui_writer: Arc::new(Mutex::new(None)),
		}
	}

	pub async fn start_listener(self: Arc<Self>, listen_addr: &str) -> io::Result<()> {
		let listener = TcpListener::bind(listen_addr).await?;
		println!("[LISTENER] Client listening on {}", listen_addr);

		loop {
			let (socket, peer_addr) = listener.accept().await?;
			let client = Arc::clone(&self);

			tokio::spawn(async move {
				println!("[LISTENER] Node connected from {}", peer_addr);
				client.start_background_reader(socket).await;
			});
		}
	}

	//the handler for gui
	async fn handle_gui(self: Arc<Self>) -> io::Result<()> {
		let mut reader = {
			let mut guard = self.gui_reader.lock().await;
			guard.take().expect("GUI reader already taken")
		};
		loop {
			let message = {
				Self::read_from_reader(&mut reader).await.unwrap_or_else(|_| NotAMessage)
			};
			println!("[GUI] Received message: {:?}", message);
			match message {
				NotAMessage => break,

				Messages::LoginReq(req) => {
					*self.token.lock().await = String::new();

					self.login(&req.username, &req.password).await?;

					let token = self.token.lock().await.clone();

					let response = if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
						serialize_message(&Messages::LoginOk(LoginOkMassage::new(token)))
					} else {
						let error = if token.is_empty() {
							"Wrong username or password.".into()
						} else {
							token
						};
						serialize_message(&Messages::LoginDeny(LoginDenyMassage::new(error)))
					};
					{
						let mut guard = self.gui_writer.lock().await;
						let stream = guard.as_mut().unwrap();
						stream.write_all(&response).await?;
					};
				}

				Messages::SignupReq(req) => {
					*self.token.lock().await = String::new();

					self.signup(&req.username, &req.password, &req.password_confirmation).await?;

					let token = self.token.lock().await.clone();

					let response = if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
						serialize_message(&Messages::LoginOk(LoginOkMassage::new(token)))
					} else {
						let error = if token.is_empty() {
							"Registration failed.".into()
						} else {
							token
						};
						serialize_message(&Messages::SignupDeny(SignupDenyMassage::new(error)))
					};
					{
						let mut guard = self.gui_writer.lock().await;
						let stream = guard.as_mut().unwrap();
						stream.write_all(&response).await?;
					};
				}

				Messages::ChangeDetailsReq(req) => {
					let result = self.change_details(req.new_username.clone(), req.new_password).await;

					let response = match result {
						Ok(_) => {
							serialize_message(&Messages::ChangeDetailsOk(
								ChangeDetailsOkMessage::new(1)
							))
						}
						Err(e) => {
							serialize_message(&Messages::ChangeDetailsDeny(
								ChangeDetailsDenyMessage::new(e.to_string())
							))
						}
					};
					
					{
						let mut guard = self.gui_writer.lock().await;
						let stream = guard.as_mut().unwrap();
						stream.write_all(&response).await?;
					};
				}

				GetHiddenServices(_) => {
					self.get_services().await?;

					let services = self.services.lock().await.clone();
					let response = serialize_message(&Messages::HiddenServicesList(
						HiddenServicesListMessage::new(services)
					));
					{
						let mut guard = self.gui_writer.lock().await;
						let stream = guard.as_mut().unwrap();
						stream.write_all(&response).await?;
					};
				}
				
				Messages::ConnectTo(connect_to) => {
					let service = {
						let services = self.services.lock().await;
						services[connect_to.serv_idx].clone()
					};
					println!("service chose {:?}", service);
					self.build_circuit(service).await?;
				}
				
				Messages::GuiMsg(msg) => {
					println!("GUI Msg {:?}", msg);
					self.send_message(msg.circ_id, &msg.message).await?;
				}
				
				Messages::DeleteCircuit(msg) => {
					println!("DeleteCircuit {:?}", msg);
					self.delete_circuit(msg.circ_id).await?;
				}

				_ => {}
			}
		}
		self.shutdown.notify_waiters();
		Ok(())
	}

	//runs the client and gets input
	pub async fn start(self: Arc<Self>) -> io::Result<()> {
		tokio::spawn({
			let client = Arc::clone(&self);
			async move {
				let addr = LISTEN_ADDRESS;
				client.start_listener(&addr).await.expect("failed in listener");
			}
		});
		{
			let listener = TcpListener::bind(get_listen_address()).await?;
			match timeout(Duration::from_secs(60), listener.accept()).await
			{
				Ok(Ok((socket, peer_addr))) => {
					println!("GUI accepted connection from {}", peer_addr);
					{
						let (read_half, write_half) = socket.into_split();
						
						self.gui_reader.lock().await.replace(read_half);
						self.gui_writer.lock().await.replace(write_half);
					}
					let gui_client = Arc::clone(&self);
					tokio::spawn(async move {
						gui_client.handle_gui().await.expect("failed to handle");
					});
				}
				_ => {
					println!("no GUI");
				}
			};
		}
		loop {
			// menu
			println!("--- Menu ---");
			println!("1. login");
			println!("2. Register");
			println!("3. Connect to user");
			println!("4. Send message");
			println!("5. Print messages");
			println!("6. Change User Details");
			println!("7. Exit");
			println!("Enter your choice:");


			select! {
		        _ = self.shutdown.notified() =>
		        {
			        println!("Shutting down");
			        break;
		        }
		        result = tokio::task::spawn_blocking(|| {
			                    let mut choice = String::new();
                                std::io::stdin().read_line(&mut choice).unwrap();
			        choice
		        }) => {

            let choice: u8 = result?.trim().parse().unwrap_or(0);

            match choice {
                LOGIN_OPTION => {
                    println!("login selected");
	                println!("Enter username: ");
	                let mut username = String::new();
	                std::io::stdin().read_line(&mut username)?;
	                let username = username.trim();
	                println!("Enter password: ");
	                let mut password = String::new();
	                std::io::stdin().read_line(&mut password)?;
	                let password = password.trim();
	                self.login(&username, &password).await?;
                }

                SIGNUP_OPTION => {
                    println!("Register selected");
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
	                self.signup(username,&password,&confirm_password).await?;
                }

                CONNECT_TO_CLIENT => {
                    println!("Connect to client selected");
	                let choice = self.choose_service(None).await;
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

	            SEND_MESSAGE_OPTION => {
		            println!("send to client");
		            let user_id = self.choose_user_to_send().await;
		            if user_id == usize::MAX {
			            println!("Invalid user_id");
			            continue;
		            }
		            let message = loop{
			            println!("Enter message:");
			            let mut message = String::new();
			            std::io::stdin().read_line(&mut message)?;
			            message = message.trim().to_string();
			            if !message.is_empty() {
				            break message;
			            }
			            println!("please enter something!");
		            };
		            self.send_message(user_id, &message).await?;
	            }

	            PRINT_MESSAGES_OPTION => {
		            println!("print messages");
		            let user_id = self.choose_user_to_send().await;
		            if user_id == usize::MAX {
			            println!("Invalid user_id");
			            continue;
		            }
		            self.print_messages(user_id).await;
	            }

	            CHANGE_DETAILS_OPTION => {
		            println!("Enter new username:");
		            let mut username = String::new();
		            std::io::stdin().read_line(&mut username).expect("failed to read");
		            let username = username.trim().to_string();

		            println!("Enter new password:");
		            let mut password = String::new();
		            std::io::stdin().read_line(&mut password).expect("failed to read");
		            let password = password.trim().to_string();

		            self.change_details(username, password).await?;
	            }

                EXIT_OPTION => {
                    println!("Bye!");
                    break;
                }

                _ => println!("Invalid choice"),
            }
        }
	        }
		}

		self.delete_all().await?;
		Ok(())
	}

	async fn change_details(self: &Arc<Self>, username: String, password: String) -> Result<(), Error> {
		let message = Messages::ChangeDetailsReq(
			ChangeDetailsReqMessage::new(
				self.token.lock().await.clone(),
				username,
				password,
			)
		);

		let messaged = serialize_message(&message);

		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&messaged).await?;

		let message = Client::read_from_stream(&mut stream).await?;
		if let Messages::ChangeDetailsOk(_list) = message
		{
			println!("Details updated successfully");
		}
		Ok(())
	}

	pub async fn delete_all(self: &Arc<Self>) -> io::Result<()> {
		println!("[CLEANUP] Deleting all circuits...");
		if self.hidden_service.lock().await.is_some() {
			self.remove_service(self.username.lock().await.as_str()).await?;
		}

		let circuit_ids: Vec<usize> = {
			let conversations = self.conversations.lock().await;
			conversations.keys().cloned().collect()
		};

		for circuit_id in circuit_ids {
			if let Err(e) = self.delete_circuit(circuit_id).await {
				println!("[CLEANUP] Failed to delete circuit {}: {:?}", circuit_id, e);
			}
		}

		self.nodes.lock().await.clear();
		self.services.lock().await.clear();
		self.circuit_table.lock().await.clear();
		self.conversations.lock().await.clear();
		*self.favored_guard.lock().await = None;
		*self.hidden_service.lock().await = None;

		println!("[CLEANUP] All circuits deleted and client state cleared.");
		Ok(())
	}

	async fn send_message(self: &Arc<Self>, circuit_id: usize, message:&str) -> Result<(), Error> {
		if self.conversations.lock().await.get(&circuit_id).is_some() {
			let mut stream = {
				let conversations = self.conversations.lock().await;
				let address = conversations.get(&circuit_id).unwrap().clone();
				TcpStream::connect(&address).await?
			};
			let encrypted = self.encrypt_route(circuit_id, Messages::SendMsg(SendMsgMessage::new(message.to_string()))).await?;
			stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(encrypted))))).await?;
			self.add_message(circuit_id, message.to_string(), self.username.lock().await.to_string()).await;
		}
		Ok(())
	}

	async fn print_messages(self: &Arc<Self>, circuit_id: usize) {
		let user = {
			let last = self.circuit_table.lock().await.get(&circuit_id).unwrap().last().unwrap().clone();
			last.0.address
		};
		let messages = {
			let msgs = self.messages.lock().await;
			msgs.get(&user).unwrap().clone()
		};
		println!("Messages with {}:", user.to_string());
		for message in messages {
			println!("{}", message);
		}
	}

	async fn delete_circuit(self: &Arc<Self>, circuit_id:usize) -> Result<(), Error> {
		if self.conversations.lock().await.get(&circuit_id).is_some() {
			let mut stream = {
				let conversations = self.conversations.lock().await;
				let address = conversations.get(&circuit_id).unwrap().clone();
				TcpStream::connect(&address).await?
			};
			stream.write_all(&*serialize_message(&Messages::DeleteCircuit(DeleteCircuitMessage::new(circuit_id)))).await?;
			let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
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
					{
						println!("got to gui");
						
						let mut guard = self.gui_writer.lock().await;
						
						if let Some(gui_stream) = guard.as_mut() {
							gui_stream.write_all(
								&serialize_message(
									&DeleteCircuit(DeleteCircuitMessage::new(circuit_id))
								)
							).await?;
						}
						
						println!("finished gui ok");
					}
				}
			} else {
				println!("communication error with node");
			}
		}
		Ok(())
	}

	async fn extend_circuit(self: &Arc<Self>, node: Node, circuit_id: usize) -> Result<(), Error> {
		let private_secret = Diffie_Hellman::generate_private_secret();
		let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
		let mut salt: Vec<u8> = Vec::with_capacity(64);
		let mut rng = StdRng::from_rng(&mut rand::rng());
		rng.fill_bytes(&mut salt);

		let wrapped = match self.encrypt_route(
			circuit_id,
			Messages::ExtendCircuit(
				ExtendCircuitMessage::new(
					node.address.clone(),
					circuit_id,
					public_secret.clone(),
					salt.clone()
				)
			)
		).await {
			Ok(mess) => TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(mess))),
			_ => NotAMessage,
		};

		let (tx, rx) = oneshot::channel();
		self.pending_responses
			.lock()
			.await
			.insert(circuit_id, tx);

		let mut stream = {
			let conversations = self.conversations.lock().await;
			let address = conversations.get(&circuit_id).unwrap().clone();
			TcpStream::connect(&address).await?
		};

		stream.write_all(&serialize_message(&wrapped)).await?;

		let message = rx.await
			.map_err(|_| Error::new(ErrorKind::Other, "extend response dropped"))?;

		if let Messages::OkExtendCircuit(ok) = message {
			let verify_ok = serialize_message(&Messages::OkCircuit(OkCircuitMessage::new(
				ok.status.clone(),
				ok.public_secret.clone(),
				Vec::new(),
			)));
			if ok.status != 1 || !RSA::verify_certificate(
				&verify_ok,
				node.rsakey.clone(),
				&BigUint::from_bytes_be(&ok.certificate),
			) {
				println!("can't extend circuit");
				return Err(Error::new(ErrorKind::Other, "extend circuit failed"));
			} else {
				println!(" circuit extended");
				let shared_secret = Diffie_Hellman::compute_shared_secret(
					&BigUint::from_bytes_be(&private_secret),
					&BigUint::from_bytes_be(&ok.public_secret),
				);
				let info = "node ip ".to_owned() + node.address.as_str() + " forward";
				let aes_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				println!("AES: {aes_key_for:?} ip {0}", node.address);
				let mut circuit_table = self.circuit_table.lock().await;
				circuit_table
					.get_mut(&circuit_id)
					.unwrap()
					.push((node, aes_key_for.clone(), vec![0u8; 12]));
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
		let mut salt: Vec<u8> = Vec::with_capacity(64);
		rng.fill_bytes(&mut salt);
		stream.write_all(&*serialize_message(&Messages::CreateCircuit(CreateCircuitMessage { circ_id: id, is_client:true ,public_secret: public_secret.to_vec(), salt: salt.clone() }))).await?;
		let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
		if let Messages::OkCircuit(ok) = message
		{
			let verify_ok = serialize_message(&Messages::OkCircuit(OkCircuitMessage::new(ok.status.clone(), ok.public_secret.clone(), Vec::new())));
			if ok.status != 1 || !RSA::verify_certificate(&verify_ok, node.rsakey.clone(), &BigUint::from_bytes_be(&ok.certificate)) {
				println!("can't create circuit");
			} else {
				println!(" circuit made ok");
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&ok.public_secret.clone()));
				let info = "node ip ".to_owned() + node.address.as_str() + " forward";
				let aes_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				self.conversations.lock().await.insert(id, node.address.clone());
				self.circuit_table.lock().await.insert(id, {
					let mut circ: Vec<(Node, Vec<u8>, Vec<u8>)> = Vec::new();
					println!("AES: {aes_key_for:?} of ip: {0}", node.address);
					circ.push((node.clone(), aes_key_for.clone(), vec![0u8;12]));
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
		self.get_nodes().await?;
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
		let encrypted = self.encrypt_route(
			circuit_id,
			Messages::MakeRendezvous(MakeRendezvousMessage::new(circuit_id))
		).await?;

		let mut stream = {
			let conversations = self.conversations.lock().await;
			let address = conversations.get(&circuit_id).unwrap().clone();
			TcpStream::connect(&address).await?
		};
		let (tx, rx) = oneshot::channel();
		self.pending_responses
			.lock()
			.await
			.insert(circuit_id, tx);

		stream.write_all(&*serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(encrypted))))).await?;

		let response = rx.await
			.map_err(|_| Error::new(ErrorKind::Other, "extend response dropped"))?;

		if let Messages::OkRendezvous(ok) = response
		{
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			let service_node = self.nodes.lock().await.iter().find(|node| {node.address == service.address}).unwrap().clone();
			let end = loop{let node =  self.get_rand_end().await; if node!=service_node {break node;} };
			let send_id = self.circuit_to_end(&end).await?;
			self.extend_circuit(service_node,send_id).await?;
			let private_secret = Diffie_Hellman::generate_private_secret();
			let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
			let mut salt: Vec<u8> = Vec::with_capacity(64);
			rng().fill_bytes(&mut salt);
			println!("[BUILD] sending service");
			let encrypted = self.encrypt_route(
				send_id,
				Messages::ServiceReport(ServiceReportMessage::new(ok.circ_id, send_id, service.circuit_id, rendezvous.address.clone(), serialize_message(&Messages::E2EE(E2EEMessage::new(public_secret, salt.clone())))[size_of::<usize>()..].to_owned(), self.username.lock().await.clone()))
			).await?;
			let mut service_stream = {
				let conversations = self.conversations.lock().await;
				let address = conversations.get(&send_id).unwrap().clone();
				TcpStream::connect(&address).await?
			};
			service_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(send_id, Box::from(encrypted))))).await?;
			println!("[BUILD] printing circuits made");
			self.print_circuits().await;

			let (tx, rx) = oneshot::channel();
			println!("[BUILD] inserting pending sender for circ {}", ok.circ_id);
			self.pending_responses
				.lock()
				.await
				.insert(ok.circ_id, tx);
			println!("[BUILD] waiting for OkServiceReport on circ {}", ok.circ_id);
			let ok = rx.await.unwrap();
			println!("[BUILD] deleting route to service");
			self.delete_circuit(send_id).await?;
			if let Messages::OkServiceReport(ok) = ok
			{
				if ok.status != 1 {
					return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
				}
				let data = deserialize_message(ok.message);
				println!("[BUILD] received OkServiceReport for circ {}", ok.rendezvous_id);

				#[allow(non_snake_case)] if let Messages::OkE2EE(ok_E2EE) = data {
					let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&ok_E2EE.public_secret.clone()));
					let info = "E2EE ".to_owned() + &self.username.lock().await.clone() + " " + &service.username;
					let aes = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
					println!("aes E2ee {:?}", aes);
					self.circuit_table.lock().await.get_mut(&circuit_id).unwrap().push((Node::new(service.username.to_string(), String::new(), PublicKey { e: BigUint::new(Vec::new()), n: BigUint::new(Vec::new()) }), aes.clone(), vec![0u8; 12]));
					self.messages.lock().await.insert(service.username.to_string(),Vec::new());
					{
						println!("got to gui");
						
						let mut guard = self.gui_writer.lock().await;
						
						if let Some(gui_stream) = guard.as_mut() {
							gui_stream.write_all(
								&serialize_message(
									&Messages::Connected(
										ConnectedMessage::new(circuit_id, service.username.to_string())
									)
								)
							).await?;
						}
						
						println!("finished gui ok");
					}
				}
			}
			else {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
		}
		println!("[BUILD] done");
		Ok(())
	}

	async fn add_service(self: &Arc<Self>, username: &str) -> Result<(), Error> {
		if self.nodes.lock().await.len() == 0 {
			return Err(Error::new(ErrorKind::Other,"NO NODES FOR SERVICE"));
		}
		let service = self.nodes.lock().await.iter().filter(|&n| n.node_type.contains('S')).cloned().choose(&mut rand::rng()).expect("can't add service");
		let circuit_id = self.circuit_to_end(&service).await?;
		let mut stream = {
			let conversations = self.conversations.lock().await;
			let address = conversations.get(&circuit_id).unwrap().clone();
			TcpStream::connect(&address).await?
		};
		let encrypted = self.encrypt_route(
			circuit_id,
			Messages::AddHiddenService(AddHiddenServiceMessage::new(circuit_id, service.address.clone(), username.to_string()))
		).await?;
		let (tx, rx) = oneshot::channel();

		self.pending_responses
			.lock()
			.await
			.insert(circuit_id, tx);

		stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id,Box::from(encrypted))))).await?;

		let response = rx.await
			.map_err(|_| Error::new(ErrorKind::Other, "extend response dropped"))?;
		if let Messages::OkHiddenService(ok) = response {
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			let mut hidden_service = self.hidden_service.lock().await;
			*hidden_service = Some(circuit_id);
		}
		Ok(())
	}

	async fn remove_service(self: &Arc<Self>, username: &str) -> Result<(), Error> {
		let hidden_id = {
			let hidden_service = self.hidden_service.lock().await;
			hidden_service.clone().unwrap()
		};
		let mut stream = {
			let conversations = self.conversations.lock().await;
			let address = conversations.get(&hidden_id).unwrap().clone();
			TcpStream::connect(&address).await?
		};
		let encrypted = self.encrypt_route(
			hidden_id,
			Messages::RemoveHiddenService(RemoveHiddenServiceMessage::new(hidden_id,username.to_string()))
		).await?;
		let (tx, rx) = oneshot::channel();

		self.pending_responses
			.lock()
			.await
			.insert(hidden_id, tx);

		stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(hidden_id, Box::from(encrypted))))).await?;

		let response = rx.await
			.map_err(|_| Error::new(ErrorKind::Other, "extend response dropped"))?;

		if let Messages::OkRemoveService(ok) = response {
			if ok.status != 1 {
				return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
			}
			return Ok(());
		}
		Err(Error::new(ErrorKind::Other, "failed to remove service"))
	}

	pub async fn start_background_reader(self: &Arc<Self>, mut stream: TcpStream) {
		let peer_addr = stream.peer_addr().unwrap_or_else(|_| "unknown".parse().unwrap());
		println!("[READER] Spawned reader for {}", peer_addr);

		loop {
			let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
			println!("[READER] received message: {:?}", message);
			if let TorWrapper(tor) = message
			{
				let mut info = *tor.message;
				if let EncryptedPacket(encrypt) = info {
					info = self.decrypt_route(tor.circ_id,encrypt).await.unwrap_or_else(|_e| NotAMessage);
				}
				println!("[READER] received message: {:?}", info);
				if let Messages::OkServiceReport(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.rendezvous_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] resolving pending OkServiceReport for circ {}", ok.rendezvous_id);
						let _ = sender_update.send(Messages::OkServiceReport(ok));
					} else {
						println!("[READER] failing OkServiceReport for circ {}", tor.circ_id);
					}
				} else if let Messages::OkExtendCircuit(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.circ_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] sending pending OkExtendCircuit for circ {}", ok.circ_id);
						let _ = sender_update.send(Messages::OkExtendCircuit(ok));
					}
					else {
						println!("[READER] failing OkExtendCircuit for circ {}", tor.circ_id);
					}
				}
				else if let Messages::OkHiddenService(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.circ_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] sending pending OkHiddenService for circ {}", ok.circ_id);
						let _ = sender_update.send(Messages::OkHiddenService(ok));
					}
					else {
						println!("[READER] failing OkHiddenService for circ {}", tor.circ_id);
					}
				}
				else if let Messages::OkRemoveService(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.circ_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] sending pending OkRemoveService for circ {}", ok.circ_id);
						let _ = sender_update.send(Messages::OkRemoveService(ok));
					}
					else {
						println!("[READER] failing OkRemoveService for circ {}", tor.circ_id);
					}
				}
				else if let Messages::OkRendezvous(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.pending_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] sending pending OkRendezvous for circ {}", ok.pending_id);
						let _ = sender_update.send(Messages::OkRendezvous(ok));
					}
					else {
						println!("[READER] failing OkRendezvous for circ {}", tor.circ_id);
					}
				}
				else if let Messages::OkLinkRendezvous(ok) = info {
					if ok.status != 1 {
						continue;
					}
					let sender_update = {
						let mut pending = self.pending_responses.lock().await;
						pending.remove(&ok.circ_id)
					};
					if let Some(sender_update) = sender_update {
						println!("[READER] sending pending OkLinkRendezvous for circ {}", ok.circ_id);
						let _ = sender_update.send(Messages::OkLinkRendezvous(ok));
					}
					else {
						println!("[READER] failing OkLinkRendezvous for circ {}", tor.circ_id);
					}
				}
				else if let Messages::ServiceReport(service_report) = info {
					println!("[Reader] resolving link");
					self.link_to_report(service_report).await.expect("failed to link");
				}
				else if let Messages::SendMsg(msg) = info {
					println!("[Reader] reading msg");
					self.add_message(tor.circ_id, msg.message, String::new()).await;
				}
			}
			else if let DeleteCircuit(delete) = message {
				if !self.conversations.lock().await.contains_key(&delete.circ_id) {
					continue;
				}
				self.circuit_table.lock().await.remove(&delete.circ_id);
				self.conversations.lock().await.remove(&delete.circ_id);
				if self.hidden_service.lock().await.is_some() && self.hidden_service.lock().await.unwrap() == delete.circ_id {
					let mut hidden = self.hidden_service.lock().await;
					*hidden = None;
				}
				{
					println!("got to gui");
					
					let mut guard = self.gui_writer.lock().await;
					
					if let Some(gui_stream) = guard.as_mut() {
						gui_stream.write_all(
							&serialize_message(
								&DeleteCircuit(DeleteCircuitMessage::new(delete.circ_id))
							)
						).await.expect("failed to write to gui");
					}
					
					println!("finished gui ok");
				}
				stream.write_all(&*serialize_message(&Messages::OkDeleteCircuit(OkDeleteCircuitMessage::new(1)))).await.unwrap();
			}
			else {
				println!("[READER] didn't receive interesting message");
				break;
			}
		}
		println!("[READER] Reader for {} exited", peer_addr);
	}

	async fn add_message(self: &Arc<Self>, circuit_id: usize, msg: String, username: String) {
		let mut username = username;
		let user = {
			let last = self.circuit_table.lock().await.get(&circuit_id).unwrap().last().unwrap().clone();
			last.0.address
		};
		if username.is_empty(){
			username = user.to_string();
			{
				let mut guard = self.gui_writer.lock().await;
				println!("[READER] adding message {} to gui_writer", msg);
				if let Some(gui_stream) = guard.as_mut() {
					gui_stream.write_all(
						&serialize_message(
							&Messages::GuiMsg(GuiMsgMessage::new(msg.to_string(), circuit_id, user.to_string()))
						)
					).await.expect("failed to send message to gui");
					println!("[READER]message added to gui");
				}
			}
		}
		println!("[READER] adding message {} to user {}", msg, user);
		let message = Message::new(msg, username);
		{
			let mut messages = self.messages.lock().await;
			messages.get_mut(&user).unwrap().push(message);
		}
	}

	async fn link_to_report(self: &Arc<Self>, report:ServiceReportMessage) -> Result<(), Error>
	{
		self.get_services().await.expect("cant get services");
		let e2ee_message = deserialize_message(report.message);
		println!("[READER] received message: {:?}", e2ee_message);
		if let Messages::E2EE(e2ee) = e2ee_message {
			let end = loop{let node =  self.get_rand_end().await; if node.address != report.address {break node;} };
			let circuit_id = self.circuit_to_end(&end).await?;
			let rendezvous = {
				let nodes = self.nodes.lock().await;
				nodes.iter().find(|&n| n.node_type.contains('R') && n.address == report.address).unwrap().clone()
			};
			self.extend_circuit(rendezvous, circuit_id).await?;
			let encrypted = self.encrypt_route(
				circuit_id,
				Messages::LinkRendezvous(LinkRendezvousMessage::new(circuit_id, report.rendezvous_id))
			).await?;
			let mut stream = {
				let conversations = self.conversations.lock().await;
				let address = conversations.get(&circuit_id).unwrap().clone();
				TcpStream::connect(&address).await?
			};
			let (tx, rx) = oneshot::channel();

			self.pending_responses
				.lock()
				.await
				.insert(circuit_id, tx);

			stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(circuit_id, Box::from(encrypted))))).await?;
			self.print_circuits().await;

			let response = rx.await
				.map_err(|_| Error::new(ErrorKind::Other, "extend response dropped"))?;
			if let Messages::OkLinkRendezvous(ok) = response {
				let service = {
					let services = self.services.lock().await;
					services.iter().find(|service| service.username == report.username).unwrap().clone()
				};
				let end = loop{let node = self.get_rand_end().await; if node.address != service.address {break node;} };
				let service_id = self.circuit_to_end(&end).await?;
				let service_node = {
					let nodes = self.nodes.lock().await;
					nodes.iter().find(|&node| { node.node_type.contains('S') && node.address == service.address }).cloned().unwrap()
				};
				self.extend_circuit(service_node, service_id).await?;
				let mut service_stream = {
					let conversations = self.conversations.lock().await;
					let address = conversations.get(&service_id).unwrap().clone();
					TcpStream::connect(&address).await?
				};
				if ok.status != 1 {
					let encrypted = self.encrypt_route(
						service_id,
						Messages::OkServiceReport(OkServiceReportMessage::new(0,1, Vec::new(), service.circuit_id))
					).await?;
					service_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(service_id, Box::from(encrypted))))).await?;
					self.delete_circuit(circuit_id).await?;
					self.delete_circuit(service_id).await?;
					return Err(Error::new(ErrorKind::Other, "failed to make circuit"));
				}

				let private_secret = Diffie_Hellman::generate_private_secret();
				let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
				let salt = e2ee.salt.clone();
				let encrypted = self.encrypt_route(
					service_id,
					Messages::OkServiceReport(OkServiceReportMessage::new(
						1, report.rendezvous_id,
						serialize_message(&Messages::OkE2EE(OkE2EEMessage::new(public_secret.clone())))[size_of::<usize>()..].to_owned(),
						service.circuit_id))
				).await?;
				self.conversations.lock().await.insert(service_id, service_stream.peer_addr()?.to_string());
				let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()), &BigUint::from_bytes_be(&e2ee.public_secret.clone()));
				let info = "E2EE ".to_owned() + &service.username + " " + &self.username.lock().await.clone();
				let aes_key = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref(), KEY_BYTES);
				println!("[LINK] made aes key: {:?}", aes_key);
				self.circuit_table.lock().await.get_mut(&circuit_id).unwrap().push((Node::new(service.username.to_string(), String::new(), PublicKey{e:BigUint::new(Vec::new()),n:BigUint::new(Vec::new())}), aes_key.clone(),vec![0u8;12]));
				self.messages.lock().await.insert(service.username.to_string(),Vec::new());
				println!("got to gui");
				
				{
					let mut guard = self.gui_writer.lock().await;
					
					if let Some(gui_stream) = guard.as_mut() {
						gui_stream.write_all(
							&serialize_message(
								&Messages::Connected(
									ConnectedMessage::new(circuit_id, service.username.to_string())
								)
							)
						).await?;
					}
				}
				
				println!("finished gui ok");
			service_stream.write_all(&serialize_message(&TorWrapper(TorWrapperMessage::new(service_id, Box::from(encrypted))))).await?;
				tokio::spawn({
					let this = self.clone();
					async move {
						tokio::time::sleep(Duration::from_secs(5)).await;
						let _ = this.delete_circuit(service_id).await;
					}
				});
				println!("[LINK] done");
				return Ok(());
			}
			self.delete_circuit(circuit_id).await?;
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
								.any(|(n, _, _)| n == *node) && *node != end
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

	async fn encrypt_route(self: &Arc<Self>, circuit_id:usize, message: Messages) -> Result<Messages,Error>
	{
		let mut enc_mess = message;
		for (_,key, nonce) in self.circuit_table.lock().await.get_mut(&circuit_id).unwrap().iter_mut().rev()
		{
			let enc_nonce = nonce.clone();
			let encryption = AES::auth_encrypt(key, &nonce, &serialize_message(&enc_mess)[size_of::<usize>()..].to_vec(), &Vec::new());
			enc_mess = EncryptedPacket(EncryptedPacketMessage::new(enc_nonce,encryption.1, encryption.0.clone()));
			AES::increment_nonce(nonce).expect("failed to incNONCE");
		}
		println!("[ENCRYPT] mess: {:?}", &enc_mess);
		Ok(enc_mess)
	}

	async fn decrypt_route(self: &Arc<Self>, circuit_id:usize, message: EncryptedPacketMessage) -> Result<Messages,Error> {
		let mut table = self.circuit_table.lock().await;
		let circuit = table.get_mut(&circuit_id).ok_or_else(|| Error::new(ErrorKind::Other, "circuit not found"))?;
		let last = circuit.last_mut().ok_or_else(|| Error::new(ErrorKind::Other, "empty circuit"))?;
		if last.2 != message.nonce
		{
			return Err(Error::new(ErrorKind::Other, "nonce not synced!"))
		}
		let decryption = AES::auth_decrypt(&last.1, &message.nonce, &message.data, &Vec::new(), &message.tag);
		if decryption == vec![0u8; 16]
		{
			return Err(Error::new(ErrorKind::Other, "decryption failed!"))
		}
		AES::increment_nonce(&mut last.2).expect("failed to incNONCE");
		Ok(deserialize_message(decryption))
	}

	async fn get_nodes(self: &Arc<Self>) -> Result<(), Error> {
		for attempt in 1..=10 {
			let message = serialize_message(&Messages::GetNodes(
				GetNodesMessage::new(self.token.lock().await.clone())
			));

			let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
			println!("[GET NODES] getting from server (attempt {})", attempt);
			stream.write_all(&message).await?;

			let message = Client::read_from_stream(&mut stream)
				.await
				.unwrap_or_else(|_e| NotAMessage);
			println!("[GET NODES] read from server: {:?}", message);

			if let Messages::NodesList(list) = message {
				if !list.nodes.is_empty() {
					println!("--- Nodes list ---");
					{
						let mut nodes = self.nodes.lock().await;
						*nodes = list.nodes.clone();
					}
					self.print_nodes().await;
					return Ok(());
				}
			}

			println!("[GET NODES] no nodes yet, waiting 2 seconds...");
			tokio::time::sleep(Duration::from_secs(2)).await;
		}

		Err(Error::new(ErrorKind::Other, "failed to get nodes after 10 attempts"))
	}

	async fn get_services(self: &Arc<Self>) -> Result<(), Error> {
		let message = serialize_message(&GetHiddenServices(GetHiddenServicesMessage::new(self.token.lock().await.clone())));

		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&message).await?;

		let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
		if let Messages::HiddenServicesList(list) = message
		{
			println!("--- Services list ---");
			{
				let mut services = self.services.lock().await;
				let username = self.username.lock().await.clone();
				*services = list.services.clone();
				if let Some(pos) = services.iter().position(|s| s.username == username) {
					println!("Found pos: {:?}", pos);
					services.remove(pos);
				}
			}

			self.print_services().await;
		}
		Ok(())
	}

	async fn signup(self: &Arc<Self>, username:&str, password:&str, confirm_password:&str) -> Result<(), Error> {
		let final_message = self.create_signup_message(username.to_string(), password.to_string(), confirm_password.to_string());
		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&final_message).await?;
		let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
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

	async fn login(self: &Arc<Self>, username:&str, password:&str) -> Result<(), Error> {
		let final_message = self.create_login_message(username.to_string(), password.to_string());

		let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
		stream.write_all(&final_message).await?;
		let message = Client::read_from_stream(&mut stream).await.unwrap_or_else(|_e| NotAMessage);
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

	async fn choose_user_to_send(self: &Arc<Self>) -> usize {
		loop {
			let users: Vec<String> = {
				self.messages
					.lock()
					.await
					.keys()
					.cloned()
					.collect()
			};

			if users.is_empty() {
				println!("No active user conversations.");
				return usize::MAX;
			}

			println!("Choose user to send message:");
			for (i, user) in users.iter().enumerate() {
				println!("{}: {}", i + 1, user);
			}

			let mut input = String::new();
			std::io::stdin().read_line(&mut input).expect("failed to read");

			let choice: usize = match input.trim().parse() {
				Ok(n) => n,
				Err(_) => {
					println!("Invalid input.");
					continue;
				}
			};

			if choice == 0 || choice > users.len() {
				println!("Invalid choice.");
				continue;
			}

			let selected_user = &users[choice - 1];

			let circuit_id = {
				let circuits = self.circuit_table.lock().await;
				circuits.iter()
					.find(|(_, nodes)| {
						nodes.last()
							.map(|(node, _, _)| &node.address == selected_user)
							.unwrap_or(false)
					})
					.map(|(id, _)| *id)
			};

			if let Some(id) = circuit_id {
				return id;
			} else {
				println!("Conversation desynced.");
			}
		}
	}

	async fn choose_service(self: &Arc<Self>, username: Option<&str>) -> usize {
		self.get_services().await.expect("failed to refresh services");

		loop {
			let filtered_indices: Vec<usize> = {
				let services = self.services.lock().await;

				if services.is_empty() {
					return usize::MAX;
				}

				services
					.iter()
					.enumerate()
					.filter(|(_, s)| {
						if let Some(name) = username {
							!name.is_empty() && s.username == name
						} else {
							true
						}
					})
					.map(|(i, _)| i)
					.collect()
			};

			if filtered_indices.is_empty() {
				println!("No services found for given username");
				return usize::MAX;
			}

			println!("Choose service from list:");

			{
				let services = self.services.lock().await;
				for (display_i, original_i) in filtered_indices.iter().enumerate() {
					println!("{}. {:?}", display_i + 1, services[*original_i]);
				}
			}

			let mut chosen = String::new();
			std::io::stdin()
				.read_line(&mut chosen)
				.expect("failed to get input");

			let choice: usize = match chosen.trim().parse() {
				Ok(num) => num,
				Err(_) => {
					println!("Invalid input");
					continue;
				}
			};

			if choice == 0 || choice > filtered_indices.len() {
				println!("Invalid choice");
				continue;
			}

			return filtered_indices[choice - 1];
		}
	}

	pub fn create_login_message(self: &Arc<Self>, username: String, password: String) -> Vec<u8>
	{
		let message = Messages::LoginReq(LoginReqMassage { username, password });
		serialize_message(&message)
	}

	fn create_signup_message(self: &Arc<Self>, username: String, password: String, confirmation: String) -> Vec<u8> {
		let message = Messages::SignupReq(SignupReqMassage{username, password, password_confirmation: confirmation});
		serialize_message(&message)
	}

	async fn print_nodes(self: &Arc<Self>) {
		let mut i = 1;
		for node in self.nodes.lock().await.iter() {
			println!("{}: {} of types {}", i, node.address, node.node_type);
			i += 1;
		}
	}

	async fn print_services(self: &Arc<Self>) {
		let mut i = 1;
		let services_snapshot = self.services.lock().await.clone();
		for service in services_snapshot.iter() {
			println!("{}: {} for {} at circ {}", i, service.address, service.username, service.circuit_id);
			i += 1;
		}
	}

	async fn print_circuits(self: &Arc<Self>) {
		let mut i = 1;
		let mut keys: Vec<_> = self.conversations.lock().await.keys().cloned().collect();
		keys.sort();
		for key in keys {
			let circuit = {
				let circuits = self.circuit_table.lock().await;
				circuits.get(&key).unwrap().clone()
			};
			println!("{}: circuit {} starts with ip {}", i, key, circuit.first().unwrap().0.address);
			for node in circuit {
				print!("node : {:?} with key: {:?} ->  ", node.0, node.1);
			}
			println!();
			i += 1;
		}
	}
	
	pub async fn read_from_reader(reader: &mut OwnedReadHalf) -> Result<Messages, Error> {
		let mut buffer = vec![0u8; size_of::<usize>()];
		
		if let Err(e) = reader.read_exact(&mut buffer).await {
			return Err(e);
		}
		
		let size = usize::from_be_bytes(buffer.clone().try_into().unwrap());
		
		buffer.resize(size, 0);
		
		reader.read_exact(&mut buffer).await?;
		
		Ok(deserialize_message(buffer))
	}

	pub async fn read_from_stream(stream: &mut TcpStream) -> Result<Messages, Error> {
		let mut buffer = vec![0u8; size_of::<usize>()];

		if let Err(e) = stream.read_exact(&mut buffer).await {
			return Err(e);
		}

		let size = usize::from_be_bytes(buffer.clone().try_into().unwrap());

		buffer.resize(size, 0);

		stream.read_exact(&mut buffer).await?;

		Ok(deserialize_message(buffer))
	}
}