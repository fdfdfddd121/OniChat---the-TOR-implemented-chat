use crate::database::Database;
use crate::session::Session;
use helpers::messageSIR_DESIR::Messages::CheckNode;
use helpers::messageSIR_DESIR::*;
use rand::Rng;
use sha2::Digest;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::net::TcpStream;
use tokio::spawn;
use tokio::sync::Mutex;

const ADDRESS: &str = "0.0.0.0:38550";

#[derive(Clone)]
pub struct Server {
	database: Arc<Database>,
	sessions: Arc<Mutex<HashMap<String, Session>>>,
}

impl Server {
	pub fn new() -> Self {
		Self {
			database: Arc::from(Database::new()),
			sessions: Arc::new(Mutex::new(HashMap::new())),
		}
	}


	//setup listening and multi thread
	pub async fn start(&self) {
		let listener = net::TcpListener::bind(ADDRESS).await.unwrap();

		let sessions_clone = self.sessions.clone();
		spawn(async move {
			loop {
				tokio::time::sleep(Duration::from_secs(30)).await;
				let mut sessions = sessions_clone.lock().await;
				sessions.retain(|_token, session| { !session.is_expired() });
			}
		});

		let mut server = self.clone();
		spawn(async move {
			server.node_checker().await;
		});

		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let server = self.clone();
			spawn(async move {
				if let Err(e) = server.handle_connection(stream).await {
					eprintln!("{e:?}");
				}
			});
		}
	}

	//handles the conversation with the other side
	async fn handle_connection(&self, mut conn: TcpStream) -> io::Result<()> {
		const SIZE: usize = size_of::<usize>();
		loop {
			let mut buffer = vec![0u8; SIZE];
			if conn.read_exact(&mut buffer).await.is_err() {
				break;
			}
			let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
			if message_size <= 1 << 30usize { //check if message is from protocol
				buffer = vec![0u8; message_size];
			} else {
				buffer = vec![0u8; 2048];
			}
			let size = conn.read_exact(&mut buffer).await?;
			if size == 0 {
				break;
			}
			let message = deserialize_message(buffer.clone());
			
			if let Messages::LoginReq(login) = message {
				let username = login.username;
				let password = login.password;
				println!("try login with: {username} {password}");
				let database = self.database.clone();
				let username_borrow = username.clone();
				let check =
					tokio::task::spawn_blocking(move || database.does_user_exist(&username_borrow))
						.await
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
				println!("user exists: {:?}", check);
				if check {
					let database = self.database.clone();
					let username_borrow = username.clone();
					let password_borrow = password.clone();
					let check = tokio::task::spawn_blocking(move || {
						database.does_password_exist(&username_borrow, &password_borrow)
					})
						.await
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
					if check {
						let token = Self::generate_token();


						let database = self.database.clone();
						let session = Session::new(token.clone(), username.clone(), 10 * 60);
						self.sessions.lock().await.insert(token.clone(), session);
						let token_clone = token.clone();
						let check = tokio::task::spawn_blocking( move || {
							database.set_token(&username, &token_clone)
						}).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
						let message = Messages::LoginOk(LoginOkMassage { token: token.clone() });
						let serialized_message = serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}
					else
					{
						let message = Messages::LoginDeny(LoginDenyMassage {
							error: "login failed".to_string(),
						});
						let serialized_message = serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}
				} else {
					let message = Messages::LoginDeny(LoginDenyMassage {
						error: "user doesn't exists".to_string(),
					});
					let serialized_message = serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			} else if let Messages::SignupReq(signup) = message {
				let username = signup.username;
				let password = signup.password;
				let password_confirmation = signup.password_confirmation;
				println!("try signup with: {username} {password} {password_confirmation}");
				let mut res = String::new();
				if self.validate_signup(&username, &password, &password_confirmation, &mut res)
				{
					let database = self.database.clone();
					let username_borrow = username.clone();
					let check =
						tokio::task::spawn_blocking(move || database.does_user_exist(&username_borrow))
							.await
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
					println!("user already exists: {:?}", check);
					if !check {
						let password_clone = password.clone();
						let (hashed_hex, salt_hex) = tokio::task::spawn_blocking(move || {
							let mut rng = rand::rng();
							let mut salt: Vec<u8> = vec![0u8; 16];
							rng.fill_bytes(&mut salt);
							let mut hashable = password_clone.into_bytes();
							hashable.extend_from_slice(&salt);
							let mut hasher = sha2::Sha256::new();
							hasher.update(&hashable);
							let hashed = hasher.finalize().to_vec();
							(hex::encode(hashed), hex::encode(salt))
						})
							.await
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?;

						let database = self.database.clone();
						let username_borrow = username.clone();
						let check = tokio::task::spawn_blocking(move || {
							database.add_user(&username_borrow, &hashed_hex, &salt_hex)
						})
							.await
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
						if check {
							let token = Self::generate_token();
							let database = self.database.clone();
							database.set_token(&username, &token);
							let session = Session::new(token.clone(), username.clone(), 1 * 60);
							self.sessions.lock().await.insert(token.clone(), session);

							let message = Messages::LoginOk(LoginOkMassage { token });
							let serialized = serialize_message(&message);
							conn.write_all(&serialized).await?;
						}

						else {
							let message = Messages::SignupDeny(SignupDenyMassage {
								error: "failed to make user".to_string(),
							});
							let serialized = serialize_message(&message);
							conn.write_all(&serialized).await?;
						}
					} else {
						let message = Messages::SignupDeny(SignupDenyMassage {
							error: "user already exists".to_string(),
						});
						let serialized_message = serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}
				} else {
					let message = Messages::SignupDeny(SignupDenyMassage { error: res });
					let serialized_message = serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			} else if let Messages::AddNode(add_node) = message {
				let database = self.database.clone();
				let address = add_node.address.clone();
				let node_type = add_node.node_type.clone();
				let e = add_node.public_key.e.clone();
				let n = add_node.public_key.n.clone();
				let check = tokio::task::spawn_blocking(move || {
					database.add_node(&address[..], &node_type[..],e,n)
				}).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("AddError: {e}")))?.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
				if !check {
					let message = Messages::NodeFail(NodeFailMessage::new("failed to add node".to_string()));
					let serialized_message = serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			}
			else if let Messages::GetNodes(get_nodes) = message
			{
				let token = get_nodes.token;

				let mut sessions = self.sessions.lock().await;


				let session = match sessions.get_mut(&token)
				{

					Some(session) => {
						if session.is_expired()
						{
							let msg = Messages::NodeFail(NodeFailMessage::new("session expired".to_string()));
							conn.write_all(&serialize_message(&msg)).await?;
							return Ok(());
						}
						session
					}
					None => {
						let msg = Messages::NodeFail(NodeFailMessage::new("invalid token".to_string()));
						conn.write_all(&serialize_message(&msg)).await?;
						return Ok(());
					}
				};
				let elapsed = session.last_activity.elapsed().as_secs();
				println!("last activity: {} seconds ago", elapsed);

				session.refresh();
				let elapsed = session.last_activity.elapsed().as_secs();
				println!("ref time {:?}",elapsed);

				drop(sessions);

				let database = self.database.clone();
				let nodes = tokio::task::spawn_blocking(move || { database.get_nodes() })
					.await
					.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
					.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;

				let addresses: Vec<Node> = nodes.into_iter().map(|(node, _)| node).collect();

				let response = Messages::NodesList(NodesListMessage::new(addresses));

				conn.write_all(&serialize_message(&response)).await?;
			}
			else if let Messages::AddHiddenService(add_hidden_service) = message {
				let database = self.database.clone();
				let address = add_hidden_service.address.clone();
				let username = add_hidden_service.username.clone();
				let circ_id = add_hidden_service.circ_id.clone();
				let check = tokio::task::spawn_blocking(move || {
					database.add_service(&address, circ_id, &username)
				}).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("AddError: {e}")))?.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
				let status = if check {1} else {0};
				let response = Messages::OkHiddenService(OkHiddenServiceMessage::new(status, 0));
				conn.write_all(&serialize_message(&response)).await?;
			}
			else if let Messages::GetHiddenServices (get_hidden_services) = message{
				let token = get_hidden_services.token;
				
				let mut sessions = self.sessions.lock().await;
				
				
				let session = match sessions.get_mut(&token)
				{
					
					Some(session) => {
						if session.is_expired()
						{
							let msg = Messages::OkHiddenService(OkHiddenServiceMessage::new(2, 0));
							conn.write_all(&serialize_message(&msg)).await?;
							return Ok(());
						}
						session
					}
					None => {
						let msg = Messages::OkHiddenService(OkHiddenServiceMessage::new(2, 0));
						conn.write_all(&serialize_message(&msg)).await?;
						return Ok(());
					}
				};
				let elapsed = session.last_activity.elapsed().as_secs();
				println!("last activity: {} seconds ago", elapsed);
				
				session.refresh();
				let elapsed = session.last_activity.elapsed().as_secs();
				println!("ref time {:?}",elapsed);
				
				drop(sessions);
				
				let database = self.database.clone();
				let services = tokio::task::spawn_blocking(move || { database.get_services() })
					.await
					.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
					.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
				
				let service: Vec<HService> = services.into_iter().map(|(serv, _)| serv).collect();
				
				let response = Messages::HiddenServicesList(HiddenServicesListMessage::new(service));
				
				conn.write_all(&serialize_message(&response)).await?;
			}
			else if let Messages::RemoveHiddenService(remove_hidden_service) = message {
				let database = self.database.clone();
				let circ_id = remove_hidden_service.circ_id.clone();
				let username = remove_hidden_service.username.clone();
				let check = tokio::task::spawn_blocking(move || {
					database.remove_service(circ_id, &username)
				}).await
				  .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("RemoveError: {e}")))?
					.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
				let status = if check {1} else {0};
				let response = Messages::OkRemoveService(OkRemoveServiceMessage::new(status, 0));
				conn.write_all(&serialize_message(&response)).await?;
			}


			else if let Messages::ChangeDetailsReq(req) = message {
				let token = req.token;
				let new_username = req.new_username;
				let new_password = req.new_password;

				let current_username = {
					let mut sessions = self.sessions.lock().await;

					let session = match sessions.get_mut(&token) {
						Some(s) => {
							if s.is_expired() {
								let msg = Messages::ChangeDetailsDeny(
									ChangeDetailsDenyMessage::new("session expired".to_string())
								);
								conn.write_all(&serialize_message(&msg)).await?;
								return Ok(());
							}
							s
						}
						None => {
							let msg = Messages::ChangeDetailsDeny(
								ChangeDetailsDenyMessage::new("invalid token".to_string())
							);
							conn.write_all(&serialize_message(&msg)).await?;
							return Ok(());
						}
					};
					session.refresh();
					session.username.clone()
				};
				let mut res = String::new();
				if self.validate_signup(&new_username, &new_password, &new_password, &mut res)
				{
					let database = self.database.clone();

					if(new_username != current_username)
					{
						let db_clone = database.clone();
						let username_clone = new_username.clone();
						let check =
							tokio::task::spawn_blocking(move || db_clone.does_user_exist(&username_clone))
								.await
								.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
								.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
						println!("user already exists: {:?}", check);
						if check
						{
							let msg = Messages::ChangeDetailsDeny(ChangeDetailsDenyMessage::new("user already exists".to_string()));
							conn.write_all(&serialize_message(&msg)).await?;
							return Ok(());
						}


					}

					let (hashed_hex, salt_hex) = tokio::task::spawn_blocking(move || {
						let mut rng = rand::rng();
						let mut salt: Vec<u8> = vec![0u8; 16];
						rng.fill_bytes(&mut salt);
						let mut hashable = new_password.into_bytes();
						hashable.extend_from_slice(&salt);
						let mut hasher = sha2::Sha256::new();
						hasher.update(&hashable);
						let hashed = hasher.finalize().to_vec();
						(hex::encode(hashed), hex::encode(salt))
					}).await.unwrap();


					let db_clone = database.clone();
					let current_username_clone = current_username.clone();
					let new_username_clone = new_username.clone();
					let hashed_hex_clone = hashed_hex.clone();
					let salt_hex_clone = salt_hex.clone();
					let update_result = tokio::task::spawn_blocking(move || {
						db_clone.update_user_details(&current_username_clone, &new_username_clone, &hashed_hex_clone, &salt_hex_clone)
					})
						.await
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))? // JoinError -> io::Error
						.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?; // rusqlite::Error -> io::Error

					if update_result
					{
						let mut sessions = self.sessions.lock().await;
						if let Some(session) = sessions.get_mut(&token) {
							session.username = new_username.clone();
						}

						println!("Sending ChangeDetailsOk...");
						let message = Messages::ChangeDetailsOk(ChangeDetailsOkMessage::new(1));
						conn.write_all(&serialize_message(&message)).await?;
					}
					else {
						let msg = Messages::ChangeDetailsDeny(ChangeDetailsDenyMessage::new("failed to update details".to_string()));
						println!("AAAAAAAAAAAAAAAAAAAAAAAAAA3:");
						conn.write_all(&serialize_message(&msg)).await?;
					}
				}
				else
				{
					let msg = Messages::ChangeDetailsDeny(ChangeDetailsDenyMessage::new(res.to_string()));
					conn.write_all(&serialize_message(&msg)).await?;
				}
			}
			else
			{
				println!("{:?}", &buffer[..size]);
			}
		}
		Ok(())
	}
	//checks that the signup info is good
	fn validate_signup(
		&self,
		username: &str,
		password: &str,
		password_confirmation: &str,
		res: &mut String,
	) -> bool {
		if username.is_empty() {
			println!("Username cannot be empty");
			*res = "Username cannot be empty".to_string();
			return false;
		}
		if password.is_empty() {
			println!("Password cannot be empty");
			*res = "Password cannot be empty".to_string();
			return false;
		}
		if password_confirmation != password {
			println!("Password does not match");
			*res = "Password does not match".to_string();
			return false;
		}
		if password.len() < 4 {
			println!("Password too short");
			*res = "Password too short".to_string();
			return false;
		}
		if username.len() > 20 {
			println!("Username too long");
			*res = "Username too long".to_string();
			return false;
		}
		true
	}
	//checks that nodes are still alive and removes the none alive ones
	async fn node_checker(&mut self) {
		use tokio::time::{sleep, timeout, Duration};

		loop {
			sleep(Duration::from_secs(30)).await;
			let database = self.database.clone();

			let nodes = tokio::task::spawn_blocking(move || {database.get_nodes()
			}).await.expect("spawn_blocking failed").expect("failed to get nodes");

			for node in nodes {
				let addr = node.0.address.clone();
				let id   = node.1;

				println!("checking node {id}");

				match TcpStream::connect(addr.clone()).await {
					Ok(mut conn) => {
						let msg = serialize_message(&CheckNode(CheckNodeMessage::new(id)));
						let _ = conn.write_all(&msg).await;
						let mut buf = vec![0u8; 2048];
						let reply = timeout(Duration::from_secs(10), conn.read(&mut buf)).await;
						match reply {
							Ok(Ok(size)) => {
								let header_size = size_of::<usize>();
								if let Messages::NodeAlive(alive) = deserialize_message(buf[header_size..size].to_vec()) {
									if alive.pong == id {
										println!("node answered");
										continue;
									}
								}
							}
							_ => {}
						}
					}
					Err(_) => {}
				}

				let database = self.database.clone();
				tokio::task::spawn_blocking(move || {
					database.remove_node(&addr).expect("failed to remove");
				});
			}
		}
	}

	fn generate_token() -> String {
		let token= (0..32)
			.map(|_| rand::rng().next_u32() as u8)
			.map(|byte| format!("{:02x}", byte))
			.collect();
		token
	}

}
