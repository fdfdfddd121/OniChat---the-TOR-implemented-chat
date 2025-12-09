use crate::database::Database;
use crate::messageSIR_DESIR;
use crate::messageSIR_DESIR::Messages::{LoginDeny, LoginOk, LoginReq, SignupDeny, SignupReq};
use crate::messageSIR_DESIR::{LoginDenyMassage, LoginOkMassage, SignupDenyMassage};
use rand::RngCore;
use sha2::Digest;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::spawn;

const ADDRESS: &str = "127.0.0.1:38550";

#[derive(Clone)]
pub struct Server {
	database: Arc<Database>,
}

impl Server {
	pub fn new() -> Self {
		Self {
			database: Arc::from(Database::new()),
		}
	}
	//setup listening and multi thread
	pub async fn start(&self) {
		let listener = net::TcpListener::bind(ADDRESS).await.unwrap();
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
	async fn handle_connection(&self, mut conn: net::TcpStream) -> io::Result<()> {
		const SIZE: usize = size_of::<usize>();
		let mut buffer = vec![0u8; SIZE];
		conn.read_exact(&mut buffer).await?;
		let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
		if message_size <= 1 << 30usize { //check if message is from protocol
			buffer = vec![0u8; message_size];
		} else {
			buffer = vec![0u8; 2048];
		}
		loop {
			let size = conn.read(&mut buffer).await?;
			if size == 0 {
				break;
			}
			let message = messageSIR_DESIR::deserialize_message(buffer.clone());
			if let LoginReq(login) = message {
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
						let database = self.database.clone();
						let message = LoginOk(LoginOkMassage {
							token: database.get_token(&username).unwrap(),
						});
						database.set_token(&username,"signup successful");
						let serialized_message = messageSIR_DESIR::serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					} else {
						let message = LoginDeny(LoginDenyMassage {
							error: "login failed".to_string(),
						});
						let serialized_message = messageSIR_DESIR::serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}
				} else {
					let message = LoginDeny(LoginDenyMassage {
						error: "user doesn't exists".to_string(),
					});
					let serialized_message = messageSIR_DESIR::serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			} else if let SignupReq(signup) = message {
				let username = signup.username;
				let password = signup.password;
				let password_confirmation = signup.password_confirmation;
				println!("try signup with: {username} {password} {password_confirmation}");
				let mut res = String::new();
				if self.validate_signup(&username, &password, &password_confirmation, &mut res) {
					let database = self.database.clone();
					let username_borrow = username.clone();
					let check =
						tokio::task::spawn_blocking(move || database.does_user_exist(&username_borrow))
							.await
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("JoinError: {e}")))?
							.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("SQLite error: {e}")))?;
					println!("user already exists: {:?}", check);
					if !check {
						// FIX: Generate salt and hash in spawn_blocking to avoid Rc<UnsafeCell> Send issue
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
							let database = self.database.clone();
							let message = LoginOk(LoginOkMassage {
								token: database.get_token(&username).unwrap(),
							});
							database.set_token(&username,"signup successful");

							let serialized = messageSIR_DESIR::serialize_message(&message);
							conn.write_all(&serialized).await?;
						} else {
							let message = SignupDeny(SignupDenyMassage {
								error: "failed to make user".to_string(),
							});
							let serialized = messageSIR_DESIR::serialize_message(&message);
							conn.write_all(&serialized).await?;
						}
					} else {
						let message = SignupDeny(SignupDenyMassage {
							error: "user already exists".to_string(),
						});
						let serialized_message = messageSIR_DESIR::serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}
				} else {
					let message = SignupDeny(SignupDenyMassage { error: res });
					let serialized_message = messageSIR_DESIR::serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			} else {
				println!("{:?}", &buffer[..size]);
			}
		}
		Ok(())
	}
	
	pub fn validate_signup(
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
}