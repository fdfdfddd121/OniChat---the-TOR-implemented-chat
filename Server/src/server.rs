use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::spawn;
use tokio::net;
use tokio::sync::Mutex;
use crate::database::Database;
use crate::messageSIR_DESIR;
use crate::messageSIR_DESIR::{LoginDenyMassage, LoginOkMassage, Messages, SignupDenyMassage};

const ADDRESS: &str = "127.0.0.1:38550";

#[derive(Clone)]
pub struct Server {
	database: Arc<Mutex<Database>>,
}

impl Server {
	pub fn new() -> Self {
		Self { database: Arc::from(Mutex::new(Database::new())) }
	}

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

	async fn handle_connection(&self, mut conn: net::TcpStream) -> tokio::io::Result<()> {
		const SIZE: usize = size_of::<usize>();
		let mut buffer = vec![0u8; SIZE];
		conn.read_exact(&mut buffer).await?;
		let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
		if message_size <= 1 << 30 as usize {
			buffer = vec![0u8; message_size];
		} else {
			buffer = vec![0u8; 2048];
		}
		loop {
			let size = conn.read(&mut buffer).await?;
			if size == 0 { break; }
			let message = messageSIR_DESIR::deserialize_message(buffer.clone());
			if let Messages::LoginReq(login) = message
			{
				let username = login.username;
				let password = login.password;
				println!("try login with: {username} {password}");

				let mut check = self.database.lock().await.does_user_exist(&username);
				println!("user exists: {:?}", check);
				if let Ok(booly) = check
				{
					if booly
					{

						check = self.database.lock().await.does_password_exist(&username, &password);

						if let Ok(booly) = check
						{
							if booly
							{
								let message = Messages::LoginOk(LoginOkMassage { token: "login successful".to_string()});
								let serialized_message = messageSIR_DESIR::serialize_message(&message);
								conn.write_all(&serialized_message).await?;
							}
							else
							{
								let message = Messages::LoginDeny(LoginDenyMassage {error: "login failed".to_string()});
								let serialized_message = messageSIR_DESIR::serialize_message(&message);
								conn.write_all(&serialized_message).await?;
							}
						}
						else
						{
							println! {"error in database"};
						}


					}
					else
					{
						let message = Messages::LoginDeny(LoginDenyMassage {error: "user doesn't exists".to_string()});
						let serialized_message = messageSIR_DESIR::serialize_message(&message);
						conn.write_all(&serialized_message).await?;
					}

				}
				else
				{
					println! {"error in database"};
				}

			}

			else if let Messages::SignupReq(signup) = message
			{
				let username = signup.username;
				let password = signup.password;
				let password_confirmation = signup.password_confirmation;
				println!("try signup with: {username} {password} {password_confirmation}");

				let mut res =  String::new();
				if self.validate_signup(&username, &password, &password_confirmation, &mut res)
				{
					let mut check = self.database.lock().await.does_user_exist(&username);
					println!("user already exists: {:?}", check);
					if let Ok(booly) = check
					{
						if !booly
						{
							// need to continue (add the user to the db)
							println!("'added' user to db and user does not exist yet");
						}
						else
						{
							let message = Messages::SignupDeny(SignupDenyMassage {error: "user already exists".to_string()});
							let serialized_message = messageSIR_DESIR::serialize_message(&message);
							conn.write_all(&serialized_message).await?;
						}

					}
					else
					{
						println! {"error in database"};
					}
				}
				else
				{
					let message = Messages::SignupDeny(SignupDenyMassage {error: res});
					let serialized_message = messageSIR_DESIR::serialize_message(&message);
					conn.write_all(&serialized_message).await?;
				}
			}


			else
			{
				println!("{:?}", &buffer[..size]);
			}
		}
		Ok(())
	}

	pub fn validate_signup(&self, username: &str, password: &str, password_confirmation: &str, res: &mut String) -> bool
	{
		if username.is_empty()
		{
			println!("Username cannot be empty");
			*res = "Username cannot be empty".to_string();
			return false;
		}

		if password.is_empty()
		{
			println!("Password cannot be empty");
			*res = "Password cannot be empty".to_string();
			return false;
		}

		if password_confirmation != password_confirmation
		{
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