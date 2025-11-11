use std::sync::Arc;
use tokio::io;
use tokio::io::AsyncReadExt;
use tokio::spawn;
use tokio::net;
use tokio::sync::Mutex;
use crate::database::Database;

const ADDRESS: &str = "127.0.0.1:38550";

#[derive(Clone)]
pub struct Server {
	database: Arc<Mutex<Database>>,
}

impl Server {
	pub fn new() -> Self {
		Self{ database: Arc::from(Mutex::new(Database::new())) }
	}
	
	pub async fn start(&self) {
		
		let listener = tokio::net::TcpListener::bind(ADDRESS).await.unwrap();
		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let server = self.clone();
			spawn(async move {
				if let Err(e) = server.handle_connection(stream).await {
					eprintln!("{:?}", e);
				}
			});
		}
		
	}
	
	async fn handle_connection(&self, mut conn: net::TcpStream) -> tokio::io::Result<()> {
		let mut buffer = vec![0u8 ; 1024];
		loop {
			let size = conn.read(&mut buffer).await?;
			if size == 0 { break; }
			match std::str::from_utf8(&buffer[..size]) {
				Ok(s) => {println!("got message from user: {}", s);
					if s.contains("username:")
					{
						let username = s.replace("username:", "").trim().to_string();
						println!("user exists: {:?}", self.database.lock().await.does_user_exist(&username));
					}
				}
				Err(_) => {println!("{:?}",&buffer[..size]);}
			}
		}
		Ok(())
	}
}