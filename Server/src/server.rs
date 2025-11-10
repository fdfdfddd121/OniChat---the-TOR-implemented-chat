use tokio::io;
use tokio::io::AsyncReadExt;
use tokio::spawn;
use tokio::net;
const ADDRESS: &str = "127.0.0.1:38550";

#[derive(Clone)]
pub struct Server {
}

impl Server {
	pub fn new() -> Self {
		Self{}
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
				Ok(s) => {println!("got message from user: {}", s);}
				Err(_) => {println!("{:?}",&buffer[..size]);}
			}
		}
		Ok(())
	}
}