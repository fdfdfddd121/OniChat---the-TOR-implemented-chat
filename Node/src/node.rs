use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::spawn;
use helpers::messageSIR_DESIR::*;
use std::env;

#[derive(Clone)]
pub struct Node {
	node_type: String,
	address: String,
}

impl Node {
	pub fn new(node_type: &str) -> Node {
		let address = env::var("NODE_ADDRESS")
			.expect("NODE_ADDRESS not set");

		Self {
			node_type: node_type.to_string(),
			address,
		}
	}

	pub async fn run(self) {
		let server = env::var("SERVER_ADDRESS")
			.expect("SERVER_ADDRESS not set");

		// נרשם לשרת
		let mut conn = TcpStream::connect(server).await.unwrap();
		let msg = Messages::AddNode(AddNodeMessage {
			address: self.address.clone(),
			node_type: self.node_type.clone(),
		});

		conn.write_all(&serialize_message(&msg)).await.unwrap();

		// מאזין לחיבורים
		let listener = TcpListener::bind(self.address.clone())
			.await
			.unwrap();

		loop {
			let (stream, _) = listener.accept().await.unwrap();
			let node = self.clone();

			spawn(async move {
				let _ = node.handle_connection(stream).await;
			});
		}
	}

	async fn handle_connection(&self, mut conn: TcpStream) -> io::Result<()> {
		let mut size_buf = [0u8; 8];
		conn.read_exact(&mut size_buf).await?;
		let size = usize::from_be_bytes(size_buf);

		let mut buf = vec![0u8; size];
		conn.read_exact(&mut buf).await?;

		match deserialize_message(buf) {
			Messages::CheckNode(c) => {
				let res = Messages::NodeAlive(NodeAliveMessage::new(c.ping));
				conn.write_all(&serialize_message(&res)).await?;
			}
			_ => {}
		}

		Ok(())
	}
}
