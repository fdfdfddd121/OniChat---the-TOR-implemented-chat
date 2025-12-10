use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::net::TcpStream;
use tokio::spawn;

use crate::messageSIR_DESIR;
use crate::messageSIR_DESIR::{AddNodeMessage, Messages};
use crate::messageSIR_DESIR::Messages::NotAMessage;

const ADDRESS: &str = "127.0.0.1:38666";
const SERVER: &str = "127.0.0.1:38550";
#[derive(Clone)]

pub struct Node{
	node_type: String,
	address: String,
}

impl Node {
	pub fn new(node_type: &str) -> Node {
		Self{node_type: node_type.to_string(), address: ADDRESS.to_string()}
	}
	
	pub async fn run(self)
	{
		let mut connection = TcpStream::connect(SERVER).await.unwrap();
		let message = AddNodeMessage{address:self.address.to_string(),node_type:self.node_type.to_string()};
		let final_message = messageSIR_DESIR::serialize_message(&Messages::AddNode(message));
		connection.write_all(&final_message).await.unwrap();
		let mut buffer = vec![0u8; 1024];
		let response = connection.read(&mut buffer).await.unwrap();
		if response == 0{
			return;
		}
		if let Messages::NodeFail(_) = messageSIR_DESIR::deserialize_message(buffer)
		{
			return;
		}
		let listener = net::TcpListener::bind(self.address.to_string()).await.unwrap();
		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let node = self.clone();
			spawn(async move {
				if let Err(e) = node.handle_connection(stream).await {
					eprintln!("{e:?}");
				}
			});
		}
	}
	
	async fn handle_connection(&self, mut conn: TcpStream) -> io::Result<()> {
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
			match message {
				
				
				
				_ => {
					let respond = NotAMessage;
					conn.write_all(&*messageSIR_DESIR::serialize_message(&respond)).await;
					return Ok(());
				}
			}
		}
		Ok(())
	}
	
}