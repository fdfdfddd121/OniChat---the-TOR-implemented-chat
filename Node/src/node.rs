use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::net::TcpStream;
use tokio::spawn;
use tokio::time::timeout;
use helpers::messageSIR_DESIR::*;

const ADDRESS: &str = "0.0.0.0:38666";
const SERVER: &str = "server:38550";

#[derive(Clone)]

pub struct Node{
	node_type: String,
	address: String,
}

impl Node {
	pub fn new(node_type: &str, address: &str) -> Node {
		Self{node_type: node_type.to_string(), address: address.to_string()}
	}
	//runs the node
	pub async fn run(self)
	{
		let mut connection = TcpStream::connect(SERVER).await.unwrap(); //add node to server and if return fail end
		let message = AddNodeMessage{address:self.address.to_string(),node_type:self.node_type.to_string()};
		let final_message = serialize_message(&Messages::AddNode(message));
		connection.write_all(&final_message).await.unwrap();
		let mut buffer = vec![0u8; 1024];
		let read = match timeout(Duration::from_secs(10), connection.read(&mut buffer)).await {
			Ok(result) => match result {
				Ok(size) => { size }
				Err(e) => { 0 } },
			Err(_) => {
				eprintln!("Read timed out");
				0 }
		};
		
		if read == 0 {
		} else if let Messages::NodeFail(_) = deserialize_message(Vec::from(&buffer[8..read])) {
			return;
		}
		
		let listener = net::TcpListener::bind(ADDRESS.to_string()).await.unwrap();
		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let node = self.clone();
			spawn(async move {
				println!("new connection");
				if let Err(e) = node.handle_connection(stream).await {
					eprintln!("{e:?}");
				}
			});
		}
	}
	//handles a connection to the node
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
			let message = deserialize_message(buffer.clone());
			match message {
				Messages::CheckNode(checker) => { //return if alive
					let answer_int = checker.ping;
					println!("alive: {}", answer_int);
					let response = Messages::NodeAlive(NodeAliveMessage::new(answer_int));
					let response = serialize_message(&response);
					conn.write_all(&response).await?;
					return Ok(());
				}
				_ => {
					let respond = Messages::NotAMessage;
					conn.write_all(&*serialize_message(&respond)).await;
					return Ok(());
				}
			}
		}
		Ok(())
	}
	
}