use std::collections::HashMap;
use std::io;
use std::sync::{Arc};
use std::time::Duration;
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net;
use tokio::net::TcpStream;
use tokio::spawn;
use tokio::sync::Mutex;
use tokio::time::timeout;
use helpers::messageSIR_DESIR::*;

const ADDRESS: &str = "0.0.0.0:38666";
const SERVER: &str = "server:38550";


 #[derive(Clone)]
struct Connection{ //a single circuit connection
	 stream: Arc<Mutex<TcpStream>>,
	 circuit_id: usize
 }
impl Connection{
	fn new(stream: TcpStream, id: usize) -> Connection{
		Connection{stream: Arc::new(Mutex::new(stream)), circuit_id: id}
	}
}
struct Link{ //the link between two circuit connections
	connection1: Connection,
	connection2: Option<Connection>,
}

impl Link {
	fn new(connection: Connection) -> Link{
		Link{connection1: connection, connection2: None}
	}
}

pub struct Node{
	node_type: String,
	address: String,
	circuits: Mutex<HashMap<usize,Link>>
}

impl Node {
	pub fn new(node_type: &str, address: &str) -> Node {
		Self{node_type: node_type.to_string(), address: address.to_string(), circuits: HashMap::new().into() }
	}
	//runs the node
	pub async fn run(self: Arc<Self>)
	{
		let mut connection = TcpStream::connect(SERVER).await.unwrap(); //add node to server and if return fail end
		let message = AddNodeMessage{address:self.address.to_string(),node_type:self.node_type.to_string()};
		let final_message = serialize_message(&Messages::AddNode(message));
		connection.write_all(&final_message).await.unwrap();
		let mut buffer = vec![0u8; 1024];
		let read = match timeout(Duration::from_secs(2), connection.read(&mut buffer)).await { //wait to get and error
			Ok(result) => match result {
				Ok(size) => { size }
				Err(e) => { 0 } },
			Err(_) => {
				eprintln!("Read timed out");
				0 }
		};
		if read != 0 && let Messages::NodeFail(_) = deserialize_message(Vec::from(&buffer[size_of::<usize>()..read])) {
			return;
		}
		
		let listener = net::TcpListener::bind(ADDRESS.to_string()).await.unwrap();
		loop {
			let (stream, _addr) = listener.accept().await.unwrap();
			let node = Arc::clone(&self);
			spawn(async move {
				println!("new connection");
				if let Err(e) = node.handle_connection(stream).await {
					eprintln!("{e:?}");
				}
			});
		}
	}
	//handles a connection to the node
	async fn handle_connection(self: Arc<Self>, mut conn: TcpStream) -> io::Result<()> {
		const SIZE: usize = size_of::<usize>();
		let stream_arc = Arc::new(Mutex::new(conn));
		
		loop {
			let mut buffer = vec![0u8; SIZE];
			{
				let mut locked_stream = stream_arc.lock().await;
				if locked_stream.read_exact(&mut buffer).await.is_err() {
					println!("Error reading from stream");
					break; // client disconnected
				}
			}
			let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
			if message_size <= 1 << 30usize { //check if message is from protocol
			buffer = vec![0u8; message_size];
			} else {
				buffer = vec![0u8; 2048];
			}
			{
				let mut locked_stream = stream_arc.lock().await;
				if locked_stream.read_exact(&mut buffer).await.is_err() {
					println!("Error reading from stream");
					break; // client disconnected
				}
			}
			let message = deserialize_message(buffer.clone());
			println!("{:?}", message);
			match message {
				Messages::CheckNode(checker) => { //return if alive
					let answer_int = checker.ping;
					println!("alive: {}", answer_int);
					let response = Messages::NodeAlive(NodeAliveMessage::new(answer_int));
					let mut locked_stream = stream_arc.lock().await;
					let response = serialize_message(&response);
					locked_stream.write_all(&response).await?;
					break;
				}
				Messages::CreateCircuit(circ) => {
					println!("create circuit asked");
					let circuit_id = circ.circ_id;
					let conn_pipe =  Connection{stream:Arc::clone(&stream_arc), circuit_id};
					let link = Link::new(conn_pipe);
					self.circuits.lock().await.insert(circuit_id, link);
					
					let mut locked_stream = stream_arc.lock().await;
					locked_stream.write_all(&*serialize_message(&Messages::OkCircuit(OkCircuitMessage::new(1)))).await?;
					println!("created circuit");
					continue
				}
				Messages::ExtendCircuit(extend) => {
					println!("extend circuit asked");
					let circuit_id = extend.circ_id;
					let address = extend.address;
					
					let circuit_exists = {
						let circuits = self.circuits.lock().await;
						circuits.contains_key(&circuit_id)
					};
					if !circuit_exists {
						println!("circuit not found");
						let mut locked_stream = stream_arc.lock().await;
						locked_stream.write_all(&*serialize_message(&Messages::OkExtendCircuit(OkExtendCircuitMessage::new(0)))).await?;
						continue;
					}
					let can_extend = {
						let circuits = self.circuits.lock().await;
						circuits.get(&circuit_id).unwrap().connection2.is_none()
					};
					if can_extend {
						println!("trying to extend circuit");
						let mut rng = StdRng::from_rng(&mut rand::rng());
						let id= loop
						{
							let cand = usize::from_ne_bytes(rng.random());
							let id_free = {
								let circuits = self.circuits.lock().await;
								circuits.values().all(|l| l.connection2.as_ref().map_or(true, |conn| conn.circuit_id != cand))
							};
							if id_free
							{
								break cand;
							}
						};
						
						let mut stream2 = TcpStream::connect(address.clone()).await?;
						stream2.write_all(&*serialize_message(&Messages::CreateCircuit(CreateCircuitMessage { circ_id: id}))).await?;
						
						let mut buffer = vec![0u8; SIZE];
						stream2.read_exact(&mut buffer).await?;
						let message_size = usize::from_be_bytes(buffer.try_into().unwrap());
						
						buffer = vec![0u8; message_size];
						stream2.read_exact(&mut buffer).await?;
						let message = deserialize_message(buffer.clone());
						println!("{:?}", message);
						
						if let Messages::OkCircuit(ok) = message
						{
							if ok.status != 1{
								println!("can't extend circuit");
							}
							else{
								let mut circuits = self.circuits.lock().await;
								let link = circuits.get_mut(&circuit_id).unwrap();
								link.connection2 = Some(Connection::new(stream2, id));
								let mut locked_stream = stream_arc.lock().await;
								locked_stream.write_all(&*serialize_message(&Messages::OkExtendCircuit(OkExtendCircuitMessage::new(1)))).await?;
								drop(locked_stream);
								println!(" circuit extended ok");
							}
						}
						else
						{
							println!("communication error with node");
						}
						continue;
					}
					let send_extend = {
						let circuits = self.circuits.lock().await;
						circuits.get(&circuit_id).unwrap().connection2.is_some()
					};
					if send_extend
					{
						if let Some(next_conn) = {
							let circuits = self.circuits.lock().await;
							circuits.get(&circuit_id)
							        .and_then(|link| link.connection2.as_ref())
							        .cloned()
						} {
							println!("Forwarding ExtendCircuit to next node");
							
							let next_stream = Arc::clone(&next_conn.stream);
							let orig_stream = Arc::clone(&stream_arc);
							let forward_circuit_id = next_conn.circuit_id;
							
							{
								let mut locked_next = next_stream.lock().await;
								locked_next.write_all(&serialize_message(&Messages::ExtendCircuit(
									ExtendCircuitMessage::new(address.clone(), forward_circuit_id)
								))).await?;
								
								let mut len_buf = [0u8; SIZE];
								locked_next.read_exact(&mut len_buf).await?;
								let msg_size = usize::from_be_bytes(len_buf);
								
								let mut buf = vec![0u8; msg_size];
								locked_next.read_exact(&mut buf).await?;
								let response_msg = deserialize_message(buf);
								println!("from next {:?}", response_msg);
								
								// respond to original client
								let mut locked_orig = orig_stream.lock().await;
								locked_orig.write_all(&serialize_message(&response_msg)).await?;
							}
						}
						continue;
					}
				}
				_ => {
					let respond = Messages::NotAMessage;
					let mut locked_stream = stream_arc.lock().await;
					locked_stream.write_all(&*serialize_message(&respond)).await?;
					drop(locked_stream);
					break;
				}
			}
		}
		Ok(())
	}
	
}