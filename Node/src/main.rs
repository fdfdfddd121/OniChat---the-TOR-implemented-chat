use std::sync::Arc;
use tokio::net::UdpSocket;
use crate::node::Node;

const TYPE_ALL: &str = "GMESR";

mod node;

#[tokio::main]
async fn main() {
		let args: Vec<String> = std::env::args().collect();
		let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
		
		// Connect to some external IP (does not send data)
		socket.connect("8.8.8.8:80").await.unwrap();
		
		// The local address used gives the container's IP
		let address = socket.local_addr().unwrap().ip().to_string() + ":38666";
		let type_node = {if args.len() > 1 { args[1].as_str() } else { TYPE_ALL }};
		let node = Arc::new(Node::new(type_node, address.as_str()));
		node.run().await;
}
