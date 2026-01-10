use tokio::net::UdpSocket;
use crate::node::Node;

const TYPE_ALL: &str = "GMESR";

mod node;

#[tokio::main]
async fn main() {
		let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
		
		// Connect to some external IP (does not send data)
		socket.connect("8.8.8.8:80").await.unwrap();
		
		// The local address used gives the container's IP
		let address = socket.local_addr().unwrap().ip().to_string() + ":38666";
		let node = Node::new(TYPE_ALL, address.as_str());
		node.run().await;
}
