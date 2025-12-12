use crate::node::Node;

const TYPE_ALL: &str = "GMESR";

mod node;

#[tokio::main]
async fn main() {
	let node = Node::new(TYPE_ALL);
	node.run().await;
}
