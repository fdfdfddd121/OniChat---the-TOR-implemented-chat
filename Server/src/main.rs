use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use crate::server::Server;

mod server;
mod database;
mod crypto;
mod session;

//runs the server
#[tokio::main]
async fn main() {

	let server = Arc::new(Server::new());
	let serve = server.clone();
	tokio::spawn(async move{ serve.start().await});
	let mut input = String::new();
	loop { //if user enters exit in any way, stop run
		std::io::stdin().read_line(&mut input).unwrap();
		if input.trim().to_lowercase() == "exit" {
			break;
		}
	}
	
}
