use crate::server::Server;

mod server;
mod messageSIR_DESIR;
mod database;

//runs the server 
#[tokio::main]
async fn main() {

	let server = Server::new();
	tokio::spawn(async move{server.start().await});
	let mut input = String::new();
	loop { //if user enters exit in any way, stop run
		std::io::stdin().read_line(&mut input).unwrap();
		if input.trim().to_lowercase() == "exit" {
			break;
		}
	}
	
}
