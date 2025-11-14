mod server;
use server::Server;

#[tokio::main]
async fn main() {
    let server = Server::new();
    server.start().await;
}