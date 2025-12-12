mod client;
use client::Client;
//runs the client
#[tokio::main]
async fn main() {
    let mut client = Client::new();
    if let Err(e) = client.start().await {
        eprintln!("Error: {:?}", e);
    }
}