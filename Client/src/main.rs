mod client;

use std::sync::Arc;
use client::Client;
//runs the client
#[tokio::main]
async fn main() {
    let client = Client::new();
    if let Err(e) = Arc::new(client).start().await {
        eprintln!("Error: {:?}", e);
    }
}