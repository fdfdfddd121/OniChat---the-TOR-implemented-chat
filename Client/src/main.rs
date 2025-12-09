mod client;
mod messageSIR_DESIR;

use client::Client;

#[tokio::main]
async fn main() {
    let mut client = Client::new();
    if let Err(e) = client.start().await {
        eprintln!("Error: {:?}", e);
    }
}