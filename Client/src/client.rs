use tokio::io::{self, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Client;

impl Client {
    pub fn new() -> Self {
        Self
    }

    pub async fn start(&self) -> io::Result<()> {
        let mut stream = TcpStream::connect("127.0.0.1:38550").await?;
        stream.write_all(b"Hello Server!").await?;
        Ok(())
    }
}