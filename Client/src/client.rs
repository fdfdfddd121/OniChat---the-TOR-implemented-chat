use tokio::io::{self, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Client;

impl Client {
    pub fn new() -> Self {
        Self
    }

    pub async fn start(&self) -> io::Result<()> {
        loop {
            println!("--- Menu ---");
            println!("1. Login");
            println!("2. Register");
            println!("3. Exit");


            let mut choice = String::new();
            std::io::stdin().read_line(&mut choice)?;
            println!("You entered: {}", choice.trim());

            match choice.trim() {
                "1" => {
                    println!("Login selected");
                    println!("Enter your username");
                    let mut username = String::new();
                    std::io::stdin().read_line(&mut username)?;

                    println!("Enter your password");
                    let mut password = String::new();
                    std::io::stdin().read_line(&mut password)?;

                    println!("Your username and password is: {} {}", username.trim(), password.trim());

                }
                "2" => {
                    println!("Register selected");
                }
                "3" => {
                    println!("Bye!");
                    break;
                }
                _ => println!("Invalid choice"),
            }
        }

        Ok(())
    }

    pub async fn send(&self) -> io::Result<()> {
        let mut stream = TcpStream::connect("127.0.0.1:38550").await?;
        stream.write_all(b"Hello Server!").await?;
        Ok(())
    }
}