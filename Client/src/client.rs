use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::messageSIR_DESIR;
use crate::messageSIR_DESIR::{LoginDenyMassage, LoginOkMassage, LoginReqMassage, Messages};

pub const LOGIN_REQ: u8 = 1;
pub const LOGIN_OK: u8 = 2;
pub const LOGIN_DENY: u8 = 3;

pub struct Client;

impl Client {
    pub fn new() -> Self {
        Self
    }

    pub async fn start(&self) -> io::Result<()> {
        loop {
            // menu
            println!("--- Menu ---");
            println!("1. Login");
            println!("2. Register");
            println!("3. Exit");
            println!("Enter your choice:");

            let mut choice = String::new();
            std::io::stdin().read_line(&mut choice)?;
            let choice: u8 = choice.trim().parse().unwrap_or(0);

            match choice {
                LOGIN_REQ => {
                    println!("Login selected");
                    println!("Enter username and password: ");

                    let mut username = String::new();
                    std::io::stdin().read_line(&mut username)?;
                    let username = username.trim();

                    let mut password = String::new();
                    std::io::stdin().read_line(&mut password)?;
                    let password = password.trim();

                    let final_message = self.create_login_message(username.to_string(), password.to_string()); // get the final message

                    // send the message to the server
                    let mut stream = TcpStream::connect("127.0.0.1:38550").await?;
                    stream.write_all(&final_message).await?;
                    self.answer_from_server(&mut stream).await?;
                }

                2 => {
                    println!("Register selected (not implemented yet)");
                }

                3 => {
                    println!("Bye!");
                    break;
                }

                _ => println!("Invalid choice"),
            }
        }

        Ok(())
    }

    pub fn create_login_message(&self, username: String, password: String) -> Vec<u8>
    {
        let message = Messages::LoginReq(LoginReqMassage { username, password });
        let serialized_message = messageSIR_DESIR::serialize_message(&message);

        serialized_message // return the final message
    }

    pub async fn answer_from_server(&self, stream: &mut TcpStream) -> tokio::io::Result<()>
    {
        let mut buffer = vec![0u8; 1024];
        let size = stream.read(&mut buffer).await?;


        if size > 0
        {
            let message = messageSIR_DESIR::deserialize_message(buffer[..size].to_vec());
            let mut msg = String::new();
            println!("Raw buffer: {:?}", &buffer[..size]);
            if let Messages::LoginOk(login) = message
            {
                msg = login.token;
            }
            else if let Messages::LoginDeny(login) = message
            {
                msg = login.error;
            }
            else
            {
                msg = "Something went wrong with the server".to_string();
            }
            println!("Answer from server: {}", msg);
        }
        Ok(())
    }
}
