use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;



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

                    let final_message = self.create_login_message(&username, &password); // get the final message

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

    pub fn create_login_message(&self, username: &str, password: &str) -> Vec<u8>
    {
        let user_bytes = username.as_bytes(); // converter to bytes
        let pass_bytes = password.as_bytes(); // converter to bytes

        let mut message = Vec::new();
        message.push(user_bytes.len() as u8); // add the len of the username bytes
        message.push(pass_bytes.len() as u8); // add the len of the password bytes
        message.extend_from_slice(user_bytes); // add the username bytes
        message.extend_from_slice(pass_bytes); // add the password bytes

        //[size of all the message, req, len of the username bytes, len of the password bytes, username bytes, password bytes]
        let mut final_message = Vec::new();
        let size_bytes = (message.len() + 1).to_be_bytes(); // the size of all the message (+1 for the req)
        final_message.extend_from_slice(&size_bytes); // add the size bytes
        final_message.push(LOGIN_REQ); // add the LOGIN_REQ
        final_message.extend_from_slice(&message); // add the message

        final_message // return the final message
    }

    pub async fn answer_from_server(&self, stream: &mut TcpStream) -> tokio::io::Result<()>
    {
        let mut buffer = vec![0u8; 1024];
        let size = stream.read(&mut buffer).await?;

        if size > 0
        {
            let msg = String::from_utf8_lossy(&buffer[9..size]);
            println!("Answer from server: {}", msg);
        }
        Ok(())
    }
}
