use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use helpers::messageSIR_DESIR::*;
pub struct Client{
	nodes: Vec<Node>,
	token: String
}

const SERVER_ADDRESS: &'static str = "server:38550";

impl Client {

    pub fn new() -> Self {
	    let string = String::from("");
        Self{token: string, nodes: Vec::new() }
    }
	
	//runs the client and gets input
    pub async fn start(&mut self) -> io::Result<()> {
        loop {
            // menu
            println!("--- Menu ---");
            println!("1. Login");
            println!("2. Register");
            println!("3. Get nodes list");
            println!("4. Exit");
            println!("Enter your choice:");

            let mut choice = String::new();
            std::io::stdin().read_line(&mut choice)?;
            let choice: u8 = choice.trim().parse().unwrap_or(0);

            match choice {
                1 => {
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
                    let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
                    stream.write_all(&final_message).await?;
                    self.answer_from_server(&mut stream).await?;
                }

                2 => {
                    println!("Register selected");
	                println!("Enter your username:");
	                let mut username = String::new();
	                std::io::stdin().read_line(&mut username)?;
	                let username = username.trim();
	                let mut password;
	                let mut confirm_password;
	                loop
	                {
		                println!("Enter your password:");
		                password = String::new();
		                std::io::stdin().read_line(&mut password)?;
		                password = password.trim().parse().unwrap();
		                if !password.is_empty() {
			                break;
		                }
	                }
	                loop
	                {
		                println!("Confirm your password:");
		                confirm_password = String::new();
		                std::io::stdin().read_line(&mut confirm_password)?;
		                confirm_password = confirm_password.trim().parse().unwrap();
		                if !confirm_password.is_empty() && password.eq(&confirm_password) {
			                break;
		                }
	                }
	                let final_message = self.create_signup_message(username.to_string(), password.to_string(), confirm_password.to_string());
	                let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
	                stream.write_all(&final_message).await?;
	                self.answer_from_server(&mut stream).await?;
                }

                3 => {
                    println!("Get nodes selected");

                    let message = serialize_message(&Messages::GetNodes);

                    let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
                    stream.write_all(&message).await?;

                    self.answer_from_server(&mut stream).await?;
                }


                4 => {
                    println!("Bye!");
                    break;
                }

                _ => println!("Invalid choice"),
            }
        }

        Ok(())
    }
	
	//creates a byte vector for a login message from a given username and password
    pub fn create_login_message(&self, username: String, password: String) -> Vec<u8>
    {
        let message = Messages::LoginReq(LoginReqMassage { username, password });
        let serialized_message = serialize_message(&message);

        serialized_message // return the final message
    }
	
	//creates a byte vector for a signup message from a given username, password and password confirmation
	fn create_signup_message(&self, username: String, password: String, confirmation: String) -> Vec<u8> {
		let message = Messages::SignupReq(SignupReqMassage{username, password, password_confirmation: confirmation});
		let serialized_message = serialize_message(&message);
		serialized_message // return the final message
	}
	
	//prints the answer from the server
    pub async fn answer_from_server(&mut self, stream: &mut TcpStream) -> io::Result<()>
    {
        let mut buffer = vec![0u8; 1024];
        let size = stream.read(&mut buffer).await?;

        if size > 0
        {
	        
            let message = deserialize_message(buffer[8..size].to_vec());
            println!("Raw buffer: {:?}", &buffer[..size]);
            if let Messages::LoginOk(login) = message
            {
                self.token = login.token;
            }
            else if let Messages::LoginDeny(login) = message
            {
                self.token = login.error;
            }
            else if let Messages::SignupDeny(login) = message
            {
                self.token = login.error;
            }
            else if let Messages::NodesList(list) = message {
                println!("--- Nodes list ---");
	            self.nodes = list.nodes.clone();
                for (i, node) in list.nodes.iter().enumerate() {
                    println!("{}: {} of types {}", i + 1, node.address, node.node_type);
                }
            }
            else
            {
                self.token = "Something went wrong with the server".to_string();
            }
            println!("Answer from server: {}", self.token);
        }
        Ok(())
    }
}
