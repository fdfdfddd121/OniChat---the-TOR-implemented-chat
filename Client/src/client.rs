use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::messageSIR_DESIR;
use crate::messageSIR_DESIR::*;

pub const LOGIN_REQ: u8 = 1;
pub const LOGIN_OK: u8 = 2;
pub const LOGIN_DENY: u8 = 3;

pub struct Client;

impl Client {
    pub fn new() -> Self {
        Self
    }

    pub async fn start(&self) -> tokio::io::Result<()> {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let tests = vec![
            ("dvir", "1234"),                       // הרשמה והתחברות רגילה
            ("", "1234"),                            // שם משתמש ריק
            ("user2", ""),                           // סיסמה ריקה
            ("longusername_exceeding_twenty_chars", "1234"), // שם משתמש ארוך מדי
            ("user3", "123"),                        // סיסמה קצרה מדי
        ];

        for (username, password) in tests {
            let signup_msg = self.create_signup_message(username.to_string(), password.to_string(), password.to_string());
            let mut stream = TcpStream::connect("127.0.0.1:38550").await?;
            stream.write_all(&signup_msg).await?;
            self.answer_from_server(&mut stream).await?;

            let login_msg = self.create_login_message(username.to_string(), password.to_string());
            let mut stream2 = TcpStream::connect("127.0.0.1:38550").await?;
            stream2.write_all(&login_msg).await?;
            self.answer_from_server(&mut stream2).await?;
        }

        Ok(())
    }
	
    pub fn create_login_message(&self, username: String, password: String) -> Vec<u8>
    {
        let message = Messages::LoginReq(LoginReqMassage { username, password });
        let serialized_message = serialize_message(&message);

        serialized_message // return the final message
    }
	
	fn create_signup_message(&self, username: String, password: String, confirmation: String) -> Vec<u8> {
		let message = Messages::SignupReq(SignupReqMassage{username, password, password_confirmation: confirmation});
		let serialized_message = serialize_message(&message);
		serialized_message // return the final message
	}
	
    pub async fn answer_from_server(&self, stream: &mut TcpStream) -> tokio::io::Result<()>
    {
        let mut buffer = vec![0u8; 1024];
        let size = stream.read(&mut buffer).await?;

        if size > 0
        {
	        
            let message = deserialize_message(buffer[8..size].to_vec());
            let mut msg = String::new();
            println!("\nRaw buffer: {:?}", &buffer[..size]);
            if let Messages::LoginOk(login) = message
            {
                msg = login.token;
            }
            else if let Messages::LoginDeny(login) = message
            {
                msg = login.error;
            }
            else if let Messages::SignupDeny(login) = message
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
