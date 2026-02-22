use std::collections::HashMap;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use rand;
use rand::{rng, Rng, RngCore};
use num_bigint::BigUint;
use helpers::{messageSIR_DESIR::*,RSA,Diffie_Hellman,AES,messageSIR_DESIR::Messages::NotAMessage};
use helpers::AES::KEY_BYTES;

pub struct Client{
	nodes: Vec<Node>,
	conversations: HashMap<usize, TcpStream>,
	circuit_table: HashMap<usize, Vec<(Node,BigUint)>>, //node and key
	token: String
}

const SERVER_ADDRESS: &'static str = "server:38550";
const LOGIN_OPTION: u8 = SIGNUP_OPTION - 1;
const SIGNUP_OPTION: u8 = GET_NODES_OPTION - 1;
const GET_NODES_OPTION: u8 = CREATE_CIRCUIT_OPTION - 1;
const CREATE_CIRCUIT_OPTION: u8 = EXTEND_CIRCUIT_OPTION - 1;
const EXTEND_CIRCUIT_OPTION: u8 = DELETE_CIRCUIT_OPTION - 1;
const DELETE_CIRCUIT_OPTION: u8 = CHANGE_DETAILS_OPTION - 1;
const CHANGE_DETAILS_OPTION: u8 = EXIT_OPTION - 1;
const EXIT_OPTION: u8 = 8;

impl Client {

    pub fn new() -> Self {
	    let string = String::from("");
        Self{token: string, nodes: Vec::new(), conversations: HashMap::new(), circuit_table: HashMap::new(), }
    }
	
	//runs the client and gets input
    pub async fn start(&mut self) -> io::Result<()> {
        loop {
            // menu
            println!("--- Menu ---");
            println!("1. Login");
            println!("2. Register");
            println!("3. Get nodes list");
	        println!("4. Create Circuit");
	        println!("5. Extend Circuit");
	        println!("6. Delete Circuit");
			println!("7. Change User Details");
            println!("8. Exit");
            println!("Enter your choice:");

            let mut choice = String::new();
            std::io::stdin().read_line(&mut choice)?;
            let choice: u8 = choice.trim().parse().unwrap_or(0);

            match choice {
                LOGIN_OPTION => {
                    println!("Login selected");
                    println!("Enter username: ");
                    let mut username = String::new();
                    std::io::stdin().read_line(&mut username)?;
                    let username = username.trim();
	                println!("Enter password: ");
                    let mut password = String::new();
                    std::io::stdin().read_line(&mut password)?;
                    let password = password.trim();

                    let final_message = self.create_login_message(username.to_string(), password.to_string()); // get the final message

                    // send the message to the server
                    let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
                    stream.write_all(&final_message).await?;
                    let message: Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
	                if let Messages::LoginOk(login) = message
	                {
		                println!("Login successful");
		                self.token = login.token;
	                }
	                else if let Messages::LoginDeny(login) = message
	                {
		                self.token = login.error;
	                }
                }

                SIGNUP_OPTION => {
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
	                let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
	                if let Messages::LoginOk(login) = message
	                {
		                println!("registered in successfully");
		                self.token = login.token;
	                }
	                else if let Messages::SignupDeny(signup) = message
	                {
		                self.token = signup.error;
	                }
	                
                }

                GET_NODES_OPTION => {
                    println!("Get nodes selected");

					let message = serialize_message(&Messages::GetNodes(GetNodesMessage::new(self.token.clone())));

                    let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
                    stream.write_all(&message).await?;

                    let message  = Client::read_from_stream(&mut stream).await.try_into().unwrap();
	                if let Messages::NodesList(list) = message
	                {
		                println!("--- Nodes list ---");
		                self.nodes = list.nodes.clone();
		                self.print_nodes();
	                }
                }
	            
	            CREATE_CIRCUIT_OPTION => {
		            let node;
		            println!("Create circuit");
		            if self.nodes.len() > 0
		            {
			            loop {
				            println!("Choose node from list:");
				            self.print_nodes();
				            let mut choice = String::new();
				            std::io::stdin().read_line(&mut choice)?;
				            let choice: u8 = choice.trim().parse().unwrap_or(0);
				            if choice > self.nodes.len() as u8 || choice == 0 {
					            println!("Invalid choice");
				            } else if !self.nodes[(choice - 1) as usize].node_type.contains('G') {
					            println!("can't start with a node that is not a Guard");
				            } else {
					            node = self.nodes[(choice - 1) as usize].clone();
					            break;
				            }
			            }
			            let mut stream = TcpStream::connect(node.address.clone()).await?;
			            let mut rng = rand::rng();
			            let mut id;
			            loop
			            {
				            id = usize::from_ne_bytes(rng.random());
				            if !self.conversations.contains_key(&id)
				            {
					            break;
				            }
			            }
			            let private_secret = Diffie_Hellman::generate_private_secret();
			            let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
			            let mut salt:Vec<u8> = Vec::new();
			            rng.fill_bytes(&mut salt);
			            stream.write_all(&*serialize_message(&Messages::CreateCircuit(CreateCircuitMessage { circ_id: id, public_secret: public_secret.to_vec(), salt:salt.clone() }))).await?;
			            let message = Client::read_from_stream(&mut stream).await.try_into().unwrap();
			            if let Messages::OkCircuit(ok) = message
			            {
				            if ok.status != 1 {
					            println!("can't create circuit");
				            } else {
					            println!(" circuit made ok");
					            let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()),&BigUint::from_bytes_be(&ok.public_secret.clone()));
					            let info = "node ip ".to_owned() + node.address.as_str() + " forward";
					            let AES_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref() , KEY_BYTES);
					            self.conversations.insert(id, stream);
					            self.circuit_table.insert(id, {
						            let mut circ:Vec<(Node,BigUint)> = Vec::new();
						            println!("AES: {AES_key_for:?} of ip: {0}", node.address);
						            circ.push((node, BigUint::from_bytes_be(&AES_key_for.clone())));
						            circ
					            });
				            }
			            } else {
				            println!("communication error with node");
			            }
		            } else{
			            println!("no nodes to create circuit");
		            }
		            
	            }
	            EXTEND_CIRCUIT_OPTION => {
		            println!("Extend circuit");
		            if self.conversations.len() > 0
		            {
			            let circuit_id = self.choose_circuit();
			            let node;
			            loop {
				            println!("Choose node from list:");
				            self.print_nodes();
				            let mut choice = String::new();
				            std::io::stdin().read_line(&mut choice)?;
				            let choice: u8 = choice.trim().parse().unwrap_or(0);
				            if choice > self.nodes.len() as u8 || choice == 0 {
					            println!("Invalid choice");
				            } else if self.nodes[(choice - 1) as usize].node_type.contains('G') {
					            println!("can't extend into a Guard");
				            } else if self.circuit_table[&circuit_id].iter().any(|(node,key)| &self.nodes[(choice - 1) as usize] == node) {
					            println!("can't use same node in a circuit")
				            } else {
					            node = self.nodes[(choice - 1) as usize].clone();
					            break;
				            }
			            }
			            let private_secret = Diffie_Hellman::generate_private_secret();
			            let public_secret = Diffie_Hellman::compute_public_secret(&BigUint::from_bytes_be(&private_secret.clone()));
			            let mut salt:Vec<u8> = Vec::new();
			            rng().fill_bytes(&mut salt);
			            
			            let stream = self.conversations.get_mut(&circuit_id).unwrap();
			            stream.write_all(&*serialize_message(&Messages::ExtendCircuit(ExtendCircuitMessage::new(node.address.clone(), circuit_id.clone(), public_secret.clone(), salt.clone())))).await?;
			            let message = Client::read_from_stream(stream).await.try_into().unwrap();
			            if let Messages::OkExtendCircuit(ok) = message
			            {
					            if ok.status != 1 {
						            println!("can't extend circuit");
					            } else {
						            println!(" circuit extended");
						            let shared_secret = Diffie_Hellman::compute_shared_secret(&BigUint::from_bytes_be(&private_secret.clone()),&BigUint::from_bytes_be(&ok.public_secret.clone()));
						            let info = "node ip ".to_owned() + node.address.as_str() + " forward";
						            let AES_key_for = AES::HKDF(&shared_secret, &salt, info.into_bytes().as_ref() , KEY_BYTES);
						            println!("AES: {AES_key_for:?} ip {0}", node.address);
						            self.circuit_table.get_mut(&circuit_id).unwrap().push((node, BigUint::from_bytes_be(&AES_key_for.clone())));
					            }
			            } else {
					            println!("communication error with node");
				            }
		            
		            }
		            else{
			            println!("no circuit to extend")
		            }
	            },
	            
	            DELETE_CIRCUIT_OPTION => {
		            println!("DELETE circuit");
		            if self.conversations.len() > 0
		            {
			            let circuit_id = self.choose_circuit();
			            let stream = self.conversations.get_mut(&circuit_id).unwrap();
			            stream.write_all(&*serialize_message(&Messages::DeleteCircuit(DeleteCircuitMessage::new(circuit_id)))).await?;
			            let message = Client::read_from_stream(stream).await.try_into().unwrap();
			            if let Messages::OkDeleteCircuit(ok) = message
			            {
				            if ok.status != 1 {
					            println!("can't delete circuit");
				            } else {
					            println!(" circuit deleted");
					            self.circuit_table.remove(&circuit_id);
					            self.conversations.remove(&circuit_id);
				            }
			            } else {
				            println!("communication error with node");
			            }
		            }
		            else{
			            println!("no circuit to delete")
		            }
	            }
				CHANGE_DETAILS_OPTION => {
					println!("Enter new username:");
					let mut username = String::new();
					std::io::stdin().read_line(&mut username).expect("failed to read");
					let username = username.trim().to_string();

					println!("Enter new password:");
					let mut password = String::new();
					std::io::stdin().read_line(&mut password).expect("failed to read");
					let password = password.trim().to_string();

					let message = Messages::ChangeDetailsReq(
						ChangeDetailsReqMessage::new(
							self.token.clone(),
							username,
							password,
						)
					);

					let messag = serialize_message(&message);

					let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
					stream.write_all(&messag).await?;

					let message  = Client::read_from_stream(&mut stream).await.try_into().unwrap();
					if let Messages::ChangeDetailsOk(list) = message
					{
						println!("Details updated successfully");
					}


					// println!("AAAAAAAAAAAAAAAAAAAAAAAAAA:");
					// let serialized = serialize_message(&message);
					//
					// let mut stream = TcpStream::connect(SERVER_ADDRESS).await?;
					// stream.write_all(&serialized).await?;
					// let message: Messages = Client::read_from_stream(&mut stream).await.try_into().unwrap();
					//
					// // קורא את התגובה
					//
					// if let Messages::ChangeDetailsOk(msg) = message
					// {
					// 	println!("Details updated successfully");
					// } else if let Messages::ChangeDetailsDeny(msg) = message {
					// 	println!("Failed to update details: {}", msg.error);
					// } else {
					// 	println!("Unexpected response from server");
					// }
				}
	            
                EXIT_OPTION => {
                    println!("Bye!");
                    break;
                }

                _ => println!("Invalid choice"),
            }
        }

        Ok(())
    }
	
	//gets the user's chosen circuit
	fn choose_circuit(&mut self) -> usize {
		let mut keys: Vec<usize> = self.conversations.keys().cloned().collect();
		keys.sort();
		let circuit_id;
		loop {
			println!("Choose circuit from list:");
			self.print_circuits();
			let mut choice = String::new();
			std::io::stdin().read_line(&mut choice).expect("failed to get input");
			let choice: u8 = choice.trim().parse().unwrap_or(0);
			if choice > self.conversations.len() as u8 || choice == 0 {
				println!("Invalid choice");
			} else {
				circuit_id = keys[(choice - 1) as usize];
				break;
			}
		}
		circuit_id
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
	
	//prints the nodes saved
	fn print_nodes(&self) {
		let mut i = 1;
		for node in self.nodes.iter() {
			println!("{}: {} of types {}", i, node.address, node.node_type);
			i += 1;
		}
	}
	//prints the circuits saved
	fn print_circuits(&self) {
		let mut i = 1;
		let mut keys: Vec<_> = self.conversations.keys().collect();
		keys.sort();
		for key in keys {
			println!("{}: circuit {} starts with ip {}", i,key, self.circuit_table[key].first().unwrap().0.address);
			i += 1;
		}
	}
	
	//now it handles all reads from streams
    pub async fn read_from_stream(stream: &mut TcpStream) -> Messages
    {
        let mut buffer = vec![0u8; size_of::<usize>()];
        let _ = stream.read_exact(&mut buffer).await.unwrap();
	    let size = usize::from_be_bytes(buffer.to_vec().try_into().unwrap());
        if size > 0
        {
	        buffer.resize(size, 0);
	        let _ = stream.read_exact(&mut buffer).await.unwrap();
	        let message = deserialize_message(buffer.to_vec());
            println!("Raw buffer: {:?}", &buffer[..size]);
	        println!("deserialized: {:?}", message);
            if let Messages::LoginOk(login) = message
            {
	            return Messages::LoginOk(login)
            }
            else if let Messages::LoginDeny(login) = message
            {
	            return Messages::LoginDeny(login)
            }
            else if let Messages::SignupDeny(signup) = message
            {
	            return Messages::SignupDeny(signup)
            }
            else if let Messages::NodesList(list) = message {
	            return Messages::NodesList(list)
            }
	        else if let Messages::OkCircuit(ok) = message{
		        return Messages::OkCircuit(ok)
	        }
	        else if let Messages::OkExtendCircuit(ok) = message{
		        return Messages::OkExtendCircuit(ok)
	        }
	        else if let Messages::OkDeleteCircuit(ok) = message{
			        return Messages::OkDeleteCircuit(ok)
	        }
			else if let Messages::ChangeDetailsOk(ok) = message{
				return Messages::ChangeDetailsOk(ok)
			}
			else if let Messages::ChangeDetailsDeny(ok) = message{
				return Messages::ChangeDetailsDeny(ok)
			}
            else
            {
                println!("Something went wrong with the reading");
            }
        }
	    NotAMessage
    }
}
