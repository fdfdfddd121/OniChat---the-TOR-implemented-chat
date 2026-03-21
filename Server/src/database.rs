use num_bigint::BigUint;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::fallible_streaming_iterator::FallibleStreamingIterator;
use rusqlite::params;
use sha2::Digest;
use helpers::messageSIR_DESIR::{HService, Node};
use helpers::RSA::PublicKey;

const DATABASE_FILE: &str = "/app/data/torDB.sqlite";

pub struct Database {
	connection: Pool<SqliteConnectionManager>,
}

impl Database {
	pub fn new() -> Self {
		Self {
			connection: Self::open(),
		}
	}
	
	//opens database and creating new one if missing
	fn open() -> Pool<SqliteConnectionManager> {
		let manager = SqliteConnectionManager::file(DATABASE_FILE);
		let pool = r2d2::Pool::new(manager).expect("Failed to create pool.");
		let connection = pool.get().unwrap();
		let err = connection.execute("DELETE FROM NODES", []);
		if err.is_err() {
			println!("failed to create user table");
		}
		let err = connection.execute("DELETE FROM HSERVICE", []);
		if err.is_err() {
			println!("failed to create user table");
		}
		// Reset the auto-increment sequence
		let err = connection.execute("DELETE FROM sqlite_sequence WHERE name='NODES'", []);
		if err.is_err() {
			println!("failed to create user table");
		}
		
		let query = "CREATE TABLE IF NOT EXISTS USERS (ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, USERNAME TEXT NOT NULL, SALT TEXT NOT NULL, PASSWORD TEXT NOT NULL, TOKEN TEXT);";
		let err = connection.execute(query, []);
		if err.is_err() {
			println!("failed to create user table");
		}
		let query = "CREATE TABLE IF NOT EXISTS NODES (ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, ADDRESS TEXT UNIQUE NOT NULL, TYPE TEXT NOT NULL, e BLOB NOT NULL, n BLOB NOT NULL);";
		let err = connection.execute(query, []);
		if err.is_err() {
			println!("failed to create user table");
		}
		let query = "CREATE TABLE IF NOT EXISTS HSERVICE (ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, ADDRESS TEXT NOT NULL, CIRCUITID INTEGER NOT NULL, USERNAME TEXT NOT NULL);";
		let err = connection.execute(query, []);
		if err.is_err() {
			println!("failed to create user table");
		}
		
		pool
	}
	
	//checks if user exits in database according to username
	pub fn does_user_exist(&self, username: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("SELECT ID FROM USERS WHERE USERNAME = ?1")?;
		let exists = statement.exists([username])?;
		Ok(exists)
	}
	
	//checks if given password is correct for given username
	pub fn does_password_exist(&self, username: &str, password: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let salt = self.get_user_salt(username)?.unwrap();
		let mut hashable = password.as_bytes().to_vec();
		hashable.extend_from_slice(hex::decode(&salt).unwrap().as_slice());
		let mut hasher = sha2::Sha256::new();
		hasher.update(&hashable);
		let hashed = hasher.finalize().to_vec();
		let mut statement = connection.prepare("SELECT ID FROM USERS WHERE USERNAME = ?1 AND PASSWORD = ?2")?;
		let valid = statement.exists([username, &hex::encode(hashed)])?;
		Ok(valid)
	}
	
	//gives the salt of a given username
	pub fn get_user_salt(&self, username: &str) -> rusqlite::Result<Option<String>> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("SELECT SALT FROM USERS WHERE USERNAME = ?1")?;
		let mut rows = statement.query([username])?;
		
		if let Some(row) = rows.next()? {
			let salt: String = row.get(0)?;
			Ok(Some(salt))
		} else {
			Ok(None)
		}
	}
	
	//adds a new user to the database using username, password, and salt
	pub fn add_user(&self, username: &str, password: &str, salt: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("INSERT INTO USERS (USERNAME, PASSWORD, SALT) VALUES (?1, ?2, ?3)")?;
		statement.execute(params![username, password, salt])?;
		Ok(true)
	}
	
	//returns the token of a given username
	pub fn get_token(&self, username: &str) -> rusqlite::Result<String> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("SELECT TOKEN FROM USERS WHERE USERNAME = ?1")?;
		let token =statement.query_row([username], |row| row.get(0))?;
		Ok(token)
	}
	
	//sets the token of a given username
	pub fn set_token(&self, username: &str, token: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();

		let mut statement = connection
			.prepare("UPDATE USERS SET TOKEN = ?1 WHERE USERNAME = ?2")?;
		statement.execute([token, username])?;
		Ok(true)
	}
	
	pub fn add_node(&self, address: &str, node_type: &str, e: BigUint, n: BigUint) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("INSERT OR IGNORE INTO NODES (ADDRESS, TYPE, e, n) VALUES (?1, ?2, ?3, ?4)")?;
		statement.execute(params![address, node_type, e.to_bytes_be(), n.to_bytes_be()])?;
		Ok(true)
	}
	
	pub fn remove_node(&self, address: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("DELETE FROM NODES WHERE ADDRESS = ?1")?;
		statement.execute(params![address])?;
		Ok(true)
	}
	
	pub fn clear_nodes(&self) -> rusqlite::Result<()> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("DELETE FROM NODES")?;
		statement.execute([])?;
		let mut statement = connection.prepare("DELETE FROM sqlite_sequence WHERE name='NODES'")?;
		statement.execute([])?;
		Ok(())
	}
	
	pub fn get_nodes(&self) -> rusqlite::Result<Vec<(Node,u64)>> {
		let mut nodes= vec![];
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("SELECT ADDRESS, TYPE, ID, e, n FROM NODES")?;
		let mut rows = statement.query([])?;
		while let Some(row) = rows.next()? {
			let address: String = row.get(0)?;
			let types: String = row.get(1)?;
			let id: i64 = row.get(2)?;
			let e = BigUint::from_bytes_be(&row.get::<_,Vec<u8>>(3)?);
			let n = BigUint::from_bytes_be(&row.get::<_,Vec<u8>>(4)?);
			nodes.push((Node::new(address,types, PublicKey{e,n}), id as u64));
		}
		Ok(nodes)
	}
	
	pub fn add_service(&self, address: &str, circuit_id: usize, username: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("INSERT INTO HSERVICE (ADDRESS, CIRCUITID, USERNAME) VALUES (?1, ?2, ?3)")?;
		statement.execute(params![address, circuit_id as i64, username])?;
		Ok(true)
	}
	
	pub fn remove_service(&self, circ_id: usize, username:&str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("DELETE FROM HSERVICE WHERE CIRCUITID = ?1 AND USERNAME = ?2")?;
		statement.execute(params![circ_id as i64, username])?;
		Ok(true)
	}
	
	pub fn get_services(&self) -> rusqlite::Result<Vec<(HService,u64)>> {
		let mut services= vec![];
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("SELECT ADDRESS, CIRCUITID, USERNAME, ID FROM HSERVICE")?;
		let mut rows = statement.query([])?;
		while let Some(row) = rows.next()? {
			let address: String = row.get(0)?;
			let circuit_id = row.get::<_,i64>(1)? as usize;
			let username:String = row.get(2)?;
			let id: i64= row.get(3)?;
			services.push((HService::new(address,username,circuit_id), id as u64));
		}
		Ok(services)
	}
	
	pub fn update_user_details(&self, old_username: &str, new_username: &str, password: &str, salt: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut stmt = connection.prepare("UPDATE USERS SET USERNAME = ?1, PASSWORD = ?2, SALT = ?3 WHERE USERNAME = ?4")?;
		stmt.execute(params![new_username, password, salt, old_username])?;
		Ok(true)
	}
}