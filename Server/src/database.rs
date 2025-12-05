use std::ptr::hash;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::fallible_streaming_iterator::FallibleStreamingIterator;
use rusqlite::params;
use sha2::Digest;

const DATABASE_FILE: &str = "torDB.sqlite";

pub struct Database {
	connection: Pool<SqliteConnectionManager>,
}

impl Database {
	pub fn new() -> Self {
		Self {
			connection: Self::open(),
		}
	}
	
	fn open() -> Pool<SqliteConnectionManager> {
		let manager = SqliteConnectionManager::file(DATABASE_FILE);
		let pool = r2d2::Pool::new(manager).expect("Failed to create pool.");
		let connection = pool.get().unwrap();
		
		let query = "CREATE TABLE IF NOT EXISTS USERS (ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, USERNAME TEXT NOT NULL, SALT TEXT NOT NULL, PASSWORD TEXT NOT NULL, TOKEN TEXT);";
		let err = connection.execute(query, []);
		if err.is_err() {
			println!("failed to create user table");
		}
		
		pool
	}
	
	pub fn does_user_exist(&self, username: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection.prepare("SELECT ID FROM USERS WHERE USERNAME = ?1")?;
		let exists = statement.exists([username])?;
		Ok(exists)
	}
	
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
	
	pub fn add_user(&self, username: &str, password: &str, salt: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("INSERT INTO USERS (USERNAME, PASSWORD, SALT) VALUES (?1, ?2, ?3)")?;
		statement.execute(params![username, password, salt])?;
		Ok(true)
	}

	pub fn get_token(&self, username: &str) -> rusqlite::Result<String> {
		let connection = self.connection.get().unwrap();
		let mut statement = connection
			.prepare("SELECT TOKEN FROM USERS WHERE USERNAME = ?1")?;
		let token =statement.query_row([username], |row| row.get(0))?;
		Ok(token)
	}
	pub fn set_token(&self, username: &str, token: &str) -> rusqlite::Result<bool> {
		let connection = self.connection.get().unwrap();

		let mut statement = connection
			.prepare("UPDATE USERS SET TOKEN = ?1 WHERE USERNAME = ?2")?;
		statement.execute([token, username])?;
		Ok(true)
	}
}