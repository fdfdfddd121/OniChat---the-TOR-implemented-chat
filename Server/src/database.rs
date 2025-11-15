
use sqlite;
use sqlite::BindableWithIndex;


const DATABASE_FILE: &str = "torDB.sqlite";

pub struct Database {
	connection: sqlite::Connection,
}

impl Database {
	pub fn new() -> Self {
		Self{connection: (Self::open())}
	}
	
	fn open() -> sqlite::Connection {
		let connection = sqlite::open(DATABASE_FILE);
		if connection.is_err()
		{
			println!("failed to open database");
		}
		let connection = connection.unwrap();
		
		let mut query = "CREATE TABLE IF NOT EXISTS USERS (ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, USERNAME TEXT NOT NULL, PASSWORD TEXT NOT NULL);";
		let err = connection.execute(query);
		if err.is_err()
		{
			println!("failed to create user table");
		}
		
		connection
	}
	
	pub fn does_user_exist(&self, username: &str) -> sqlite::Result<bool> {
		let mut statement = self.connection.prepare("SELECT ID FROM USERS WHERE USERNAME = ?")?;
		statement.bind((1, username))?;
		let exists = match statement.next()? {
			sqlite::State::Row =>true,
			sqlite::State::Done => false,
		};
		Ok(exists)
	}

	pub fn does_password_exist(&self, username: &str, password: &str) -> sqlite::Result<bool> {
		let mut statement = self.connection.prepare("SELECT ID FROM USERS WHERE USERNAME = ? AND PASSWORD = ?")?;
		statement.bind((1, username))?;
		statement.bind((2, password))?;
		let valid  = match statement.next()? {
			sqlite::State::Row =>true,
			sqlite::State::Done => false,
		};
		Ok(valid)
	}

	// pub fn add_user(&self, username: &str, password: &str) -> sqlite::Result<()> {
	// 	let mut stmt = self.connection.prepare("INSERT INTO USERS (USERNAME, PASSWORD) VALUES (?, ?)")?;
	// 	stmt.bind((1, username))?;
	// 	stmt.bind((2, password))?;
	// 	stmt.next()?;
	// 	Ok(())
	// }
}