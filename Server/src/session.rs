use std::time::{Duration, Instant};

pub struct Session
{
    pub token: String,
    pub username: String,
    pub last_activity: Instant,
    pub timeout: Duration,
}

impl Session
{
    pub fn new(token: String, username: String, timeout_secs: u64) -> Self {
        Self {
            token,
            username,
            last_activity: Instant::now(),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    pub fn refresh(&mut self)
    {
        self.last_activity = Instant::now();
    }

    pub fn is_expired(&self) -> bool
    {
        self.last_activity.elapsed() > self.timeout
    }

    
}