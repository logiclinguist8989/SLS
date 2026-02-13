"""Database handling for the login system."""
import sqlite3
import os
from datetime import datetime
from contextlib import contextmanager
from config import DATABASE_PATH

class DatabaseManager:
    """Manages SQLite database operations for user authentication."""
    
    def __init__(self, db_path=DATABASE_PATH):
        """Initialize database connection."""
        self.db_path = db_path
        self._init_database()
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def _init_database(self):
        """Initialize the database schema."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    failed_attempts INTEGER DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT NOT NULL,
                    last_login TEXT
                )
            ''')
            
            # Create login attempts log table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    success INTEGER,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT
                )
            ''')
            
            # Create index for faster lookups
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_username 
                ON users(username)
            ''')
    
    def create_user(self, username, password_hash):
        """Create a new user in the database."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                created_at = datetime.now().isoformat()
                cursor.execute('''
                    INSERT INTO users (username, password_hash, failed_attempts, created_at)
                    VALUES (?, ?, 0, ?)
                ''', (username, password_hash, created_at))
                return True, "User registered successfully"
        except sqlite3.IntegrityError:
            return False, "Username already exists"
        except Exception as e:
            return False, f"Database error: {str(e)}"
    
    def get_user(self, username):
        """Retrieve user data by username."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, username, password_hash, failed_attempts, 
                           locked_until, created_at, last_login
                    FROM users WHERE username = ?
                ''', (username,))
                row = cursor.fetchone()
                if row:
                    return dict(row)
                return None
        except Exception as e:
            print(f"Database error: {e}")
            return None
    
    def update_failed_attempts(self, username, attempts, lock_until=None):
        """Update failed login attempts and optionally lock account."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                if lock_until:
                    cursor.execute('''
                        UPDATE users 
                        SET failed_attempts = ?, locked_until = ?
                        WHERE username = ?
                    ''', (attempts, lock_until, username))
                else:
                    cursor.execute('''
                        UPDATE users 
                        SET failed_attempts = ?
                        WHERE username = ?
                    ''', (attempts, username))
        except Exception as e:
            print(f"Database error: {e}")
    
    def reset_failed_attempts(self, username):
        """Reset failed login attempts on successful login."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE users 
                    SET failed_attempts = 0, locked_until = NULL, last_login = ?
                    WHERE username = ?
                ''', (datetime.now().isoformat(), username))
        except Exception as e:
            print(f"Database error: {e}")
    
    def log_login_attempt(self, username, success, ip_address="127.0.0.1"):
        """Log a login attempt to the database."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                timestamp = datetime.now().isoformat()
                cursor.execute('''
                    INSERT INTO login_attempts (username, success, timestamp, ip_address)
                    VALUES (?, ?, ?, ?)
                ''', (username, 1 if success else 0, timestamp, ip_address))
        except Exception as e:
            print(f"Failed to log attempt: {e}")
    
    def get_failed_attempts_count(self, username):
        """Get failed attempts count for a user."""
        user = self.get_user(username)
        if user:
            return user['failed_attempts']
        return 0
    
    def is_account_locked(self, username):
        """Check if an account is currently locked."""
        user = self.get_user(username)
        if user and user['locked_until']:
            lock_until = datetime.fromisoformat(user['locked_until'])
            if lock_until > datetime.now():
                return True, lock_until
            else:
                # Lock has expired, reset failed attempts
                self.reset_failed_attempts(username)
        return False, None
    
    def delete_user(self, username):
        """Delete a user from the database."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM users WHERE username = ?', (username,))
                return cursor.rowcount > 0
        except Exception as e:
            print(f"Database error: {e}")
            return False
    
    def user_exists(self, username):
        """Check if a username exists."""
        user = self.get_user(username)
        return user is not None

