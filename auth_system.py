"""Authentication system with brute-force protection."""
import bcrypt
import time
from datetime import datetime, timedelta
from database import DatabaseManager
from config import (
    MAX_FAILED_ATTEMPTS, 
    LOCK_DURATION_MINUTES, 
    FAILED_LOGIN_DELAY_SECONDS,
    MIN_PASSWORD_LENGTH,
    REQUIRE_SPECIAL_CHAR,
    REQUIRE_NUMBER,
    REQUIRE_UPPERCASE,
    ENABLE_LOGGING,
    LOG_FILE
)

class AuthenticationSystem:
    """Handles user authentication with security features."""
    
    def __init__(self, db_manager=None):
        """Initialize authentication system."""
        self.db = db_manager or DatabaseManager()
    
    def hash_password(self, password):
        """Hash a password using bcrypt."""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    def verify_password(self, password, password_hash):
        """Verify a password against its hash."""
        return bcrypt.checkpw(
            password.encode('utf-8'), 
            password_hash.encode('utf-8')
        )
    
    def validate_password_strength(self, password):
        """
        Validate password meets security requirements.
        Returns (is_valid, error_message)
        """
        if len(password) < MIN_PASSWORD_LENGTH:
            return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
        
        if REQUIRE_UPPERCASE and not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter"
        
        if REQUIRE_NUMBER and not any(c.isdigit() for c in password):
            return False, "Password must contain at least one number"
        
        if REQUIRE_SPECIAL_CHAR and not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
            return False, "Password must contain at least one special character"
        
        return True, ""
    
    def register_user(self, username, password):
        """
        Register a new user with secure password hashing.
        Returns (success, message)
        """
        # Validate username
        if not username or len(username) < 3:
            return False, "Username must be at least 3 characters"
        
        if not username.isalnum():
            return False, "Username must contain only letters and numbers"
        
        # Validate password strength
        is_valid, error = self.validate_password_strength(password)
        if not is_valid:
            return False, error
        
        # Check if user already exists
        if self.db.user_exists(username):
            return False, "Username already exists"
        
        # Hash password and create user
        password_hash = self.hash_password(password)
        return self.db.create_user(username, password_hash)
    
    def login(self, username, password):
        """
        Authenticate user with brute-force protection.
        Returns (success, message)
        """
        # Check if account is locked
        is_locked, lock_until = self.db.is_account_locked(username)
        if is_locked:
            remaining_time = (lock_until - datetime.now()).seconds // 60
            return False, f"Account locked. Try again in {remaining_time} minutes"
        
        # Get user from database
        user = self.db.get_user(username)
        if not user:
            # Delay to prevent username enumeration
            time.sleep(FAILED_LOGIN_DELAY_SECONDS)
            self._log_attempt(username, False)
            return False, "Invalid username or password"
        
        # Add delay to slow brute-force attacks
        time.sleep(FAILED_LOGIN_DELAY_SECONDS)
        
        # Verify password
        if self.verify_password(password, user['password_hash']):
            # Reset failed attempts on successful login
            self.db.reset_failed_attempts(username)
            self._log_attempt(username, True)
            return True, f"Login successful! Welcome, {username}"
        
        # Handle failed login
        failed_attempts = user['failed_attempts'] + 1
        
        if failed_attempts >= MAX_FAILED_ATTEMPTS:
            # Lock the account
            lock_until = datetime.now() + timedelta(minutes=LOCK_DURATION_MINUTES)
            self.db.update_failed_attempts(username, failed_attempts, lock_until.isoformat())
            self._log_attempt(username, False)
            return False, (
                f"Too many failed attempts. Account locked for {LOCK_DURATION_MINUTES} minutes. "
                f"Lock expires at {lock_until.strftime('%H:%M:%S')}"
            )
        else:
            # Update failed attempts count
            self.db.update_failed_attempts(username, failed_attempts)
            remaining_attempts = MAX_FAILED_ATTEMPTS - failed_attempts
            self._log_attempt(username, False)
            return False, f"Invalid password. {remaining_attempts} attempts remaining before lockout"
    
    def _log_attempt(self, username, success):
        """Log login attempt to file if enabled."""
        if not ENABLE_LOGGING:
            return
            
        try:
            timestamp = datetime.now().isoformat()
            status = "SUCCESS" if success else "FAILED"
            log_entry = f"[{timestamp}] {status}: {username}\n"
            
            with open(LOG_FILE, 'a') as f:
                f.write(log_entry)
        except Exception as e:
            print(f"Warning: Could not write to log file: {e}")
    
    def check_password_strength_info(self, password):
        """Return detailed password strength information."""
        checks = {
            "length": len(password) >= MIN_PASSWORD_LENGTH,
            "uppercase": any(c.isupper() for c in password) if REQUIRE_UPPERCASE else True,
            "number": any(c.isdigit() for c in password) if REQUIRE_NUMBER else True,
            "special": any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password) if REQUIRE_SPECIAL_CHAR else True
        }
        
        score = sum(checks.values())
        return checks, score
    
    def unlock_account(self, username):
        """Manually unlock an account (admin function)."""
        user = self.db.get_user(username)
        if user:
            self.db.reset_failed_attempts(username)
            return True, f"Account {username} has been unlocked"
        return False, "User not found"
    
    def get_user_status(self, username):
        """Get detailed status of a user account."""
        user = self.db.get_user(username)
        if not user:
            return None
        
        is_locked, lock_until = self.db.is_account_locked(username)
        
        return {
            "username": user['username'],
            "created_at": user['created_at'],
            "last_login": user['last_login'],
            "failed_attempts": user['failed_attempts'],
            "is_locked": is_locked,
            "lock_until": lock_until.isoformat() if lock_until else None
        }

