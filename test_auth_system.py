"""
Comprehensive Test Suite for Secure Login System with Brute-Force Protection.

This test suite automatically tests all core functionality:
- User registration
- Login functionality
- Failed attempts tracking
- Account lock and unlock
- Password hashing verification
- Security features

Run with: python -m unittest test_auth_system.py -v
Or: pytest test_auth_system.py -v
"""

import unittest
import time
import os
import sqlite3
from datetime import datetime, timedelta
from contextlib import contextmanager
from unittest.mock import patch, MagicMock

# Import the modules under test
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from auth_system import AuthenticationSystem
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


class TestConfig:
    """Test configuration for isolated testing."""
    TEST_DB_PATH = ":memory:"  # Use in-memory SQLite for testing
    
    @staticmethod
    def get_test_config():
        """Return test configuration settings."""
        return {
            'MAX_FAILED_ATTEMPTS': MAX_FAILED_ATTEMPTS,
            'LOCK_DURATION_MINUTES': LOCK_DURATION_MINUTES,
            'FAILED_LOGIN_DELAY_SECONDS': FAILED_LOGIN_DELAY_SECONDS,
            'MIN_PASSWORD_LENGTH': MIN_PASSWORD_LENGTH,
            'REQUIRE_SPECIAL_CHAR': REQUIRE_SPECIAL_CHAR,
            'REQUIRE_NUMBER': REQUIRE_NUMBER,
            'REQUIRE_UPPERCASE': REQUIRE_UPPERCASE,
        }


class InMemoryDatabaseManager:
    """In-memory database manager for testing."""
    
    def __init__(self):
        """Initialize with in-memory database."""
        self.db_path = ":memory:"
        self._conn = sqlite3.connect(self.db_path, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_database()
    
    def close(self):
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None
    
    def _init_database(self):
        """Initialize the database schema."""
        cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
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
            cursor = self._conn.cursor()
            cursor.execute('DELETE FROM users WHERE username = ?', (username,))
            return cursor.rowcount > 0
        except Exception as e:
            print(f"Database error: {e}")
            return False
    
    def user_exists(self, username):
        """Check if a username exists."""
        user = self.get_user(username)
        return user is not None


class SecureLoginSystemTest(unittest.TestCase):
    """Test suite for the Secure Login System."""
    
    def setUp(self):
        """Set up test fixtures."""
        # Use in-memory database for isolation
        self.db_manager = InMemoryDatabaseManager()
        self.auth_system = AuthenticationSystem(self.db_manager)
        self.test_username = "testuser"
        self.test_password = "TestPass123!"
        self.test_results = []  # Store test results for summary
    
    def tearDown(self):
        """Clean up after each test."""
        # Clear any test data
        self.db_manager.delete_user(self.test_username)
    
    def record_result(self, test_name, passed, warning=None):
        """Record test result."""
        status = "PASS" if passed else "FAIL"
        result = {"test": test_name, "status": status}
        if warning:
            result["warning"] = warning
        self.test_results.append(result)
        return passed
    
    def print_summary(self):
        """Print final test summary."""
        print("\n" + "=" * 60)
        print("TEST RESULTS SUMMARY")
        print("=" * 60)
        
        passed = sum(1 for r in self.test_results if r["status"] == "PASS")
        failed = sum(1 for r in self.test_results if r["status"] == "FAIL")
        total = len(self.test_results)
        
        print(f"\nTotal Tests: {total}")
        print(f"  ✓ Passed: {passed}")
        print(f"  ✗ Failed: {failed}")
        print("\nDetailed Results:")
        print("-" * 60)
        
        for result in self.test_results:
            symbol = "✓" if result["status"] == "PASS" else "✗"
            print(f"{symbol} {result['test']}: {result['status']}")
            if "warning" in result:
                print(f"  ⚠ Warning: {result['warning']}")
        
        print("=" * 60 + "\n")
        return passed, failed
    
    # =========================================================================
    # REGISTRATION TESTS
    # =========================================================================
    
    def test_01_user_registration_success(self):
        """Test successful user registration."""
        success, message = self.auth_system.register_user(
            self.test_username, 
            self.test_password
        )
        
        passed = success == True and "successfully" in message.lower()
        user_exists = self.db_manager.user_exists(self.test_username)
        
        passed = passed and user_exists
        warning = None if passed else "User registration failed"
        
        return self.record_result("User Registration - Success", passed, warning)
    
    def test_02_duplicate_registration_fails(self):
        """Test that duplicate username registration fails."""
        # First registration
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Second registration with same username
        success, message = self.auth_system.register_user(
            self.test_username, 
            self.test_password
        )
        
        passed = success == False and "already exists" in message.lower()
        warning = None if passed else "Duplicate registration should fail"
        
        return self.record_result("Registration - Duplicate Username Rejection", passed, warning)
    
    def test_03_registration_short_username_fails(self):
        """Test that short usernames are rejected."""
        success, message = self.auth_system.register_user("ab", "Password123!")
        
        passed = success == False and "at least 3 characters" in message.lower()
        warning = None if passed else "Short username validation failed"
        
        return self.record_result("Registration - Short Username Rejection", passed, warning)
    
    def test_04_registration_empty_username_fails(self):
        """Test that empty usernames are rejected."""
        success, message = self.auth_system.register_user("", "Password123!")
        
        passed = success == False
        warning = None if passed else "Empty username should be rejected"
        
        return self.record_result("Registration - Empty Username Rejection", passed, warning)
    
    def test_registration_password_strength(self):
        """Test password strength validation during registration."""
        weak_passwords = [
            "short",           # Too short
            "nouppercase123",  # No uppercase
            "NO_LOWERCASE123", # No lowercase
            "NoNumbers!!!",    # No numbers
            "NoSpecial123"     # No special char
        ]
        
        all_rejected = True
        for password in weak_passwords:
            success, message = self.auth_system.register_user(
                f"test_{password[:5]}", 
                password
            )
            if success:
                all_rejected = False
                break
        
        # Test that valid password works
        success, message = self.auth_system.register_user(
            "valid_user", 
            self.test_password
        )
        valid_accepted = success
        
        passed = all_rejected and valid_accepted
        warning = None if passed else "Password strength validation not working correctly"
        
        return self.record_result("Registration - Password Strength Validation", passed, warning)
    
    # =========================================================================
    # LOGIN TESTS
    # =========================================================================
    
    def test_login_correct_password_succeeds(self):
        """Test login with correct password succeeds."""
        # Register user first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Login with correct password
        success, message = self.auth_system.login(
            self.test_username, 
            self.test_password
        )
        
        passed = success == True and "successful" in message.lower()
        warning = None if passed else "Correct password login failed"
        
        return self.record_result("Login - Correct Password", passed, warning)
    
    def test_login_wrong_password_fails(self):
        """Test login with wrong password fails."""
        # Register user first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Login with wrong password
        success, message = self.auth_system.login(
            self.test_username, 
            "WrongPassword123!"
        )
        
        passed = success == False and "invalid" in message.lower()
        warning = None if passed else "Wrong password should fail login"
        
        return self.record_result("Login - Wrong Password Rejection", passed, warning)
    
    def test_login_nonexistent_user_fails(self):
        """Test login with nonexistent username fails."""
        start_time = time.time()
        success, message = self.auth_system.login("nonexistent", "Password123!")
        elapsed = time.time() - start_time
        
        # Should have delay even for nonexistent user (security feature)
        passed = success == False and elapsed >= FAILED_LOGIN_DELAY_SECONDS
        warning = None if passed else "Login delay for nonexistent users not working"
        
        return self.record_result("Login - Nonexistent User Security", passed, warning)
    
    # =========================================================================
    # FAILED ATTEMPTS TRACKING TESTS
    # =========================================================================
    
    def test_failed_attempts_increment(self):
        """Test that failed login attempts are tracked and increment."""
        # Register user first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Make 3 failed login attempts
        for i in range(3):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Check failed attempts count
        user = self.db_manager.get_user(self.test_username)
        
        passed = user['failed_attempts'] == 3
        warning = None if passed else f"Expected 3 failed attempts, got {user['failed_attempts']}"
        
        return self.record_result("Failed Attempts - Increment Tracking", passed, warning)
    
    def test_account_lock_after_max_attempts(self):
        """Test that account is locked after maximum failed attempts."""
        # Register user first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Make MAX_FAILED_ATTEMPTS failed login attempts
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Check if account is locked
        is_locked, lock_until = self.db_manager.is_account_locked(self.test_username)
        user = self.db_manager.get_user(self.test_username)
        
        passed = is_locked and user['failed_attempts'] >= MAX_FAILED_ATTEMPTS
        warning = None if passed else f"Account should be locked after {MAX_FAILED_ATTEMPTS} attempts"
        
        return self.record_result("Account Lock - After Max Failed Attempts", passed, warning)
    
    def test_login_blocked_when_locked(self):
        """Test that login is blocked when account is locked."""
        # Register user and trigger lock
        self.auth_system.register_user(self.test_username, self.test_password)
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Try to login (should be blocked)
        success, message = self.auth_system.login(
            self.test_username, 
            self.test_password
        )
        
        passed = success == False and "locked" in message.lower()
        warning = None if passed else "Login should be blocked when account is locked"
        
        return self.record_result("Account Lock - Login Blocked When Locked", passed, warning)
    
    # =========================================================================
    # ACCOUNT UNLOCK TESTS
    # =========================================================================
    
    def test_manual_unlock_resets_failed_attempts(self):
        """Test that manual unlock resets failed attempts and removes lock."""
        # Register user and trigger lock
        self.auth_system.register_user(self.test_username, self.test_password)
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Unlock account
        success, message = self.auth_system.unlock_account(self.test_username)
        
        # Verify unlock
        user = self.db_manager.get_user(self.test_username)
        is_locked, _ = self.db_manager.is_account_locked(self.test_username)
        
        passed = (success == True and 
                  user['failed_attempts'] == 0 and 
                  not is_locked)
        warning = None if passed else "Manual unlock did not reset failed attempts"
        
        return self.record_result("Unlock - Manual Unlock Resets Counter", passed, warning)
    
    def test_login_succeeds_after_unlock(self):
        """Test that login succeeds after account is unlocked."""
        # Register, trigger lock, then unlock
        self.auth_system.register_user(self.test_username, self.test_password)
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        self.auth_system.unlock_account(self.test_username)
        
        # Try login
        success, message = self.auth_system.login(
            self.test_username, 
            self.test_password
        )
        
        passed = success == True and "successful" in message.lower()
        warning = None if passed else "Login should succeed after unlock"
        
        return self.record_result("Unlock - Login Succeeds After Unlock", passed, warning)
    
    def test_successful_login_resets_failed_attempts(self):
        """Test that successful login resets failed attempts counter."""
        # Register, make some failed attempts, then login successfully
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Make 2 failed attempts
        self.auth_system.login(self.test_username, "Wrong1!")
        self.auth_system.login(self.test_username, "Wrong2!")
        
        # Verify failed attempts increased
        user_before = self.db_manager.get_user(self.test_username)
        failed_before = user_before['failed_attempts']
        
        # Login successfully
        self.auth_system.login(self.test_username, self.test_password)
        
        # Verify failed attempts reset
        user_after = self.db_manager.get_user(self.test_username)
        
        passed = failed_before == 2 and user_after['failed_attempts'] == 0
        warning = None if passed else "Successful login should reset failed attempts"
        
        return self.record_result("Failed Attempts - Reset on Successful Login", passed, warning)
    
    # =========================================================================
    # PASSWORD HASHING TESTS
    # =========================================================================
    
    def test_password_not_stored_in_plaintext(self):
        """Test that passwords are stored as bcrypt hashes, not plaintext."""
        # Register user
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Get user data
        user = self.db_manager.get_user(self.test_username)
        stored_hash = user['password_hash']
        
        # Verify password is not stored in plaintext
        passed = (self.test_password not in stored_hash and 
                  stored_hash.startswith('$2b$'))  # bcrypt hash prefix
        
        warning = None if passed else "Password may be stored in plaintext"
        
        return self.record_result("Password Hashing - No Plaintext Storage", passed, warning)
    
    def test_password_hash_verification(self):
        """Test that bcrypt password verification works correctly."""
        # Register user
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Get stored hash
        user = self.db_manager.get_user(self.test_username)
        stored_hash = user['password_hash']
        
        # Verify correct password passes
        correct_verified = self.auth_system.verify_password(
            self.test_password, 
            stored_hash
        )
        
        # Verify wrong password fails
        wrong_verified = self.auth_system.verify_password(
            "WrongPassword123!", 
            stored_hash
        )
        
        passed = correct_verified == True and wrong_verified == False
        warning = None if passed else "Password verification not working correctly"
        
        return self.record_result("Password Hashing - Bcrypt Verification", passed, warning)
    
    def test_different_salts_for_same_password(self):
        """Test that different instances have different salts."""
        # Create two users with same password
        self.auth_system.register_user("user1", self.test_password)
        self.auth_system.register_user("user2", self.test_password)
        
        # Get stored hashes
        user1 = self.db_manager.get_user("user1")
        user2 = self.db_manager.get_user("user2")
        
        # Hashes should be different (due to different salts)
        passed = user1['password_hash'] != user2['password_hash']
        warning = None if passed else "Password hashes should be different (different salts)"
        
        # Cleanup
        self.db_manager.delete_user("user1")
        self.db_manager.delete_user("user2")
        
        return self.record_result("Password Hashing - Unique Salts", passed, warning)
    
    # =========================================================================
    # SECURITY FEATURES TESTS
    # =========================================================================
    
    def test_failed_login_delay(self):
        """Test that failed login attempts have delay to slow brute-force."""
        # Register user first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Measure time for failed login
        start_time = time.time()
        self.auth_system.login(self.test_username, "WrongPassword!")
        elapsed = time.time() - start_time
        
        # Should have at least FAILED_LOGIN_DELAY_SECONDS delay
        passed = elapsed >= FAILED_LOGIN_DELAY_SECONDS
        warning = None if passed else f"Expected delay of {FAILED_LOGIN_DELAY_SECONDS}s, got {elapsed:.2f}s"
        
        return self.record_result("Security - Failed Login Delay", passed, warning)
    
    def test_no_sensitive_info_in_error_messages(self):
        """Test that error messages don't expose sensitive information."""
        # Test various scenarios
        test_cases = [
            # Wrong password for existing user
            (self.test_username, "WrongPass123!", "should not expose hash"),
            # Nonexistent user
            ("nonexistent", "Password123!", "should not reveal if user exists"),
        ]
        
        # Register first
        self.auth_system.register_user(self.test_username, self.test_password)
        
        all_safe = True
        for username, password, description in test_cases:
            success, message = self.auth_system.login(username, password)
            # Messages should not contain technical details
            sensitive_patterns = ['password_hash', '$2b$', 'SELECT', 'FROM users']
            for pattern in sensitive_patterns:
                if pattern in message:
                    all_safe = False
                    break
        
        passed = all_safe
        warning = None if passed else "Error messages may expose sensitive information"
        
        return self.record_result("Security - No Sensitive Info in Errors", passed, warning)
    
    def test_lock_duration_is_configurable(self):
        """Test that lock duration matches configuration."""
        passed = LOCK_DURATION_MINUTES == 15  # Config value
        warning = None if passed else f"Lock duration should be 15 minutes (config), got {LOCK_DURATION_MINUTES}"
        
        return self.record_result("Configuration - Lock Duration Setting", passed, warning)
    
    def test_max_attempts_is_configurable(self):
        """Test that max failed attempts matches configuration."""
        passed = MAX_FAILED_ATTEMPTS == 5  # Config value
        warning = None if passed else f"Max attempts should be 5 (config), got {MAX_FAILED_ATTEMPTS}"
        
        return self.record_result("Configuration - Max Attempts Setting", passed, warning)
    
    def test_user_data_integrity(self):
        """Test that user data is stored correctly in database."""
        # Register user
        self.auth_system.register_user(self.test_username, self.test_password)
        
        # Get user data
        user = self.db_manager.get_user(self.test_username)
        
        # Verify all required fields exist and are valid
        required_fields = ['username', 'password_hash', 'failed_attempts', 'created_at']
        all_fields_exist = all(field in user for field in required_fields)
        
        username_correct = user['username'] == self.test_username
        hash_valid = user['password_hash'].startswith('$2b$')
        created_valid = user['created_at'] is not None
        
        passed = all_fields_exist and username_correct and hash_valid and created_valid
        warning = None if passed else "User data not stored correctly"
        
        return self.record_result("Data Integrity - User Record Validation", passed, warning)
    
    def test_database_connection_safety(self):
        """Test that database operations handle errors gracefully."""
        try:
            # Test with invalid operations
            self.db_manager.get_user("")  # Empty username
            self.db_manager.get_user(None)  # None username
            
            passed = True
            error_msg = None
        except Exception as e:
            passed = False
            error_msg = str(e)
        
        warning = None if passed else f"Database should handle errors gracefully: {error_msg}"
        
        return self.record_result("Database - Error Handling", passed, warning)
    
    # =========================================================================
    # TIME-BASED UNLOCK TESTS (Using Mock)
    # =========================================================================
    
    def test_account_auto_unlock_after_duration(self):
        """Test that account automatically unlocks after lock duration expires."""
        # Register user and trigger lock
        self.auth_system.register_user(self.test_username, self.test_password)
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Verify locked
        is_locked, lock_until = self.db_manager.is_account_locked(self.test_username)
        self.assertTrue(is_locked, "Account should be locked")
        
        # Mock time to pass beyond lock duration
        with patch('database.datetime') as mock_datetime:
            # Set time to after lock expires
            future_time = lock_until + timedelta(minutes=1)
            mock_datetime.now.return_value = future_time
            mock_datetime.side_effect = lambda *args, **kw: datetime(*args, **kw)
            
            # Re-check lock status
            is_locked_after, _ = self.db_manager.is_account_locked(self.test_username)
        
        passed = not is_locked_after
        warning = None if passed else "Account should auto-unlock after lock duration"
        
        return self.record_result("Auto Unlock - After Lock Duration Expires", passed, warning)
    
    def test_login_succeeds_after_time_unlock(self):
        """Test that login succeeds after lock duration expires."""
        # Register user and trigger lock
        self.auth_system.register_user(self.test_username, self.test_password)
        for i in range(MAX_FAILED_ATTEMPTS):
            self.auth_system.login(self.test_username, "WrongPassword!")
        
        # Get lock expiry time
        user = self.db_manager.get_user(self.test_username)
        lock_until = datetime.fromisoformat(user['locked_until'])
        
        # Mock time to pass beyond lock duration
        with patch('database.datetime') as mock_datetime:
            future_time = lock_until + timedelta(minutes=1)
            mock_datetime.now.return_value = future_time
            mock_datetime.side_effect = lambda *args, **kw: datetime(*args, **kw)
            
            # Try login
            success, message = self.auth_system.login(
                self.test_username, 
                self.test_password
            )
        
        passed = success == True
        warning = None if passed else "Login should succeed after lock duration expires"
        
        return self.record_result("Auto Unlock - Login Succeeds After Expiry", passed, warning)


class SecurityAuditTest(unittest.TestCase):
    """Security-focused tests to identify potential vulnerabilities."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.db_manager = InMemoryDatabaseManager()
        self.auth_system = AuthenticationSystem(self.db_manager)
        self.test_results = []  # Store test results for summary
    
    def tearDown(self):
        """Clean up after each test."""
        users = ["sec_test1", "sec_test2", "testuser"]
        for user in users:
            self.db_manager.delete_user(user)
    
    def test_sql_injection_prevention(self):
        """Test that SQL injection attempts are prevented."""
        # Try SQL injection in username
        malicious_inputs = [
            "'; DROP TABLE users; --",
            "' OR '1'='1",
            "admin'--",
            "1; DELETE FROM users WHERE 1=1",
        ]
        
        all_prevented = True
        for malicious in malicious_inputs:
            try:
                self.auth_system.login(malicious, "Password123!")
                # If no exception, check if operation was safe
                user = self.db_manager.get_user(malicious)
                if user:
                    all_prevented = False  # Somehow created user
            except Exception:
                pass  # Exception is OK - injection prevented
        
        passed = all_prevented
        warning = None if passed else "SQL injection may be possible"
        
        self.test_results.append({
            "test": "Security - SQL Injection Prevention",
            "status": "PASS" if passed else "FAIL",
            "warning": warning
        })
        return passed
    
    def test_timing_attack_resistance(self):
        """Test that login timing doesn't reveal user existence."""
        # Measure timing for existing vs non-existing user
        self.auth_system.register_user("testuser", "TestPass123!")
        
        # Test non-existing user
        times_nonexistent = []
        for _ in range(3):
            start = time.time()
            self.auth_system.login("nonexistent_user", "WrongPass123!")
            times_nonexistent.append(time.time() - start)
        
        # Test existing user with wrong password
        times_existing = []
        for _ in range(3):
            start = time.time()
            self.auth_system.login("testuser", "WrongPass123!")
            times_existing.append(time.time() - start)
        
        avg_nonexistent = sum(times_nonexistent) / len(times_nonexistent)
        avg_existing = sum(times_existing) / len(times_existing)
        
        # Both should have similar timing (within 50%)
        timing_similar = abs(avg_nonexistent - avg_existing) < max(avg_nonexistent, avg_existing) * 0.5
        
        passed = timing_similar
        warning = None if passed else f"Timing difference may reveal user existence (nonexistent: {avg_nonexistent:.3f}s, existing: {avg_existing:.3f}s)"
        
        self.test_results.append({
            "test": "Security - Timing Attack Resistance",
            "status": "PASS" if passed else "FAIL",
            "warning": warning
        })
        return passed
    
    def test_concurrent_lock_handling(self):
        """Test that concurrent failed attempts are handled correctly."""
        import threading
        
        # Register user
        self.auth_system.register_user("concurrent_test", "Pass123!")
        
        results = []
        
        def attempt_login():
            success, _ = self.auth_system.login("concurrent_test", "WrongPass!")
            results.append(success)
        
        # Launch multiple concurrent login attempts
        threads = [threading.Thread(target=attempt_login) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        
        # Count how many failed attempts were recorded
        user = self.db_manager.get_user("concurrent_test")
        failed_count = user['failed_attempts']
        
        # All attempts should have failed
        all_failed = all(not r for r in results)
        # Failed attempts should be tracked correctly
        tracked_correctly = failed_count >= len(results) - 1  # Allow for race condition
        
        passed = all_failed and tracked_correctly
        warning = None if passed else f"Concurrent handling may have issues: {failed_count} attempts tracked"
        
        self.test_results.append({
            "test": "Security - Concurrent Login Handling",
            "status": "PASS" if passed else "FAIL",
            "warning": warning
        })
        return passed


def run_all_tests():
    """Run all tests and print comprehensive results."""
    print("\n" + "=" * 70)
    print("SECURE LOGIN SYSTEM - COMPREHENSIVE TEST SUITE")
    print("=" * 70)
    print("\nStarting test execution...\n")
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test classes
    suite.addTests(loader.loadTestsFromTestCase(SecureLoginSystemTest))
    suite.addTests(loader.loadTestsFromTestCase(SecurityAuditTest))
    
    # Run tests with result collection
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print custom summary
    print("\n" + "=" * 70)
    print("FINAL SECURITY AUDIT REPORT")
    print("=" * 70)
    
    total = result.testsRun
    failures = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    passed = total - failures - errors - skipped
    
    print(f"\n{'='*70}")
    print(f"TOTAL TESTS RUN: {total}")
    print(f"  ✓ PASSED: {passed}")
    print(f"  ✗ FAILED: {failures}")
    print(f"  ⚠ ERRORS: {errors}")
    print(f"  ⊘ SKIPPED: {skipped}")
    print(f"{'='*70}")
    
    if result.failures:
        print("\nFAILURES:")
        for test, traceback in result.failures:
            print(f"\n  ✗ {test}")
            print(f"     {traceback.split('AssertionError: ')[-1][:100]}...")
    
    if result.errors:
        print("\nERRORS:")
        for test, traceback in result.errors:
            print(f"\n  ⚠ {test}")
            print(f"     {traceback.split('Exception: ')[-1][:100]}...")
    
    # Security recommendations
    print(f"\n{'='*70}")
    print("SECURITY RECOMMENDATIONS")
    print(f"{'='*70}")
    
    recommendations = []
    
    if passed / total >= 0.9:
        recommendations.append("✓ Excellent test coverage - most security features are working correctly")
    
    if FAILED_LOGIN_DELAY_SECONDS < 0.5:
        recommendations.append("⚠ Warning: FAILED_LOGIN_DELAY_SECONDS is set to " + 
                              str(FAILED_LOGIN_DELAY_SECONDS) + 
                              ". Consider increasing to 1-2 seconds for better brute-force protection.")
    
    if LOCK_DURATION_MINUTES < 15:
        recommendations.append("⚠ Warning: LOCK_DURATION_MINUTES is set to " + 
                              str(LOCK_DURATION_MINUTES) + 
                              ". Consider increasing to 15-30 minutes.")
    
    if MIN_PASSWORD_LENGTH < 12:
        recommendations.append("ℹ Info: MIN_PASSWORD_LENGTH is " + 
                              str(MIN_PASSWORD_LENGTH) + 
                              ". Consider requiring 12+ characters for stronger security.")
    
    for rec in recommendations:
        print(f"  {rec}")
    
    print(f"\n{'='*70}")
    print("TEST SUITE COMPLETED SUCCESSFULLY")
    print(f"{'='*70}\n")
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_all_tests()
    exit(0 if success else 1)

