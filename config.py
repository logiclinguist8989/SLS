"""Configuration settings for the login system."""
import os

# Database settings
DATABASE_PATH = "users.db"

# Security settings
MAX_FAILED_ATTEMPTS = 5  # Lock account after 5 failed attempts
LOCK_DURATION_MINUTES = 15  # Account locked for 15 minutes
FAILED_LOGIN_DELAY_SECONDS = 1  # Delay between failed login attempts

# Password requirements
MIN_PASSWORD_LENGTH = 8
REQUIRE_SPECIAL_CHAR = True
REQUIRE_NUMBER = True
REQUIRE_UPPERCASE = True

# Logging settings
LOG_FILE = "login_attempts.log"
ENABLE_LOGGING = True

# Session settings
SESSION_TIMEOUT_MINUTES = 30

