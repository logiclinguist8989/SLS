# Secure Login System with Brute-Force Protection

A Python console-based authentication system featuring secure password hashing, brute-force protection, and configurable security settings.

## Features

### Core Features
- **User Registration**: Secure account creation with password validation
- **Password Hashing**: All passwords hashed using bcrypt
- **Login Authentication**: Secure password verification
- **Brute-Force Protection**: 
  - Tracks failed login attempts per user
  - Temporarily locks accounts after 5 failed attempts
  - Configurable lock duration (default: 15 minutes)
- **Time Delays**: Artificial delays on failed logins to slow attacks
- **SQLite Database**: Lightweight, embedded database storage

### Security Features
- No plaintext password storage
- Parameterized SQL queries (prevents SQL injection)
- Password strength requirements
- Account lockout mechanism
- Login attempt logging
- Time-based lock expiration

### Additional Features
- Password strength checker
- Admin functions for user management
- Configurable security settings
- Comprehensive logging

## Project Structure

```
login_system/
├── main.py           # Console interface and menu system
├── auth_system.py    # Core authentication logic
├── database.py       # Database management
├── config.py         # Configuration settings
├── requirements.txt  # Python dependencies
├── README.md         # This file
└── users.db          # SQLite database (created on first run)
```

## Installation

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

Or install bcrypt directly:
```bash
pip install bcrypt==4.0.1
```

### 2. Run the Application

```bash
python main.py
```

## Usage

### Main Menu Options

1. **Register New User** - Create a new account
   - Requires 3+ character alphanumeric username
   - Password must meet security requirements:
     - At least 8 characters
     - At least one uppercase letter
     - At least one number
     - At least one special character

2. **Login** - Authenticate existing users
   - Accounts lock after 5 failed attempts
   - Lock duration: 15 minutes
   - All attempts logged

3. **Check Password Strength** - Test password security
   - Visual feedback on password requirements
   - Overall strength rating

4. **Admin: View User Status** - Check account details
   - Shows failed attempts count
   - Lock status and expiration

5. **Admin: Unlock Account** - Manually unlock accounts
   - Reset failed attempts count
   - Remove account lock

6. **Exit** - Close the application

## Configuration

Edit `config.py` to customize security settings:

```python
# Database settings
DATABASE_PATH = "users.db"

# Security settings
MAX_FAILED_ATTEMPTS = 5          # Lock after 5 failed attempts
LOCK_DURATION_MINUTES = 15      # Lock duration in minutes
FAILED_LOGIN_DELAY_SECONDS = 1  # Delay between failed attempts

# Password requirements
MIN_PASSWORD_LENGTH = 8
REQUIRE_SPECIAL_CHAR = True
REQUIRE_NUMBER = True
REQUIRE_UPPERCASE = True

# Logging settings
LOG_FILE = "login_attempts.log"
ENABLE_LOGGING = True
```

## Security Implementation

### Password Hashing
Uses bcrypt for secure password hashing:
- Automatic salt generation
- Work factor of 12 (configurable)
- Resistant to rainbow table attacks

### Database Security
- Parameterized SQL queries prevent injection
- Unique username constraint
- Proper transaction handling

### Brute-Force Protection
1. Tracks failed attempts per username
2. Locks account after threshold reached
3. Stores lock expiration timestamp
4. Automatically unlocks after duration expires

### Login Attempt Delays
- 1-second delay on failed logins
- Additional delay for non-existent users
- Prevents timing attacks

## Logging

All login attempts are logged to `login_attempts.log` with:
- Timestamp
- Success/failure status
- Username

Example log entry:
```
[2024-01-15T10:30:45.123456] FAILED: testuser
[2024-01-15T10:30:47.654321] SUCCESS: testuser
```

## Future Enhancements

The system is designed to be extended:

### Web Interface
Add Flask integration:
```python
from flask import Flask, request, jsonify
# Mount authentication endpoints
```

### Additional Features
- Two-factor authentication (2FA)
- Password reset functionality
- Email verification
- Session management
- IP-based rate limiting
- User roles and permissions
- Password history (prevent reuse)

## Security Best Practices

1. **Use strong passwords**: Enforce minimum complexity
2. **Regular updates**: Keep bcrypt updated
3. **Monitor logs**: Review login attempts regularly
4. **Backup database**: Protect against data loss
5. **HTTPS**: If extending to web, always use HTTPS

## Troubleshooting

### Database Issues
Delete `users.db` to reset the database:
```bash
rm users.db
python main.py
```

### Installation Issues
Ensure Python 3.7+ is installed:
```bash
python --version
```

Reinstall dependencies:
```bash
pip uninstall bcrypt
pip install bcrypt==4.0.1
```

## License

This project is provided for educational and security demonstration purposes.

## Disclaimer

This is a demonstration system. For production use, consider:
- Using a production database (PostgreSQL, MySQL)
- Adding HTTPS/TLS encryption
- Implementing proper session management
- Adding rate limiting at the infrastructure level
- Regular security audits

