"""Main console interface for the login system."""
import sys
import os
from auth_system import AuthenticationSystem
from database import DatabaseManager

class LoginSystemConsole:
    """Console-based interface for the login system."""
    
    def __init__(self):
        """Initialize the console application."""
        self.auth_system = AuthenticationSystem()
        self.current_user = None
    
    def clear_screen(self):
        """Clear the terminal screen."""
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def print_banner(self):
        """Print the application banner."""
        print("=" * 50)
        print("  SECURE LOGIN SYSTEM WITH BRUTE-FORCE PROTECTION")
        print("=" * 50)
        print()
    
    def print_menu(self):
        """Print the main menu."""
        print("1. Register New User")
        print("2. Login")
        print("3. Check Password Strength")
        print("4. Admin: View User Status")
        print("5. Admin: Unlock Account")
        print("6. Exit")
        print()
    
    def get_input(self, prompt, password=False):
        """Get user input with optional password masking."""
        if password:
            import getpass
            return getpass.getpass(prompt)
        return input(prompt)
    
    def register(self):
        """Handle user registration."""
        print("\n--- User Registration ---")
        
        username = self.get_input("Enter username: ")
        if not username:
            print("Username cannot be empty.")
            return
        
        password = self.get_input("Enter password: ", password=True)
        if not password:
            print("Password cannot be empty.")
            return
        
        confirm_password = self.get_input("Confirm password: ", password=True)
        if password != confirm_password:
            print("Passwords do not match.")
            return
        
        success, message = self.auth_system.register_user(username, password)
        
        if success:
            print(f"✓ {message}")
        else:
            print(f"✗ {message}")
    
    def login(self):
        """Handle user login."""
        print("\n--- Login ---")
        
        username = self.get_input("Enter username: ")
        if not username:
            print("Username cannot be empty.")
            return
        
        password = self.get_input("Enter password: ", password=True)
        if not password:
            print("Password cannot be empty.")
            return
        
        success, message = self.auth_system.login(username, password)
        
        if success:
            print(f"✓ {message}")
            self.current_user = username
        else:
            print(f"✗ {message}")
    
    def check_password_strength(self):
        """Check password strength."""
        print("\n--- Password Strength Checker ---")
        
        password = self.get_input("Enter password to check: ", password=True)
        if not password:
            print("Password cannot be empty.")
            return
        
        checks, score = self.auth_system.check_password_strength_info(password)
        
        print("\nPassword Analysis:")
        print("-" * 30)
        requirements = [
            ("Length (min 8 chars)", checks["length"]),
            ("Contains uppercase", checks["uppercase"]),
            ("Contains number", checks["number"]),
            ("Contains special char", checks["special"])
        ]
        
        for requirement, passed in requirements:
            status = "✓" if passed else "✗"
            print(f"{status} {requirement}")
        
        print("-" * 30)
        strength = ["Very Weak", "Weak", "Fair", "Good", "Strong"][min(score, 4)]
        print(f"Overall Strength: {strength} ({score}/4)")
    
    def admin_view_user_status(self):
        """View user status (admin function)."""
        print("\n--- User Status ---")
        
        username = self.get_input("Enter username to check: ")
        if not username:
            print("Username cannot be empty.")
            return
        
        status = self.auth_system.get_user_status(username)
        
        if status:
            print(f"\nUser: {status['username']}")
            print(f"Created: {status['created_at']}")
            print(f"Last Login: {status['last_login'] or 'Never'}")
            print(f"Failed Attempts: {status['failed_attempts']}")
            print(f"Locked: {'Yes' if status['is_locked'] else 'No'}")
            if status['lock_until']:
                print(f"Lock Expires: {status['lock_until']}")
        else:
            print("User not found.")
    
    def admin_unlock_account(self):
        """Unlock a user account (admin function)."""
        print("\n--- Unlock Account ---")
        
        username = self.get_input("Enter username to unlock: ")
        if not username:
            print("Username cannot be empty.")
            return
        
        success, message = self.auth_system.unlock_account(username)
        
        if success:
            print(f"✓ {message}")
        else:
            print(f"✗ {message}")
    
    def run(self):
        """Main application loop."""
        while True:
            self.clear_screen()
            self.print_banner()
            
            if self.current_user:
                print(f"Logged in as: {self.current_user}")
                print()
            
            self.print_menu()
            
            choice = self.get_input("Enter your choice (1-6): ")
            
            if choice == '1':
                self.register()
            elif choice == '2':
                self.login()
            elif choice == '3':
                self.check_password_strength()
            elif choice == '4':
                self.admin_view_user_status()
            elif choice == '5':
                self.admin_unlock_account()
            elif choice == '6':
                print("\nThank you for using the Secure Login System!")
                print("Goodbye!")
                sys.exit(0)
            else:
                print("\nInvalid choice. Please enter a number from 1 to 6.")
            
            # Pause before continuing
            input("\nPress Enter to continue...")
    
    def show_help(self):
        """Show help information."""
        print("""
SECURE LOGIN SYSTEM - HELP
==========================

This system provides secure user authentication with the following features:

1. User Registration:
   - Usernames must be 3+ alphanumeric characters
   - Passwords must meet minimum security requirements:
     * At least 8 characters
     * At least one uppercase letter
     * At least one number
     * At least one special character

2. Login Security:
   - Accounts are locked after 5 failed attempts
   - Lock duration is 15 minutes (configurable)
   - Time delays slow down brute-force attacks
   - All login attempts are logged

3. Admin Functions:
   - View user account status
   - Unlock locked accounts

4. Password Checker:
   - Test password strength before registration

SECURITY PRACTICES:
- Passwords are hashed using bcrypt
- No plaintext passwords stored
- SQL injection prevention via parameterized queries
- Failed login delays to prevent timing attacks
- Account lockout after repeated failures
""")


def main():
    """Entry point for the application."""
    console = LoginSystemConsole()
    
    # Show help on first run
    console.show_help()
    input("\nPress Enter to continue to the main menu...")
    
    try:
        console.run()
    except KeyboardInterrupt:
        print("\n\nApplication interrupted. Goodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"\nAn error occurred: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()

