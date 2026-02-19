import hashlib
import mysql.connector
import tkinter as tk
from tkinter import messagebox

# part 1: setting password security


class PasswordSecurity:
    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()

    def check_strength(self, password):
        if len(password) < 8:
            return False, "Min 8 characters required."
        if not any(char.isupper() for char in password):
            return False, "Need an uppercase letter."
        if not any(char.isdigit() for char in password):
            return False, "Need a number."
        return True, "Strong"

# part 2: develop user model


class User:
    def __init__(self, username, password_hash, role='user'):
        self.username = username
        self.password_hash = password_hash
        self.role = role

# part 3: working on authentication system


class AuthenticationSystem:
    def __init__(self, root):
        self.root = root
        self.root.title("Revenue DB Secure Login")
        self.root.geometry("350x300")

        self.security = PasswordSecurity()
        self.db_config = {
            'host': 'localhost',
            'user': 'root',
            'password': '',
            'database': 'revenue_db'
        }

        # implementing user experience
        tk.Label(root, text="Username:").pack(pady=5)
        self.user_entry = tk.Entry(root)
        self.user_entry.pack()

        tk.Label(root, text="Password:").pack(pady=5)
        self.pass_entry = tk.Entry(root, show="*")
        self.pass_entry.pack()

        tk.Button(root, text="Register as User",
                  command=self.handle_register).pack(pady=10)
        tk.Button(root, text="Login", command=self.handle_login).pack()

    def get_db_connection(self):
        return mysql.connector.connect(**self.db_config)

    def handle_register(self):
        username = self.user_entry.get()
        password = self.pass_entry.get()

        is_strong, msg = self.security.check_strength(password)
        if not is_strong:
            messagebox.showwarning("Validation Error", msg)
            return

        hashed = self.security.hash_password(password)

        try:
            conn = self.get_db_connection()
            cursor = conn.cursor()
            query = "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)"
            cursor.execute(query, (username, hashed, 'user'))
            conn.commit()
            messagebox.showinfo("Success", "User stored in MySQL!")
        except mysql.connector.Error as err:
            messagebox.showerror("DB Error", f"Error: {err}")
        finally:
            if conn.is_connected():
                cursor.close()
                conn.close()

    def handle_login(self):
        username = self.user_entry.get()
        password = self.pass_entry.get()
        hashed_input = self.security.hash_password(password)

        try:
            conn = self.get_db_connection()
            cursor = conn.cursor(dictionary=True)
            query = "SELECT * FROM users WHERE username = %s"
            cursor.execute(query, (username,))
            user_record = cursor.fetchone()

            if user_record and user_record['password_hash'] == hashed_input:
                messagebox.showinfo(
                    "Success", f"Welcome {username}! Role: {user_record['role']}")
            else:
                messagebox.showerror("Denied", "Invalid username or password.")
        except mysql.connector.Error as err:
            messagebox.showerror("DB Error", f"Error: {err}")
        finally:
            if conn.is_connected():
                cursor.close()
                conn.close()


if __name__ == "__main__":
    root = tk.Tk()
    app = AuthenticationSystem(root)
    root.mainloop()
