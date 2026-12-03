
import sqlite3
from werkzeug.security import generate_password_hash

DB_NAME = "inventory.db"

username = input("Enter admin username: ").strip()
new_password = input("Enter new admin password: ").strip()

if not username or not new_password:
    print("Username and password cannot be empty.")
    raise SystemExit(1)

if len(new_password) < 8:
    print("Password must be at least 8 characters.")
    raise SystemExit(1)

conn = sqlite3.connect(DB_NAME)
cursor = conn.cursor()

cursor.execute(
    "SELECT id FROM users WHERE username = ?",
    (username,)
)

admin = cursor.fetchone()

if admin:
    password_hash = generate_password_hash(new_password)

    cursor.execute(
        "UPDATE users SET password_hash = ? WHERE username = ?",
        (password_hash, username)
    )

    conn.commit()
    print("Admin password successfully reset!")
else:
    print("Admin username not found.")

conn.close()
