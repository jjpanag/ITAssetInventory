import sqlite3, os, getpass
from werkzeug.security import generate_password_hash
from app import DB_PATH, SCHEMA
conn=sqlite3.connect(DB_PATH)
conn.executescript(SCHEMA)
count=conn.execute("SELECT count(*) FROM users").fetchone()[0]
if count==0:
    username=input("Create first admin username: ").strip()
    password=getpass.getpass("Admin password (12+ chars): ")
    if len(password)<12: raise SystemExit("Password must be at least 12 characters.")
    conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,datetime('now'))",(username,generate_password_hash(password)))
    conn.commit()
    print("Admin created.")
else: print("Database initialized; users already exist.")
conn.close()
