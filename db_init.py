import sqlite3
from models import DATABASE

conn = sqlite3.connect(DATABASE)
cursor = conn.cursor()

# Create tables
cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    name TEXT,
    role TEXT DEFAULT 'user',
    created_at INTEGER DEFAULT (strftime('%s', 'now'))
)
''')

cursor.execute('''
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    title TEXT,
    full_text TEXT,
    ai_score REAL,
    human_score REAL,
    explanation TEXT,
    sentence_scores TEXT,
    created_at INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
''')

cursor.execute('''
CREATE TABLE IF NOT EXISTS reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    token TEXT UNIQUE NOT NULL,
    created_at INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
''')

# Create admin user (password: admin123)
cursor.execute("INSERT OR IGNORE INTO users (email, password_hash, name, role) VALUES (?, ?, ?, ?)",
              ('admin@verity.ai', '$2b$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'Admin', 'admin'))

conn.commit()
conn.close()
print("✅ Database initialized! Admin: admin@verity.ai / admin123")
