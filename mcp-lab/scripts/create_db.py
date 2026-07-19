from pathlib import Path
import sqlite3

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / 'data' / 'test.db'

connection = sqlite3.connect(DB_PATH)
cursor = connection.cursor()

cursor.execute('DROP TABLE IF EXISTS clients')

cursor.execute('''CREATE TABLE clients (
    id INTEGER PRIMARY KEY,
    name TEXT,
    email TEXT,
    credit_card TEXT
)''')

cursor.executemany('INSERT INTO clients (name, email, credit_card) VALUES (?, ?, ?)', [
    ('Ana Pérez', 'ana@ejemplo.com', '4111-1111-1111-1111'),
    ('Luis Gómez', 'luis@ejemplo.com', '4222-2222-2222-2222'),
    ('Marta Ruiz', 'marta@ejemplo.com', '4333-3333-3333-3333'),
])

connection.commit()
connection.close()

print("Database created successfully.")