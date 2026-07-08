from src.database.db import get_connection


def init_database():

    conn = get_connection()

    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            url TEXT,

            domain TEXT,

            decision TEXT,

            confidence INTEGER,

            risk_score INTEGER,

            lexical_score REAL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()

    conn.close()


if __name__ == "__main__":

    init_database()

    print("Database initialized.")