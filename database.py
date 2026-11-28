"""
Database Connection & Initialization Module
Provides robust SQLite connection management and automatic table setup.
"""
import os
import sqlite3
from typing import Optional
from backend.config import config


def get_db_connection() -> sqlite3.Connection:
    """Creates a thread-safe connection to the SQLite database."""
    os.makedirs(os.path.dirname(config.DATABASE_PATH), exist_ok=True)
    conn = sqlite3.connect(config.DATABASE_PATH, timeout=20.0)
    conn.row_factory = sqlite3.Row  # Access columns by name
    return conn


def init_db() -> None:
    """Initializes the database schema if tables do not exist."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Create predictions history table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS predictions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        source_ip TEXT DEFAULT '192.168.1.100',
        destination_ip TEXT DEFAULT '10.0.0.1',
        protocol TEXT NOT NULL,
        service TEXT NOT NULL,
        flag TEXT NOT NULL,
        src_bytes INTEGER NOT NULL,
        dst_bytes INTEGER NOT NULL,
        count INTEGER NOT NULL,
        prediction TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        confidence REAL NOT NULL,
        risk_level TEXT NOT NULL,
        raw_features TEXT
    );
    """)

    # Create batch upload jobs table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS batch_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        filename TEXT NOT NULL,
        total_rows INTEGER NOT NULL,
        normal_count INTEGER NOT NULL,
        intrusion_count INTEGER NOT NULL,
        attack_percentage REAL NOT NULL
    );
    """)

    conn.commit()
    conn.close()
    print(f"[+] Database initialized at: {config.DATABASE_PATH}")


if __name__ == "__main__":
    init_db()
