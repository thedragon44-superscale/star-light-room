import os
import psycopg2
from dotenv import load_dotenv

# Load variables from .env
load_dotenv()
DATABASE_URL = os.environ.get('DATABASE_URL')

def initialize_database():
    print("Connecting to database...")
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()

    print("Creating tables...")
    
    # 1. Agent Profile (Needed for the homepage to render)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS agent_profile (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255),
            bio TEXT,
            status VARCHAR(50),
            license_number VARCHAR(100),
            license_states VARCHAR(100),
            phone VARCHAR(50),
            contact_email VARCHAR(255)
        )
    """)

    # 2. Users Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            email VARCHAR(255) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(50) DEFAULT 'client',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 3. Audit Log
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id SERIAL PRIMARY KEY,
            user_id INTEGER,
            action VARCHAR(255),
            ip_address VARCHAR(50),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 4. Documents Table (For Minio)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id SERIAL PRIMARY KEY,
            uploader_id INTEGER,
            client_id INTEGER,
            filename VARCHAR(255),
            storage_path VARCHAR(255),
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 5. Messages Table (For Fernet Encrypted Chat)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id SERIAL PRIMARY KEY,
            sender_id INTEGER,
            receiver_id INTEGER,
            encrypted_content TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 6. NEW: Appointments Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id SERIAL PRIMARY KEY,
            client_id INTEGER,
            start_time TIMESTAMP,
            end_time TIMESTAMP,
            status VARCHAR(50) DEFAULT 'scheduled',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # 7. NEW: Invoices/Payments Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS invoices (
            id SERIAL PRIMARY KEY,
            client_id INTEGER,
            amount DECIMAL(10, 2),
            stripe_session_id VARCHAR(255),
            status VARCHAR(50) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Insert Star's Profile so the home route has data to display
    cur.execute("SELECT COUNT(*) FROM agent_profile")
    if cur.fetchone()[0] == 0:
        print("Inserting Star's agent profile...")
        cur.execute("""
            INSERT INTO agent_profile (name, bio, status, license_number, license_states, phone, contact_email)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (
            "Star", 
            "Social strength building consulting tailored for your personal growth.", 
            "Accepting Clients", 
            "Consultant", 
            "Global", 
            "(555) 123-4567", 
            "hello@starsroom.com"
        ))

    conn.commit()
    cur.close()
    conn.close()
    print("Database initialization complete! 🚀")

if __name__ == '__main__':
    initialize_database()
