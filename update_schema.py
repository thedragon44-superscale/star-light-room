import os
import psycopg2
from dotenv import load_dotenv

load_dotenv()
conn = psycopg2.connect(os.environ.get('DATABASE_URL'))
cur = conn.cursor()

# Create availability table
cur.execute("""
    CREATE TABLE IF NOT EXISTS availability (
        id SERIAL PRIMARY KEY,
        day_of_week VARCHAR(20) NOT NULL,
        start_time TIME NOT NULL,
        end_time TIME NOT NULL
    );
""")

# Insert default working hours for Star if table is empty
cur.execute("SELECT COUNT(*) FROM availability;")
if cur.fetchone()[0] == 0:
    cur.execute("""
        INSERT INTO availability (day_of_week, start_time, end_time) VALUES 
        ('Monday', '09:00', '17:00'),
        ('Wednesday', '09:00', '17:00'),
        ('Friday', '10:00', '16:00');
    """)

conn.commit()
cur.close()
conn.close()
print("Availability table created and default hours added! 🚀")
