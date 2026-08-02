-- Core Users
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'client'
);

-- Agent Profile Details
CREATE TABLE agent_profile (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255),
    bio TEXT,
    license_number VARCHAR(255),
    license_states VARCHAR(255),
    phone VARCHAR(50),
    contact_email VARCHAR(255)
);

-- Booking System
CREATE TABLE appointments (
    id SERIAL PRIMARY KEY,
    client_id INTEGER REFERENCES users(id),
    start_time TIMESTAMP WITH TIME ZONE,
    end_time TIMESTAMP WITH TIME ZONE,
    session_type VARCHAR(255),
    status VARCHAR(50) DEFAULT 'pending_payment',
    payment_status VARCHAR(50) DEFAULT 'unpaid',
    stripe_session_id VARCHAR(255),
    amount_paid NUMERIC(10,2)
);

-- Resource Vault
CREATE TABLE documents (
    id SERIAL PRIMARY KEY,
    uploader_id INTEGER REFERENCES users(id),
    client_id INTEGER REFERENCES users(id),
    filename VARCHAR(255),
    storage_path VARCHAR(255),
    uploaded_at TIMESTAMP WITH TIME ZONE
);

-- Social Dashboard Feed
CREATE TABLE feed_posts (
    id SERIAL PRIMARY KEY,
    uploader_id INTEGER,
    text_content TEXT,
    media_type VARCHAR(50),
    storage_path VARCHAR(255),
    uploaded_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Secure Direct Messaging
CREATE TABLE messages (
    id SERIAL PRIMARY KEY,
    sender_id INTEGER REFERENCES users(id),
    receiver_id INTEGER REFERENCES users(id),
    encrypted_content TEXT,
    created_at TIMESTAMP WITH TIME ZONE
);

-- Agent Schedule Availability
CREATE TABLE availability (
    id SERIAL PRIMARY KEY,
    day_of_week VARCHAR(20),
    start_time TIME WITHOUT TIME ZONE,
    end_time TIME WITHOUT TIME ZONE
);

-- Contact / Intake Forms
CREATE TABLE inquiries (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255),
    email VARCHAR(255),
    message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Security / Action Logging
CREATE TABLE audit_log (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    action VARCHAR(255),
    ip_address VARCHAR(45),
    created_at TIMESTAMP WITH TIME ZONE
);
