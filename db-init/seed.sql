CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT FALSE,
    is_default_password BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    
);

INSERT INTO users (username, password_hash, is_active, is_default_password) VALUES
('admin1', '$2b$12$R8Zy2RWdSILqW1qjBV0QDeox7xQ.n1L0tKpq3QqrKQTUOeUR4qrY2', TRUE, TRUE);