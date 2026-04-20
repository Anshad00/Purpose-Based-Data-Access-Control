DROP TABLE IF EXISTS risk_logs;
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS access_policies;
DROP TABLE IF EXISTS user_purposes;
DROP TABLE IF EXISTS purposes;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS patient_records;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL,
    session_token VARCHAR(255),
    is_approved BOOLEAN DEFAULT FALSE
);

CREATE TABLE user_sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    session_id VARCHAR(255) NOT NULL,
    username VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45),
    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    device_info VARCHAR(255),
    is_active BOOLEAN DEFAULT TRUE
);

CREATE TABLE risk_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45),
    query_text TEXT NOT NULL,
    risk_score INT NOT NULL,
    action_taken VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE purposes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    purpose_name VARCHAR(100) UNIQUE NOT NULL
);

CREATE TABLE user_purposes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    purpose VARCHAR(100) NOT NULL
);

CREATE TABLE access_policies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    role VARCHAR(50) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    allowed_purpose VARCHAR(100) NOT NULL
);

CREATE TABLE audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    role VARCHAR(50) NOT NULL,
    query_text TEXT NOT NULL,
    purpose VARCHAR(100) NOT NULL,
    status VARCHAR(100) NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Target tables for testing
CREATE TABLE patients (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_name VARCHAR(100) NOT NULL,
    medical_history TEXT,
    billing_info VARCHAR(100),
    salary INT,
    password VARCHAR(255)
);

-- Pre-seed purposes
INSERT IGNORE INTO purposes (purpose_name) VALUES 
('medical_treatment'),
('billing'),
('research'),
('audit');

-- Pre-seed valid Access Policies
INSERT IGNORE INTO access_policies (role, table_name, allowed_purpose) VALUES 
('doctor', 'patients', 'medical_treatment'),
('nurse', 'patients', 'medical_treatment'),
('researcher', 'patients', 'research'),
('auditor', 'audit_logs', 'audit'),
('admin', 'patients', 'audit');

-- Pre-seed an admin user (password mapping: 'adminpass' -> hashed)
-- We will generate the password hash in the app or use a known one, but we'll register admin through script or just use plain bcrypt hash if we want.
-- Actually wait, werkzeug pbkdf2 hash is easiest to create on init.
-- For now, let's keep patients dummy data.

-- Dummy test patient records
INSERT INTO patients (patient_name, medical_history, billing_info, salary, password) VALUES 
('John Doe', 'Diabetes Type 2', 'Paid via Insurance', 50000, 'secret1'),
('Jane Smith', 'Asthma', 'Pending Checkout', 60000, 'secret2');
