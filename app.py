import os
import secrets
import jwt
import json
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from db import get_db, close_db
from query_parser import extract_table_name
from policy_engine import check_access, log_audit, log_risk

app = Flask(__name__)
app.secret_key = 'super_secret_pbac_key'
JWT_SECRET = 'JWT_SUPER_SECRET_KEY'
app.teardown_appcontext(close_db)

def init_database():
    """Initializes the database using schema.sql if needed."""
    with app.app_context():
        db, cursor = get_db()
        try:
            with open('schema.sql', 'r') as f:
                sql = f.read()
            
            statements = []
            current_statement = ""
            for line in sql.split('\n'):
                if line.strip().startswith('--') or not line.strip():
                    continue
                current_statement += line + " "
                if ';' in line:
                    statements.append(current_statement)
                    current_statement = ""
            
            for stmt in statements:
                if stmt.strip():
                    cursor.execute(stmt.strip())
            db.commit()
            
            # Seed admin user if not exists
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            if not cursor.fetchone():
                admin_pw = generate_password_hash("adminpass")
                cursor.execute("INSERT INTO users (username, password_hash, role) VALUES ('admin', %s, 'admin')", (admin_pw,))
                db.commit()
        except Exception as e:
            print(f"Error initializing DB schema: {e}")

@app.before_request
def context_collector_and_auth():
    """Middleware: Context Collector and JWT Auth validator."""
    # Context Collector: Capture IP, Device
    ip_address = request.remote_addr or "unknown"
    device_info = request.user_agent.string or "unknown"
    
    request.user_context = {
        'ip_address': ip_address,
        'device_info': device_info,
        'time': datetime.now()
    }
    
    # Store/update context if session exists
    if 'session_token' in session: # we use session_token to store JWT in cookie for simplicity
        token = session.get('session_token')
        try:
            decoded = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
            request.user = decoded
            
            # Update user_sessions context
            db, cursor = get_db()
            session_id = decoded.get('session_id')
            if session_id:
                cursor.execute("""
                    UPDATE user_sessions 
                    SET ip_address = %s, device_info = %s 
                    WHERE session_id = %s
                """, (ip_address, device_info, session_id))
                db.commit()
        except jwt.ExpiredSignatureError:
            session.clear()
            if request.path in ['/dashboard', '/admin']:
                flash('Session expired. Please log in again.', 'error')
                return redirect(url_for('login'))
        except jwt.InvalidTokenError:
            session.clear()
            if request.path in ['/dashboard', '/admin']:
                flash('Invalid token. Please log in again.', 'error')
                return redirect(url_for('login'))
    else:
        request.user = None
        
    if request.path in ['/dashboard', '/admin'] and not request.user:
         flash('Please log in to access this page.', 'error')
         return redirect(url_for('login'))

@app.route('/')
def index():
    if request.user:
        if request.user.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    db, cursor = get_db()
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        role = request.form.get('role')
        user_purps = request.form.getlist('purposes')
        
        if not username or not password or not role or not user_purps:
            flash('Please fill all required fields and select at least one purpose.', 'error')
            return redirect(url_for('register'))
            
        cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            flash('Username already exists. Choose another one.', 'error')
            return redirect(url_for('register'))
            
        hashed_pw = generate_password_hash(password)
        
        try:
            cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
                           (username, hashed_pw, role))
            for p in user_purps:
                cursor.execute("INSERT INTO user_purposes (username, purpose) VALUES (%s, %s)",
                               (username, p))
            db.commit()
            flash('Registration successful. You may now log in.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.rollback()
            flash(f'Error registering: {e}', 'error')
            
    cursor.execute("SELECT purpose_name FROM purposes")
    purposes = sorted([row['purpose_name'] for row in cursor.fetchall()])
    return render_template('register.html', purposes=purposes)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        db, cursor = get_db()
        cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cursor.fetchone()
        
        if user and check_password_hash(user['password_hash'], password):
            session_id = secrets.token_hex(16)
            
            # Generate JWT
            payload = {
                'username': user['username'],
                'role': user['role'],
                'session_id': session_id,
                'exp': datetime.now(timezone.utc) + timedelta(hours=8)
            }
            token = jwt.encode(payload, JWT_SECRET, algorithm='HS256')
            
            # Store session in DB context collector
            ip = request.user_context['ip_address']
            device = request.user_context['device_info']
            cursor.execute("""
                INSERT INTO user_sessions (session_id, username, ip_address, device_info)
                VALUES (%s, %s, %s, %s)
            """, (session_id, user['username'], ip, device))
            
            cursor.execute("UPDATE users SET session_token = %s WHERE id = %s", (token, user['id']))
            db.commit()
            
            session['session_token'] = token
            session['username'] = user['username'] 
            
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'error')
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    current_username = request.user['username']
    current_role = request.user['role']
    
    if current_role == 'admin':
        return redirect(url_for('admin_dashboard'))
    
    db, cursor = get_db()
    cursor.execute("SELECT purpose FROM user_purposes WHERE username = %s", (current_username,))
    allowed_purposes = sorted([row['purpose'] for row in cursor.fetchall()])
    
    query_result = None
    query_error = None
    status = None
    
    if request.method == 'POST':
        sql_query = request.form.get('sql_query', '').strip()
        purpose = request.form.get('purpose', '').strip()
        
        if not sql_query or not purpose:
            query_error = "Please provide both an SQL query and an allowed purpose."
        else:
            table_name = extract_table_name(sql_query)
            
            if not table_name:
                query_error = "Could not parse table name from query. Ensure valid SQL."
                status = "Denied"
                log_audit(cursor, current_username, current_role, sql_query, purpose, status)
                log_risk(cursor, current_username, request.user_context['ip_address'], sql_query, 100, "BLOCKED")
                db.commit()
            else:
                # Context / Risk Engine checks
                ip = request.user_context['ip_address']
                device = request.user_context['device_info']
                
                is_allowed, msg, filtered_query, access_level, risk_score = check_access(
                    cursor, current_username, current_role, table_name, purpose, ip, device, sql_query)
                
                status = access_level
                log_risk(cursor, current_username, ip, sql_query, risk_score, access_level)
                
                if is_allowed and filtered_query:
                    try:
                        cursor.execute(filtered_query)
                        if filtered_query.lower().startswith('select'):
                            query_result = cursor.fetchall()
                            if not query_result:
                                query_result = [] 
                        else:
                            db.commit()
                            query_result = [{'Message': f"{cursor.rowcount} row(s) affected successfully."}]
                        query_error = f"Executed Query: {filtered_query}" # Show the query that ran
                    except Exception as e:
                        db.rollback()
                        query_error = f"Database Execution Error: {e}"
                        status = "Error"
                else:
                    query_error = msg
                
                log_audit(cursor, current_username, current_role, sql_query, purpose, status)
                db.commit()
            
    cursor.execute("SELECT * FROM audit_logs WHERE username = %s ORDER BY timestamp DESC LIMIT 10", (current_username,))
    audit_logs = cursor.fetchall()
                
    return render_template('dashboard.html', 
                           purposes=allowed_purposes, 
                           query_result=query_result, 
                           query_error=query_error, 
                           audit_logs=audit_logs,
                           status=status,
                           current_role=current_role)

@app.route('/admin')
def admin_dashboard():
    if not request.user or request.user['role'] != 'admin':
        flash('Unauthorized Access.', 'error')
        return redirect(url_for('dashboard'))
        
    db, cursor = get_db()
    
    # Fetch Data for Charts
    cursor.execute("SELECT DATE_FORMAT(timestamp, '%%Y-%%m-%%d %%H:00') as time, AVG(risk_score) as avg_risk FROM risk_logs GROUP BY time ORDER BY time DESC LIMIT 24")
    risk_over_time = cursor.fetchall()
    
    cursor.execute("SELECT action_taken, COUNT(*) as count FROM risk_logs GROUP BY action_taken")
    distribution = cursor.fetchall()
    
    cursor.execute("SELECT * FROM risk_logs ORDER BY timestamp DESC LIMIT 50")
    suspicious_logs = cursor.fetchall()
    
    cursor.execute("SELECT username, COUNT(*) as query_count FROM audit_logs GROUP BY username")
    user_activity = cursor.fetchall()
    
    return render_template('admin.html',
                           risk_over_time=risk_over_time,
                           distribution=distribution,
                           suspicious_logs=suspicious_logs,
                           user_activity=user_activity)

if __name__ == '__main__':
    init_database()
    app.run(debug=True, port=5000)
