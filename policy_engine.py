import re
from datetime import datetime

# 1. Policy Engine
def evaluate_time_and_device(ip_address, device_info, stored_unknown=False):
    """
    If login time between 9 AM - 6 PM -> FULL ACCESS
    If outside working hours -> LIMITED ACCESS
    If unknown device or IP -> BLOCK ACCESS
    """
    now = datetime.now()
    hour = now.hour
    
    if stored_unknown:
        return "BLOCKED", 40 # Device risk
        
    # Check time: 9 AM to 6 PM (18:00)
    time_risk = 0
    access_level = "FULL"
    if hour < 9 or hour >= 18:
        time_risk = 40
        access_level = "LIMITED"
        
    return access_level, time_risk

# 2. Risk Engine
def calculate_risk(query_text, time_risk, device_risk):
    """
    Risk Score = Time Risk + Device Risk + Query Sensitivity
    Returns risk_score
    """
    query_sensitivity = 0
    q_lower = query_text.lower()
    if 'password' in q_lower or 'billing' in q_lower or 'salary' in q_lower:
        query_sensitivity = 30
        
    risk_score = time_risk + device_risk + query_sensitivity
    return min(risk_score, 100) # Max 100

def determine_access_from_risk(risk_score):
    """
    0-30 -> Allow (FULL)
    31-70 -> Partial Data (LIMITED)
    71-100 -> Block (BLOCKED)
    """
    if risk_score <= 30:
        return "FULL"
    elif risk_score <= 70:
        return "LIMITED"
    else:
        return "BLOCKED"

# 3. Query Filter (Middleware layer)
def filter_query(query_text, access_level):
    """
    FULL -> No change
    LIMITED -> Remove sensitive columns, Limit rows
    BLOCKED -> Do not execute (returns None)
    """
    if access_level == "FULL":
        return query_text
    elif access_level == "BLOCKED":
        return None
    elif access_level == "LIMITED":
        # Modify query:
        # 1. Clean the query and remove trailing semicolon
        query_text = query_text.strip()
        if query_text.endswith(";"):
            query_text = query_text[:-1]

        # Basic Validation check to avoid modifying malformed queries
        if not query_text.lower().startswith("select ") or " from " not in query_text.lower():
            return None # Reject malformed or incomplete limit modifications

        # 2. Limit rows safely
        if "limit " not in query_text.lower():
            query_text += " LIMIT 10"
            
        # 3. Handle sensitive columns
        # For simplicity, if we see '*', we can replace it with 'patient_name, medical_history'
        # If it's a SELECT query:
        if query_text.lower().startswith("select"):
            # A very simple AST rewrite for demonstration:
            query_text = re.sub(r'(?i)select\s+\*\s+from', 'SELECT patient_name, medical_history FROM', query_text)
            
            # If they manually selected sensitive cols, we mask them by replacing them with safe ones or removing
            query_text = re.sub(r'(?i)salary\s*,?', '', query_text)
            query_text = re.sub(r'(?i)password\s*,?', '', query_text)
            query_text = re.sub(r'(?i)billing_info\s*,?', '', query_text)
            
            # Fix dangling commas
            query_text = re.sub(r',\s*from', ' FROM', query_text, flags=re.IGNORECASE)
            query_text = re.sub(r'(?i)select\s+from', 'SELECT patient_name FROM', query_text)
            
        return query_text

def check_access(cursor, username, role, table_name, purpose, ip_address, device_info, query_text):
    """
    Returns (is_allowed, msg, filtered_query, access_level, risk_score)
    """
    if not table_name:
        return False, "Could not determine table name from query.", query_text, "BLOCKED", 100
        
    # Standard Purpose-Based Access
    cursor.execute("SELECT id FROM user_purposes WHERE username = %s AND purpose = %s", (username, purpose))
    if not cursor.fetchone():
        return False, "Purpose not allowed for this user.", query_text, "BLOCKED", 100
        
    cursor.execute("SELECT id FROM access_policies WHERE role = %s AND table_name = %s AND allowed_purpose = %s", (role, table_name, purpose))
    if not cursor.fetchone():
        return False, "Policy restriction: role cannot access this table for given purpose.", query_text, "BLOCKED", 100

    # Policy Engine checks
    # For MVP, we check if IP ends with a fake unknown marker if requested, otherwise assume known.
    device_risk = 0
    if "unknown" in device_info.lower() or "unknown" in ip_address.lower():
        device_risk = 40
        
    access_level, time_risk = evaluate_time_and_device(ip_address, device_info, stored_unknown=(device_risk > 0))
    
    # Calculate Risk
    risk_score = calculate_risk(query_text, time_risk, device_risk)
    
    # Override access level based on risk
    risk_access_level = determine_access_from_risk(risk_score)
    
    # Take the more restrictive access level
    levels = {"FULL": 1, "LIMITED": 2, "BLOCKED": 3}
    final_level = risk_access_level if levels[risk_access_level] > levels[access_level] else access_level
    
    # Filter query
    filtered_query = filter_query(query_text, final_level)
    
    if final_level == "BLOCKED" or not filtered_query:
        return False, "Access blocked due to risk/policy engine rules.", query_text, final_level, risk_score
        
    return True, f"Access granted ({final_level})", filtered_query, final_level, risk_score

def log_audit(cursor, username, role, query_text, purpose, status):
    query = "INSERT INTO audit_logs (username, role, query_text, purpose, status) VALUES (%s, %s, %s, %s, %s)"
    cursor.execute(query, (username, role, query_text, purpose, status))

def log_risk(cursor, username, ip_address, query_text, risk_score, action_taken):
    query = "INSERT INTO risk_logs (username, ip_address, query_text, risk_score, action_taken) VALUES (%s, %s, %s, %s, %s)"
    cursor.execute(query, (username, ip_address, query_text, risk_score, action_taken))
