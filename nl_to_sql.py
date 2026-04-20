import re

def convert_to_sql(user_input):
    """
    Converts natural language input to SQL query.
    Handles basic mappings as required.
    """
    if not user_input or not isinstance(user_input, str):
        return None
        
    user_input = user_input.strip().lower()
    
    # Pre-defined natural language to SQL mappings
    mappings = {
        "show patients": "SELECT * FROM patients",
        "employee salary": "SELECT salary FROM employees",
        "show audit logs": "SELECT * FROM audit_logs"
    }
    
    # 1. Exact matches
    if user_input in mappings:
        return mappings[user_input]
        
    # 2. Basic heuristic: if it looks like sql, just return it (assuming they just typed SQL directly)
    if user_input.startswith("select ") or user_input.startswith("insert ") or user_input.startswith("update ") or user_input.startswith("delete "):
        return user_input
        
    # 3. Handle "show <tablename>" pattern
    if user_input.startswith("show "):
        table_name = user_input[5:].strip()
        # Basic validation of table name format (alphanumeric and underscore)
        if re.match(r'^[a-zA-Z0-9_]+$', table_name):
            return f"SELECT * FROM {table_name}"
            
    # Default: could not parse into valid SQL
    return None
