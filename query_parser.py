import re

def extract_table_name(query):
    """
    Extracts the table name from a simplistic SQL query.
    Handles basic SELECT, INSERT, UPDATE, DELETE statements and strips semicolons.
    """
    query_upper = query.strip().upper()
    
    # Strip semicolons at the end
    query_upper = query_upper.rstrip(';')
    
    # Condense multiple spaces and newlines
    query_condensed = re.sub(r'\s+', ' ', query_upper)
    
    table_name = None
    
    # Parse SELECT statement
    if query_condensed.startswith('SELECT'):
        match = re.search(r'\sFROM\s+([A-Z0-9_]+)', query_condensed)
        if match:
            table_name = match.group(1)
            
    # Parse UPDATE statement
    elif query_condensed.startswith('UPDATE'):
        match = re.search(r'^UPDATE\s+([A-Z0-9_]+)', query_condensed)
        if match:
            table_name = match.group(1)
            
    # Parse DELETE statement
    elif query_condensed.startswith('DELETE'):
        match = re.search(r'^DELETE\s+FROM\s+([A-Z0-9_]+)', query_condensed)
        if match:
            table_name = match.group(1)
            
    # Parse INSERT statement
    elif query_condensed.startswith('INSERT'):
        match = re.search(r'^INSERT\s+INTO\s+([A-Z0-9_]+)', query_condensed)
        if match:
            table_name = match.group(1)
            
    # Return lowercase for consistency in matching
    return table_name.lower() if table_name else None
