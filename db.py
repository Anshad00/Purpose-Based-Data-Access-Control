import mysql.connector
from flask import g

# Global DB config
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': 'important',
    'database': 'pbac_db',
    'autocommit': True
}

def get_db():
    """Establish and return database connection and cursor."""
    if 'db' not in g:
        try:
            g.db = mysql.connector.connect(**DB_CONFIG)
            g.cursor = g.db.cursor(dictionary=True)
        except mysql.connector.Error as err:
            # If the database does not exist, we attempt to connect without a database
            # to create it on the fly. This keeps the application simple to run.
            if err.errno == mysql.connector.errorcode.ER_BAD_DB_ERROR:
                init_db = mysql.connector.connect(
                    host=DB_CONFIG['host'],
                    user=DB_CONFIG['user'],
                    password=DB_CONFIG['password'],
                    autocommit=True
                )
                cursor = init_db.cursor()
                cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']}")
                cursor.close()
                init_db.close()
                # Reconnect now that DB exists
                g.db = mysql.connector.connect(**DB_CONFIG)
                g.cursor = g.db.cursor(dictionary=True)
            else:
                raise err
    return g.db, g.cursor

def close_db(e=None):
    """Safely close database connection at the end of the request."""
    db = g.pop('db', None)
    if db is not None:
        g.cursor.close()
        db.close()
