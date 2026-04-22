import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitoring_logs.db")

def get_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize all tables."""
    conn = get_conn()
    c = conn.cursor()

    # --- Logs Table ---
    c.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            action TEXT,
            message TEXT,
            file_path TEXT,
            pid INTEGER,
            process_name TEXT,
            entropy REAL,
            quarantine_path TEXT
        )
    ''')
    # Add quarantine_path column if it doesn't exist (migration)
    try:
        c.execute("ALTER TABLE logs ADD COLUMN quarantine_path TEXT")
    except Exception:
        pass

    # --- Users Table ---
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'analyst',
            created_at TEXT DEFAULT (datetime('now'))
        )
    ''')

    # --- Feedback Table ---
    c.execute('''
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            rating INTEGER,
            category TEXT,
            message TEXT,
            submitted_at TEXT DEFAULT (datetime('now'))
        )
    ''')

    # --- Quarantine Table ---
    c.execute('''
        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_path TEXT,
            quarantine_path TEXT,
            process_name TEXT,
            pid INTEGER,
            captured_at TEXT DEFAULT (datetime('now')),
            status TEXT DEFAULT 'quarantined'
        )
    ''')

    conn.commit()
    conn.close()

# ── Logs ──────────────────────────────────────────────────────────────────────

def save_event(data: dict):
    conn = get_conn()
    conn.execute('''
        INSERT INTO logs (timestamp, event_type, action, message, file_path, pid, process_name, entropy, quarantine_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        data.get("timestamp"),
        data.get("type"),
        data.get("action"),
        data.get("message"),
        data.get("file_path"),
        data.get("pid"),
        data.get("process_name"),
        data.get("entropy"),
        data.get("quarantine_path"),
    ))
    conn.commit()
    conn.close()

def get_recent_events(limit=200, event_type=None, search=None):
    conn = get_conn()
    query = "SELECT * FROM logs"
    params = []
    conditions = []
    if event_type:
        conditions.append("event_type = ?")
        params.append(event_type)
    if search:
        conditions.append("(message LIKE ? OR file_path LIKE ? OR process_name LIKE ?)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_stats():
    conn = get_conn()
    stats = {}
    stats['total_events'] = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    stats['total_alerts'] = conn.execute("SELECT COUNT(*) FROM logs WHERE event_type='alert'").fetchone()[0]
    stats['total_info']   = conn.execute("SELECT COUNT(*) FROM logs WHERE event_type='info'").fetchone()[0]
    stats['quarantined']  = conn.execute("SELECT COUNT(*) FROM quarantine").fetchone()[0]
    # Events over last hour (hourly buckets)
    hourly = conn.execute("""
        SELECT strftime('%H:%M', timestamp) as bucket, COUNT(*) as cnt
        FROM logs
        WHERE timestamp IS NOT NULL
        GROUP BY bucket ORDER BY bucket DESC LIMIT 20
    """).fetchall()
    stats['hourly'] = [{"time": r[0], "count": r[1]} for r in hourly]
    # By type
    by_type = conn.execute("SELECT event_type, COUNT(*) FROM logs GROUP BY event_type").fetchall()
    stats['by_type'] = {r[0]: r[1] for r in by_type}
    # Top processes
    top_procs = conn.execute("""
        SELECT process_name, COUNT(*) as cnt FROM logs
        WHERE process_name IS NOT NULL AND process_name != ''
        GROUP BY process_name ORDER BY cnt DESC LIMIT 5
    """).fetchall()
    stats['top_processes'] = [{"name": r[0], "count": r[1]} for r in top_procs]
    conn.close()
    return stats

# ── Users ─────────────────────────────────────────────────────────────────────

def create_user(username, email, password, role='analyst'):
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
            (username, email, generate_password_hash(password), role)
        )
        conn.commit()
        return True, "Account created."
    except sqlite3.IntegrityError as e:
        return False, "Username or email already exists."
    finally:
        conn.close()

def authenticate_user(username, password):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if row and check_password_hash(row['password_hash'], password):
        return dict(row)
    return None

def get_user_by_id(user_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else None

# ── Feedback ──────────────────────────────────────────────────────────────────

def save_feedback(username, rating, category, message):
    conn = get_conn()
    conn.execute(
        "INSERT INTO feedback (username, rating, category, message) VALUES (?,?,?,?)",
        (username, rating, category, message)
    )
    conn.commit()
    conn.close()

def get_all_feedback():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ── Quarantine ────────────────────────────────────────────────────────────────

def add_quarantine(original_path, quarantine_path, process_name, pid):
    conn = get_conn()
    conn.execute(
        "INSERT INTO quarantine (original_path, quarantine_path, process_name, pid) VALUES (?,?,?,?)",
        (original_path, quarantine_path, process_name, pid)
    )
    conn.commit()
    conn.close()

def get_quarantine_list():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM quarantine ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

# Initialize on import
init_db()
