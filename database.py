"""SQLite database for SafeMail."""
import sqlite3
import os
import json
import hashlib
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(__file__), "safemail.db")


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _migrate_db(conn):
    """Add new columns to existing tables if needed."""
    try:
        conn.execute("ALTER TABLE email_logs ADD COLUMN risk_level TEXT DEFAULT 'SAFE'")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE email_logs ADD COLUMN content TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE email_logs ADD COLUMN escalated INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE email_logs ADD COLUMN marked_safe INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE awareness_materials ADD COLUMN category TEXT DEFAULT 'articles'")
    except sqlite3.OperationalError:
        pass
def init_db():
    """Create tables if they don't exist."""
    with get_db() as conn:
        _migrate_db(conn)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'employee',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS email_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                subject TEXT,
                content_preview TEXT,
                is_phishing INTEGER NOT NULL,
                reasons TEXT,
                user_id INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS awareness_materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                sort_order INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Seed default users
        for username, password, role in [
            ("admin", "admin123", "admin"),
            ("employee", "employee123", "employee"),
        ]:
            cursor = conn.execute("SELECT id FROM users WHERE username = ?", (username,))
            if cursor.fetchone() is None:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, password, role),
                )

        # Seed default awareness materials
        cursor = conn.execute("SELECT COUNT(*) FROM awareness_materials")
        if cursor.fetchone()[0] == 0:
            materials = [
                ("What is Phishing?", "Phishing is a type of cyberattack where attackers impersonate trusted organizations (like Shopee) to trick users into revealing sensitive information such as passwords, credit card details, or login credentials.", 1),
                ("Common Signs of Phishing Emails", "• Urgent or threatening language (\"Act now!\", \"Account suspended!\")\n• Unknown or misspelled sender address\n• Suspicious shortened links (bit.ly, tinyurl, etc.)\n• Requests for login, password, or personal information\n• Poor grammar or spelling mistakes\n• Offers that seem too good to be true (free vouchers, prizes)", 2),
                ("How to Protect Yourself", "• Always verify the sender's email address matches official Shopee domains\n• Do not click suspicious links or download attachments from unknown senders\n• Use SafeMail to scan suspicious emails before taking action\n• Report suspicious emails to IT staff immediately\n• Use strong and unique passwords\n• Enable multi-factor authentication (MFA) where available", 3),
                ("Why SafeMail?", "SafeMail helps protect employees by detecting phishing emails in real-time and providing awareness training to reduce human error and improve cybersecurity resilience.", 4),
            ]
            for title, content, order in materials:
                conn.execute(
                    "INSERT INTO awareness_materials (title, content, sort_order) VALUES (?, ?, ?)",
                    (title, content, order)
                )


def log_email(sender: str, subject: str, content: str, is_phishing: bool, reasons: list,
              user_id: int = None, risk_level: str = "SAFE"):
    """Log a scanned email. Returns the new log ID."""
    content_preview = content[:500] + "..." if len(content) > 500 else content
    reasons_str = "|".join(reasons) if reasons else ""
    with get_db() as conn:
        cursor = conn.execute(
            """INSERT INTO email_logs (sender, subject, content_preview, content, is_phishing, risk_level, reasons, user_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (sender or "", subject or "", content_preview, content or "", 1 if is_phishing else 0,
             risk_level, reasons_str, user_id)
        )
        return cursor.lastrowid


def get_email_logs(limit: int = 50, user_id: int = None, date_from=None, date_to=None):
    """Fetch email scan logs. If user_id provided, filter by that user."""
    with get_db() as conn:
        sql = """SELECT e.id, e.sender, e.subject, e.is_phishing, e.risk_level, e.reasons,
                        e.escalated, e.marked_safe, e.created_at,
                        u.username AS reported_by
                 FROM email_logs e
                 LEFT JOIN users u ON e.user_id = u.id
                 WHERE 1=1"""
        params = []
        if user_id:
            sql += " AND e.user_id = ?"
            params.append(user_id)
        if date_from:
            sql += " AND date(e.created_at) >= date(?)"
            params.append(date_from)
        if date_to:
            sql += " AND date(e.created_at) <= date(?)"
            params.append(date_to)
        sql += " ORDER BY e.created_at DESC LIMIT ?"
        params.append(limit)
        cursor = conn.execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]


def get_email_by_id(log_id: int):
    """Get full email log by ID."""
    with get_db() as conn:
        row = conn.execute(
            """SELECT id, sender, subject, content_preview, content, is_phishing, risk_level, reasons, escalated, marked_safe, created_at
               FROM email_logs WHERE id = ?""",
            (log_id,)
        ).fetchone()
        return dict(row) if row else None


def update_email_status(log_id: int, escalate: bool = None, mark_safe: bool = None):
    """Update email status (IT actions)."""
    with get_db() as conn:
        if escalate is not None:
            conn.execute("UPDATE email_logs SET escalated = ? WHERE id = ?", (1 if escalate else 0, log_id))
        if mark_safe is not None:
            conn.execute("UPDATE email_logs SET marked_safe = ?, is_phishing = 0 WHERE id = ?", (1 if mark_safe else 0, log_id))


def get_stats(user_id: int = None, date_from=None, date_to=None):
    """Get scan statistics. Phishing = any flagged scan (HIGH/MEDIUM/LOW) not marked safe; Suspicious = LOW/MEDIUM subset."""
    with get_db() as conn:
        base = "SELECT COUNT(*) FROM email_logs WHERE 1=1"
        params = []
        if user_id:
            base += " AND user_id = ?"
            params.append(user_id)
        if date_from:
            base += " AND date(created_at) >= date(?)"
            params.append(date_from)
        if date_to:
            base += " AND date(created_at) <= date(?)"
            params.append(date_to)
        total = conn.execute(base, params).fetchone()[0]
        # Phishing = all detected threats (any risk level), not marked safe by IT
        p_params = list(params)
        phishing = conn.execute(
            base + " AND is_phishing = 1 AND (marked_safe IS NULL OR marked_safe = 0)",
            p_params
        ).fetchone()[0]
        # Suspicious = medium/low risk (also included in phishing count above)
        s_params = list(params)
        suspicious = conn.execute(
            base + " AND is_phishing = 1 AND risk_level IN ('LOW', 'MEDIUM') AND (marked_safe IS NULL OR marked_safe = 0)",
            s_params
        ).fetchone()[0]
        # Safe = not phishing or marked safe by IT
        safe = conn.execute(
            base + " AND (is_phishing = 0 OR marked_safe = 1)",
            list(params)
        ).fetchone()[0]
        return {"total": total, "phishing": phishing, "suspicious": suspicious, "safe": safe}


def get_high_risk_alerts(limit: int = 10):
    """Get unhandled phishing/suspicious alerts (HIGH/MEDIUM/LOW) for IT dashboard."""
    with get_db() as conn:
        cursor = conn.execute(
            """SELECT id, sender, subject, risk_level, created_at FROM email_logs
               WHERE is_phishing = 1
               AND (marked_safe IS NULL OR marked_safe = 0)
               AND (escalated IS NULL OR escalated = 0)
               AND (risk_level IN ('HIGH', 'MEDIUM', 'LOW') OR risk_level IS NULL)
               ORDER BY created_at DESC LIMIT ?""",
            (limit,)
        )
        return [dict(row) for row in cursor.fetchall()]


def _hash_password(password: str) -> str:
    """Hash password for storage. Supports both hashed and legacy plain text."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def _password_matches(stored: str, password: str) -> bool:
    """Check password against stored value (hashed or legacy plain)."""
    if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored.lower()):
        return _hash_password(password) == stored
    return stored == password


def get_user_by_username(username: str):
    """Get user by username (for signup uniqueness check)."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username.strip().lower(),)
        ).fetchone()
        return dict(row) if row else None


def create_user(username: str, password: str, role: str = "employee"):
    """Register a new user. Returns user dict or None if username taken."""
    username = username.strip()
    if not username or not password:
        return None
    existing = get_user_by_username(username)
    if existing:
        return None
    password_hash = _hash_password(password)
    with get_db() as conn:
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username.lower(), password_hash, role)
        )
        row = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return dict(row) if row else None


def authenticate_user(username: str, password: str):
    """Authenticate by username and password (supports hashed and legacy plain)."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, role, password_hash FROM users WHERE username = ?",
            (username.strip().lower(),)
        ).fetchone()
        if not row:
            return None
        if not _password_matches(row["password_hash"], password):
            return None
        return {"id": row["id"], "username": row["username"], "role": row["role"]}


def get_user_count() -> int:
    """Return total number of users."""
    with get_db() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return row["c"] if row else 0


def get_users():
    """Return list of all users for admin management."""
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY created_at DESC, id DESC"
        )
        return [dict(row) for row in cursor.fetchall()]


def get_user_by_id(user_id: int):
    """Return a single user by ID."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()
        return dict(row) if row else None


def update_user(user_id: int, username: str, role: str, password: str | None = None):
    """Update user details. If password is provided, update it as well."""
    username = username.strip().lower()
    with get_db() as conn:
        if password:
            password_hash = _hash_password(password)
            conn.execute(
                "UPDATE users SET username = ?, role = ?, password_hash = ? WHERE id = ?",
                (username, role, password_hash, user_id)
            )
        else:
            conn.execute(
                "UPDATE users SET username = ?, role = ? WHERE id = ?",
                (username, role, user_id)
            )


def delete_user(user_id: int):
    """Delete a user account by ID."""
    with get_db() as conn:
        try:
            conn.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (user_id,))
        except sqlite3.OperationalError:
            pass
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def delete_email_log(log_id: int):
    """Delete an email log by ID (admin only)."""
    with get_db() as conn:
        conn.execute("DELETE FROM email_logs WHERE id = ?", (log_id,))


def get_monthly_phishing_trend(user_id: int = None, months: int = 12):
    """
    Monthly phishing trend (all phishing reports not marked safe).
    Returns { months: [...], phishing_counts: [...], phishing_pct: [...] }.
    """
    with get_db() as conn:
        sql = """
            SELECT strftime('%Y-%m', e.created_at) AS ym,
                   COUNT(*) AS total,
                   SUM(
                       CASE
                           WHEN e.is_phishing = 1 AND (e.marked_safe IS NULL OR e.marked_safe = 0)
                           THEN 1
                           ELSE 0
                       END
                   ) AS phishing
            FROM email_logs e
            WHERE 1=1
        """
        params = []
        if user_id:
            sql += " AND e.user_id = ?"
            params.append(user_id)
        sql += " GROUP BY ym ORDER BY ym DESC LIMIT ?"
        params.append(months)

        rows = conn.execute(sql, params).fetchall()

    # Convert to chronological order
    rows = list(rows)[::-1]
    months_out = [r["ym"] for r in rows]
    phishing_counts = [r["phishing"] for r in rows]
    phishing_pct = []
    for r in rows:
        total = r["total"] or 0
        phishing_counts_value = r["phishing"] or 0
        phishing_pct.append(round((phishing_counts_value / total) * 100, 2) if total else 0.0)

    return {"months": months_out, "phishing_counts": phishing_counts, "phishing_pct": phishing_pct}


# --- Awareness Materials (admin) ---
def get_awareness_materials():
    with get_db() as conn:
        cursor = conn.execute(
            "SELECT id, title, content, sort_order, category FROM awareness_materials ORDER BY sort_order, id"
        )
        return [dict(row) for row in cursor.fetchall()]


def get_awareness_material(material_id: int):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, title, content, sort_order, category FROM awareness_materials WHERE id = ?",
            (material_id,)
        ).fetchone()
        return dict(row) if row else None


def create_awareness_material(title: str, content: str, sort_order: int = 0, category: str = "articles"):
    with get_db() as conn:
        cursor = conn.execute(
            "INSERT INTO awareness_materials (title, content, sort_order, category) VALUES (?, ?, ?, ?)",
            (title, content, sort_order, category)
        )
        return cursor.lastrowid


def update_awareness_material(material_id: int, title: str, content: str, sort_order: int, category: str):
    with get_db() as conn:
        conn.execute(
            """UPDATE awareness_materials
               SET title = ?, content = ?, sort_order = ?, category = ?,
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = ?""",
            (title, content, sort_order, category, material_id)
        )


def delete_awareness_material(material_id: int):
    with get_db() as conn:
        conn.execute("DELETE FROM awareness_materials WHERE id = ?", (material_id,))


# --- System Configuration (admin) ---
def get_config(key: str, default: str = None):
    with get_db() as conn:
        row = conn.execute(
            "SELECT value FROM system_config WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row else default


def set_config(key: str, value: str):
    with get_db() as conn:
        conn.execute(
            """INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
               ON CONFLICT(key) DO UPDATE SET value = ?, updated_at = CURRENT_TIMESTAMP""",
            (key, value, value)
        )


def get_phishing_keywords():
    """Get phishing keywords from config, or return None to use module default."""
    val = get_config("phishing_keywords")
    if val:
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            pass
    return None  # Caller uses default from detection module
