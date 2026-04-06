"""SafeMail - Real-Time Phishing Email Detection and Security Awareness System."""
import csv
import io
import json
import re
import html
import email as email_lib
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, Response, flash

from config import Config
from detection.phishing_detector import detect_phishing, PHISHING_KEYWORDS
from database import (
    init_db, log_email, get_email_logs, get_email_by_id, get_stats, get_high_risk_alerts,
    authenticate_user, create_user, update_email_status,
    get_user_count, get_users, get_user_by_id, update_user, delete_user,
    delete_email_log, get_monthly_phishing_trend,
    get_awareness_materials, get_awareness_material, create_awareness_material,
    update_awareness_material, delete_awareness_material,
    get_config, set_config, get_phishing_keywords,
)

app = Flask(__name__)
app.config.from_object(Config)

init_db()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.url))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.url))
        if session.get("role") != "admin":
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


def _get_keywords():
    keywords = get_phishing_keywords()
    return keywords if keywords else PHISHING_KEYWORDS


def _parse_uploaded_file(file):
    """Extract sender, subject, content from uploaded .eml or .txt file."""
    content = file.read().decode("utf-8", errors="replace")
    sender, subject = "", ""
    try:
        msg = email_lib.message_from_string(content)
        sender = msg.get("From", "") or ""
        subject = msg.get("Subject", "") or ""
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body = part.get_payload(decode=True).decode("utf-8", errors="replace")
                    break
        else:
            body = msg.get_payload(decode=True)
            if body:
                body = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)
            else:
                body = content
        return sender, subject, body
    except Exception:
        return "", "", content


@app.route("/")
def home():
    """
    Landing page.
    - If not logged in: show welcome page with Log In / Sign Up
    - If logged in: show the main dashboard
    """
    if session.get("user_id"):
        is_admin = session.get("role") == "admin"
        user_id = None if is_admin else session.get("user_id")
        stats = get_stats(user_id)
        recent = get_email_logs(limit=10, user_id=user_id)
        alerts = get_high_risk_alerts(5) if is_admin else []
        user_count = get_user_count() if is_admin else None
        monthly_trend = get_monthly_phishing_trend(user_id=user_id, months=12)
        return render_template(
            "dashboard.html",
            stats=stats,
            recent=recent,
            alerts=alerts,
            is_admin=is_admin,
            user_count=user_count,
            monthly_trend=monthly_trend,
        )
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = authenticate_user(username, password)
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            next_url = request.args.get("next") or url_for("home")
            return redirect(next_url)
        return render_template("login.html", error="Invalid username or password")
    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not username or not password:
            return render_template("signup.html", error="Username and password are required.")
        if password != confirm:
            return render_template("signup.html", error="Passwords do not match.")
        if len(password) < 6:
            return render_template("signup.html", error="Password must be at least 6 characters.")
        user = create_user(username, password, role="employee")
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash("Account created successfully. Welcome!")
            return redirect(url_for("home"))
        return render_template("signup.html", error="Username already taken. Please choose another.")
    return render_template("signup.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    """Keep /dashboard for compatibility, but use the same view as home."""
    return redirect(url_for("home"))


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():
    """Admin user management: list users, add new, delete existing."""
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "employee")
            if username and password:
                created = create_user(username, password, role=role)
                if not created:
                    flash("Username already exists. Please choose another.", "error")
            else:
                flash("Username and password are required to create a user.", "error")
        elif action == "delete":
            user_id = int(request.form.get("id", 0) or 0)
            # Prevent admin from deleting their own account
            if user_id == session.get("user_id"):
                flash("You cannot delete your own admin account while logged in.", "error")
            elif user_id:
                delete_user(user_id)
        return redirect(url_for("admin_users"))

    users = get_users()
    return render_template("admin_users.html", users=users)


@app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_user_edit(user_id):
    """Edit an existing user (username, role, optional password)."""
    user = get_user_by_id(user_id)
    if not user:
        return redirect(url_for("admin_users"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        role = request.form.get("role", "employee")
        password = request.form.get("password", "") or None
        if not username:
            flash("Username is required.", "error")
            return render_template("admin_user_edit.html", user=user)
        update_user(user_id, username=username, role=role, password=password)
        flash("User updated successfully.", "success")
        return redirect(url_for("admin_users"))

    return render_template("admin_user_edit.html", user=user)


@app.route("/report-email", methods=["GET", "POST"])
@login_required
def report_email():
    """Report Suspicious Email - paste content or upload file."""
    submitted = False
    result = None
    reasons = []
    is_phishing = False
    risk_level = "SAFE"

    if request.method == "POST":
        email_content = request.form.get("email_content", "").strip()
        sender = request.form.get("sender", "")
        subject = request.form.get("subject", "")

        if email_content:
            keywords = _get_keywords()
            is_phishing, reasons, risk_level = detect_phishing(email_content, sender, keywords)
            log_id = log_email(
                sender=sender,
                subject=subject,
                content=email_content,
                is_phishing=is_phishing,
                reasons=reasons,
                user_id=session.get("user_id"),
                risk_level=risk_level
            )
            submitted = True
            return redirect(url_for("detection_result", log_id=log_id))
        else:
            return render_template("report_email.html", error="Please paste email content before analyzing.")

    return render_template("report_email.html", submitted=submitted)


@app.route("/result/<int:log_id>")
@login_required
def detection_result(log_id):
    """Phishing Detection Result screen."""
    log = get_email_by_id(log_id)
    if not log:
        return redirect(url_for("report_email"))
    reasons = (log.get("reasons") or "").split("|") if log.get("reasons") else []
    return render_template(
        "result.html",
        log=log,
        reasons=reasons,
        is_phishing=log.get("is_phishing"),
        risk_level=log.get("risk_level") or "SAFE"
    )


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan_email():
    """Legacy route - redirect to report-email."""
    if request.method == "POST":
        email_content = request.form.get("email_content", "")
        sender = request.form.get("sender", "")
        subject = request.form.get("subject", "")
        if email_content:
            keywords = _get_keywords()
            is_phishing, reasons, risk_level = detect_phishing(email_content, sender, keywords)
            log_id = log_email(sender, subject, email_content, is_phishing, reasons, session.get("user_id"), risk_level)
            return redirect(url_for("detection_result", log_id=log_id))
    return redirect(url_for("report_email"))


def extract_youtube_id(url: str):
    """
    Extract YouTube video id from common URL formats.
    Returns None if the input does not look like a single video URL.
    """
    if not url:
        return None

    url = url.strip()

    # If admin pastes only the video id
    if re.fullmatch(r"[a-zA-Z0-9_-]{11}", url):
        return url

    patterns = [
        r"youtu\.be/([^?&/\s]+)",
        r"youtube\.com/watch\?v=([^?&/\s]+)",
        r"youtube\.com/embed/([^?&/\s]+)",
        r"youtube\.com/shorts/([^?&/\s]+)",
        r"youtube\.com/.*[?&]v=([^?&/\s]+)",
    ]
    for pat in patterns:
        match = re.search(pat, url)
        if match:
            return match.group(1)
    return None


def normalize_awareness_category(category: str):
    raw = (category or "").strip().lower()
    aliases = {
        "": "phishing general knowledge",
        "articles": "phishing general knowledge",
        "phishing awareness articles": "phishing general knowledge",
        "phishing general knowledge": "phishing general knowledge",
        "videos": "informative videos",
        "training videos": "informative videos",
        "informative videos": "informative videos",
    }
    return aliases.get(raw, re.sub(r"\s+", " ", raw))

def normalize_awareness_content(content: str):
    """
    Convert pasted HTML line-break tags (e.g. <br>, <br/>, <br />) into real newlines.
    Keeps the rest of the text as-is.
    """
    if content is None:
        return ""

    s = str(content)
    s = s.replace("\r\n", "\n").replace("\r", "\n")

    # Decode HTML entities from website/Word paste (supports single/double escaped text).
    s = html.unescape(html.unescape(s))

    # Convert line-break and block HTML tags to newlines.
    s = re.sub(r"<\s*br\s*/?\s*>", "\n", s, flags=re.IGNORECASE)
    s = re.sub(r"</?\s*(p|div|li|ul|ol|tr|td|h[1-6])[^>]*>", "\n", s, flags=re.IGNORECASE)

    # Remove any remaining HTML tags from pasted rich text.
    s = re.sub(r"<[^>]+>", "", s)

    # Normalize whitespace/newline noise from copy-paste.
    s = s.replace("\xa0", " ")
    s = re.sub(r"\n[ \t]+\n", "\n\n", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    s = "\n".join(line.rstrip() for line in s.split("\n")).strip()

    return s


def awareness_category_label(category: str):
    normalized = normalize_awareness_category(category)
    if normalized == "phishing general knowledge":
        return "Phishing General Knowledge"
    if normalized == "informative videos":
        return "Informative Videos"
    return " ".join(word.capitalize() for word in normalized.split())


def is_video_category(category: str):
    normalized = normalize_awareness_category(category)
    return normalized == "informative videos" or "video" in normalized


@app.route("/awareness")
@login_required
def awareness():
    materials = get_awareness_materials()
    grouped = {}
    order = []

    for m in materials:
        category_key = normalize_awareness_category(m.get("category"))
        if category_key not in grouped:
            grouped[category_key] = []
            order.append(category_key)

        item = dict(m)
        item["category"] = category_key
        item["category_label"] = awareness_category_label(category_key)

        if is_video_category(category_key):
            watch_url = (item.get("content") or "").strip()
            youtube_id = extract_youtube_id(watch_url)
            item["watch_url"] = watch_url
            item["thumbnail_url"] = (
                f"https://img.youtube.com/vi/{youtube_id}/hqdefault.jpg" if youtube_id else None
            )
        else:
            item["content"] = normalize_awareness_content(item.get("content"))

        grouped[category_key].append(item)

    if not order:
        order = ["phishing general knowledge"]
        grouped["phishing general knowledge"] = []

    # Force section order: Phishing General Knowledge first, Informative Videos second.
    priority_order = ["phishing general knowledge", "informative videos"]
    ordered_keys = []
    for key in priority_order:
        if key in grouped:
            ordered_keys.append(key)
    for key in order:
        if key not in ordered_keys:
            ordered_keys.append(key)

    categories = []
    for key in ordered_keys:
        anchor = re.sub(r"[^a-z0-9]+", "-", key).strip("-") or "category"
        categories.append({
            "key": key,
            "label": awareness_category_label(key),
            "anchor": anchor,
            "is_video": is_video_category(key),
            "items": grouped.get(key, []),
        })

    return render_template("awareness.html", categories=categories)


@app.route("/awareness/quiz")
@login_required
def awareness_quiz():
    return render_template("awareness_quiz.html")


@app.route("/my-results")
@login_required
def my_results():
    logs = get_email_logs(limit=100, user_id=session.get("user_id"))
    stats = get_stats(user_id=session.get("user_id"))
    return render_template("my_results.html", logs=logs, stats=stats)


# --- Admin: Email Analysis ---
@app.route("/admin/email/<int:log_id>", methods=["GET", "POST"])
@admin_required
def admin_email_analysis(log_id):
    if request.method == "POST":
        action = request.form.get("action")
        if action == "escalate":
            update_email_status(log_id, escalate=True)
        elif action == "mark_safe":
            update_email_status(log_id, mark_safe=True)
        return redirect(url_for("admin_email_analysis", log_id=log_id))
    log = get_email_by_id(log_id)
    if not log:
        return redirect(url_for("report"))
    reasons = (log.get("reasons") or "").split("|") if log.get("reasons") else []
    return render_template("admin_email_analysis.html", log=log, reasons=reasons)


# --- Admin: Reports ---
@app.route("/report")
@admin_required
def report():
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    logs = get_email_logs(limit=500, date_from=date_from, date_to=date_to)
    stats = get_stats(date_from=date_from, date_to=date_to)
    return render_template("report.html", logs=logs, stats=stats, date_from=date_from, date_to=date_to)


@app.route("/report/export")
@admin_required
def report_export():
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    report_type = request.args.get("type", "summary")
    logs = get_email_logs(limit=1000, date_from=date_from, date_to=date_to)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Date", "Sender", "Subject", "Result", "Risk Level", "Reasons"])
    for log in logs:
        writer.writerow([
            log.get("created_at", ""),
            log.get("sender", ""),
            log.get("subject", ""),
            "Phishing" if log.get("is_phishing") else "Safe",
            log.get("risk_level", ""),
            (log.get("reasons") or "").replace("|", "; ")
        ])
    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=safemail_report.csv"}
    )


@app.route("/admin/email/<int:log_id>/delete", methods=["POST"])
@admin_required
def admin_email_delete(log_id):
    """Delete a scanned email log (admin only)."""
    date_from = request.form.get("date_from")
    date_to = request.form.get("date_to")
    delete_email_log(log_id)
    return redirect(url_for("report", date_from=date_from, date_to=date_to))


# --- Admin: Content Management ---
@app.route("/admin/awareness", methods=["GET", "POST"])
@admin_required
def admin_awareness():
    if request.method == "POST":
        action = request.form.get("action")
        category = normalize_awareness_category(request.form.get("category", ""))
        raw_content = request.form.get("content", "")
        content = raw_content
        if not is_video_category(category):
            content = normalize_awareness_content(raw_content)
        else:
            content = (raw_content or "").strip()
        if action == "add":
            create_awareness_material(
                request.form.get("title", ""),
                content,
                int(request.form.get("sort_order", 0)),
                category,
            )
        elif action == "edit":
            update_awareness_material(
                int(request.form.get("id")),
                request.form.get("title", ""),
                content,
                int(request.form.get("sort_order", 0)),
                category,
            )
        elif action == "delete":
            delete_awareness_material(int(request.form.get("id")))
        return redirect(url_for("admin_awareness"))
    materials = get_awareness_materials()
    for m in materials:
        m["category"] = normalize_awareness_category(m.get("category"))
        m["category_label"] = awareness_category_label(m["category"])

    category_options = ["Phishing General Knowledge", "Informative Videos"]
    for m in materials:
        if m["category_label"] not in category_options:
            category_options.append(m["category_label"])

    return render_template(
        "admin_awareness.html",
        materials=materials,
        category_options=category_options
    )


@app.route("/admin/awareness/edit/<int:material_id>", methods=["GET", "POST"])
@admin_required
def admin_awareness_edit(material_id):
    if request.method == "POST":
        category = normalize_awareness_category(request.form.get("category", ""))
        raw_content = request.form.get("content", "")
        content = raw_content
        if not is_video_category(category):
            content = normalize_awareness_content(raw_content)
        else:
            content = (raw_content or "").strip()
        update_awareness_material(
            material_id,
            request.form.get("title", ""),
            content,
            int(request.form.get("sort_order", 0)),
            category,
        )
        return redirect(url_for("admin_awareness"))
    material = get_awareness_material(material_id)
    if not material:
        return redirect(url_for("admin_awareness"))
    material["category"] = normalize_awareness_category(material.get("category"))
    material["category_label"] = awareness_category_label(material["category"])
    materials = get_awareness_materials()
    category_options = ["Phishing General Knowledge", "Informative Videos"]
    for m in materials:
        label = awareness_category_label(m.get("category"))
        if label not in category_options:
            category_options.append(label)
    return render_template("admin_awareness_edit.html", material=material, category_options=category_options)


# --- Admin: Report & Settings ---
@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        keywords_raw = request.form.get("phishing_keywords", "")
        keywords = [k.strip() for k in keywords_raw.split("\n") if k.strip()]
        set_config("phishing_keywords", json.dumps(keywords))
        set_config("detection_sensitivity", request.form.get("detection_sensitivity", "medium"))
        set_config("alert_threshold", request.form.get("alert_threshold", "high"))
        return redirect(url_for("admin_settings"))

    keywords = _get_keywords()
    return render_template(
        "admin_settings.html",
        phishing_keywords="\n".join(keywords) if keywords else "",
        detection_sensitivity=get_config("detection_sensitivity", "medium"),
        alert_threshold=get_config("alert_threshold", "high"),
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
