import math
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import date
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")
MANAGER_CODE = "EVENT-MANAGER"  # keep in capitals
PER_PAGE = 5
EVENT_TYPES = ["Wedding", "Birthday", "Conference", "Corporate", "Concert", "Other"]
STATUSES = ["Pending", "Quoted", "Approved", "Rejected"]

app = Flask(__name__)
app.secret_key = os.urandom(24)


# ---------- Database ----------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def query(sql, args=()):
    with closing(get_db()) as conn:
        return conn.execute(sql, args).fetchall()


def execute(sql, args=()):
    with closing(get_db()) as conn, conn:
        conn.execute(sql, args)


def init_db():
    """Delete db.sqlite if it exists, then create a fresh one."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    with closing(get_db()) as conn, conn:
        conn.executescript("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role TEXT NOT NULL CHECK (role IN ('manager', 'guest')),
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT,
                password TEXT NOT NULL
            );
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guest_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                type TEXT NOT NULL,
                event_date TEXT NOT NULL,
                venue TEXT NOT NULL,
                attendees INTEGER NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'Pending'
            );
            CREATE TABLE budgets (
                event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
                amount REAL NOT NULL,
                note TEXT
            );
            CREATE TABLE costs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                item TEXT NOT NULL,
                quantity INTEGER NOT NULL,
                unit_price REAL NOT NULL
            );
        """)


# ---------- Helpers ----------
def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not g.user:
                flash("Please log in first.", "warning")
                return redirect(url_for("manager_login" if role == "manager" else "guest_login"))
            if role and g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def events_source():
    """Events this user may see. Guests see costs only after a quote is sent."""
    manager = g.user["role"] == "manager"
    visible = "1" if manager else "e.status != 'Pending'"
    scope = "1" if manager else "e.guest_id = ?"
    sql = f"""(
        SELECT e.*, u.name AS guest, b.amount AS budget, b.note AS note,
               CASE WHEN {visible} THEN
                   (SELECT SUM(quantity * unit_price) FROM costs WHERE event_id = e.id)
               END AS total
        FROM events e
        JOIN users u ON u.id = e.guest_id
        LEFT JOIN budgets b ON b.event_id = e.id
        WHERE {scope}
    ) AS ev"""
    return sql, [] if manager else [g.user["id"]]


def get_event(event_id):
    source, args = events_source()
    rows = query(f"SELECT * FROM {source} WHERE id = ?", args + [event_id])
    if not rows:
        abort(404)
    return rows[0]


def filtered_events(extra="1"):
    """Search, filter and paginate events."""
    source, args = events_source()
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    kind = request.args.get("type", "")
    where = [extra]

    if q:
        where.append("(title LIKE ? OR venue LIKE ? OR guest LIKE ?)")
        args += [f"%{q}%"] * 3
    if status in STATUSES:
        where.append("status = ?")
        args.append(status)
    if kind in EVENT_TYPES:
        where.append("type = ?")
        args.append(kind)

    base = f"FROM {source} WHERE {' AND '.join(where)}"
    count = query(f"SELECT COUNT(*) {base}", args)[0][0]
    pages = max(1, math.ceil(count / PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = query(f"SELECT * {base} ORDER BY event_date, id LIMIT ? OFFSET ?",
                 args + [PER_PAGE, (page - 1) * PER_PAGE])
    return {"events": rows, "page": page, "pages": pages,
            "q": q, "status": status, "kind": kind}


def positive_number(value, cast=float):
    try:
        number = cast(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) and number > 0 else None


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    if "user_id" in session:
        rows = query("SELECT * FROM users WHERE id = ?", (session["user_id"],))
        g.user = rows[0] if rows else None

    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or request.form.get("csrf_token") != token:
            abort(400, "Form expired. Reload the page and try again.")


@app.context_processor
def inject_globals():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"], "user": g.user,
            "EVENT_TYPES": EVENT_TYPES, "STATUSES": STATUSES,
            "today": date.today().isoformat()}


@app.template_filter("money")
def money(value):
    return "—" if value is None else f"₹{value:,.2f}"


# ---------- Public pages and accounts ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        role = f.get("role")
        name = f.get("name", "").strip()
        email = f.get("email", "").strip().lower()
        password = f.get("password", "")

        if role not in ("manager", "guest") or not name or "@" not in email:
            flash("Fill in role, name and a valid email.", "danger")
        elif role == "manager" and f.get("manager_code", "").strip().upper() != MANAGER_CODE:
            flash("Invalid manager code.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        else:
            try:
                execute("INSERT INTO users (role, name, email, phone, password) VALUES (?, ?, ?, ?, ?)",
                        (role, name, email, f.get("phone", "").strip(),
                         generate_password_hash(password)))
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for(f"{role}_login"))
            except sqlite3.IntegrityError:
                flash("Email is already registered.", "danger")

    return render_template("manager_guest_registration.html")


def handle_login(role):
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        rows = query("SELECT * FROM users WHERE email = ? AND role = ?", (email, role))
        if rows and check_password_hash(rows[0]["password"], request.form.get("password", "")):
            session.clear()
            session["user_id"] = rows[0]["id"]
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template(f"{role}_login.html")


@app.route("/manager/login", methods=["GET", "POST"])
def manager_login():
    return handle_login("manager")


@app.route("/guest/login", methods=["GET", "POST"])
def guest_login():
    return handle_login("guest")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not name or "@" not in email:
            flash("Name and a valid email are required.", "danger")
        elif password and len(password) < 8:
            flash("New password must be at least 8 characters.", "danger")
        else:
            hashed = generate_password_hash(password) if password else g.user["password"]
            try:
                execute("UPDATE users SET name=?, email=?, phone=?, password=? WHERE id=?",
                        (name, email, phone, hashed, g.user["id"]))
                flash("Profile updated.", "success")
                return redirect(url_for("profile"))
            except sqlite3.IntegrityError:
                flash("That email is already in use.", "danger")

    return render_template("profile.html")


# ---------- Events (guest) ----------
def save_event(event=None):
    if request.method == "POST":
        f = request.form
        title = f.get("title", "").strip()
        venue = f.get("venue", "").strip()
        kind = f.get("type")
        attendees = positive_number(f.get("attendees"), int)
        try:
            event_date = date.fromisoformat(f.get("event_date", ""))
        except ValueError:
            event_date = None

        if not title or not venue or kind not in EVENT_TYPES or not attendees:
            flash("Fill in all required fields correctly.", "danger")
        elif not event_date or event_date < date.today():
            flash("Event date cannot be in the past.", "danger")
        else:
            values = (title, kind, event_date.isoformat(), venue, attendees,
                      f.get("description", "").strip())
            if event:
                # Any change needs a new quote and a new approval
                execute("""UPDATE events SET title=?, type=?, event_date=?, venue=?,
                           attendees=?, description=?, status='Pending' WHERE id=?""",
                        values + (event["id"],))
            else:
                execute("""INSERT INTO events (title, type, event_date, venue, attendees,
                           description, guest_id) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        values + (g.user["id"],))
            flash("Event saved.", "success")
            return redirect(url_for("view_events"))

    form = request.form if request.method == "POST" else dict(event or {})
    return render_template("add_event.html", form=form, editing=event is not None)


@app.route("/events/add", methods=["GET", "POST"])
@login_required("guest")
def add_event():
    return save_event()


@app.route("/events/<int:event_id>/edit", methods=["GET", "POST"])
@login_required("guest")
def edit_event(event_id):
    return save_event(get_event(event_id))


@app.route("/events/<int:event_id>/delete", methods=["POST"])
@login_required("guest")
def delete_event(event_id):
    get_event(event_id)  # ownership check
    execute("DELETE FROM events WHERE id = ?", (event_id,))
    flash("Event deleted.", "info")
    return redirect(url_for("view_events"))


@app.route("/events/<int:event_id>/decision", methods=["POST"])
@login_required("guest")
def decide(event_id):
    event = get_event(event_id)
    decision = request.form.get("decision")
    seen_total = request.form.get("total", type=float)

    if (event["status"] != "Quoted" or decision not in ("Approved", "Rejected")
            or seen_total != event["total"]):
        flash("The quote has changed. Please review it again.", "warning")
    else:
        execute("UPDATE events SET status = ? WHERE id = ?", (decision, event_id))
        flash(f"Event {decision.lower()}.", "success")
    return redirect(url_for("view_events"))


@app.route("/events")
@login_required()
def view_events():
    data = filtered_events()
    breakdown = {}
    for event in data["events"]:
        if event["total"] is not None:
            breakdown[event["id"]] = query("SELECT * FROM costs WHERE event_id = ?", (event["id"],))
    return render_template("view_event.html", breakdown=breakdown, **data)


# ---------- Budgets ----------
@app.route("/budgets/add", methods=["GET", "POST"])
@login_required("guest")
def add_budget():
    events = query("""SELECT e.id, e.title, b.amount, b.note FROM events e
                      LEFT JOIN budgets b ON b.event_id = e.id
                      WHERE e.guest_id = ? ORDER BY e.title""", (g.user["id"],))
    selected = request.values.get("event_id", type=int)

    if request.method == "POST":
        amount = positive_number(request.form.get("amount"))
        if selected not in [e["id"] for e in events] or not amount:
            flash("Choose an event and enter a budget above zero.", "danger")
        else:
            execute("""INSERT INTO budgets (event_id, amount, note) VALUES (?, ?, ?)
                       ON CONFLICT (event_id) DO UPDATE SET
                       amount = excluded.amount, note = excluded.note""",
                    (selected, amount, request.form.get("note", "").strip()))
            flash("Budget saved.", "success")
            return redirect(url_for("view_budgets"))

    current = next((e for e in events if e["id"] == selected), None)
    return render_template("add_budget.html", events=events, selected=selected, current=current)


@app.route("/budgets/<int:event_id>/delete", methods=["POST"])
@login_required("guest")
def delete_budget(event_id):
    get_event(event_id)
    execute("DELETE FROM budgets WHERE event_id = ?", (event_id,))
    flash("Budget deleted.", "info")
    return redirect(url_for("view_budgets"))


@app.route("/budgets")
@login_required()
def view_budgets():
    fit = request.args.get("fit", "")
    extra = {"within": "budget IS NOT NULL AND total <= budget",
             "over": "total > budget"}.get(fit, "budget IS NOT NULL")
    return render_template("view_budgets.html", fit=fit, **filtered_events(extra))


# ---------- Cost management (manager) ----------
@app.route("/costs")
@login_required("manager")
def cost_management():
    return render_template("cost_management.html", event=None, **filtered_events())


@app.route("/costs/<int:event_id>", methods=["GET", "POST"])
@login_required("manager")
def event_costs(event_id):
    event = get_event(event_id)
    edit_id = request.args.get("edit", type=int)
    found = query("SELECT * FROM costs WHERE id = ? AND event_id = ?", (edit_id, event_id))
    editing = found[0] if found else None

    if request.method == "POST":
        item = request.form.get("item", "").strip()
        quantity = positive_number(request.form.get("quantity"), int)
        price = positive_number(request.form.get("unit_price"))

        if event["status"] == "Approved":
            flash("This event is approved, so its costs are locked.", "warning")
        elif not item or not quantity or not price:
            flash("Enter an item, a quantity and a price above zero.", "danger")
        else:
            if editing:
                execute("UPDATE costs SET item=?, quantity=?, unit_price=? WHERE id=?",
                        (item, quantity, price, editing["id"]))
            else:
                execute("INSERT INTO costs (event_id, item, quantity, unit_price) VALUES (?, ?, ?, ?)",
                        (event_id, item, quantity, price))
            execute("UPDATE events SET status = 'Pending' WHERE id = ?", (event_id,))
            flash("Cost saved. Send the quote when it is final.", "success")
        return redirect(url_for("event_costs", event_id=event_id))

    costs = query("SELECT * FROM costs WHERE event_id = ?", (event_id,))
    return render_template("cost_management.html", event=event, costs=costs, editing=editing)


@app.route("/costs/<int:event_id>/<int:cost_id>/delete", methods=["POST"])
@login_required("manager")
def delete_cost(event_id, cost_id):
    if get_event(event_id)["status"] == "Approved":
        flash("This event is approved, so its costs are locked.", "warning")
    else:
        execute("DELETE FROM costs WHERE id = ? AND event_id = ?", (cost_id, event_id))
        execute("UPDATE events SET status = 'Pending' WHERE id = ?", (event_id,))
        flash("Cost deleted.", "info")
    return redirect(url_for("event_costs", event_id=event_id))


@app.route("/costs/<int:event_id>/send", methods=["POST"])
@login_required("manager")
def send_quote(event_id):
    event = get_event(event_id)
    if event["status"] == "Approved" or event["total"] is None:
        flash("Add costs to an unapproved event before sending a quote.", "warning")
    else:
        execute("UPDATE events SET status = 'Quoted' WHERE id = ?", (event_id,))
        flash("Final quote sent to the guest.", "success")
    return redirect(url_for("event_costs", event_id=event_id))


# ---------- Chatbot (select a question) ----------
QUESTIONS = {
    "all": ("List all events",
            "SELECT title, event_date, venue, status FROM {src}"),
    "upcoming": ("Show upcoming events",
                 "SELECT title, event_date, venue FROM {src} WHERE event_date >= date('now','localtime') ORDER BY event_date"),
    "awaiting": ("Which quotes await approval?",
                 "SELECT title, guest, total FROM {src} WHERE status = 'Quoted'"),
    "approved": ("Which events are approved?",
                 "SELECT title, event_date, total FROM {src} WHERE status = 'Approved'"),
    "over": ("Which events are over budget?",
             "SELECT title, budget, total, total - budget AS excess FROM {src} WHERE total > budget"),
    "value": ("What is the total approved value?",
              "SELECT COUNT(*) AS events, COALESCE(SUM(total), 0) AS total_value FROM {src} WHERE status = 'Approved'"),
    "status": ("How many events are in each status?",
               "SELECT status, COUNT(*) AS events FROM {src} GROUP BY status"),
}


@app.route("/chatbot")
@login_required()
def chatbot():
    key = request.args.get("question", "")
    columns, rows, asked = [], [], None
    if key in QUESTIONS:
        asked, sql = QUESTIONS[key]
        source, args = events_source()
        rows = query(sql.format(src=source), args)
        if rows:
            columns = rows[0].keys()
    return render_template("chatbot.html", questions=QUESTIONS, key=key,
                           asked=asked, columns=columns, rows=rows)


# ---------- Dashboard ----------
@app.route("/dashboard")
@login_required()
def dashboard():
    source, args = events_source()

    def chart(sql):
        rows = query(sql.format(src=source), args)
        return {"labels": [r[0] for r in rows], "values": [r[1] for r in rows]}

    stats = query(f"""SELECT COUNT(*) AS events,
                      COALESCE(SUM(status = 'Quoted'), 0) AS quoted,
                      COALESCE(SUM(status = 'Approved'), 0) AS approved,
                      SUM(CASE WHEN status = 'Approved' THEN total END) AS value
                      FROM {source}""", args)[0]
    money_rows = query(f"""SELECT title, COALESCE(budget, 0) AS budget,
                           COALESCE(total, 0) AS total FROM {source}
                           ORDER BY id DESC LIMIT 10""", args)
    charts = {
        "status": chart("SELECT status, COUNT(*) FROM {src} GROUP BY status"),
        "type": chart("SELECT type, COUNT(*) FROM {src} GROUP BY type"),
        "month": chart("SELECT substr(event_date, 1, 7) AS m, COUNT(*) FROM {src} GROUP BY m ORDER BY m"),
        "money": {"labels": [r["title"] for r in money_rows],
                  "budget": [r["budget"] for r in money_rows],
                  "total": [r["total"] for r in money_rows]},
    }
    return render_template("dashboard.html", stats=stats, charts=charts)


init_db()

if __name__ == "__main__":
    app.run(debug=False)