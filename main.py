from flask import Flask, render_template, request, redirect, session, send_file, abort
import sqlite3
import hashlib
import secrets
import os
import csv
from datetime import datetime, timedelta
from functools import wraps

# ======================================================
# CONFIG
# ======================================================

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

DB_NAME = "canteen.db"

# ======================================================
# DATABASE
# ======================================================

def get_db():
    return sqlite3.connect(DB_NAME)

def init_db():
    db = get_db()
    c = db.cursor()

    c.execute("""
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message TEXT,
    role TEXT,
    created_at TEXT,
    seen INTEGER DEFAULT 0
)
""")


    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        login TEXT UNIQUE,
        password TEXT,
        role TEXT,
        allergies TEXT
    )
    """)

    c.execute("""
CREATE TABLE IF NOT EXISTS menu (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    type TEXT,
    price INTEGER,
    allergens TEXT
)
""")


    c.execute("""
    CREATE TABLE IF NOT EXISTS payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        amount INTEGER,
        date TEXT,
    status TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS attendance (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        date TEXT,
        status TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS purchases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product TEXT,
        quantity INTEGER,
        status TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        valid_until TEXT
    )
    """)

    # стартовое меню
    if not c.execute("SELECT 1 FROM menu").fetchone():
        c.execute("""
INSERT INTO menu (name,type,price,allergens)
VALUES ('Овсяная каша','Завтрак',80,'Глютен, Молоко')
""")

        c.execute("""
INSERT INTO menu (name,type,price,allergens)
VALUES ('Куриный суп','Обед',120,'Сельдерей')
""")

        c.execute("""
INSERT INTO menu (name,type,price,allergens)
VALUES ('Макароны','Обед',100,'Глютен')
""")

    db.commit()
    db.close()

# ======================================================
# SECURITY
# ======================================================

def hash_password(password):
    salt = secrets.token_hex(8)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        100_000
    ).hex()
    return f"{salt}${hashed}"

def verify_password(password, stored):
    salt, hashed = stored.split("$")
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        100_000
    ).hex() == hashed

# ======================================================
# DECORATORS
# ======================================================

def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/")
        return func(*args, **kwargs)
    return wrapper

def role_required(role):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if session.get("role") != role:
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator

# ======================================================
# AUTH
# ======================================================

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        db = get_db()
        c = db.cursor()
        c.execute(
            "SELECT * FROM users WHERE login=? and role=?",
            (request.form["login"], request.form["role"])
        )
        user = c.fetchone()

        if user and verify_password(request.form["password"], user[2]):
            session["user_id"] = user[0]
            session["role"] = user[3]
            return redirect("/dashboard")

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        db = get_db()
        c = db.cursor()
        try:
            c.execute(
                "INSERT INTO users (login,password,role) VALUES (?,?,?)",
                (
                    request.form["login"],
                    hash_password(request.form["password"]),
                    request.form["role"]
                )
            )
            db.commit()
            return redirect("/")
        except sqlite3.IntegrityError:
            return "Пользователь уже существует"

    return render_template("register.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# ======================================================
# DASHBOARD
# ======================================================

@app.route("/dashboard")
@login_required
def dashboard():
    return redirect(f"/{session['role']}")

# ======================================================
# STUDENT
# ======================================================

@app.route("/student")
@login_required
@role_required("student")
def student():
    db = get_db()
    c = db.cursor()
    menu = c.execute("SELECT * FROM menu").fetchall()
    return render_template("student.html", menu=menu)

@app.route("/pay", methods=["POST"])
@login_required
@role_required("student")
def pay():
    db = get_db()
    c = db.cursor()
    c.execute(
        "INSERT INTO payments (user_id,amount,date) VALUES (?,?,?)",
        (session["user_id"], request.form["amount"], datetime.now().isoformat())
    )
    c.execute(
    "INSERT INTO notifications (message, role, created_at) VALUES (?,?,?)",
    (
        f"Поступила оплата от ученика ID {session['user_id']} на сумму {request.form['amount']} ₽",
        "admin",
        datetime.now().isoformat()
    )
)
    c.execute(
        "INSERT INTO notifications (message, role, created_at) VALUES (?,?,?)",
        (
            "Поступила оплата за питание",
            "cook",
            datetime.now().isoformat()
        )
    )
    db.commit()
    return redirect("/student")


@app.route("/eat")
@login_required
@role_required("student")
def eat():
    today = datetime.now().date().isoformat()
    db = get_db()
    c = db.cursor()

    if c.execute(
        "SELECT 1 FROM attendance WHERE user_id=? AND date=?",
        (session["user_id"], today)
    ).fetchone():
        return "Питание уже получено сегодня"

    c.execute(
        "INSERT INTO attendance (user_id,date,status) VALUES (?,?,?)",
        (session["user_id"], today, "получено")
    )
    db.commit()
    return redirect("/student")

@app.route("/cancel_eat")
@login_required
@role_required("student")
def cancel_eat():
    today = datetime.now().date().isoformat()
    db = get_db()
    c = db.cursor()

    c.execute(
        "UPDATE attendance SET status='отменено' WHERE user_id=? AND date=?",
        (session["user_id"], today)
    )
    db.commit()
    return redirect("/student")


@app.route("/subscribe")
@login_required
@role_required("student")
def subscribe():
    valid_until = (datetime.now() + timedelta(days=30)).isoformat()
    db = get_db()
    c = db.cursor()
    c.execute(
        "INSERT INTO subscriptions (user_id,valid_until) VALUES (?,?)",
        (session["user_id"], valid_until)
    )
    db.commit()
    return redirect("/student")

# ======================================================
# COOK
# ======================================================

@app.route("/cook", methods=["GET", "POST"])
@login_required
@role_required("cook")
def cook():
    if request.method == "POST":
        db = get_db()
        c = db.cursor()
        c.execute(
            "INSERT INTO purchases (product,quantity,status) VALUES (?,?,?)",
            (request.form["product"], request.form["quantity"], "ожидает")
        )
        db.commit()

    return render_template("cook.html")

# ======================================================
# ADMIN
# ======================================================

@app.route("/admin")
@login_required
@role_required("admin")
def admin():
    db = get_db()
    c = db.cursor()
    req = c.execute("SELECT * FROM purchases").fetchall()
    notes = c.execute(
        "SELECT * FROM notifications WHERE role='admin' AND seen=0").fetchall()
    return render_template("admin.html", req=req, notes=notes) 

@app.route("/approve/<int:id>")
@login_required
@role_required("admin")
def approve(id):
    db = get_db()
    c = db.cursor()
    c.execute(
        "UPDATE purchases SET status='одобрено' WHERE id=?",
        (id,)
    )
    db.commit()
    return redirect("/admin")

@app.route("/report")
@login_required
@role_required("admin")
def report():
    db = get_db()
    c = db.cursor()
    data = c.execute("SELECT * FROM payments").fetchall()

    os.makedirs("data", exist_ok=True)
    path = "data/report.csv"

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "User ID", "Amount", "Date"])
        writer.writerows(data)

    return send_file(path, as_attachment=True)

# ======================================================
# START
# ======================================================

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
