"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import sqlite3

from flask import Flask, g, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "recipes.db"

app = Flask(__name__)


def hash_password(password: str) -> str:
    # Use pbkdf2:sha256 explicitly so we don't rely on scrypt support
    return generate_password_hash(password, method="pbkdf2:sha256")


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    return check_password_hash(stored_hash, candidate_password)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})

def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])

@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}

    email = (data.get("email") or "").strip()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    # 1) Input validation
    if not email or not username or not password:
        return jsonify({"error": "email, username, and password are required"}), 400

    # 2) Hash the password
    password_hash = hash_password(password)

    # 3) Insert into users table
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)",
            (email, username, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "email or username already exists"}), 409

    # 4) Return created user (safe fields only)
    row = db.execute(
        "SELECT id, email, username FROM users WHERE id = ?",
        (cur.lastrowid,),
    ).fetchone()

    return (
        jsonify(
            {
                "id": row["id"],
                "email": row["email"],
                "username": row["username"],
            }
        ),
        201,
    )

@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    # Require both fields
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    db = get_db()
    row = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    # If user not found OR password is wrong -> same generic error
    if row is None or not verify_password(row["password_hash"], password):
        return jsonify({"error": "Invalid username or password"}), 401

    # Success: return safe identity only
    return jsonify(
        {
            "id": row["id"],
            "username": row["username"],
        }
    ), 200
