import os
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.abspath(os.path.dirname(__file__))
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
db_url = os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(BASE, "alpha_hub.db"))
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config.update(SQLALCHEMY_DATABASE_URI=db_url, SQLALCHEMY_TRACK_MODIFICATIONS=False,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true")
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

class Bookmark(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(100), nullable=False)
    url = db.Column(db.String(500), nullable=False)

class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    content = db.Column(db.Text, nullable=False, default="")

class Todo(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    text = db.Column(db.String(250), nullable=False)
    done = db.Column(db.Boolean, default=False)

def user_now():
    return db.session.get(User, session.get("user_id")) if session.get("user_id") else None

@app.context_processor
def inject_user():
    return {"current_user": user_now()}

def signed_in(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not user_now():
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/")
def home():
    return redirect(url_for("dashboard")) if user_now() else render_template("landing.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not 3 <= len(username) <= 32:
            flash("Username must be 3–32 characters.", "error")
        elif "@" not in email or len(email) > 120:
            flash("Enter a valid email address.", "error")
        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
        elif User.query.filter((User.username == username) | (User.email == email)).first():
            flash("That username or email is already registered.", "error")
        else:
            u = User(username=username, email=email, password_hash=generate_password_hash(password))
            db.session.add(u); db.session.commit()
            session.clear(); session["user_id"] = u.id
            return redirect(url_for("dashboard"))
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        u = User.query.filter((User.username == identity) | (User.email == identity.lower())).first()
        if u and check_password_hash(u.password_hash, request.form.get("password", "")):
            session.clear(); session["user_id"] = u.id
            return redirect(url_for("dashboard"))
        flash("Incorrect username/email or password.", "error")
    return render_template("auth.html", mode="login")

@app.post("/logout")
@signed_in
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@signed_in
def dashboard():
    uid = user_now().id
    return render_template("dashboard.html",
        bookmarks=Bookmark.query.filter_by(user_id=uid).order_by(Bookmark.id.desc()).all(),
        notes=Note.query.filter_by(user_id=uid).order_by(Note.id.desc()).all(),
        todos=Todo.query.filter_by(user_id=uid).order_by(Todo.id.desc()).all())

def valid_url(raw):
    raw = (raw or "").strip()
    if raw and not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    parsed = urlparse(raw)
    return raw[:500] if parsed.scheme in ("http", "https") and parsed.netloc else None

@app.post("/bookmarks/add")
@signed_in
def bookmark_add():
    title = request.form.get("title", "").strip()
    url = valid_url(request.form.get("url"))
    if not title or len(title) > 100 or not url:
        flash("Enter a title and valid website URL.", "error")
    else:
        db.session.add(Bookmark(user_id=user_now().id, title=title, url=url)); db.session.commit()
        flash("Website saved.", "success")
    return redirect(url_for("dashboard") + "#bookmarks")

@app.post("/bookmarks/<int:item_id>/delete")
@signed_in
def bookmark_delete(item_id):
    item = Bookmark.query.filter_by(id=item_id, user_id=user_now().id).first_or_404()
    db.session.delete(item); db.session.commit()
    return redirect(url_for("dashboard") + "#bookmarks")

@app.post("/notes/add")
@signed_in
def note_add():
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()
    if not title or len(title) > 120:
        flash("Add a note title (up to 120 characters).", "error")
    else:
        db.session.add(Note(user_id=user_now().id, title=title, content=content)); db.session.commit()
        flash("Note saved to your account.", "success")
    return redirect(url_for("dashboard") + "#notes")

@app.post("/notes/<int:item_id>/delete")
@signed_in
def note_delete(item_id):
    item = Note.query.filter_by(id=item_id, user_id=user_now().id).first_or_404()
    db.session.delete(item); db.session.commit()
    return redirect(url_for("dashboard") + "#notes")

@app.post("/todos/add")
@signed_in
def todo_add():
    text = request.form.get("text", "").strip()
    if text and len(text) <= 250:
        db.session.add(Todo(user_id=user_now().id, text=text)); db.session.commit()
    return redirect(url_for("dashboard") + "#tasks")

@app.post("/todos/<int:item_id>/toggle")
@signed_in
def todo_toggle(item_id):
    item = Todo.query.filter_by(id=item_id, user_id=user_now().id).first_or_404()
    item.done = not item.done; db.session.commit()
    return redirect(url_for("dashboard") + "#tasks")

@app.post("/todos/<int:item_id>/delete")
@signed_in
def todo_delete(item_id):
    item = Todo.query.filter_by(id=item_id, user_id=user_now().id).first_or_404()
    db.session.delete(item); db.session.commit()
    return redirect(url_for("dashboard") + "#tasks")

@app.get("/api/health")
def health():
    return jsonify(status="ok", app="Alpha Hub")

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=True)
