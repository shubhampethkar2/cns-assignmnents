from flask import Flask, render_template, request, redirect, url_for, flash, session
import os, json, hashlib, secrets
from datetime import datetime, timedelta

# Optional libraries
try:
    import bcrypt
except:
    bcrypt = None
try:
    from cryptography.fernet import Fernet
except:
    Fernet = None

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(16)

# Database file
DB_FILE = "users.json"
if not os.path.exists(DB_FILE):
    with open(DB_FILE, "w") as f:
        json.dump({}, f)

# Fernet key setup
FERNET_KEY_FILE = "fernet.key"
if Fernet:
    if not os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, "wb") as f:
            f.write(Fernet.generate_key())
    with open(FERNET_KEY_FILE, "rb") as f:
        FERNET_KEY = f.read()
    fernet = Fernet(FERNET_KEY)
else:
    fernet = None

# --- Lockout settings ---
LOCK_THRESHOLD = 5                  # allowed wrong attempts
LOCK_DURATION_MINUTES = 15          # lock duration in minutes

# ------------------------------
# Utility functions
# ------------------------------
def load_users():
    with open(DB_FILE, "r") as f:
        return json.load(f)

def save_users(data):
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=2)

def now_iso():
    return datetime.utcnow().isoformat()

def parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None

def sha256_hash(password, salt):
    h = hashlib.sha256()
    h.update((salt + password).encode())
    return h.hexdigest()

def pbkdf2_hash(password, salt=None, iterations=200000):
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return {"salt": salt.hex(), "iterations": iterations, "dk": dk.hex()}

def bcrypt_hash(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def bcrypt_verify(password, hashpw):
    return bcrypt.checkpw(password.encode(), hashpw.encode())

def encrypt_password(password):
    return fernet.encrypt(password.encode()).decode() if fernet else password

def decrypt_password(token):
    return fernet.decrypt(token.encode()).decode() if fernet else token

def gen_captcha():
    a, b = secrets.randbelow(9) + 1, secrets.randbelow(9) + 1
    op = secrets.choice(["+", "-"])
    q = f"{a} {op} {b}"
    session["captcha_ans"] = str(eval(q))
    return q

def verify_captcha(ans):
    return session.get("captcha_ans") == ans.strip()

# --- Account lock helpers ---
def is_locked(user_record):
    locked_until = user_record.get("locked_until")
    if not locked_until:
        return False
    dt = parse_iso(locked_until)
    if not dt:
        # malformed, treat as not locked
        return False
    return datetime.utcnow() < dt

def lock_account(user_record):
    unlock_time = datetime.utcnow() + timedelta(minutes=LOCK_DURATION_MINUTES)
    user_record["locked_until"] = unlock_time.isoformat()
    user_record["failed_attempts"] = 0

def increment_failed(user_record):
    cnt = user_record.get("failed_attempts", 0) + 1
    user_record["failed_attempts"] = cnt
    if cnt >= LOCK_THRESHOLD:
        lock_account(user_record)
        return True  # locked now
    return False

def reset_failed(user_record):
    user_record["failed_attempts"] = 0
    user_record.pop("locked_until", None)

# ------------------------------
# Routes
# ------------------------------
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        captcha_q = gen_captcha()
        return render_template("register.html", captcha_q=captcha_q)

    username = request.form["username"].strip()
    password = request.form["password"]
    captcha = request.form["captcha"].strip()

    if not verify_captcha(captcha):
        flash("❌ Incorrect CAPTCHA!", "error")
        return redirect(url_for("register"))

    if not username or not password:
        flash("❌ Username and Password required!", "error")
        return redirect(url_for("register"))

    users = load_users()
    if username in users:
        flash("⚠️ Username already exists!", "error")
        return redirect(url_for("register"))

    salt = secrets.token_hex(8)
    sha = sha256_hash(password, salt)
    pbk = pbkdf2_hash(password)
    bcrypt_h = bcrypt_hash(password) if bcrypt else "bcrypt_not_installed"
    enc_pw = encrypt_password(password)

    users[username] = {
        "created_at": datetime.utcnow().isoformat(),
        "salt": salt,
        "sha256": sha,
        "pbkdf2": pbk,
        "bcrypt": bcrypt_h,
        "encrypted_password": enc_pw,
        # lockout fields
        "failed_attempts": 0,
        "locked_until": None
    }
    save_users(users)
    return redirect(url_for("login", msg="Registered Successfully! Please Login."))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        captcha_q = gen_captcha()
        msg = request.args.get("msg")
        return render_template("login.html", captcha_q=captcha_q, msg=msg)

    username = request.form["username"].strip()
    password = request.form["password"]
    captcha = request.form["captcha"].strip()

    if not verify_captcha(captcha):
        flash("❌ CAPTCHA incorrect!", "error")
        return redirect(url_for("login"))

    users = load_users()
    if username not in users:
        flash("❌ Invalid username or password!", "error")
        return redirect(url_for("login"))

    user = users[username]

    # Check lock status
    if is_locked(user):
        locked_until = parse_iso(user.get("locked_until"))
        remaining = locked_until - datetime.utcnow()
        mins = int(remaining.total_seconds() // 60)
        secs = int(remaining.total_seconds() % 60)
        flash(f"❌ Account locked due to repeated failures. Try again in {mins}m {secs}s (until {user.get('locked_until')}).", "error")
        return redirect(url_for("login"))

    valid = False

    # bcrypt verification
    if bcrypt and user.get("bcrypt") and user["bcrypt"] != "bcrypt_not_installed":
        try:
            valid = bcrypt_verify(password, user["bcrypt"])
        except Exception:
            valid = False

    # PBKDF2 verification
    if not valid:
        try:
            calc = pbkdf2_hash(password, bytes.fromhex(user["pbkdf2"]["salt"]), user["pbkdf2"]["iterations"])
            if calc["dk"] == user["pbkdf2"]["dk"]:
                valid = True
        except Exception:
            valid = False

    # SHA256 fallback
    if not valid:
        try:
            if sha256_hash(password, user["salt"]) == user["sha256"]:
                valid = True
        except Exception:
            valid = False

    if not valid:
        locked_now = increment_failed(user)
        save_users(users)
        if locked_now:
            flash(f"❌ Too many failed attempts. Account locked for {LOCK_DURATION_MINUTES} minutes.", "error")
        else:
            remaining = LOCK_THRESHOLD - user.get("failed_attempts", 0)
            flash(f"❌ Invalid username or password! {remaining} attempt(s) left before lock.", "error")
        return redirect(url_for("login"))

    # Successful login: reset counters & set session
    reset_failed(user)
    save_users(users)
    session["user"] = username
    flash("✅ Logged in successfully!", "success")
    return redirect(url_for("dashboard"))

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login", msg="Please login first!"))
    users = load_users()
    current = session["user"]
    # user_record contains every stored field for this account (what you asked)
    user_record = users.get(current, {})
    # Also send users if you want admin listing
    return render_template("dashboard.html", users=users, current_user=current, user_record=user_record)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(debug=True)
