from flask import Flask, request, redirect, session, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os, base64

app = Flask(__name__)
app.secret_key = os.environ.get("ONYX_SECRET", os.urandom(32).hex())
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///onyx.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# مفتاح تشفير ثابت، يُحفظ في ملف خاص
KEY_FILE = "onyx.key"
if os.path.exists(KEY_FILE):
    KEY = open(KEY_FILE, "rb").read()
else:
    KEY = AESGCM.generate_key(bit_length=256)
    with open(KEY_FILE, "wb") as f:
        f.write(KEY)
    os.chmod(KEY_FILE, 0o600)

cipher = AESGCM(KEY)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender = db.Column(db.String(40), nullable=False)
    content = db.Column(db.Text, nullable=False)

def encrypt(text):
    nonce = os.urandom(12)
    data = cipher.encrypt(nonce, text.encode(), None)
    return base64.b64encode(nonce + data).decode()

def decrypt(value):
    raw = base64.b64decode(value)
    return cipher.decrypt(raw[:12], raw[12:], None).decode()

PAGE = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ONYX SOCIAL</title>
<style>
body{background:#080812;color:white;font-family:Arial;margin:0;padding:20px}
h1{color:#a66bff;text-align:center}
.box{max-width:500px;margin:25px auto;background:#151323;padding:20px;border-radius:15px}
input,button{box-sizing:border-box;width:100%;padding:13px;margin:7px 0;border-radius:8px;border:0}
button{background:#783ce5;color:white;font-weight:bold}
.msg{background:#211c32;padding:12px;margin:8px 0;border-radius:9px}
a{color:#bd91ff}
</style>
</head>
<body>
<h1>ONYX SOCIAL</h1>
<div class="box">
{% if not user %}
<h3>CREATE ACCOUNT / LOGIN</h3>
<form method="post" action="/register">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password (12+ characters)" required>
<button>Create account</button>
</form>
<form method="post" action="/login">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button>Login</button>
</form>
{% else %}
<h3>Welcome {{user}}</h3>
<a href="/logout">Logout</a>
<h3>PRIVATE CHAT</h3>
{% for m in messages %}
<div class="msg"><b>{{m.sender}}:</b> {{m.text}}</div>
{% endfor %}
<form method="post" action="/send">
<input name="message" placeholder="Write a message..." required>
<button>Send message</button>
</form>
{% endif %}
</div>
</body>
</html>
"""

@app.route("/")
def home():
    messages = []
    if "user" in session:
        for m in Message.query.order_by(Message.id).all():
            try:
                messages.append({"sender":m.sender,"text":decrypt(m.content)})
            except Exception:
                continue
    return render_template_string(PAGE,user=session.get("user"),messages=messages)

@app.route("/register",methods=["POST"])
def register():
    u=request.form["username"].strip()
    p=request.form["password"]
    if len(u)<3 or len(p)<12:
        return "Username must be 3+ characters and password 12+ characters",400
    if User.query.filter_by(username=u).first():
        return "Username already exists",400
    db.session.add(User(username=u,password=generate_password_hash(p)))
    db.session.commit()
    session["user"]=u
    return redirect("/")

@app.route("/login",methods=["POST"])
def login():
    u=request.form["username"].strip()
    user=User.query.filter_by(username=u).first()
    if user and check_password_hash(user.password,request.form["password"]):
        session.clear()
        session["user"]=u
        return redirect("/")
    return "Invalid login",401

@app.route("/send",methods=["POST"])
def send():
    if "user" not in session:
        return redirect("/")
    message=request.form.get("message","").strip()
    if message:
        db.session.add(Message(sender=session["user"],content=encrypt(message)))
        db.session.commit()
    return redirect("/")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1",port=5050,debug=False)
