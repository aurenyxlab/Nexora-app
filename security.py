
import os
import json
import base64
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher

BASE = Path(__file__).resolve().parent
KEY_FILE = BASE / "onyx_secret.key"

# إنشاء مفتاح سري مرة واحدة
if not KEY_FILE.exists():
    key = AESGCM.generate_key(bit_length=256)

    with open(KEY_FILE, "xb") as f:
        f.write(key)

    os.chmod(KEY_FILE, 0o600)

KEY = KEY_FILE.read_bytes()

if len(KEY) != 32:
    raise RuntimeError("Invalid encryption key")

cipher = AESGCM(KEY)
password_hasher = PasswordHasher()

def encrypt_text(text):
    nonce = os.urandom(12)

    encrypted = cipher.encrypt(
        nonce,
        text.encode("utf-8"),
        None
    )

    return json.dumps({
        "nonce": base64.b64encode(nonce).decode(),
        "data": base64.b64encode(encrypted).decode()
    })

def decrypt_text(payload):
    data = json.loads(payload)

    nonce = base64.b64decode(data["nonce"])
    encrypted = base64.b64decode(data["data"])

    return cipher.decrypt(
        nonce,
        encrypted,
        None
    ).decode("utf-8")

def hash_password(password):
    return password_hasher.hash(password)

def verify_password(password, password_hash):
    try:
        return password_hasher.verify(
            password_hash,
            password
        )
    except Exception:
        return False

