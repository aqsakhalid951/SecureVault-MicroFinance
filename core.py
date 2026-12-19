"""Keys, crypto, database and audit chain."""
import os, json, time, hmac, hashlib, sqlite3, threading
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from argon2 import PasswordHasher

BASE = os.path.dirname(os.path.abspath(__file__))
KEYS, DB = os.path.join(BASE, "keys"), os.path.join(BASE, "vault.db")
PH = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)  # Argon2id
LOCK = threading.Lock()

def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con

def query(sql, args=(), one=False):
    con = db()
    with con:
        rows = con.execute(sql, args).fetchall()
    con.close()
    return (rows[0] if rows else None) if one else rows

def read(name):
    with open(os.path.join(KEYS, name), "rb") as f:
        return f.read()

def data_key():
    """Envelope encryption: master key unwraps the data key."""
    blob = read("data.key.enc")
    return AESGCM(read("master.key")).decrypt(blob[:12], blob[12:], b"data-key")

def encrypt(text, aad):
    nonce = os.urandom(12)  # fresh 96-bit nonce every time
    return nonce + AESGCM(data_key()).encrypt(nonce, text.encode(), aad.encode())

def decrypt(blob, aad):
    return AESGCM(data_key()).decrypt(blob[:12], blob[12:], aad.encode()).decode()

def blind_index(cnic):
    key = hmac.new(data_key(), b"cnic-index", hashlib.sha256).digest()
    return hmac.new(key, cnic.encode(), hashlib.sha256).hexdigest()

def private_key():
    return serialization.load_pem_private_key(read("sign.key"), None)

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def decision_bytes(r):
    return canon({k: r[k] for k in ("id", "customer_id", "amount", "status", "officer", "decided_at")})

def signature_ok(r):
    """Pending loans must have no signature; decided loans must verify."""
    if r["status"] == "pending":
        return r["signature"] is None
    try:
        private_key().public_key().verify(r["signature"] or b"", decision_bytes(r))
        return True
    except InvalidSignature:
        return False

def entry_hash(prev, ts, user, action, detail):
    return hashlib.sha256(canon([prev, ts, user, action, detail])).hexdigest()

def audit(user, action, detail=""):
    with LOCK:
        last = query("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", one=True)
        prev, ts = last["hash"] if last else "0" * 64, int(time.time())
        query("INSERT INTO audit(ts,user,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
              (ts, user, action, detail, prev, entry_hash(prev, ts, user, action, detail)))

def verify_chain():
    """Check every link, then compare with signed anchors (detects rewrites)."""
    prev, hashes = "0" * 64, {}
    for r in query("SELECT * FROM audit ORDER BY id"):
        if r["prev"] != prev or r["hash"] != entry_hash(prev, r["ts"], r["user"], r["action"], r["detail"]):
            return f"TAMPERED at entry {r['id']}"
        prev = hashes[r["id"]] = r["hash"]
    path = os.path.join(BASE, "anchors.txt")
    if os.path.exists(path):
        for line in open(path):
            n, digest, sig = line.split()
            try:
                private_key().public_key().verify(bytes.fromhex(sig), f"{n} {digest}".encode())
            except InvalidSignature:
                return "ANCHOR FILE TAMPERED"
            if hashes.get(int(n)) != digest:
                return f"TAMPERED: log no longer matches anchor at entry {n}"
    return "OK"
