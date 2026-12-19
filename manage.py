"""Usage: python manage.py init <server-ip> | crypto-demo | anchor | verify | bench | tamper loan|log"""
import os, sys, time, secrets, datetime as dt, ipaddress
import pyotp
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core import *

SCHEMA = """
CREATE TABLE users(username TEXT PRIMARY KEY, role TEXT, pw TEXT, totp BLOB,
  fails INT DEFAULT 0, locked_until INT DEFAULT 0, last_step INT DEFAULT 0);
CREATE TABLE customers(id INTEGER PRIMARY KEY, username TEXT, name TEXT, cnic BLOB,
  cnic_idx TEXT, income BLOB, history BLOB);
CREATE TABLE loans(id INTEGER PRIMARY KEY, customer_id INT, amount INT,
  status TEXT DEFAULT 'pending', officer TEXT, decided_at INT, signature BLOB);
CREATE TABLE audit(id INTEGER PRIMARY KEY, ts INT, user TEXT, action TEXT,
  detail TEXT, prev TEXT, hash TEXT);
CREATE TRIGGER no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'append-only'); END;
"""

def save(name, data):
    fd = os.open(os.path.join(KEYS, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)

def pem(key):
    return key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())

def certificates(ip):
    """Local CA (ECDSA P-256) plus a server certificate for this IP."""
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureVault Local CA")])
    now = dt.datetime.now(dt.timezone.utc)
    def build(subject, public, days, ext, critical):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=days))
                .add_extension(ext, critical).sign(ca_key, hashes.SHA256()))
    ca = build(ca_name, ca_key.public_key(), 730, x509.BasicConstraints(True, None), True)
    cert = build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)]), key.public_key(), 365,
                 x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip)),
                                              x509.DNSName("localhost")]), False)
    save("ca.crt", ca.public_bytes(s.Encoding.PEM)); save("ca.key", pem(ca_key))
    save("server.crt", cert.public_bytes(s.Encoding.PEM)); save("server.key", pem(key))

def init(ip):
    if os.path.exists(DB) or os.path.exists(KEYS):
        sys.exit("Already initialised. Delete vault.db, keys/ and anchors.txt to reset.")
    os.makedirs(KEYS, mode=0o700)
    master, nonce = AESGCM.generate_key(256), os.urandom(12)
    save("master.key", master)
    save("data.key.enc", nonce + AESGCM(master).encrypt(nonce, AESGCM.generate_key(256), b"data-key"))
    save("sign.key", pem(ed25519.Ed25519PrivateKey.generate()))
    certificates(ip)
    con = db(); con.executescript(SCHEMA); con.close()
    print("Note these now; they are shown once.\n")
    for user, role in [("officer1", "officer"), ("auditor1", "auditor"), ("admin1", "admin"),
                       ("ali", "customer"), ("sara", "customer")]:
        password, secret = secrets.token_urlsafe(12), pyotp.random_base32()
        query("INSERT INTO users(username,role,pw,totp) VALUES(?,?,?,?)",
              (user, role, PH.hash(password), encrypt(secret, "totp:" + user)))
        print(f"{user:9} password={password}  totp={secret}")
    # Fake data only. officer1's own record demonstrates separation of duties.
    for cid, user, name, cnic, income, amount in [
            (1, "ali", "Ali Test", "00000-0000001-1", "60000", 50000),
            (2, "sara", "Sara Test", "00000-0000002-2", "150000", 250000),
            (3, "officer1", "Officer Test", "00000-0000003-3", "90000", 80000)]:
        query("INSERT INTO customers VALUES(?,?,?,?,?,?,?)",
              (cid, user, name, encrypt(cnic, f"{cid}:cnic"), blind_index(cnic),
               encrypt(income, f"{cid}:income"), encrypt("No missed payments", f"{cid}:history")))
        query("INSERT INTO loans(customer_id,amount) VALUES(?,?)", (cid, amount))
    audit("system", "INIT")

cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "init":
    init(sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1")
elif cmd == "crypto-demo":
    blob = encrypt("00000-0000001-1", "1:cnic")
    print("Ciphertext:", blob.hex()); print("Decrypted: ", decrypt(blob, "1:cnic"))
    for label, data, aad in [("Modified byte", blob[:-1] + bytes([blob[-1] ^ 1]), "1:cnic"),
                             ("Moved to another record", blob, "2:cnic")]:
        try:
            decrypt(data, aad); print(label, "NOT detected")
        except Exception as e:
            print(label, "-> rejected:", type(e).__name__)
elif cmd == "anchor":
    r = query("SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1", one=True)
    line = f"{r['id']} {r['hash']}"
    with open(os.path.join(BASE, "anchors.txt"), "a") as f:
        f.write(f"{line} {private_key().sign(line.encode()).hex()}\n")
    print("Anchored. Copy anchors.txt to the auditor machine.")
elif cmd == "verify":
    print(verify_chain())
elif cmd == "bench":
    t = time.perf_counter(); PH.hash("benchmark-password")
    print(f"Argon2id: {(time.perf_counter() - t) * 1000:.0f} ms")
elif cmd == "tamper" and sys.argv[2:] == ["loan"]:
    query("UPDATE loans SET amount=amount*10 WHERE status!='pending'")
    print("Changed decided loan amounts directly in the database.")
elif cmd == "tamper" and sys.argv[2:] == ["log"]:
    query("DROP TRIGGER no_update"); query("UPDATE audit SET detail='edited' WHERE id=1")
    print("Edited audit entry 1.")
else:
    print(__doc__)
