"""SecureVault web app. Run: python app.py --dev  (built-in TLS 1.3) or python app.py (behind Nginx)."""
import os, sys, ssl, time, secrets, hashlib, logging
import pyotp
from flask import Flask, request, redirect, make_response, render_template_string, abort, g
from werkzeug.middleware.proxy_fix import ProxyFix
from core import *

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
SESSIONS, IDLE, STEP_UP = {}, 15 * 60, 100_000
DUMMY = PH.hash("dummy-password")  # equal timing for unknown users
authlog = logging.getLogger("auth")
authlog.addHandler(logging.FileHandler(os.path.join(BASE, "auth.log")))
authlog.handlers[0].setFormatter(logging.Formatter("%(asctime)s %(message)s"))
authlog.setLevel(logging.INFO)

PAGE = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<title>SecureVault</title><style>body{font:16px system-ui;max-width:900px;margin:auto;padding:16px;color:#14213d}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbc;padding:6px;text-align:left;word-break:break-word}
input,button{font:inherit;padding:6px;margin:2px}.bad{color:#b00020;font-weight:700}</style>
<h1>SecureVault</h1>{% if g.s %}<form method=post action=/logout>{{g.s.user}} ({{g.s.role}})
<input type=hidden name=csrf value="{{g.s.csrf}}"><button>Log out</button></form>{% endif %}
{% if msg %}<p class=bad>{{msg}}</p>{% endif %}"""

def page(body, msg="", code=200, **kw):
    return render_template_string(PAGE + body, msg=msg, **kw), code

def check_totp(u, code):
    """Accept the current or previous 30 s code, never the same one twice."""
    totp, now = pyotp.TOTP(decrypt(u["totp"], "totp:" + u["username"])), int(time.time()) // 30
    for step in (now, now - 1):
        if step > u["last_step"] and secrets.compare_digest(totp.at(step * 30).encode(), code.encode()):
            query("UPDATE users SET last_step=? WHERE username=?", (step, u["username"]))
            return True
    return False

def fail(u, name):
    if u:  # 5 failures: locked for 15 minutes
        query("UPDATE users SET fails=fails+1, locked_until=CASE WHEN fails>=4 THEN ? ELSE locked_until END "
              "WHERE username=?", (int(time.time()) + 900, u["username"]))
    authlog.info(f"AUTH_FAIL ip={request.remote_addr}")
    audit(name[:30], "LOGIN_FAILED", request.remote_addr)

@app.before_request
def load_session():
    g.s = None
    token = request.cookies.get("sid")
    if token:
        key = hashlib.sha256(token.encode()).hexdigest()
        s = SESSIONS.get(key)
        if s and time.time() - s["seen"] < IDLE:
            s["seen"], g.s = time.time(), s
        else:
            SESSIONS.pop(key, None)
            audit("unknown", "INVALID_SESSION", request.remote_addr)
    if request.method == "POST" and request.path != "/login":
        if not g.s or not secrets.compare_digest(request.form.get("csrf", "").encode(), g.s["csrf"].encode()):
            abort(403)

@app.after_request
def headers(r):
    r.headers.update({"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                      "Strict-Transport-Security": "max-age=31536000", "Cache-Control": "no-store",
                      "X-Content-Type-Options": "nosniff"})
    return r

def require(*roles):
    """Deny by default: every protected route names its roles."""
    if not g.s:
        abort(redirect("/login"))
    if g.s["role"] not in roles:
        audit(g.s["user"], "DENIED", request.path)
        abort(403)

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        name, pw = request.form.get("user", ""), request.form.get("pw", "")
        u = query("SELECT * FROM users WHERE username=?", (name,), one=True)
        try:
            PH.verify(u["pw"] if u else DUMMY, pw); ok = u is not None
        except Exception:
            ok = False
        if u and u["locked_until"] > time.time():
            audit(name, "LOCKED_ATTEMPT"); authlog.info(f"AUTH_FAIL ip={request.remote_addr}")
        elif ok and check_totp(u, request.form.get("code", "")):
            query("UPDATE users SET fails=0 WHERE username=?", (name,))
            token = secrets.token_urlsafe(32)
            SESSIONS[hashlib.sha256(token.encode()).hexdigest()] = dict(
                user=name, role=u["role"], csrf=secrets.token_urlsafe(32), seen=time.time())
            audit(name, "LOGIN")
            r = make_response(redirect("/"))
            r.set_cookie("sid", token, secure=True, httponly=True, samesite="Strict")
            return r
        else:
            fail(u, name)
        msg = "Login failed. Check your details, or wait 15 minutes if the account is locked."
    return page("""<form method=post><input name=user placeholder=Username required>
<input name=pw type=password placeholder=Password required>
<input name=code placeholder="6-digit code" inputmode=numeric required><button>Log in</button></form>""", msg)

@app.post("/logout")
def logout():
    SESSIONS.pop(hashlib.sha256(request.cookies.get("sid", "").encode()).hexdigest(), None)
    return redirect("/login")

def records(where="", args=()):
    out = []
    for r in query("SELECT l.*, c.username, c.name, c.cnic, c.income, c.history FROM loans l "
                   "JOIN customers c ON c.id=l.customer_id " + where, args):
        d = dict(r)
        d["valid"] = signature_ok(r)
        try:
            for f in ("cnic", "income", "history"):
                d[f] = decrypt(r[f], f"{r['customer_id']}:{f}")
        except Exception:
            d.update(valid=False, cnic="?", income="?", history="?")
        out.append(d)
    return out

TABLE = """<table><tr><th>Loan<th>Name<th>CNIC<th>Income<th>History<th>Amount<th>Status<th>Action</tr>
{% for r in rows %}<tr><td>{{r.id}}<td>{{r.name}}<td>{{r.cnic}}<td>{{r.income}}<td>{{r.history}}<td>{{r.amount}}
<td>{{r.status}} {{r.officer or ''}}{% if not r.valid %}<p class=bad>TAMPERING DETECTED</p>{% endif %}<td>
{% if g.s.role=='officer' and r.status=='pending' and r.valid %}<form method=post action="/decide/{{r.id}}">
<input type=hidden name=csrf value="{{g.s.csrf}}">{% if r.amount>limit %}<input name=code placeholder="New code" required>{% endif %}
<button name=d value=approved>Approve</button><button name=d value=rejected>Reject</button></form>{% endif %}
{% if g.s.role=='auditor' %}<form method=post action="/unmask/{{r.id}}"><input type=hidden name=csrf value="{{g.s.csrf}}">
<input name=reason placeholder=Reason required minlength=5><button>Unmask</button></form>{% endif %}</tr>{% endfor %}</table>"""

@app.route("/")
def home(msg="", code=200, unmasked=None):
    require("customer", "officer", "auditor", "admin")
    role, user = g.s["role"], g.s["user"]
    if role == "admin":
        users = query("SELECT username, role, fails, locked_until FROM users")
        return page("""<table><tr><th>User<th>Role<th>Failures<th></tr>{% for u in users %}<tr><td>{{u.username}}
<td>{{u.role}}<td>{{u.fails}}<td><form method=post action="/unlock/{{u.username}}">
<input type=hidden name=csrf value="{{g.s.csrf}}"><button>Unlock</button></form></tr>{% endfor %}</table>""", users=users)
    rows = records("WHERE c.username=?", (user,)) if role == "customer" else records()
    if role == "auditor":
        for r in rows:
            if r["id"] != unmasked:
                r.update(cnic="*****" + r["cnic"][-3:], income="masked")
    audit(user, "VIEW_RECORDS", ",".join(str(r["id"]) for r in rows))
    extra = ""
    if role == "customer":
        extra = """<form method=post action=/apply><input type=hidden name=csrf value="{{g.s.csrf}}">
<input name=amount type=number min=1000 max=500000 required placeholder="Amount (PKR)"><button>Apply for loan</button></form>"""
    if role == "officer":
        extra = """<form method=post action=/search><input type=hidden name=csrf value="{{g.s.csrf}}">
<input name=cnic placeholder="Exact CNIC"><button>Search</button></form>"""
    if role == "auditor":
        extra = """<p>Audit chain: <b>{{chain}}</b></p><table>{% for a in log %}<tr><td>{{a.id}}<td>{{a.user}}
<td>{{a.action}}<td>{{a.detail}}<td>{{a.hash[:12]}}</tr>{% endfor %}</table>"""
    return page(extra + TABLE, msg, code, rows=rows, limit=STEP_UP,
                chain=verify_chain() if role == "auditor" else "",
                log=query("SELECT * FROM audit ORDER BY id DESC LIMIT 50") if role == "auditor" else [])

@app.post("/search")
def search():
    require("officer")
    rows = records("WHERE c.cnic_idx=?", (blind_index(request.form.get("cnic", "")),))
    audit(g.s["user"], "SEARCH", ",".join(str(r["id"]) for r in rows))
    return page("<a href=/>Back</a>" + TABLE, rows=rows, limit=STEP_UP)

@app.post("/apply")
def apply():
    require("customer")
    amount = request.form.get("amount", type=int)
    c = query("SELECT id FROM customers WHERE username=?", (g.s["user"],), one=True)
    if not c or not amount or not 1000 <= amount <= 500000:
        abort(400)
    query("INSERT INTO loans(customer_id,amount) VALUES(?,?)", (c["id"], amount))
    audit(g.s["user"], "APPLY", str(amount))
    return redirect("/")

@app.post("/decide/<int:loan>")
def decide(loan):
    require("officer")
    user, decision = g.s["user"], request.form.get("d")
    found = records("WHERE l.id=?", (loan,))
    if not found or decision not in ("approved", "rejected"):
        abort(400)
    r = found[0]
    if r["username"] == user:
        audit(user, "DENIED", f"own loan {loan}")
        return home("You cannot decide your own loan.", 403)
    if r["status"] != "pending" or not r["valid"]:
        return home("This loan is blocked or already decided.", 409)
    if r["amount"] > STEP_UP:
        u = query("SELECT * FROM users WHERE username=?", (user,), one=True)
        if u["locked_until"] > time.time() or not check_totp(u, request.form.get("code", "")):
            fail(u, user)
            return home("A new, valid code is needed for this amount.", 403)
    r.update(status=decision, officer=user, decided_at=int(time.time()))
    query("UPDATE loans SET status=?, officer=?, decided_at=?, signature=? WHERE id=? AND status='pending'",
          (decision, user, r["decided_at"], private_key().sign(decision_bytes(r)), loan))
    audit(user, "DECISION", f"loan {loan} {decision} amount {r['amount']}")
    return redirect("/")

@app.post("/unmask/<int:loan>")
def unmask(loan):
    require("auditor")
    reason = request.form.get("reason", "").strip()
    if len(reason) < 5:
        abort(400)
    audit(g.s["user"], "UNMASK", f"loan {loan}: {reason[:200]}")
    return home(unmasked=loan)

@app.post("/unlock/<name>")
def unlock(name):
    require("admin")
    query("UPDATE users SET fails=0, locked_until=0 WHERE username=?", (name,))
    audit(g.s["user"], "UNLOCK", name)
    return redirect("/")

@app.route("/awareness")
def awareness():
    """Phishing exercise landing page: records a click only, no inputs."""
    p = request.args.get("p", "")
    if p in ("P1", "P2", "P3"):
        audit(p, "PHISHING_CLICK")
    return page("<p>This was a planned phishing exercise. No data was collected. Warning signs: urgency, "
                "an unfamiliar address and a threat of lost access. Please report it to the team.</p>")

if __name__ == "__main__":
    if "--dev" in sys.argv:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(os.path.join(KEYS, "server.crt"), os.path.join(KEYS, "server.key"))
        app.run("0.0.0.0", 8443, ssl_context=ctx)
    else:
        from waitress import serve
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
        serve(app, host="127.0.0.1", port=8000)
