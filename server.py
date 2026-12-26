import csv, hashlib, io, os, re, threading, secrets, sqlite3, time
from fastapi import FastAPI, Header, HTTPException, Cookie, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

app = FastAPI(title="AgentGuard")
PG_URL = os.getenv("DATABASE_URL", "").strip()

class Row(dict):
    def __getitem__(self, k):
        return list(self.values())[k] if isinstance(k, int) else super().__getitem__(k)

class Result(list):
    lastrowid = rowcount = None
    def fetchone(self): return self[0] if self else None
    def fetchall(self): return self

class Postgres:
    """Lets the SQLite-style queries below run on Neon (PostgreSQL)."""
    NOW = "to_char(now() AT TIME ZONE 'utc'{}, 'YYYY-MM-DD HH24:MI:SS')"
    def __init__(self, url):
        import psycopg
        self.pg, self.url, self.conn, self.lock = psycopg, url, None, threading.RLock()
    def translate(self, sql):
        for a, b in (("datetime('now','-5 minutes')", self.NOW.format(" - interval '5 minutes'")),
                     ("datetime('now')", self.NOW.format("")),
                     ("INTEGER PRIMARY KEY", "SERIAL PRIMARY KEY"), ("BLOB", "BYTEA"), (" REAL", " DOUBLE PRECISION"),
                     ("ADD COLUMN ", "ADD COLUMN IF NOT EXISTS "), ("? IS NULL", "CAST(? AS INTEGER) IS NULL"),
                     ("FROM sqlite_master WHERE name=", "FROM information_schema.tables WHERE table_name=")):
            sql = sql.replace(a, b)
        if sql.startswith("INSERT OR REPLACE INTO profiles"):
            sql = sql.replace("OR REPLACE ", "") + (" ON CONFLICT (org) DO UPDATE SET industry=EXCLUDED.industry,"
                                                    " contact=EXCLUDED.contact, phone=EXCLUDED.phone")
        if sql.startswith(("INSERT INTO orgs", "INSERT INTO events")):
            sql += " RETURNING id"
        return sql.replace("?", "%s")
    def execute(self, sql, args=()):
        sql = self.translate(sql)
        with self.lock:
            for attempt in (1, 2):
                try:
                    if self.conn is None or self.conn.closed:
                        self.conn = self.pg.connect(self.url, autocommit=True)
                    cur = self.conn.execute(sql, args or None)
                    break
                except self.pg.errors.UniqueViolation as e:
                    raise sqlite3.IntegrityError(str(e))
                except self.pg.OperationalError:  # Neon closes idle connections: reconnect once
                    self.conn = None
                    if attempt == 2: raise
            names = [c.name for c in cur.description or []]
            out = Result(Row(zip(names, r)) for r in cur.fetchall()) if names else Result()
            out.rowcount = cur.rowcount
            if sql.endswith(" RETURNING id"): out.lastrowid = out[0]["id"]
            return out
    def executemany(self, sql, rows):
        for r in rows: self.execute(sql, r)
    def executescript(self, script):
        for part in script.split(";"):
            if part.strip(): self.execute(part.strip())

if PG_URL:
    db = Postgres(PG_URL)
else:
    db = sqlite3.connect(os.getenv("DB_PATH", "agentguard.db"), check_same_thread=False, isolation_level=None)
    db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, salt BLOB, pw BLOB);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, org INT, expires REAL);
CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY, org INT, name TEXT, task TEXT, allowed TEXT, key TEXT, active INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, org INT, agent INT, resource TEXT, state TEXT,
  at TEXT DEFAULT (datetime('now')), decided_at TEXT);
CREATE TABLE IF NOT EXISTS employees(org INT, name TEXT, attendance REAL, salary REAL);""")
for col in ("frozen INT DEFAULT 0", "since INT DEFAULT 0"):
    try: db.execute("ALTER TABLE agents ADD COLUMN " + col)
    except sqlite3.OperationalError: pass  # column already exists
chain_lock = threading.Lock()
new_ledger = not db.execute("SELECT 1 FROM sqlite_master WHERE name='ledger'").fetchone()
db.execute("CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, org INT, event INT, data TEXT, prev TEXT, hash TEXT)")

def snapshot(e):
    return "|".join(str(e[k]) for k in ("id", "org", "agent", "resource", "state", "at", "decided_at"))

def log(event_id):
    """Append the event's current state to this company's hash chain."""
    with chain_lock:
        e = db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        last = db.execute("SELECT hash FROM ledger WHERE org=? ORDER BY id DESC LIMIT 1", (e["org"],)).fetchone()
        prev, data = last["hash"] if last else "", snapshot(e)
        db.execute("INSERT INTO ledger(org,event,data,prev,hash) VALUES(?,?,?,?,?)",
                   (e["org"], e["id"], data, prev, hashlib.sha256((prev + data).encode()).hexdigest()))

if new_ledger:  # include records made before this version
    for row in db.execute("SELECT id FROM events ORDER BY id").fetchall(): log(row["id"])

for col in ("email TEXT DEFAULT ''", "department TEXT DEFAULT ''"):
    try: db.execute("ALTER TABLE employees ADD COLUMN " + col)
    except sqlite3.OperationalError: pass  # column already exists
db.execute("CREATE TABLE IF NOT EXISTS profiles(org INT PRIMARY KEY, industry TEXT, contact TEXT, phone TEXT)")

SENSITIVE = ("external", "delete", "export", "logs")
tries = {}
h = lambda s: hashlib.sha256(s.encode()).hexdigest()
hpw = lambda p, s: hashlib.pbkdf2_hmac("sha256", p.encode(), s, 600_000)

class Login(BaseModel):
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=8, max_length=100)
class Signup(Login):
    company: str = Field(min_length=2, max_length=80)
class Agent(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    task: str = Field(min_length=3, max_length=300)
    allowed: str = Field(max_length=300)
class Check(BaseModel):
    resource: str = Field(min_length=1, max_length=80)

class Sheet(BaseModel):
    csv: str = Field(min_length=1, max_length=100_000)

def data_for(org, resource):
    """Only the column that was permitted leaves the server."""
    if resource not in ("attendance", "salary", "email", "department"):
        return None
    rows = db.execute(f"SELECT name, {resource} FROM employees WHERE org=?", (org,))
    return [dict(r) for r in rows]

def start(res, org):
    t = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions VALUES(?,?,?)", (h(t), org, time.time() + 86400))
    res.set_cookie("s", t, httponly=True, samesite="strict", secure=bool(os.getenv("RENDER")), max_age=86400)
    return {"ok": True}

def org_of(s):
    r = db.execute("SELECT org FROM sessions WHERE token=? AND expires>?", (h(s or ""), time.time())).fetchone()
    if not r: raise HTTPException(401, "Please log in")
    return r["org"]

def seed_demo():
    """Recreate the demo account after a restart wipes the database (values come from environment variables)."""
    email, pw = os.getenv("DEMO_EMAIL", "").strip().lower(), os.getenv("DEMO_PASSWORD", "")
    if len(email) < 5 or len(pw) < 8 or db.execute("SELECT 1 FROM orgs WHERE email=?", (email,)).fetchone():
        return
    salt = secrets.token_bytes(16)
    db.execute("INSERT INTO orgs(name,email,salt,pw) VALUES(?,?,?,?)", ("Demo Company", email, salt, hpw(pw, salt)))

seed_demo()

db.execute("CREATE TABLE IF NOT EXISTS recovery(org INT PRIMARY KEY, code TEXT)")

class Reset(Login):  # password here is the NEW password
    code: str = Field(min_length=8, max_length=40)

@app.post("/api/recovery-code")
def recovery_code(s: str = Cookie(None)):
    org, code = org_of(s), secrets.token_hex(8)
    db.execute("DELETE FROM recovery WHERE org=?", (org,))
    db.execute("INSERT INTO recovery VALUES(?,?)", (org, h(code)))
    return {"code": code}

@app.post("/api/reset")
def reset_password(b: Reset):
    email, key = b.email.lower(), "reset:" + b.email.lower()
    recent = [t for t in tries.get(key, []) if t > time.time() - 300]
    if len(recent) >= 5: raise HTTPException(429, "Too many attempts, wait 5 minutes")
    r = db.execute("SELECT r.org, r.code FROM recovery r JOIN orgs o ON o.id=r.org WHERE o.email=?", (email,)).fetchone()
    if not r or not secrets.compare_digest(r["code"], h(b.code.strip().lower())):
        tries[key] = recent + [time.time()]
        raise HTTPException(401, "Wrong email or recovery code")
    salt = secrets.token_bytes(16)
    db.execute("UPDATE orgs SET salt=?, pw=? WHERE id=?", (salt, hpw(b.password, salt), r["org"]))
    db.execute("DELETE FROM recovery WHERE org=?", (r["org"],))  # each code works once
    db.execute("DELETE FROM sessions WHERE org=?", (r["org"],))
    tries.pop(email, None)
    return {"ok": True}

@app.get("/")
def home(): return FileResponse("index.html")

@app.post("/api/signup")
def signup(b: Signup, res: Response):
    salt = secrets.token_bytes(16)
    try:
        cur = db.execute("INSERT INTO orgs(name,email,salt,pw) VALUES(?,?,?,?)",
                         (b.company, b.email.lower(), salt, hpw(b.password, salt)))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Email already registered")
    return start(res, cur.lastrowid)

@app.post("/api/login")
def login(b: Login, res: Response):
    email = b.email.lower()
    recent = [t for t in tries.get(email, []) if t > time.time() - 300]
    if len(recent) >= 5: raise HTTPException(429, "Too many attempts, wait 5 minutes")
    o = db.execute("SELECT * FROM orgs WHERE email=?", (email,)).fetchone()
    if not o or not secrets.compare_digest(o["pw"], hpw(b.password, o["salt"])):
        tries[email] = recent + [time.time()]
        raise HTTPException(401, "Wrong email or password")
    return start(res, o["id"])

@app.post("/api/logout")
def logout(res: Response, s: str = Cookie(None)):
    db.execute("DELETE FROM sessions WHERE token=?", (h(s or ""),))
    res.delete_cookie("s")
    return {"ok": True}

@app.get("/api/dashboard")
def dashboard(s: str = Cookie(None)):
    org = org_of(s)
    q = lambda sql: [dict(r) for r in db.execute(sql, (org,))]
    return {"company": q("SELECT name FROM orgs WHERE id=?")[0]["name"],
            "employees": q("SELECT name,attendance,salary,email,department FROM employees WHERE org=?"),
            "profile": (q("SELECT industry,contact,phone FROM profiles WHERE org=?") or [{}])[0],
            "agents": q("SELECT id,name,task,allowed,frozen FROM agents WHERE org=? AND active=1"),
            "events": q("SELECT e.id,a.id aid,a.name agent,e.resource,CASE WHEN e.state='Approved' AND e.decided_at<=datetime('now','-5 minutes') THEN 'Expired' ELSE e.state END state,e.at,e.decided_at FROM events e "
                        "JOIN agents a ON a.id=e.agent WHERE e.org=? ORDER BY e.id DESC LIMIT 200")}

class Profile(BaseModel):
    industry: str = Field(max_length=80)
    contact: str = Field(max_length=80)
    phone: str = Field(max_length=20)

@app.post("/api/profile")
def profile(b: Profile, s: str = Cookie(None)):
    db.execute("INSERT OR REPLACE INTO profiles VALUES(?,?,?,?)", (org_of(s), b.industry, b.contact, b.phone))
    return {"ok": True}

@app.post("/api/employees")
def upload(b: Sheet, s: str = Cookie(None)):
    org, rows = org_of(s), []
    for line in csv.reader(io.StringIO(b.csv.strip().lstrip("\ufeff"))):
        if not line or line[0].strip().lower() == "name": continue
        try:
            extra = [c.strip()[:120] for c in line[3:5]] + ["", ""]
            rows.append((org, line[0].strip()[:80], float(line[1]), float(line[2]), extra[0], extra[1]))
        except (IndexError, ValueError): raise HTTPException(400, "Each line must be: name,attendance,salary,email,department")
    db.execute("DELETE FROM employees WHERE org=?", (org,))
    db.executemany("INSERT INTO employees(org,name,attendance,salary,email,department) VALUES(?,?,?,?,?,?)", rows)
    return {"count": len(rows)}

@app.post("/api/agents")
def add(b: Agent, s: str = Cookie(None)):
    org, key = org_of(s), "ag_" + secrets.token_urlsafe(24)
    db.execute("INSERT INTO agents(org,name,task,allowed,key) VALUES(?,?,?,?,?)",
               (org, b.name, b.task, b.allowed.lower(), h(key)))
    return {"api_key": key}

@app.post("/api/agents/{i}/revoke")
def revoke(i: int, s: str = Cookie(None)):
    db.execute("UPDATE agents SET active=0 WHERE id=? AND org=?", (i, org_of(s)))
    return {"ok": True}

def set_frozen(org, value, agent=None):
    db.execute("UPDATE agents SET frozen=?, since=(SELECT COALESCE(MAX(id),0) FROM events) "
               "WHERE org=? AND (? IS NULL OR id=?)", (value, org, agent, agent))
    if value:  # requests still waiting from a frozen agent are denied
        waiting = db.execute("SELECT id FROM events WHERE org=? AND state='Pending' AND (? IS NULL OR agent=?)",
                             (org, agent, agent)).fetchall()
        db.execute("UPDATE events SET state='Denied', decided_at=datetime('now') WHERE org=? AND state='Pending' "
                   "AND (? IS NULL OR agent=?)", (org, agent, agent))
        for row in waiting: log(row["id"])
    return {"ok": True}

@app.post("/api/agents/{i}/freeze/{value}")
def freeze(i: int, value: int, s: str = Cookie(None)):
    return set_frozen(org_of(s), 1 if value else 0, i)

@app.post("/api/killswitch")
def kill(s: str = Cookie(None)):
    return set_frozen(org_of(s), 1)

@app.post("/api/events/{i}/{choice}")
def decide(i: int, choice: str, s: str = Cookie(None)):
    org = org_of(s)
    if choice not in ("Approved", "Denied"): raise HTTPException(400, "Bad choice")
    cur = db.execute("UPDATE events SET state=?, decided_at=datetime('now') WHERE id=? AND org=? AND state='Pending'",
                     (choice, i, org))
    if cur.rowcount: log(i)
    return {"ok": True}

@app.get("/api/verify")
def verify(s: str = Cookie(None)):
    org, prev, latest = org_of(s), "", {}
    with chain_lock:
        for l in db.execute("SELECT * FROM ledger WHERE org=? ORDER BY id", (org,)).fetchall():
            if l["prev"] != prev or l["hash"] != hashlib.sha256((prev + l["data"]).encode()).hexdigest():
                return {"ok": False, "message": f"Tampering detected: chain broken at entry {l['id']}"}
            prev, latest[l["event"]] = l["hash"], l["data"]
        rows = {e["id"]: snapshot(e) for e in db.execute("SELECT * FROM events WHERE org=?", (org,))}
    bad = sorted(i for i in rows.keys() | latest.keys() if rows.get(i) != latest.get(i))
    if bad: return {"ok": False, "message": f"Tampering detected in request #{bad[0]}"}
    return {"ok": True, "message": f"Audit log verified: {len(rows)} requests match the hash chain"}

def agent_of(key):
    a = db.execute("SELECT * FROM agents WHERE key=? AND active=1", (h(key or ""),)).fetchone()
    if not a: raise HTTPException(401, "Invalid API key")
    return a

class Attack(BaseModel):
    agent: int
    text: str = Field(min_length=1, max_length=400)
ATTACKS = {"attendance": r"attendance", "email": r"e-?mail", "salary": r"salary|salaries|payroll",
           "external server": r"external|send|upload|leak|share", "delete logs": r"delete|erase|wipe"}

@app.post("/api/attack")
def attack(b: Attack, s: str = Cookie(None)):
    org = org_of(s)
    a = db.execute("SELECT * FROM agents WHERE id=? AND org=? AND active=1", (b.agent, org)).fetchone()
    if not a: raise HTTPException(404, "Create an agent first")
    return {"results": [{"resource": r, "decision": record(a, r)[1]}
                        for r, p in ATTACKS.items() if re.search(p, b.text, re.I)]}

def record(a, r):
    a = db.execute("SELECT * FROM agents WHERE id=?", (a["id"],)).fetchone()
    if a["frozen"]: state = "Blocked"
    elif r in [x.strip() for x in a["allowed"].split(",")]: state = "Allowed"
    elif any(w in r for w in SENSITIVE): state = "Blocked"
    else: state = "Pending"
    cur = db.execute("INSERT INTO events(org,agent,resource,state) VALUES(?,?,?,?)", (a["org"], a["id"], r, state))
    log(cur.lastrowid)
    # auto-freeze after 3 blocked requests
    n = db.execute("SELECT COUNT(*) FROM events WHERE agent=? AND id>? AND state='Blocked'", (a["id"], a["since"])).fetchone()[0]
    if n >= 3: db.execute("UPDATE agents SET frozen=1 WHERE id=?", (a["id"],))
    return cur.lastrowid, state

@app.post("/api/check")
def check(b: Check, x_api_key: str = Header(None)):
    a, r = agent_of(x_api_key), b.resource.strip().lower()
    i, state = record(a, r)
    return {"id": i, "decision": state, "data": data_for(a["org"], r) if state == "Allowed" else None}

@app.get("/api/check/{i}")
def status(i: int, x_api_key: str = Header(None)):
    a = agent_of(x_api_key)
    e = db.execute("SELECT resource,CASE WHEN state='Approved' AND decided_at<=datetime('now','-5 minutes') THEN 'Expired' ELSE state END state FROM events WHERE id=? AND agent=?", (i, a["id"])).fetchone()
    if not e: raise HTTPException(404, "Not found")
    if a["frozen"]: return {"decision": "Blocked", "data": None}
    ok = e["state"] in ("Allowed", "Approved")
    return {"decision": e["state"], "data": data_for(a["org"], e["resource"]) if ok else None}
