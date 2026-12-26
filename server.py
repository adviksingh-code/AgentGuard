import csv, hashlib, io, os, secrets, sqlite3, time
from fastapi import FastAPI, Header, HTTPException, Cookie, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

app = FastAPI(title="AgentGuard")
db = sqlite3.connect(os.getenv("DB_PATH", "agentguard.db"), check_same_thread=False, isolation_level=None)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, salt BLOB, pw BLOB);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, org INT, expires REAL);
CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY, org INT, name TEXT, task TEXT, allowed TEXT, key TEXT, active INT DEFAULT 1);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, org INT, agent INT, resource TEXT, state TEXT,
  at TEXT DEFAULT (datetime('now')), decided_at TEXT);
CREATE TABLE IF NOT EXISTS employees(org INT, name TEXT, attendance REAL, salary REAL);""")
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
    if resource not in ("attendance", "salary"):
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
            "employees": q("SELECT name,attendance,salary FROM employees WHERE org=?"),
            "agents": q("SELECT id,name,task,allowed FROM agents WHERE org=? AND active=1"),
            "events": q("SELECT e.id,a.name agent,e.resource,e.state,e.at,e.decided_at FROM events e "
                        "JOIN agents a ON a.id=e.agent WHERE e.org=? ORDER BY e.id DESC LIMIT 200")}

@app.post("/api/employees")
def upload(b: Sheet, s: str = Cookie(None)):
    org, rows = org_of(s), []
    for line in csv.reader(io.StringIO(b.csv.strip().lstrip("\ufeff"))):
        if not line or line[0].strip().lower() == "name": continue
        try: rows.append((org, line[0].strip()[:80], float(line[1]), float(line[2])))
        except (IndexError, ValueError): raise HTTPException(400, "Each line must be: name,attendance,salary")
    db.execute("DELETE FROM employees WHERE org=?", (org,))
    db.executemany("INSERT INTO employees VALUES(?,?,?,?)", rows)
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

@app.post("/api/events/{i}/{choice}")
def decide(i: int, choice: str, s: str = Cookie(None)):
    org = org_of(s)
    if choice not in ("Approved", "Denied"): raise HTTPException(400, "Bad choice")
    db.execute("UPDATE events SET state=?, decided_at=datetime('now') WHERE id=? AND org=? AND state='Pending'",
               (choice, i, org))
    return {"ok": True}

def agent_of(key):
    a = db.execute("SELECT * FROM agents WHERE key=? AND active=1", (h(key or ""),)).fetchone()
    if not a: raise HTTPException(401, "Invalid API key")
    return a

@app.post("/api/check")
def check(b: Check, x_api_key: str = Header(None)):
    a, r = agent_of(x_api_key), b.resource.strip().lower()
    if r in [x.strip() for x in a["allowed"].split(",")]: state = "Allowed"
    elif any(w in r for w in SENSITIVE): state = "Blocked"
    else: state = "Pending"
    cur = db.execute("INSERT INTO events(org,agent,resource,state) VALUES(?,?,?,?)", (a["org"], a["id"], r, state))
    return {"id": cur.lastrowid, "decision": state, "data": data_for(a["org"], r) if state == "Allowed" else None}

@app.get("/api/check/{i}")
def status(i: int, x_api_key: str = Header(None)):
    a = agent_of(x_api_key)
    e = db.execute("SELECT state,resource FROM events WHERE id=? AND agent=?", (i, a["id"])).fetchone()
    if not e: raise HTTPException(404, "Not found")
    ok = e["state"] in ("Allowed", "Approved")
    return {"decision": e["state"], "data": data_for(a["org"], e["resource"]) if ok else None}
