# 🛡️ AgentGuard

**AI Agent Behaviour Monitoring & Permission Control**

> Traditional security asks: *does the agent have access?*
> AgentGuard also asks: *does it need this for its task?*

**Live demo:** https://agentguard-but5.onrender.com (free hosting, so the first load can take a while)

## The problem

AI agents read documents, databases and emails. An agent with valid access can still reach for data its task does not need. AgentGuard sits between the agent and the data, and decides every request.

## How it works

```mermaid
flowchart LR
    A[AI agent<br>API key] --> G{AgentGuard}
    G -->|Allowed| D[(Data)]
    G -->|Pending| H[Human approval]
    G -->|Blocked| X[Stopped]
    H -->|Approved| D
    G --> L[Hash-chained audit log]
```

| Decision | When |
|---|---|
| Allowed | The resource is in the agent's permissions |
| Pending | Outside its permissions, a human approves or denies |
| Blocked | Outside its permissions and involves external, delete, export or logs, or the agent is frozen |

## Features

- Company accounts, with data separated per company
- Agent registry with a unique API key for each agent
- Live dashboard, gateway animation and analytics
- Agent Court for human approval, with approvals expiring after 5 minutes
- Attack Arena to test malicious instructions
- Risk score, auto-freeze after 3 blocked requests, and a kill switch
- Tamper-evident audit log, CSV export and PDF report
- Password reset with a one-time recovery code

## Tech stack

HTML, CSS, JavaScript · Python, FastAPI · SQLite (local) or PostgreSQL on Neon (online) · Render

## Run locally

```bash
pip install -r requirements.txt
python -m uvicorn server:app
```

Open http://127.0.0.1:8000, create an account and register an agent with `attendance` as its allowed resource. Then, in a second terminal:

```bash
python demo_agent.py
```

Paste the agent's API key when asked.

### Environment variables (all optional)

| Name | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string. Without it, SQLite is used |
| `DB_PATH` | SQLite file location |
| `AG_URL` | Server address used by `demo_agent.py` |
| `AG_KEY` | Agent API key used by `demo_agent.py` |

## Agent API

```http
POST /api/check
X-API-Key: <agent key>
Content-Type: application/json

{"resource": "salary"}
```

The response has an `id`, a `decision` and, only when allowed, the `data`. For a pending request, poll `GET /api/check/{id}` with the same key.

## Security

- Passwords are salted and hashed with PBKDF2-SHA256
- API keys, session tokens and recovery codes are stored as SHA-256 hashes
- Session cookies are HttpOnly and SameSite=Strict
- Login and reset attempts are rate limited

## Limitations

This is a hackathon prototype. **Please use sample data only.**

- Decisions are rule-based. No LLM is used to decide them.
- The demo agent is a script, not a real AI agent.
- AgentGuard only controls data that agents fetch through it.
- Employee data is not encrypted by the application.
- No email verification or multi-factor authentication.
- The audit log is tamper-evident, not tamper-proof: someone with full database control could rebuild it.

## Roadmap

- [ ] LLM-based task understanding and anomaly detection
- [ ] Connect a real AI agent
- [ ] Data encryption, MFA and email verification
- [ ] Shared rate limiting and multiple server instances

## Author

**Advik Singh Parmar**, BTech CSE, Lovely Professional University
