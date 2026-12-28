import json, os, uuid
from fastapi import FastAPI, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field, field_validator
from . import services as sv, attacks
from .database import init, connect, query, audit, add_agent

app = FastAPI(title="AgentTrust")
init()

class TaskIn(BaseModel): ticket: str = Field(min_length=10, max_length=1000)
class AgentIn(BaseModel):
    name: str = Field(min_length=2, max_length=40)
    owner: str = Field(min_length=2, max_length=40)
    capability: str = Field(pattern="^(classify|resolve|verify|chat)$")
class DiscoverIn(BaseModel): capability: str
class ReviewIn(BaseModel):
    agent_id: str; task_id: str; action: str; payload: str; nonce: str; ts: float; signature: str
    @field_validator("payload")
    @classmethod
    def valid_rating(cls, value):
        sv.ReviewPayload.model_validate_json(value)
        return value

def one(sql, *a):
    rows = query(sql, *a)
    if not rows: raise HTTPException(404, "Not found")
    return rows[0]

def agents():
    return query("SELECT a.*,c.capability,c.permission FROM agents a JOIN capabilities c ON c.agent_id=a.id ORDER BY reputation DESC")

def task_view(t): return {**t, "result": json.loads(t["result"] or "{}")}

@app.get("/api/health")
def health(): return {"ok": True, "gemini_configured": bool(os.getenv("GEMINI_API_KEY")), "suspend_below": int(os.getenv("SUSPEND_BELOW", 20))}
@app.get("/api/agents")
def list_agents(): return agents()
@app.get("/api/agents/{aid}")
def get_agent(aid: str):
    one("SELECT id FROM agents WHERE id=?", aid)
    return {**next(a for a in agents() if a["id"] == aid), "history": query("SELECT * FROM reputation_events WHERE agent_id=?", aid),
            "steps": query("SELECT task_id,stage,ts FROM steps WHERE agent_id=?", aid)}
@app.post("/api/agents/register", status_code=201)
def register(a: AgentIn):
    """New agents start unverified."""
    aid = "agent-" + uuid.uuid4().hex[:6]
    with connect() as c: add_agent(c, aid, a.name, a.owner, a.capability, 50, verified=0)
    audit("agent", "register", "unverified", agent=aid)
    return get_agent(aid)
@app.post("/api/agents/{aid}/verify")
def verify_agent(aid: str):
    """Challenge-response: the agent signs a fresh message checked against its registered key."""
    a = one("SELECT public_key FROM agents WHERE id=?", aid)
    ok = sv.key_matches(a["public_key"], sv.sign(aid, aid, "challenge", "verify", uuid.uuid4().hex))
    with connect() as c: c.execute("UPDATE agents SET verified=? WHERE id=?", (int(ok), aid))
    return {"verified": ok}
@app.post("/api/agents/discover")
def find(d: DiscoverIn): return sv.discover(d.capability)
def set_suspended(aid, value):
    one("SELECT id FROM agents WHERE id=?", aid)
    with connect() as c: c.execute("UPDATE agents SET suspended=? WHERE id=?", (value, aid))
    audit("human", "suspend" if value else "reactivate", "ok", agent=aid)
    return {"suspended": bool(value)}
@app.post("/api/agents/{aid}/suspend")
def suspend(aid: str): return set_suspended(aid, 1)
@app.post("/api/agents/{aid}/reactivate")
def reactivate(aid: str): return set_suspended(aid, 0)

@app.post("/api/tasks", status_code=201)
def start(t: TaskIn, bg: BackgroundTasks):
    tid = sv.create_task(t.ticket)
    bg.add_task(sv.run_task, tid, float(os.getenv("STAGE_DELAY", 2)))
    return {"id": tid}
@app.get("/api/tasks")
def tasks(): return [task_view(t) for t in query("SELECT * FROM tasks ORDER BY created DESC")]
@app.get("/api/tasks/{tid}")
def task(tid: str): return {**task_view(one("SELECT * FROM tasks WHERE id=?", tid)), "steps": events(tid)}
@app.get("/api/tasks/{tid}/events")
def events(tid: str): return query("SELECT stage,agent_id,output,ts FROM steps WHERE task_id=? ORDER BY id", tid)
@app.post("/api/tasks/{tid}/stop")
def stop(tid: str):
    one("SELECT id FROM tasks WHERE id=?", tid)
    with connect() as c: n = c.execute("UPDATE tasks SET status='stopped' WHERE id=? AND status='running'", (tid,)).rowcount
    if not n: raise HTTPException(409, "Task is not running")
    audit("human", "stop", "stopped", "cancelled by supervisor", task=tid)
    return {"status": "stopped"}

@app.post("/api/reviews")
def review(r: ReviewIn):
    try: ok, why = sv.submit_review(r.model_dump())
    except (ValueError, KeyError, TypeError): raise HTTPException(422, "Bad review payload")
    if not ok: raise HTTPException(403, why)
    return {"accepted": True}
@app.get("/api/reputation")
def reputation(): return {"events": query("SELECT * FROM reputation_events ORDER BY id DESC"), "reviews": query("SELECT * FROM reviews")}
@app.get("/api/reputation/{aid}")
def reputation_one(aid: str): return query("SELECT * FROM reputation_events WHERE agent_id=?", aid)

def run_attack(fn):
    try: return fn()
    except ValueError as e: raise HTTPException(409, str(e))
@app.post("/api/attacks/impersonation")
def a1(): return run_attack(attacks.impersonation)
@app.post("/api/attacks/fake-reviews")
def a2(): return run_attack(attacks.fake_reviews)
@app.post("/api/attacks/bad-work")
def a3(): return run_attack(attacks.bad_work)
@app.get("/api/attacks")
def attack_log(): return [json.loads(r["report"]) for r in query("SELECT report FROM attacks ORDER BY id DESC")]
@app.get("/api/audit-logs")
def logs(type: str | None = None): return query("SELECT * FROM audit WHERE (? IS NULL OR type=?) ORDER BY id DESC LIMIT 200", type, type)
@app.get("/api/dashboard")
def dashboard():
    n = lambda s: query(s)[0]["n"]
    return {"agents": n("SELECT COUNT(*) n FROM agents"), "verified": n("SELECT COUNT(*) n FROM agents WHERE verified=1"),
            "completed_tasks": n("SELECT COUNT(*) n FROM tasks WHERE status='completed'"), "attacks": n("SELECT COUNT(*) n FROM attacks"),
            "blocked": n("SELECT COUNT(*) n FROM attacks WHERE status='prevented'"), "recent": logs()[:8],
            "reputation_changes": reputation()["events"][:8]}
@app.post("/api/demo/reset")
def reset(): init(reset=True); return {"reset": True}
