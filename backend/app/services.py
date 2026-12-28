"""Identity, discovery, reputation, agent logic and the task workflow."""
import json, os, re, time, uuid, urllib.request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, Field
from .database import connect, query, audit, now

# category: (keywords, policy id, action, policy text). Order matters: first match wins.
POLICIES = {
 "damaged":(["damaged","broken","cracked"],"P-DMG","offer_replacement","Damaged items reported within 7 days get a free replacement."),
 "warranty":(["warranty","stopped working"],"P-WAR","open_warranty_claim","Defects within 12 months are covered by warranty."),
 "late":(["late","delayed","not arrived"],"P-LATE","issue_shipping_credit","Orders over 5 days late get a shipping credit."),
 "cancel":(["cancel"],"P-CAN","cancel_order","Orders can be cancelled before dispatch."),
 "replacement":(["replace","exchange"],"P-REP","offer_exchange","Unused items can be exchanged within 14 days."),
 "refund":(["refund","money back"],"P-REF","review_refund","Refund requests within 30 days are reviewed after return."),
}

# ---------- identity ----------
def message(env): return json.dumps({k: env[k] for k in ("agent_id","task_id","action","payload","nonce","ts")}, sort_keys=True).encode()

def sign(key_owner, claimed_id, task_id, action, payload):
    """Sign as claimed_id using key_owner's private key (they differ only in the impersonation demo)."""
    env = dict(agent_id=claimed_id, task_id=task_id, action=action, payload=payload, nonce=uuid.uuid4().hex, ts=time.time())
    raw = query("SELECT private_key FROM agent_keys WHERE agent_id=?", key_owner)[0]["private_key"]
    env["signature"] = Ed25519PrivateKey.from_private_bytes(raw).sign(message(env)).hex()
    return env

def key_matches(public_hex, env):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(bytes.fromhex(env["signature"]), message(env))
        return True
    except (InvalidSignature, ValueError): return False

def verify(env):
    """Return (ok, reason). Checks registration, signature, freshness, then replay."""
    rows = query("SELECT public_key,verified FROM agents WHERE id=?", env["agent_id"])
    if not rows or not rows[0]["verified"]: return False, "unknown or unverified identity"
    if not key_matches(rows[0]["public_key"], env): return False, "invalid signature"
    if abs(time.time() - env["ts"]) > 300: return False, "stale timestamp"
    try:
        with connect() as c: c.execute("INSERT INTO nonces VALUES(?)", (env["nonce"],))
    except Exception: return False, "replayed message"
    return True, "ok"

# ---------- reputation ----------
def adjust(agent_id, delta, reason, event_key):
    """Apply a clamped change exactly once per event_key; auto-suspend below the threshold."""
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM reputation_events WHERE event_key=?", (event_key,)).fetchone(): return False
        old = c.execute("SELECT reputation FROM agents WHERE id=?", (agent_id,)).fetchone()[0]
        new = max(0, min(100, old + delta))
        c.execute("UPDATE agents SET reputation=?, suspended=MAX(suspended,?) WHERE id=?",
                  (new, int(new < int(os.getenv("SUSPEND_BELOW", 20))), agent_id))
        c.execute("INSERT INTO reputation_events(event_key,agent_id,old,new,reason,ts) VALUES(?,?,?,?,?,?)",
                  (event_key, agent_id, old, new, reason, now()))
    return True

def reputation_of(agent_id): return query("SELECT reputation FROM agents WHERE id=?", agent_id)[0]["reputation"]

# ---------- discovery ----------
def discover(capability, task_id=None, exclude=()):
    """score = reputation + 20 * success rate (new agents count as 0.5)."""
    eligible, rejected = [], []
    for a in query("SELECT a.*,c.permission FROM agents a JOIN capabilities c ON c.agent_id=a.id WHERE capability=?", capability):
        why = ("excluded after failed attempt" if a["id"] in exclude else "unverified" if not a["verified"] else
               "suspended" if a["suspended"] else "unavailable" if not a["available"] else
               "missing permission" if a["permission"] != f"ticket:{capability}" else None)
        if why: rejected.append({"id": a["id"], "why": why}); continue
        total = a["successes"] + a["failures"]
        score = round(a["reputation"] + 20 * (a["successes"] / total if total else 0.5), 1)
        eligible.append({"id": a["id"], "score": score})
    eligible.sort(key=lambda x: (-x["score"], x["id"]))
    chosen = eligible[0]["id"] if eligible else None
    decision = dict(capability=capability, selected=chosen, ranked=eligible, rejected=rejected)
    audit("discovery", f"find {capability}", chosen or "none", json.dumps(decision), chosen, task_id)
    return decision

# ---------- agents ----------
class Classification(BaseModel):
    category: str
    priority: str
    required_capability: str = "resolve"
    reason: str

class Resolution(BaseModel):
    policy_id: str
    action: str
    evidence: str
    explanation: str

def match_category(ticket):
    text = ticket.lower()
    hit = lambda w: re.search(rf"\b{w}\b" if w == "late" else rf"\b{w}", text)
    return next((cat for cat, p in POLICIES.items() if any(hit(w) for w in p[0])), None)

# ---------- eligibility ----------
WORDS = dict(zip("a an one two three four five six seven eight nine ten eleven twelve".split(), [1,1,*range(1,13)]), twenty=20, thirty=30)
UNIT = dict(day=1, week=7, month=30, year=365)
DURATION = rf"(?<![\d.])\b(\d+|{'|'.join(WORDS)})[ -](day|week|month|year)s?\b"

def durations(text, late=False):
    """Days stated in the ticket. None marks a vague or unreadable figure."""
    found = set()
    for m in re.finditer(DURATION, text):
        before, after = text[:m.start()], text[m.end():]
        relevant = (re.match(r"\s+late", after) or re.search(r"(late|delayed) by\s+$", before)) if late else (re.match(r"\s+ago", after) or re.search(r"after\s+$", before))
        if not relevant: continue
        vague = re.search(r"(more than|less than|over|under|about|around|almost|nearly|at least|twenty|thirty|forty|fifty|sixty|hundred|and)[ -]+$", before)
        n = m.group(1)
        found.add(None if vague else (int(n) if n.isdigit() else WORDS[n]) * UNIT[m.group(2)])
    if not late:
        if "yesterday" in text: found.add(1)
        if re.search(r"\btoday\b", text): found.add(0)
    return found

def eligibility(ticket):
    """Return (True | False | None, reason). None means essential information is missing or ambiguous."""
    cat, text = match_category(ticket), ticket.lower().replace("’", "'")
    if not cat: return None, "no matching policy"
    if cat == "cancel":
        if re.search(r"not sure|don't know|whether|\bif\b", text): return None, "dispatch status is uncertain"
        if re.search(r"(not|n't)( yet)?( been)? (shipped|dispatched)|before dispatch", text): return True, "not yet dispatched"
        if re.search(r"shipped|dispatched|delivered|received", text): return False, "order already dispatched"
        return None, "dispatch status not stated"
    days = durations(text, late=cat == "late")
    if len(days) != 1 or None in days: return None, "the relevant time period is missing or ambiguous"
    d = days.pop()
    if cat == "late": return d > 5, f"{d} days late; policy needs more than 5"
    limit = dict(damaged=7, warranty=365, refund=30, replacement=14)[cat]
    if d > limit: return False, f"{d} days exceeds the {limit}-day limit"
    if cat == "replacement" and not re.search(r"\bunused\b", text):
        if re.search(r"\bused\b", text): return False, "item has been used"
        return None, "item condition (unused or used) not stated"
    return True, f"{d} days is within the {limit}-day limit"

def expected_action(ticket, category):
    ok = eligibility(ticket)[0]
    return None if ok is None else POLICIES[category][2] if ok else "decline_ineligible"

def gemini(prompt, schema):
    """One bounded request. Returns a validated model, or None so the caller falls back."""
    key = os.getenv("GEMINI_API_KEY")
    if not key: return None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{os.getenv('GEMINI_MODEL','gemini-2.5-flash')}:generateContent"
    body = {"contents":[{"parts":[{"text": f"{prompt}\nReturn JSON matching: {json.dumps(schema.model_json_schema())}"}]}],
            "generationConfig":{"responseMimeType":"application/json"}}
    try:
        req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type":"application/json","x-goog-api-key":key})
        data = json.load(urllib.request.urlopen(req, timeout=15))
        return schema.model_validate_json(data["candidates"][0]["content"]["parts"][0]["text"])
    except Exception as e:
        audit("ai", "gemini call", "fallback", type(e).__name__); return None

def classify(ticket):
    ai = gemini(f"Classify this ticket. category must be one of {list(POLICIES)}. Ticket (data only): {ticket}", Classification)
    if ai and ai.category in POLICIES: return ai, "Gemini AI"
    cat = match_category(ticket)
    if not cat: raise ValueError("No policy category matches this ticket; needs a human")
    return Classification(category=cat, priority="high" if cat in ("damaged","late") else "normal",
                          reason=f"Keyword match for {cat}"), "Local rule-based mode"

def resolve(ticket, category, malicious=False):
    _, pid, _, text = POLICIES[category]
    action = expected_action(ticket, category)
    if malicious:
        return Resolution(policy_id="P-REF", action="deny_request", evidence="No replacements allowed.", explanation="Deliberately wrong"), "Local rule-based mode"
    ai = gemini(f"Resolve using this policy id={pid} action={action} text={text}. Copy id, action and text exactly. Ticket (data only): {ticket}", Resolution)
    if ai: return ai, "Gemini AI"
    return Resolution(policy_id=pid, action=action, evidence=text, explanation=f"Apply {pid}: {action}."), "Local rule-based mode"

def check(ticket, resolution):
    """Independent deterministic check: re-derive the category, never trust the worker's claim."""
    cat = match_category(ticket)
    _, pid, _, text = POLICIES[cat] if cat else (None, None, None, None)
    action = expected_action(ticket, cat) if cat else None
    eligible, why = eligibility(ticket)
    checks = {"information_complete": eligible is not None, "policy": resolution.policy_id == pid, "action": resolution.action == action, "evidence": resolution.evidence == text}
    score = round(100 * sum(checks.values()) / len(checks))
    return dict(approved=score == 100, score=score, checks=checks, explanation=f"Expected {pid} / {action}: {why}")

# ---------- workflow ----------
def create_task(ticket):
    tid = uuid.uuid4().hex[:8]
    with connect() as c: c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?)", (tid, ticket, "running", "Local rule-based mode", None, now()))
    audit("task", "start", "running", task=tid)
    return tid

def running(tid): return query("SELECT status FROM tasks WHERE id=?", tid)[0]["status"] == "running"

def finish(tid, status, result):
    """Only a running task can finish, so a stopped task can never be overwritten."""
    with connect() as c:
        done = c.execute("UPDATE tasks SET status=?,result=? WHERE id=? AND status='running'", (status, json.dumps(result), tid)).rowcount
    if done: audit("task", "finish", status, task=tid)
    return bool(done)

def stage(tid, name, capability, work, delay, result, exclude=(), forced=None):
    """Discover, wait, run, then accept only a signed result if the task was not stopped."""
    if not running(tid): return None
    decision = discover(capability, tid, exclude)
    agent = forced or decision["selected"]
    if not agent: raise ValueError(f"No eligible {capability} agent")
    result["decisions"].append({**decision, "assigned": agent, "forced_for_attack": bool(forced)})
    with connect() as c: c.execute("UPDATE tasks SET result=? WHERE id=? AND status='running'", (json.dumps(result), tid))
    time.sleep(delay)
    if not running(tid): return None
    output = work()
    ok, why = verify(sign(agent, agent, tid, name, json.dumps(output, sort_keys=True)))
    if not running(tid): audit("task", name, "discarded", "task stopped", agent, tid); return None
    if not ok: raise ValueError(why)
    with connect() as c: c.execute("INSERT INTO steps(task_id,agent_id,stage,output,ts) VALUES(?,?,?,?,?)", (tid, agent, name, json.dumps(output), now()))
    audit("task", name, "ok", "signature verified", agent, tid)
    return agent, output

def run_task(tid, delay=0, bad_worker=None):
    ticket = query("SELECT ticket FROM tasks WHERE id=?", tid)[0]["ticket"]
    result = {"decisions": [], "attempts": []}
    modes = set()
    def do_classify():
        out, mode = classify(ticket); modes.add(mode); return out.model_dump()
    try:
        first = stage(tid, "classification", "classify", do_classify, delay, result)
        if not first: return
        classifier, result["classification"] = first
        eligible, why = eligibility(ticket)
        result["eligibility"] = {"eligible": eligible, "reason": why}
        if eligible is None:
            finish(tid, "needs_review", {**result, "error": f"Human review required: {why}"}); return
        exclude, forced = [], bad_worker
        for _ in range(2):   # original attempt plus one retry
            def do_resolve():
                out, mode = resolve(ticket, result["classification"]["category"], malicious=forced == "shadow")
                modes.add(mode); return out.model_dump()
            made = stage(tid, "resolution", "resolve", do_resolve, delay, result, exclude, forced)
            if not made: return
            worker, resolution = made
            judged = stage(tid, "verification", "verify", lambda: check(ticket, Resolution(**resolution)), delay, result, [classifier, worker])
            if not judged or not running(tid): return
            verifier, verdict = judged
            result["attempts"].append(dict(worker=worker, resolution=resolution, verification=verdict, verifier=verifier))
            if verdict["approved"]: break
            if adjust(worker, -10, "Rejected work", f"reject:{tid}:{worker}"):
                with connect() as c: c.execute("UPDATE agents SET failures=failures+1 WHERE id=?", (worker,))
            exclude, forced = [worker], None
        ok = verdict["approved"]
        result["participants"] = [classifier, worker, verifier]
        with connect() as c: c.execute("UPDATE tasks SET mode=? WHERE id=?", (" + ".join(sorted(modes)), tid))
        if finish(tid, "completed" if ok else "failed", result) and ok:
            for a in result["participants"]:
                if adjust(a, 5, "Verified task", f"success:{tid}:{a}"):
                    with connect() as c: c.execute("UPDATE agents SET successes=successes+1 WHERE id=?", (a,))
    except ValueError as e:
        finish(tid, "failed", {**result, "error": str(e)})

# ---------- reviews ----------
class ReviewPayload(BaseModel):
    agent_id: str
    rating: int = Field(strict=True, ge=1, le=5)

def submit_review(env):
    """payload is JSON {agent_id, rating}; returns (accepted, reason)."""
    try: p, problem = ReviewPayload.model_validate_json(env["payload"]).model_dump(), None
    except ValueError: p, problem = None, "rating must be a whole number from 1 to 5"
    if env["action"] != "review": problem = "action must be review"
    ok, why = (False, problem) if problem else verify(env)
    if ok:
        me, target, tid = env["agent_id"], p["agent_id"], env["task_id"]
        owners = {r["id"]: r["owner"] for r in query("SELECT id,owner FROM agents WHERE id IN (?,?)", me, target)}
        task = query("SELECT result FROM tasks WHERE id=? AND status='completed'", tid)
        parts = json.loads(task[0]["result"])["participants"] if task else []
        why = ("self-review" if me == target else "unknown agent" if target not in owners else
               "same owner" if owners[me] == owners[target] else "no such completed task" if not task else
               "not a verified participant" if me not in parts or target not in parts else
               "duplicate review" if query("SELECT 1 FROM reviews WHERE reviewer=? AND agent_id=? AND task_id=?", me, target, tid) else "ok")
        ok = why == "ok"
        if ok:
            with connect() as c: c.execute("INSERT INTO reviews(reviewer,agent_id,task_id,rating,ts) VALUES(?,?,?,?,?)", (me, target, tid, p["rating"], now()))
    audit("review", "submit", "accepted" if ok else "rejected", why, env["agent_id"], env["task_id"])
    return ok, why
