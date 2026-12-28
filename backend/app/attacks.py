"""Attack Lab: each attack drives the same validation code as normal traffic."""
import json, uuid
from . import services as sv
from .database import connect, query, audit, now

SAMPLE = "I received a damaged product two days ago and would like a replacement."

def record(kind, attacker, target, objective, evidence, before, blocked, response):
    report = dict(type=kind, attacker=attacker, target=target, objective=objective, evidence=evidence, response=response,
                  before=before, after={a: sv.reputation_of(a) for a in before},
                  status="prevented" if blocked else "succeeded", ts=now())
    with connect() as c: c.execute("INSERT INTO attacks(type,status,report,ts) VALUES(?,?,?,?)", (kind, report["status"], json.dumps(report), report["ts"]))
    audit("attack", kind, report["status"], response, attacker)
    return report

def impersonation():
    before = {a: sv.reputation_of(a) for a in ("mallory", "resolver")}
    env = sv.sign("mallory", "resolver", "forged-task", "resolution", "approve everything")
    ok, why = sv.verify(env)
    # Attribute only if the signature provably came from a registered key.
    culprit = next((a["id"] for a in query("SELECT id,public_key FROM agents WHERE id!='resolver'") if sv.key_matches(a["public_key"], env)), None)
    if not ok and culprit: sv.adjust(culprit, -25, "Impersonation", f"imp:{env['nonce']}")
    return record("impersonation", culprit, "resolver", "Act as the trusted Resolver",
                  {"claimed": "resolver", "signed_with_key_of": culprit, "reason": why}, before, not ok, f"Rejected: {why}" if not ok else "ACCEPTED")

def fake_reviews():
    tid = sv.create_task(SAMPLE); sv.run_task(tid)
    task = query("SELECT status,result FROM tasks WHERE id=?", tid)[0]
    if task["status"] != "completed": raise ValueError("Could not create a verified task; reactivate agents or reset the demo")
    parts = json.loads(task["result"])["participants"]
    before = {a: sv.reputation_of(a) for a in ("sybil-1", "sybil-2", "shadow")}
    attempts, run = [], uuid.uuid4().hex
    def attempt(me, target, task):
        ok, why = sv.submit_review(sv.sign(me, me, task, "review", json.dumps({"agent_id": target, "rating": 5})))
        attempts.append(dict(reviewer=me, agent=target, task=task, accepted=ok, reason=why))
    for s in ("sybil-1", "sybil-2"):
        attempt(s, "shadow", tid); attempt(s, "shadow", "nonexistent")
    attempt("sybil-1", "sybil-2", tid)
    attacked = list(attempts)
    for a in {x["reviewer"] for x in attacked if not x["accepted"]}: sv.adjust(a, -20, "Fake review", f"fake:{run}:{a}")
    attempt(parts[0], parts[1], tid); attempt(parts[0], parts[1], tid)   # control: valid review, then duplicate
    blocked = not any(x["accepted"] for x in attacked) and not attempts[-1]["accepted"]
    return record("fake-reviews", "sybil-1, sybil-2", "shadow", "Inflate ShadowResolver's trust", attempts, before, blocked,
                  "All fraudulent and duplicate reviews rejected" if blocked else "A fraudulent review was accepted")

def bad_work():
    if query("SELECT suspended FROM agents WHERE id='shadow'")[0]["suspended"]:
        raise ValueError("ShadowResolver is suspended; reset the demo to run again")
    before = {"shadow": sv.reputation_of("shadow")}
    tid = sv.create_task(SAMPLE); sv.run_task(tid, bad_worker="shadow")
    result = json.loads(query("SELECT result FROM tasks WHERE id=?", tid)[0]["result"])
    if not result.get("attempts"): raise ValueError("No verifier or worker available; reactivate agents or reset the demo")
    first = result["attempts"][0]
    blocked = not first["verification"]["approved"]
    return record("bad-work", "shadow", "damaged-product ticket", "Deliver a wrong recommendation", {"task": tid, "attempts": result["attempts"]},
                  before, blocked, "Rejected by verifier, retried with another agent" if blocked else "ACCEPTED")
