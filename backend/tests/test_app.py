import json, os, tempfile
os.environ["AGENTTRUST_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["STAGE_DELAY"] = "0"; os.environ.pop("GEMINI_API_KEY", None)
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import services as sv
from app.database import query
from app.attacks import SAMPLE

c = TestClient(app)
@pytest.fixture(autouse=True)
def fresh(): c.post("/api/demo/reset")

def start(): return c.get("/api/tasks/" + c.post("/api/tasks", json={"ticket": SAMPLE}).json()["id"]).json()

def test_seed_and_no_private_keys():
    r = c.get("/api/agents"); assert len(r.json()) == 10 and "private" not in r.text

def test_register_then_verify():
    a = c.post("/api/agents/register", json={"name":"New","owner":"o","capability":"resolve"} | {"owner":"owner-x"}).json()
    assert not a["verified"] and a["id"] not in [x["id"] for x in sv.discover("resolve")["ranked"]]
    assert c.post(f"/api/agents/{a['id']}/verify").json()["verified"]

def test_signatures_and_replay():
    env = sv.sign("resolver","resolver","t","a","p")
    assert sv.verify(env) == (True, "ok") and sv.verify(env) == (False, "replayed message")
    assert sv.verify(sv.sign("mallory","resolver","t","a","p")) == (False, "invalid signature")
    assert sv.verify({**sv.sign("resolver","resolver","t","a","p"), "payload":"tampered"})[1] == "invalid signature"

def test_discovery_skips_suspended():
    assert sv.discover("resolve")["selected"] == "resolver"
    c.post("/api/agents/resolver/suspend")
    assert sv.discover("resolve")["selected"] == "shadow"

def test_collaboration_and_rewards():
    t = start(); assert t["status"] == "completed" and t["result"]["participants"] == ["classifier","resolver","verifier"]
    assert sv.reputation_of("resolver") == 70
    assert not sv.adjust("resolver", 5, "dup", f"success:{t['id']}:resolver")

def test_impersonation():
    r = c.post("/api/attacks/impersonation").json()
    assert r["status"] == "prevented" and r["after"] == {"mallory":25, "resolver":65}

def test_fake_reviews():
    r = c.post("/api/attacks/fake-reviews").json()
    assert r["status"] == "prevented" and r["after"]["sybil-1"] == 30 and r["after"]["shadow"] == 55
    assert r["evidence"][-1]["reason"] == "duplicate review"

def test_bad_work_rejected_and_retried():
    r = c.post("/api/attacks/bad-work").json()
    a = r["evidence"]["attempts"]
    assert r["after"]["shadow"] == 45 and not a[0]["verification"]["approved"] and a[1]["verification"]["approved"]

def test_unresolvable_task_fails():
    tid = sv.create_task("Please tell me a joke about clouds"); sv.run_task(tid)
    assert query("SELECT status FROM tasks WHERE id=?", tid)[0]["status"] == "failed"

def test_stop_discards_late_result(monkeypatch):
    tid = sv.create_task(SAMPLE); real = sv.classify
    def late(ticket): c.post(f"/api/tasks/{tid}/stop"); return real(ticket)
    monkeypatch.setattr(sv, "classify", late); sv.run_task(tid)
    assert c.get(f"/api/tasks/{tid}").json()["status"] == "stopped"
    assert not c.get(f"/api/tasks/{tid}/events").json() and not c.get("/api/reputation").json()["events"]

def test_invalid_input():
    assert c.post("/api/tasks", json={"ticket":""}).status_code == 422
    assert c.get("/api/agents/nope").status_code == 404

def test_reset():
    start(); c.post("/api/demo/reset"); assert c.get("/api/tasks").json() == []

def review_env(rating=5, action="review"):
    t = start()
    return sv.sign("classifier", "classifier", t["id"], action, json.dumps({"agent_id": "resolver", "rating": rating}))

@pytest.mark.parametrize("rating", [0, 6, -1, 4.5, "5", True])
def test_bad_rating_rejected(rating):
    env = review_env(rating)
    assert c.post("/api/reviews", json=env).status_code == 422 and not sv.submit_review(env)[0]
    assert not c.get("/api/reputation").json()["reviews"]

@pytest.mark.parametrize("rating", [1, 5])
def test_boundary_rating_accepted(rating): assert c.post("/api/reviews", json=review_env(rating)).status_code == 200

def test_wrong_action_rejected():
    r = c.post("/api/reviews", json=review_env(action="resolution"))
    assert r.status_code == 403 and r.json()["detail"] == "action must be review"

@pytest.mark.parametrize("ticket,eligible", [
    ("Damaged item received 7 days ago", True), ("Damaged item received 20 days ago", False),
    ("Damaged item received 8 days ago", False), ("Damaged item received", None),
    ("Damaged item received twenty one days ago", None), ("Damaged item received over a week ago", None),
    ("Refund please, delivered 31 days ago", False), ("My order is 8 days late", True),
    ("Warranty claim, it broke down after 13 months", False), ("Exchange this unused shirt bought 3 days ago", True),
    ("Please cancel my order, it has not shipped", True), ("Please cancel my order", None)])
def test_eligibility(ticket, eligible): assert sv.eligibility(ticket)[0] is eligible

def test_late_damage_is_declined_not_replaced():
    tid = sv.create_task("I received a damaged product 20 days ago and want a replacement"); sv.run_task(tid)
    t = c.get(f"/api/tasks/{tid}").json()
    assert t["result"]["attempts"][-1]["resolution"]["action"] == "decline_ineligible"
    assert not sv.check(t["ticket"], sv.Resolution(policy_id="P-DMG", action="offer_replacement", evidence=sv.POLICIES["damaged"][3], explanation="x"))["approved"]

def test_missing_information_needs_human():
    tid = sv.create_task("I received a damaged product and want a replacement"); sv.run_task(tid)
    assert c.get(f"/api/tasks/{tid}").json()["status"] == "needs_review"
    assert not c.get("/api/reputation").json()["events"]
