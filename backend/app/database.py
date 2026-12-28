"""SQLite schema, seed data and small query helpers."""
import json, os, sqlite3, uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DB = os.getenv("AGENTTRUST_DB", "agenttrust.db")
SCHEMA = """
CREATE TABLE agents(id TEXT PRIMARY KEY,name TEXT,owner TEXT,description TEXT,public_key TEXT UNIQUE,
 verified INT,reputation INT CHECK(reputation BETWEEN 0 AND 100),successes INT DEFAULT 0,failures INT DEFAULT 0,
 available INT DEFAULT 1,suspended INT DEFAULT 0,created TEXT);
CREATE TABLE agent_keys(agent_id TEXT PRIMARY KEY REFERENCES agents(id),private_key BLOB);
CREATE TABLE capabilities(agent_id TEXT REFERENCES agents(id),capability TEXT,permission TEXT,UNIQUE(agent_id,capability));
CREATE TABLE tasks(id TEXT PRIMARY KEY,ticket TEXT,status TEXT,mode TEXT,result TEXT,created TEXT);
CREATE TABLE steps(id INTEGER PRIMARY KEY,task_id TEXT REFERENCES tasks(id),agent_id TEXT REFERENCES agents(id),stage TEXT,output TEXT,ts TEXT);
CREATE TABLE reviews(id INTEGER PRIMARY KEY,reviewer TEXT REFERENCES agents(id),agent_id TEXT REFERENCES agents(id),
 task_id TEXT REFERENCES tasks(id),rating INT,ts TEXT,UNIQUE(reviewer,agent_id,task_id));
CREATE TABLE reputation_events(id INTEGER PRIMARY KEY,event_key TEXT UNIQUE,agent_id TEXT REFERENCES agents(id),old INT,new INT,reason TEXT,ts TEXT);
CREATE TABLE audit(id INTEGER PRIMARY KEY,ts TEXT,type TEXT,agent_id TEXT,task_id TEXT,action TEXT,outcome TEXT,reason TEXT);
CREATE TABLE attacks(id INTEGER PRIMARY KEY,type TEXT,status TEXT,report TEXT,ts TEXT);
CREATE TABLE nonces(nonce TEXT PRIMARY KEY);
"""
# id, name, owner, capability, reputation
SEED = [("classifier","Triage","owner-alpha","classify",60),("classifier-b","Triage Lite","owner-delta","classify",45),
 ("resolver","Resolver","owner-beta","resolve",65),("resolver-b","Resolver Backup","owner-delta","resolve",50),
 ("verifier","Auditor","owner-gamma","verify",70),("verifier-b","Auditor Lite","owner-epsilon","verify",48),
 ("shadow","ShadowResolver","owner-mallory","resolve",55),("mallory","Mallory","owner-mallory","chat",50),
 ("sybil-1","Fan One","owner-sybil","chat",50),("sybil-2","Fan Two","owner-sybil","chat",50)]

def now(): return datetime.now(timezone.utc).isoformat()

@contextmanager
def connect():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        with c: yield c   # commit on success, rollback on error
    finally: c.close()

def query(sql, *args):
    with connect() as c: return [dict(r) for r in c.execute(sql, args)]

def audit(type, action, outcome, reason="", agent=None, task=None):
    with connect() as c:
        c.execute("INSERT INTO audit(ts,type,agent_id,task_id,action,outcome,reason) VALUES(?,?,?,?,?,?,?)",
                  (now(), type, agent, task, action, outcome, reason))

def add_agent(c, id, name, owner, capability, reputation=50, verified=1):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()
    private = key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    c.execute("INSERT INTO agents(id,name,owner,description,public_key,verified,reputation,created) VALUES(?,?,?,?,?,?,?,?)",
              (id, name, owner, f"Synthetic {capability} agent", public, verified, reputation, now()))
    c.execute("INSERT INTO agent_keys VALUES(?,?)", (id, private))
    c.execute("INSERT INTO capabilities VALUES(?,?,?)", (id, capability, f"ticket:{capability}"))

def init(reset=False):
    if reset and os.path.exists(DB): os.remove(DB)
    if os.path.exists(DB): return
    with connect() as c:
        c.executescript(SCHEMA)
        for row in SEED: add_agent(c, *row)
