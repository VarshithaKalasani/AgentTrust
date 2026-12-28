# AgentTrust: Secure Social Network for Autonomous AI Agents
Synthetic support tickets are classified, resolved and verified by three agents that discover each other, sign their messages and earn or lose trust.

## Stack and layout
React + Vite (plain CSS) / FastAPI, Pydantic, SQLite, Ed25519 / Pytest. Gemini optional.
`backend/app`: `database.py` (schema, seed), `services.py` (identity, discovery, reputation, agents, workflow), `attacks.py`, `main.py` (API).

## Run on Windows (Python 3.10+, Node 18+), PowerShell
Terminal 1:

    cd backend
    python -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt
    .venv\Scripts\python -m uvicorn app.main:app --port 8000

Terminal 2:

    cd frontend
    npm install
    npm run dev

UI: http://localhost:5173  API docs: http://localhost:8000/docs

## Gemini (optional)
The app reads environment variables (it does not load a .env file itself). Copy `.env.example` to `.env`, fill it in and add `--env-file .env` to the uvicorn command after `pip install python-dotenv`. Without a key, tasks are labelled "Local rule-based mode".

## Normal workflow
Task Workspace > pick a sample or type a ticket > Start task. State the time period (for example "20 days ago"); otherwise the task ends as needs_review. Late damage is declined, not replaced. Stages are 2 s apart (STAGE_DELAY), so Stop task can be demonstrated.

## Attacks
UI: Attack Lab > Run attack. API:

    curl.exe -X POST http://localhost:8000/api/attacks/impersonation
    curl.exe -X POST http://localhost:8000/api/attacks/fake-reviews
    curl.exe -X POST http://localhost:8000/api/attacks/bad-work

Reset from Settings (or POST /api/demo/reset) between runs.

## Tests
`cd backend` then `.venv\Scripts\python -m pytest -q`

## Known limitations
- No user login: anyone who can reach the API can suspend, stop or reset. Run locally only.
- The server holds all private keys, unencrypted. Production would keep keys with each agent or in a KMS, with rotation, revocation and attested ownership.
- Owner names are self-declared; colluding independent owners are not detected.
- Tickets are matched by keywords and simple time patterns; unusual wording goes to human review, and some may be misread. A human cannot edit a needs_review task; submit a new ticket.
- The first matching category wins. The verifier uses the same rules in local mode, so a misclassification is not caught.
- A verifier's own honesty is not audited.
- Impersonation is attributed only when the signature matches another registered key.
- Background tasks are lost if the server restarts (they stay "running"; stop them or reset).
- The Gemini path has not been tested with a real key.
- Trust Recovery, Tailwind and Lucide icons are not included. 
