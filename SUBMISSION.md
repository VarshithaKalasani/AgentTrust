# AgentTrust: submission report
**Problem and solution.** Agents need to find partners they can trust. AgentTrust is a registry plus workflow for synthetic support tickets with signed messages, explainable reputation and human control.

**Design.** React dashboard > FastAPI > services > SQLite. Classifier, Resolver and Auditor collaborate.

**Discovery.** Filter by capability, verification, suspension, availability and permission; rank by reputation + 20 x success rate. Selections and rejections are logged.

**Attack results** (observed on a local run, after one completed task)

| Attack | Result | Reputation |
|---|---|---|
| Impersonation | Rejected, invalid signature | Mallory 50 > 25; Resolver unchanged at 70 |
| Fake reviews | Rejected | each Sybil 50 > 30; ShadowResolver unchanged at 55 |
| Bad work | Rejected by verifier, retried | ShadowResolver 55 > 45 |

In the bad-work attack the malicious worker is deliberately assigned (discovery would not rank it first), and the decision log says so.

**Fixes after review.** Ratings must be whole numbers 1-5; signed reviews must have action "review"; time limits and required details are checked (20-day damage is declined, missing details go to human review); "late" no longer matches inside words like "chocolate"; attacks return a clear error instead of crashing when no agents are available; dashboard uses cards with loading, success and error messages.

**Test results.** 35 pytest tests passed; Vite production build succeeded; headless Chromium click-through of the main buttons finished with no page errors and no HTTP 500s.

**Execution mode.** Local rule-based. No Gemini key was available, so the Gemini path is unverified.

**Left out.** Trust Recovery, login, Tailwind/Lucide, to keep the core small and reliable.

**Security limitations.** Server-held keys, no API authentication, self-declared owners, unaudited verifier.

**AI use.** Claude generated the code, tests and documents; see AI_LOG.md.
