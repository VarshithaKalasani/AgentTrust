# AI usage log
- Used Claude to design and write the backend, frontend, tests and documents from the team's written specification.
- AI design choices: deterministic verifier, one-time event keys for reputation, attribution of impersonation by key matching.
- Scope cut by the AI: Tailwind, Lucide, Trust Recovery, finer folder structure.
- Validation: 12 pytest tests passed; Vite production build succeeded; live run through the Vite proxy completed a task and all three attacks were prevented.
- Not validated: browser click-through of the UI, Gemini with a real key, Windows.
- Team changes, mistakes found and suggestions rejected: add your own here as you review.

## Revision after independent code review
- Review found: unbounded ratings, any signed action accepted as a review, 20-day damage claim approved.
- Fixes by Claude: Pydantic rating model plus service check; action check; eligibility rules used by both resolver and verifier; needs_review status; regression tests; card-based UI.
- Also found and fixed: substring match on "late"; possible crash in two attacks when agents are suspended; stale data between dashboard pages.
- Validation: 35 pytest tests passed, production build succeeded, headless browser click-through passed (run after the fixes).
- Still not validated: Gemini with a real key, Windows.
- Limitation: resolver and verifier share the eligibility rules, so a parsing mistake would pass verification.
