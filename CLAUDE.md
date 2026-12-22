# Project rules

A pentest harness for authorized engagements. Read `PLAN.md` before changing code: it holds the design decisions
(D1 to D6), the threat model and the milestones. Work on one milestone at a time, in order.

## Safety
- The model and everything a target returns are untrusted. Safety decisions are made by code outside the model.
- Never weaken a safeguard, and never add a flag, setting or environment variable that turns one off. If a task seems
  to need that, stop and ask.
- When a check cannot run, stop traffic.
- Until M6, only the local lab may be a target.
- No exploit databases, malware, persistence, lateral movement, DoS or detection evasion.
- Never log or commit keys, passwords or tokens.

## Origin
- Everything here is written from scratch. Never copy or adapt code, prompts, regexes or fixtures from OpenHack, and
  do not open its source while working here.
- Ask before adding a GPL or AGPL dependency.

## Code
- Python 3.11+. `policy`, `audit` and `lease` use only the standard library.
- Source files start with the SPDX and copyright lines used in `src/red_totems/__init__.py`.
- Unit tests use no network, no paid model and no Docker. Mark tests that need Docker with `docker`.
- Run `python -m pytest -m "not docker"` before committing.
