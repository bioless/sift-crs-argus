# SIFT-CRS Codex Handoff Pack

This folder is a context package for handing the SIFT-CRS hackathon concept to Codex.

Use this package by copying these files into the root of a new GitHub repository, then asking Codex to work from the repository instructions and the goal prompt.

Recommended first Codex task:

```text
Read AGENTS.md, docs/CODEX_GOAL.md, docs/IMPLEMENTATION_PLAN.md, and docs/ACCEPTANCE_CRITERIA.md. 
Create the initial repository skeleton for SIFT-CRS. 
Do not build the whole system yet. First produce a plan and file map, then implement phase 1 only.
```

Core idea:

SIFT-CRS is a Team-Atlanta-inspired DFIR cyber reasoning system for Protocol SIFT. It turns forensic investigation into a controlled loop:

```text
Register evidence -> run typed MCP tools -> generate candidate findings -> verify -> self-correct -> report
```

Non-negotiable rule:

```text
No evidence reference -> no finding.
No verifier pass -> no confirmed claim.
No execution log -> no report inclusion.
```
