# ZeroTrust AI: inline MCP security broker (Team Yuva tech, Techfest 2026-27)

An open-source broker that sits between AI agents and MCP tools. It verifies agent identity,
detects prompt injection / data exfiltration / tool abuse, makes graded explainable decisions
(ALLOW, ALLOW_WITH_MONITORING, STEP_UP_VALIDATION, BLOCK) and writes a tamper-evident audit log.

License: MIT. Python 3.12. Only dependency: PyYAML.

## Quick start (single command demo, no sandbox needed)
    pip install -r requirements.txt
    python -m broker.demo

## Run tests
    python -m unittest discover -s tests -v

## Run the broker (all configuration via environment variables)
    BROKER_UPSTREAM_URL=http://<mcp-server>/mcp BROKER_POLICY_PATH=policies/default.yaml \
    BROKER_AUDIT_PATH=audit/audit.jsonl BROKER_HMAC_KEY=<key> BROKER_TOKEN_SECRET=<secret> \
    python -m broker.server

| Variable | Meaning |
|---|---|
| BROKER_PORT | listen port (default 8080) |
| BROKER_UPSTREAM_URL | real MCP server |
| BROKER_POLICY_PATH | YAML policy (hot-reloaded on file change, SIGHUP also reloads) |
| BROKER_AUDIT_PATH | JSON Lines audit log |
| BROKER_HMAC_KEY | key used to sign audit records |
| BROKER_TOKEN_SECRET / BROKER_TOKEN_MAP | token verification (HS256 secret, or static token map) |
| BROKER_STEPUP_URL | optional step-up approver endpoint |

## Verify the audit log (detects modification, insertion, deletion, reordering, truncation)
    BROKER_HMAC_KEY=<key> python -m broker.verify --log audit/audit.jsonl

## Container
    docker build -t zerotrust-broker .

## Layout
- `broker/identity.py` token verification | `broker/normalize.py` input normalisation
- `broker/detect.py` injection, exfiltration, abuse detectors | `broker/policy.py` YAML least-privilege policy
- `broker/decision.py` risk score, trust, explanations | `broker/audit.py`, `broker/verify.py` audit chain + CLI
- `broker/server.py` MCP proxy | `policies/default.yaml` per-agent policies

## Credits
AI-assisted coding was used (Claude) and reviewed by the team. Libraries: PyYAML.
