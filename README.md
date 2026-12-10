# CyberAgent: AI Security Recon Assistant
LLM tool-calling agent that autonomously performs recon against a **deliberately vulnerable local Flask lab**.

## Architecture
- `lab/app.py` - vulnerable Flask app, 18 endpoints, 11 planted vulnerabilities (+ benign distractors)
- `agent/tools.py` - 4 tools: `discover_endpoints`, `check_config`, `analyze_headers`, `inspect_logs` (allowlisted to localhost/lab; secrets masked)
- `agent/agent.py` - Anthropic tool-calling loop (`--mode llm`) + offline rule baseline (`--mode rules`)
- `bench/` - 8 multi-step scenarios; scores tool selection, task success, redundant actions, vuln discovery

## Run
    pip install -r requirements.txt
    python -m bench.run_benchmark --mode rules --runs 5       # 8 x 5 = 40 runs, no API key
    export ANTHROPIC_API_KEY=...; python -m bench.run_benchmark --mode llm --runs 5
    python -m agent.cli "Audit the security headers of the web app" --mode llm
    docker compose up --build                                  # lab + benchmark

## Metrics
- tool_selection: share of calls using a tool in the scenario's expected set
- task_success: all target vulns reported; vuln_discovery: fraction found
- redundant_actions: exact duplicate (tool, args) calls
- effort_reduction: 1 - agent tool calls / HTTP requests those calls automate (manual-step proxy)

**Use numbers from YOUR run in your resume.** `rules` mode is an offline baseline; report `llm` results for the LLM claim.
Authorized, local testing only. Do not point this at systems you don't own.
