"""Recon agent: LLM tool-calling loop (Anthropic) + offline rule-based baseline policy."""
import json, os, random, re
from . import tools

SYSTEM = ("You are a security recon assistant operating ONLY on an authorized local lab app. "
          "Use the tools efficiently: avoid repeating identical calls. When done, give a short report "
          "that cites every finding ID (format VULN-XXXX) you observed in tool output.")
ID_RE = re.compile(r"VULN-[A-Z0-9-]+")
KEYWORDS = {"analyze_headers": ["header", "cors", "cookie", "fingerprint", "cross-origin"],
            "check_config": ["secret", "config", "debug", "backup"],
            "inspect_logs": ["log", "credential"],
            "discover_endpoints": ["endpoint", "hidden", "admin", "api"]}

def _call(name, args, traj):
    try: out = tools.DISPATCH[name](**args)
    except Exception as e: out = {"error": str(e)}
    traj.append({"tool": name, "args": args, "output": out})
    return out

def run_rules(goal, seed=0, noise=0.15):
    """Deterministic keyword planner + seeded exploration noise (offline baseline for CI)."""
    rng, g, traj = random.Random(seed), goal.lower(), []
    plan = list(KEYWORDS) if "full recon" in g else [t for t, kw in KEYWORDS.items() if any(k in g for k in kw)]
    for t in plan:
        _call(t, {}, traj)
        if rng.random() < noise: _call(t, {}, traj)                      # redundant re-check
    if rng.random() < noise / 2: _call(rng.choice(list(KEYWORDS)), {}, traj)  # unneeded exploration
    report = " ".join(json.dumps(s["output"]) for s in traj)
    return {"trajectory": traj, "final": f"Findings: {sorted(set(ID_RE.findall(report)))}"}

def run_llm(goal, max_steps=8, model=None):
    import anthropic
    client, traj = anthropic.Anthropic(), []
    model = model or os.environ.get("CYBERAGENT_MODEL", "claude-sonnet-5-5")
    msgs = [{"role": "user", "content": f"Target: {os.environ.get('LAB_URL','http://127.0.0.1:5001')}\nTask: {goal}"}]
    final = ""
    for _ in range(max_steps):
        r = client.messages.create(model=model, max_tokens=1024, system=SYSTEM,
                                   tools=tools.TOOL_SCHEMAS, messages=msgs)
        msgs.append({"role": "assistant", "content": r.content})
        final = "".join(b.text for b in r.content if b.type == "text")
        if r.stop_reason != "tool_use": break
        results = [{"type": "tool_result", "tool_use_id": b.id,
                    "content": json.dumps(_call(b.name, b.input, traj))[:6000]}
                   for b in r.content if b.type == "tool_use"]
        msgs.append({"role": "user", "content": results})
    return {"trajectory": traj, "final": final}

def run(goal, mode="rules", seed=0):
    return run_llm(goal) if mode == "llm" else run_rules(goal, seed)
