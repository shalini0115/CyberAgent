"""Run every scenario N times, score trajectories, write results/."""
import argparse, json, os, threading, statistics as st
from agent import tools
from agent.agent import run, ID_RE
from bench.scenarios import SCENARIOS

def score(sc, res, http):
    calls = [(s["tool"], json.dumps(s["args"], sort_keys=True)) for s in res["trajectory"]]
    n = len(calls); found = set(ID_RE.findall(res["final"]))
    return {"scenario": sc["id"], "steps": n, "http_requests": http,
            "tool_selection": round(sum(t in sc["expected"] for t, _ in calls) / n, 3) if n else 0.0,
            "task_success": int(sc["targets"] <= found),
            "vuln_discovery": round(len(sc["targets"] & found) / len(sc["targets"]), 3),
            "redundant_actions": n - len(set(calls)),
            "effort_reduction": round(1 - n / http, 3) if http else 0.0}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="rules"); ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    if "LAB_URL" not in os.environ:  # spawn lab in-process
        os.environ["LAB_LOG"] = "/tmp/lab.log"
        from werkzeug.serving import make_server
        from lab.app import app
        srv = make_server("127.0.0.1", 5001, app); threading.Thread(target=srv.serve_forever, daemon=True).start()
    rows = []
    for sc in SCENARIOS:
        for i in range(a.runs):
            tools.HTTP["n"] = 0
            res = run(sc["goal"], a.mode, seed=i)
            rows.append({**score(sc, res, tools.HTTP["n"]), "run": i, "trajectory": res["trajectory"]})
    os.makedirs("results", exist_ok=True)
    with open("results/runs.jsonl", "w") as f:
        for r in rows: f.write(json.dumps(r) + "\n")
    keys = ["steps", "http_requests", "tool_selection", "task_success", "vuln_discovery", "redundant_actions", "effort_reduction"]
    lines = ["| scenario | " + " | ".join(keys) + " |", "|" + "---|" * (len(keys) + 1)]
    for sc in SCENARIOS:
        rs = [r for r in rows if r["scenario"] == sc["id"]]
        lines.append(f"| {sc['id']} | " + " | ".join(f"{st.mean(r[k] for r in rs):.2f}" for k in keys) + " |")
    lines.append("| **ALL** | " + " | ".join(f"**{st.mean(r[k] for r in rows):.2f}**" for k in keys) + " |")
    md = f"Mode: {a.mode} | runs: {len(rows)}\n\n" + "\n".join(lines)
    open("results/summary.md", "w").write(md); print(md)
if __name__ == "__main__": main()
