import argparse, json
from .agent import run
p = argparse.ArgumentParser(description="CyberAgent recon CLI (lab only)")
p.add_argument("goal"); p.add_argument("--mode", choices=["rules", "llm"], default="rules")
a = p.parse_args()
res = run(a.goal, a.mode)
for i, s in enumerate(res["trajectory"], 1): print(f"[{i}] {s['tool']}({s['args']}) -> {len(s['output'].get('findings', []))} findings")
print("\nREPORT:", res["final"])
