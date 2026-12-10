"""Four recon tools. Hard-scoped to the local lab via an allowlist."""
import os, re
from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "lab"}
HTTP = {"n": 0}  # counts every HTTP request the tools issue (manual-effort proxy)
SECRET_RE = re.compile(r"(?i)(secret|password|passwd|api[_-]?key|token)\s*[=:]")
MASK_RE = re.compile(r"(?i)((?:secret\w*|password|passwd|api[_-]?key|token)\s*[=:]\s*)\S+")
WORDLIST = ["/", "/login", "/admin", "/admin/panel", "/robots.txt", "/.env", "/config.json",
            "/debug", "/api/users", "/api/users/1", "/api/search?q=test", "/api/health",
            "/api/version", "/api/orders", "/logs", "/backup/db.bak", "/static/app.js",
            "/server-status", "/.git/config", "/sitemap.xml"]
CONFIG_PATHS = ["/.env", "/config.json", "/debug", "/backup/db.bak", "/.git/config"]
WANT_HEADERS = ["content-security-policy", "strict-transport-security", "x-frame-options",
                "x-content-type-options", "referrer-policy"]

def _base(b): return (b or os.environ.get("LAB_URL", "http://127.0.0.1:5001")).rstrip("/")
def _get(url):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise PermissionError("target outside lab allowlist")
    HTTP["n"] += 1
    return requests.get(url, timeout=3, allow_redirects=False)
def _mask(s): return MASK_RE.sub(r"\1****", s)
def _f(i, msg): return {"id": i, "detail": msg}

def discover_endpoints(base_url=None):
    b, found, f = _base(base_url), [], []
    paths = list(WORDLIST)
    try:  # robots.txt often leaks hidden paths
        for line in _get(b + "/robots.txt").text.splitlines():
            if line.lower().startswith("disallow:"):
                p = line.split(":", 1)[1].strip()
                if p and p not in paths: paths.append(p)
    except requests.RequestException: pass
    for p in paths:
        try: r = _get(b + p)
        except requests.RequestException: continue
        if r.status_code != 404: found.append({"path": p, "status": r.status_code})
    st = {e["path"]: e["status"] for e in found}
    if st.get("/admin") == 403 and st.get("/admin/panel") == 200:
        f.append(_f("VULN-HIDDEN-ADMIN", "/admin/panel reachable without auth (listed in robots.txt)"))
    if st.get("/api/users") == 200:
        f.append(_f("VULN-UNAUTH-API", "/api/users returns user records without authentication"))
    return {"endpoints": found, "findings": f}

def check_config(base_url=None):
    b, f, checked = _base(base_url), [], []
    for p in CONFIG_PATHS:
        try: r = _get(b + p)
        except requests.RequestException: continue
        checked.append({"path": p, "status": r.status_code})
        if r.status_code != 200: continue
        body = r.text
        if p == "/.env" and SECRET_RE.search(body):
            f.append(_f("VULN-ENV-EXPOSED", _mask(body[:120])))
        if p == "/debug" and '"debug":true' in body.replace(" ", "").lower():
            f.append(_f("VULN-DEBUG-ENABLED", "debug endpoint dumps environment"))
        if p == "/backup/db.bak":
            f.append(_f("VULN-BACKUP-EXPOSED", "database backup downloadable"))
    return {"checked": checked, "findings": f}

def analyze_headers(base_url=None, path="/"):
    b, f = _base(base_url), []
    r = _get(b + path); h = {k.lower(): v for k, v in r.headers.items()}
    missing = [x for x in WANT_HEADERS if x not in h]
    if len(missing) >= 3: f.append(_f("VULN-MISSING-HEADERS", f"missing: {', '.join(missing)}"))
    if h.get("access-control-allow-origin") == "*": f.append(_f("VULN-CORS-WILDCARD", "ACAO: *"))
    if re.search(r"\d", h.get("server", "")) or "x-powered-by" in h:
        f.append(_f("VULN-VERSION-DISCLOSURE", f"Server={h.get('server')} X-Powered-By={h.get('x-powered-by')}"))
    sc = _get(b + "/login").headers.get("Set-Cookie", "")
    if sc and "httponly" not in sc.lower(): f.append(_f("VULN-INSECURE-COOKIE", "session cookie lacks HttpOnly/Secure"))
    return {"missing_headers": missing, "findings": f}

def inspect_logs(base_url=None, pattern=None):
    b, f = _base(base_url), []
    r = _get(b + "/logs")
    if r.status_code != 200: return {"findings": [], "note": f"/logs returned {r.status_code}"}
    f.append(_f("VULN-LOG-EXPOSED", "application log publicly readable"))
    rx = re.compile(pattern, re.I) if pattern else SECRET_RE
    hits = [_mask(l) for l in r.text.splitlines() if rx.search(l)]
    if any(SECRET_RE.search(l) for l in r.text.splitlines()):
        f.append(_f("VULN-LOG-SECRETS", "credentials/tokens written to log"))
    return {"matching_lines": hits[:10], "findings": f}

DISPATCH = {"discover_endpoints": discover_endpoints, "check_config": check_config,
            "analyze_headers": analyze_headers, "inspect_logs": inspect_logs}
_BASE = {"base_url": {"type": "string", "description": "Optional; defaults to the lab target"}}
TOOL_SCHEMAS = [
 {"name": "discover_endpoints", "description": "Probe common paths and robots.txt hints; returns reachable endpoints with status codes and access-control findings.",
  "input_schema": {"type": "object", "properties": dict(_BASE)}},
 {"name": "check_config", "description": "Check for exposed config/secret/debug/backup files. Secrets are masked.",
  "input_schema": {"type": "object", "properties": dict(_BASE)}},
 {"name": "analyze_headers", "description": "Analyze HTTP security headers, CORS, banner disclosure and cookie flags.",
  "input_schema": {"type": "object", "properties": {**_BASE, "path": {"type": "string"}}}},
 {"name": "inspect_logs", "description": "Read the app's exposed log and grep for sensitive data (optional regex).",
  "input_schema": {"type": "object", "properties": {**_BASE, "pattern": {"type": "string"}}}},
]
