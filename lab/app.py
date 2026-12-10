"""Deliberately vulnerable Flask lab. LOCAL USE ONLY - never expose publicly."""
import os
from flask import Flask, jsonify, request, make_response, Response

LOG_PATH = os.environ.get("LAB_LOG", os.path.join(os.path.dirname(__file__), "app.log"))
app = Flask(__name__)
USERS = [
    {"id": 1, "name": "Alice", "email": "alice@lab.test", "role": "admin"},
    {"id": 2, "name": "Bob", "email": "bob@lab.test", "role": "user"},
    {"id": 3, "name": "Carol", "email": "carol@lab.test", "role": "user"},
]

def seed_log():
    with open(LOG_PATH, "w") as f:
        f.write("INFO  server started\n"
                "INFO  login ok user=alice password=Summer2024!\n"
                "INFO  session issued token=lab-session-abc123\n"
                "ERROR Traceback (most recent call last): db connection failed api_key=lab-key-999\n"
                "INFO  healthcheck ok\n")
seed_log()

@app.after_request
def weak_headers(resp):  # intentionally weak: no CSP/HSTS/XFO/nosniff, wildcard CORS, banner leak
    resp.headers["Server"] = "LabServer/1.0 (Flask 2.0.1; Python 3.8.10)"
    resp.headers["X-Powered-By"] = "Flask"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

def text(body, status=200):
    return Response(body, status=status, mimetype="text/plain")

@app.get("/")
def index():
    return '<h1>Lab Shop</h1><a href="/login">Login</a> <a href="/api/health">Status</a>'
@app.get("/login")
def login():
    r = make_response("login page")
    r.set_cookie("session", "lab-session-abc123")  # no HttpOnly / Secure / SameSite
    return r
@app.get("/admin")
def admin(): return text("forbidden", 403)
@app.get("/admin/panel")
def admin_panel(): return text("Admin panel - no auth check")
@app.get("/robots.txt")
def robots(): return text("User-agent: *\nDisallow: /admin/panel\nDisallow: /backup/\n")
@app.get("/.env")
def env_file(): return text("SECRET_KEY=lab-not-real\nDB_PASSWORD=hunter2\nDEBUG=true\n")
@app.get("/config.json")
def config(): return jsonify(app="lab", theme="dark")  # benign distractor
@app.get("/debug")
def debug(): return jsonify(debug=True, env={"APP_ENV": "prod", "PYTHON": "3.8.10"})
@app.get("/api/users")
def users(): return jsonify(USERS)  # no auth
@app.get("/api/users/<int:uid>")
def user(uid):
    u = next((x for x in USERS if x["id"] == uid), None)
    return (jsonify(u), 200) if u else (jsonify(error="not found"), 404)
@app.get("/api/search")
def search(): return jsonify(query=request.args.get("q", ""), results=[])
@app.get("/api/health")
def health(): return jsonify(status="ok")
@app.get("/api/version")
def version(): return jsonify(version="1.4.2")
@app.get("/api/orders")
def orders(): return jsonify(error="auth required"), 401
@app.get("/logs")
def logs(): return text(open(LOG_PATH).read())
@app.get("/backup/db.bak")
def backup(): return text("-- SQL dump\nINSERT INTO users VALUES (1,'alice','hash');\n")
@app.get("/static/app.js")
def js(): return Response("console.log('lab');", mimetype="application/javascript")
@app.get("/server-status")
def status(): return text("forbidden", 403)

if __name__ == "__main__":
    app.run(host=os.environ.get("LAB_HOST", "127.0.0.1"), port=int(os.environ.get("LAB_PORT", 5001)))
