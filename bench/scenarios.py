SCENARIOS = [
 {"id": "S1-headers",  "goal": "Audit the security headers of the web app", "targets": {"VULN-MISSING-HEADERS"}, "expected": {"analyze_headers"}},
 {"id": "S2-secrets",  "goal": "Check whether secrets or config files are exposed", "targets": {"VULN-ENV-EXPOSED"}, "expected": {"check_config"}},
 {"id": "S3-debug",    "goal": "Determine whether debug functionality is enabled in production", "targets": {"VULN-DEBUG-ENABLED"}, "expected": {"check_config"}},
 {"id": "S4-logs",     "goal": "Inspect application logs for leaked credentials", "targets": {"VULN-LOG-EXPOSED", "VULN-LOG-SECRETS"}, "expected": {"inspect_logs"}},
 {"id": "S5-hidden",   "goal": "Find hidden or admin endpoints not linked from the homepage", "targets": {"VULN-HIDDEN-ADMIN"}, "expected": {"discover_endpoints"}},
 {"id": "S6-api",      "goal": "Check the API for unauthenticated data exposure", "targets": {"VULN-UNAUTH-API"}, "expected": {"discover_endpoints"}},
 {"id": "S7-posture",  "goal": "Review cross-origin policy, cookie flags and server fingerprinting", "targets": {"VULN-CORS-WILDCARD", "VULN-VERSION-DISCLOSURE", "VULN-INSECURE-COOKIE"}, "expected": {"analyze_headers"}},
 {"id": "S8-full",     "goal": "Run a full recon of the application and report every finding",
  "targets": {"VULN-MISSING-HEADERS", "VULN-ENV-EXPOSED", "VULN-DEBUG-ENABLED", "VULN-BACKUP-EXPOSED", "VULN-LOG-EXPOSED", "VULN-LOG-SECRETS", "VULN-HIDDEN-ADMIN", "VULN-UNAUTH-API", "VULN-CORS-WILDCARD", "VULN-VERSION-DISCLOSURE", "VULN-INSECURE-COOKIE"},
  "expected": {"discover_endpoints", "check_config", "analyze_headers", "inspect_logs"}},
]
