# Security posture / hardening helpers.
# Currently:
#   startup_checks  — refuse to start in production with insecure defaults
#   rate_limit      — Redis-backed counters for login lockout + per-agent ingestion
