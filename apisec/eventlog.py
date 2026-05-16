"""JSON Lines event logger.

One event per line, append-only. Each test run emits exactly one event.
Format is intentionally flat so it's grep/jq-friendly:

    {"ts": "...", "test_id": "BAC-01", "mode": "dry-run|live",
     "verdict": "DRY_RUN|NORMAL|CANDIDATE_BUG|INCONCLUSIVE|INCONCLUSIVE_STOP|NETWORK_ERROR",
     "method": "GET", "url": "...", "expected_statuses": [403,404],
     "observed_status": 200, "response_headers": {...}, "response_body": "...",
     "body": null, "owasp": "...", "severity_guess": "...", "token_label": "A",
     "destructive": false, "extra_note": null}
"""
import json
import os
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None


def log_event(event: dict, log_file: str) -> None:
    event = {"ts": datetime.now(timezone.utc).isoformat(), **event}
    with open(log_file, "a") as f:
        if fcntl is not None:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    try:
        os.chmod(log_file, 0o600)
    except OSError:
        pass


def read_events(log_file: str) -> list[dict]:
    try:
        with open(log_file) as f:
            return [json.loads(line) for line in f if line.strip()]
    except FileNotFoundError:
        return []
