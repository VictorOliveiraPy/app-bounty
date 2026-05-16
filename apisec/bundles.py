"""Report bundle creation with private permissions and redacted evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
import shutil
from typing import Any, Iterable, Optional

from apisec.eventlog import read_events
from apisec.redaction import redact_obj
from apisec.scope import ScopePolicy


def create_bundle(bundle_root: str, kind: str, artifacts: Iterable[Optional[str]],
                  *, metadata: Optional[dict[str, Any]] = None,
                  scope: Optional[ScopePolicy] = None,
                  redacted_jsonl: Optional[str] = None) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle_dir = os.path.join(bundle_root, f"{stamp}-{kind}")
    os.makedirs(bundle_dir, mode=0o700, exist_ok=False)
    copied = []
    for artifact in artifacts:
        if not artifact or not os.path.exists(artifact):
            continue
        dest = os.path.join(bundle_dir, os.path.basename(artifact))
        shutil.copy2(artifact, dest)
        _chmod_private(dest)
        copied.append(_artifact_entry(dest, bundle_dir))

    redacted_entry = None
    if redacted_jsonl:
        redacted_path = os.path.join(bundle_dir, "events.redacted.jsonl")
        with open(redacted_path, "w") as f:
            for event in read_events(redacted_jsonl):
                f.write(json.dumps(redact_obj(event, 1200), ensure_ascii=False) + "\n")
        _chmod_private(redacted_path)
        redacted_entry = _artifact_entry(redacted_path, bundle_dir)

    manifest = {
        "bundle_kind": kind,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "metadata": metadata or {},
        "scope": scope.summary() if scope else None,
        "artifacts": copied,
        "redacted_events": redacted_entry,
    }
    manifest_path = os.path.join(bundle_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.write("\n")
    _chmod_private(manifest_path)
    os.chmod(bundle_dir, 0o700)
    return bundle_dir


def _artifact_entry(path: str, bundle_dir: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    return {
        "path": os.path.relpath(path, bundle_dir),
        "sha256": digest,
        "size": os.path.getsize(path),
    }


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
