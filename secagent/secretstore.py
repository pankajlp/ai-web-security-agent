"""Test-account credentials. Kept in the macOS Keychain, never in the database,
logs or reports. Falls back to memory only (lost on restart) elsewhere."""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys

SERVICE = "AI Web Security Agent"


class MemoryStore:
    kind = "memory"

    def __init__(self):
        self._d = {}

    def set(self, account, value: dict):
        self._d[account] = dict(value)

    def get(self, account):
        return self._d.get(account)

    def delete(self, account):
        self._d.pop(account, None)


class KeychainStore:
    kind = "keychain"

    def set(self, account, value: dict):
        blob = base64.b64encode(json.dumps(value).encode()).decode()
        # `security -i` reads the command from stdin, so the secret is not in the process list.
        cmd = f'add-generic-password -U -s "{SERVICE}" -a "{account}" -w "{blob}"\n'
        r = subprocess.run(["security", "-i"], input=cmd, capture_output=True, text=True, timeout=15)
        if r.returncode != 0 or "error" in (r.stderr or "").lower():
            raise RuntimeError("could not save to the Keychain")

    def get(self, account):
        r = subprocess.run(["security", "find-generic-password", "-s", SERVICE, "-a", account, "-w"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        try:
            return json.loads(base64.b64decode(r.stdout.strip()))
        except Exception:
            return None

    def delete(self, account):
        subprocess.run(["security", "delete-generic-password", "-s", SERVICE, "-a", account],
                       capture_output=True, text=True, timeout=15)


def default_store():
    if sys.platform == "darwin" and shutil.which("security"):
        return KeychainStore()
    return MemoryStore()


def account(target_id, role) -> str:
    safe = "".join(c for c in str(role) if c.isalnum() or c in "-_")
    return f"target-{int(target_id)}-{safe}"
