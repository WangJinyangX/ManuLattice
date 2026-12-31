"""Bind exact original official archive material receipt to observed installed manifest bytes."""
import base64
import hashlib
import json
import re

import stage_package_coverage as coverage


def proof(lock, raw, actual, stage):
    value = json.loads(raw)
    selected, excluded = coverage.npm_lock_plan(lock, False)
    locked = json.loads(lock)["packages"]
    locksha = hashlib.sha256(lock).hexdigest()
    if (value.get("schema"), value.get("scope"), value.get("lockSha256"), value.get("platform"),
        value.get("declaredPaths"), value.get("node"), value.get("npm")) != (
        1, "verified public locked input transport; standard npm lifecycle installation remains separate",
        locksha, "linux/amd64/glibc", len(selected) + len(excluded), "24.24.0", "11.21.3"):
        raise ValueError("Npm original archive receipt has the wrong build identity")
    if value.get("source") not in ("verified-readonly-context", "official-direct-fallback"):
        raise ValueError("Unknown public material acquisition source")
    evidence = {}
    for row in value["rows"]:
        path = row["path"]
        if path in evidence or path not in selected:
            raise ValueError("Unexpected or duplicate original npm archive")
        name, version = selected[path]
        sha = base64.b64decode(locked[path]["integrity"].removeprefix("sha512-"), validate=True).hex()
        url = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
        if (row["name"], row["version"], row["sha512"], row["archive"], row["resolved"], row["integrity"], locked[path]["resolved"]) != (
            name, version, sha, sha + ".tgz", url, locked[path]["integrity"], url):
            raise ValueError("Archive receipt disagrees with exact source identity: " + path)
        if type(row["bytes"]) is not int or row["bytes"] <= 0 or not re.fullmatch(r"[0-9a-f]{64}", row["manifestSha256"]):
            raise ValueError("Missing original archive size or manifest digest")
        evidence[path] = {k: row[k] for k in ("name", "version", "manifestSha256")}
    if set(evidence) != set(selected):
        raise ValueError("Incomplete original public archive set")
    coverage.npm_physical_proof(lock, actual, stage)
    if any(evidence[path] != row for path, row in actual.items()):
        raise ValueError("Installed manifest bytes differ from original verified public archive")
    return {"source": value["source"], "archiveReceiptSha256": hashlib.sha256(raw).hexdigest(),
            "archiveCount": len(evidence), "physicalManifestMatches": len(actual), "lockSha256": locksha}
