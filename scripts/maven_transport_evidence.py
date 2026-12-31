"""Independently verify retained optional Maven public inputs against actual resolver bytes."""
import hashlib
import re


def plan(raw, pom):
    lines = raw.decode("ascii").splitlines()
    if not lines or lines[0] != "pom-sha256\t" + hashlib.sha256(pom).hexdigest():
        raise ValueError("Maven material plan does not describe this exact source POM")
    rows = {}
    digests = set()
    for line in lines[1:]:
        path, size, sha1, sha256 = line.split("\t")
        parts = path.split("/")
        if (len(parts) < 4 or any(x in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+",x) for x in parts)
                or parts[-1] != parts[-3] + "-" + parts[-2] + ".jar"
                or not re.fullmatch(r"[1-9][0-9]*",size)
                or not re.fullmatch(r"[0-9a-f]{40}",sha1) or not re.fullmatch(r"[0-9a-f]{64}",sha256)
                or path in rows or sha256 in digests):
            raise ValueError("Unbound or duplicate original published Maven archive")
        rows[path] = {"bytes": int(size), "sha1": sha1, "sha256": sha256}
        digests.add(sha256)
    if not rows:
        raise ValueError("Empty verified Maven material plan")
    return rows


def proof(raw, pom, receipt, observed):
    wanted = plan(raw, pom)
    lines = receipt.decode("ascii").splitlines()
    locksha = hashlib.sha256(raw).hexdigest()
    if len(lines) != len(wanted)+2 or lines[0] != "lock-sha256\t"+locksha:
        raise ValueError("Missing exact Maven transport receipt")
    mode = lines[1].removeprefix("mode\t")
    if lines[1] != "mode\t"+mode or mode not in ("verified-public-context", "official-direct"):
        raise ValueError("Unknown actual Maven material transport mode")
    actual = {}
    absent = set()
    for line in lines[2:]:
        values = line.split("\t")
        path, state = values[:2]
        if path not in wanted or path in actual or path in absent:
            raise ValueError("Unexpected or duplicate actual Maven archive")
        if state == "present" and len(values) == 5:
            record = {"bytes":int(values[2]),"sha1":values[3],"sha256":values[4]}
            if record != wanted[path]:
                raise ValueError("Actual repository archive disagrees with official plan")
            actual[path] = record
        elif state == "absent" and len(values)==2 and mode=="official-direct":
            absent.add(path)
        else:
            raise ValueError("Missing pre-seeded or invalid original archived artifact")
    if not actual or actual != observed or set(actual)|absent != set(wanted):
        raise ValueError("Actual stage resolver bytes disagree with transport receipt")
    return {"mode":mode,"lockSha256":locksha,"physicalMatches":len(actual),
            "knownPlanArchives":len(wanted),"notResolvedInThisRun":sorted(absent),
            "receiptSha256":hashlib.sha256(receipt).hexdigest()}
