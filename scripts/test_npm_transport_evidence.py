import base64
import copy
import hashlib
import json
from pathlib import Path
import unittest

import npm_transport_evidence as transport
import stage_package_coverage as coverage


class OfficialArchiveTransportTest(unittest.TestCase):
    def setUp(self):
        self.raw = (Path(__file__).resolve().parents[1] / "web/package-lock.json").read_bytes()
        self.lock = json.loads(self.raw)["packages"]
        selected, excluded = coverage.npm_lock_plan(self.raw, False)
        self.receipt = {"schema": 1, "source": "verified-readonly-context",
            "scope": "verified public locked input transport; standard npm lifecycle installation remains separate",
            "lockSha256": hashlib.sha256(self.raw).hexdigest(), "platform": "linux/amd64/glibc",
            "declaredPaths": len(selected)+len(excluded), "node": "24.24.0", "npm": "11.21.3", "rows": []}
        self.physical = {}
        for path, (name, version) in selected.items():
            row = self.lock[path]; digest = base64.b64decode(row["integrity"][7:]).hex()
            metadata = {"name": name, "version": version, "manifestSha256": hashlib.sha256(path.encode()).hexdigest()}
            self.physical[path] = metadata
            self.receipt["rows"].append(dict(metadata,path=path,resolved=row["resolved"],integrity=row["integrity"],
                archive=digest+".tgz",sha512=digest,bytes=30))

    def proof(self, receipt=None, installed=None, stage="web-frontend-build"):
        return transport.proof(self.raw,json.dumps(self.receipt if receipt is None else receipt).encode(),
            self.physical if installed is None else installed,stage)

    def test_exact_same_57_archive_set_and_actual_26_subset(self):
        first = self.proof()
        prod, _ = coverage.npm_lock_plan(self.raw, True)
        second = self.proof(installed={path:self.physical[path] for path in prod},stage="web-build")
        self.assertEqual((first["archiveCount"], first["physicalManifestMatches"],second["physicalManifestMatches"]),(57,57,26))
        self.assertEqual(first["archiveReceiptSha256"],second["archiveReceiptSha256"])

    def test_missing_extra_wrong_subject_and_receipt_scope_fail(self):
        for mutate in (
            lambda r:r["rows"].pop(),
            lambda r:r["rows"].append(dict(r["rows"][0],path="node_modules/unexpected")),
            lambda r:r["rows"].append(r["rows"][0]),
            lambda r:r["rows"][0].update(sha512="0"*128),
            lambda r:r["rows"][0].update(archive="0"*128+".tgz"),
            lambda r:r["rows"][0].update(resolved="https://registry.npmjs.org/wrong"),
            lambda r:r["rows"][0].update(bytes=0),
            lambda r:r.update(platform="linux/arm64/musl"),
            lambda r:r.update(lockSha256="0"*64),
            lambda r:r.update(npm="0.0.0"),
        ):
            changed = copy.deepcopy(self.receipt); mutate(changed)
            with self.assertRaises(ValueError):self.proof(changed)

    def test_same_manifest_name_and_version_do_not_replace_original_bytes(self):
        changed = copy.deepcopy(self.physical)
        next(iter(changed.values()))["manifestSha256"] = "0"*64
        with self.assertRaises(ValueError):self.proof(installed=changed)
        del changed[next(iter(changed))]
        with self.assertRaises(ValueError):self.proof(installed=changed)
