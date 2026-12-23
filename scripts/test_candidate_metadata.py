import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from collect_candidate_metadata import (
    METADATA_NAMES, SBOMS, SCANS, read_apk_inventory, sbom_summary, validate_metadata_names,
    validate_scan_report, verified_scan_summaries, verified_sbom_summaries,
)

IMAGE_ID = "sha256:" + "1" * 64
LAYERS = ["sha256:" + "2" * 64]
SOURCE = "3" * 40
DIGEST = "4" * 64
INPUTS = {
    "source": SOURCE,
    "images": {key: {"id": IMAGE_ID, "layers": LAYERS, "ref": f"ghcr.io/wangjinyangx/manulattice-{key}:v0.0.0"}
               for key in ("api", "web", "agent")},
    "apiJarSha256": DIGEST, "apiArchiveTreeSha256": DIGEST, "apiMavenSbomSha256": DIGEST,
}


def fixture_report(name):
    component, kind, _, _ = SCANS[name]
    target = {"filesystem": "/reports/api-archive", "cyclonedx": "/reports/api-maven.cdx.json"}.get(
        kind, INPUTS["images"][component]["ref"])
    report = {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "ArtifactName": target, "ArtifactType": kind}
    if kind == "container_image":
        report.update({"Metadata": {"ImageID": IMAGE_ID, "DiffIDs": LAYERS,
                                    "ImageConfig": {"env": ["synthetic-sensitive-field"]}},
                       "Results": [{"Target": "synthetic-os-target", "Class": "os-pkgs"}]})
    elif kind == "cyclonedx":
        report["Results"] = [{"Target": "synthetic-maven-target", "Class": "lang-pkgs"}]
    # Trivy v0.77.0 omits empty Results for a secret-only clean filesystem scan.
    return report


class CandidateMetadataTest(unittest.TestCase):
    def test_apk_inventory_keeps_public_package_fields_only(self):
        raw = (b"P:fixture\nV:1.2-r0\no:upstream\nL:synthetic-free-form-license\nc:" + b"a" * 40 +
               b"\nA:x86_64\nF:etc\nR:private-file-name\n\nP:second\nV:3-r0\n")
        self.assertEqual(read_apk_inventory(raw, "api"), [
            {"name": "fixture", "version": "1.2-r0", "origin": "upstream", "declaredLicenseSha256":
             hashlib.sha256(b"synthetic-free-form-license").hexdigest(),
             "recipeCommit": "a" * 40, "architecture": "x86_64"},
            {"name": "second", "version": "3-r0", "declaredLicenseSha256": None},
        ])

    def test_incomplete_or_duplicate_inventory_is_rejected(self):
        for raw in (b"", b"P:fixture\n", b"P:a\nV:1\n\nP:a\nV:2\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                read_apk_inventory(raw, "api")

    def test_official_python_virtual_package_keeps_public_fields_only(self):
        fixture = (b"P:.python-rundeps\nV:20261223.075811\nA:noarch\n"
                   b"T:virtual meta package\nR:synthetic-private-filename\n")
        self.assertEqual(read_apk_inventory(fixture, "agent"), [
            {"name": ".python-rundeps", "version": "20261223.075811", "architecture": "noarch",
             "declaredLicenseSha256": None},
        ])
        for scope in ("api", "web"):
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "reason=virtual-identity"):
                read_apk_inventory(fixture, scope)

    def test_apk_virtual_identity_and_invalid_tokens_fail_closed_without_raw_values(self):
        fixture = b"P:.python-rundeps\nV:20261223.075811\nA:noarch\nT:virtual meta package\n"
        for raw, field, reason in (
            (fixture.replace(b".python-rundeps", b".unreviewed-virtual"), "name", "pattern"),
            (fixture.replace(b"virtual meta package", b"synthetic-private-description"), "name", "virtual-identity"),
            (fixture.replace(b"A:noarch\n", b""), "name", "virtual-identity"),
            (fixture.replace(b"noarch", b"x86_64"), "name", "virtual-identity"),
            (fixture.replace(b"20261223.075811", b"invalid/private/version"), "version", "pattern"),
            (fixture.replace(b"P:.python-rundeps\n", b""), "name", "missing"),
            (fixture + b"o:invalid/private/origin\n", "origin", "pattern"),
            (b"P:normal\nV:1\nA:invalid/private/architecture\n", "architecture", "pattern"),
        ):
            with self.subTest(field=field, reason=reason), self.assertRaises(ValueError) as error:
                read_apk_inventory(raw, "agent")
            self.assertEqual(str(error.exception), f"APK inventory rejected (scope=agent, field={field}, reason={reason})")

    def test_apk_duplicate_recognized_fields_rejected_without_values(self):
        fixture = (b"P:.python-rundeps\nV:20261223.075811\nA:noarch\nT:virtual meta package\n"
                   b"o:fixture\nL:fixture-license\nc:" + b"a" * 40 + b"\n")
        for code, field in (("P", "name"), ("V", "version"), ("T", "description"), ("A", "architecture"),
                            ("o", "origin"), ("L", "license"), ("c", "recipeCommit")):
            with self.subTest(field=field), self.assertRaises(ValueError) as error:
                read_apk_inventory(fixture + f"{code}:synthetic-duplicate\n".encode(), "agent")
            self.assertEqual(str(error.exception), f"APK inventory rejected (scope=agent, field={field}, reason=duplicate)")

    def test_whitelist_rejects_archives_raw_scans_and_missing_metadata(self):
        validate_metadata_names(METADATA_NAMES)
        for names in (METADATA_NAMES | {"images.tar"}, METADATA_NAMES | {"api-os-scan.json"},
                      METADATA_NAMES - {"sbom-summary.json"}):
            with self.subTest(names=names), self.assertRaises(ValueError):
                validate_metadata_names(names)

    def test_scan_identity_and_scope_fail_closed(self):
        name = "api-os-scan.json"
        report = fixture_report(name)
        for changes in ({"Results": None}, {"Results": []},
                        {"Results": [{"Target": "other", "Class": "secret"}]},
                        {"ArtifactName": "unexpected"}, {"ArtifactType": "filesystem"},
                        {"Metadata": {"ImageID": "wrong", "DiffIDs": LAYERS}},
                        {"Metadata": {"ImageID": IMAGE_ID, "DiffIDs": []}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_scan_report({**report, **changes}, name, INPUTS, DIGEST)
        report.pop("Results")
        with self.assertRaises(ValueError):
            validate_scan_report(report, name, INPUTS, DIGEST)
        maven = fixture_report("api-maven-scan.json")
        maven.pop("Results")
        with self.assertRaises(ValueError):
            validate_scan_report(maven, "api-maven-scan.json", INPUTS, DIGEST)

    def test_scan_summary_drops_configs_targets_and_raw_findings(self):
        name = "web-scan.json"
        report = fixture_report(name)
        summary = validate_scan_report(report, name, INPUTS, DIGEST)
        serialized = json.dumps(summary)
        self.assertNotIn("synthetic-sensitive-field", serialized)
        self.assertNotIn("synthetic-os-target", serialized)
        self.assertEqual(summary["imageId"], IMAGE_ID)
        self.assertEqual(summary["orderedDiffIds"], LAYERS)
        self.assertEqual(summary["resultCount"], 1)
        for field in ("Secrets", "Vulnerabilities", "ExperimentalModifiedFindings"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_scan_report({**report, "Results": [{**report["Results"][0], field: [{"fixture": True}]}]},
                                     name, INPUTS, DIGEST)
        with self.assertRaises(ValueError):
            validate_scan_report({**report, "Results": [{**report["Results"][0], "Secrets": None}]},
                                 name, INPUTS, DIGEST)

    def test_secret_only_filesystem_scan_also_reports_package_inventory(self):
        name = "api-archive-scan.json"
        report = fixture_report(name)
        # Trivy v0.77.0 lists packages in JSON by default, which enables its
        # SBOM inventory even with --scanners secret. These are synthetic
        # package records using the official result schema, not scan findings.
        package = {"Name": "example", "Version": "1", "FilePath": "synthetic-private-path"}
        language = {"Target": "synthetic-java-inventory", "Class": "lang-pkgs", "Type": "pom",
                    "Packages": [package]}
        os = {"Target": "synthetic-os-inventory", "Class": "os-pkgs", "Type": "alpine",
              "Packages": [package]}
        secret = {"Target": "synthetic-secret-target", "Class": "secret"}
        report["Results"] = [language, os, secret]
        report["Metadata"] = {"ImageConfig": {"env": ["synthetic-sensitive-field"]}}
        summary = validate_scan_report(report, name, INPUTS, DIGEST)
        self.assertEqual(summary["resultCount"], 3)
        self.assertEqual(summary["scanners"], ["secret"])
        for value in ("synthetic-private-path", "synthetic-java-inventory", "synthetic-os-inventory",
                      "synthetic-secret-target", "synthetic-sensitive-field", "example"):
            self.assertNotIn(value, json.dumps(summary))
        # OS scan source permits a detected OS with no installed packages;
        # Go omitempty then omits Packages. Language inventory requires packages.
        empty_os = {key: value for key, value in os.items() if key != "Packages"}
        self.assertEqual(validate_scan_report({**report, "Results": [empty_os]}, name, INPUTS, DIGEST)
                         ["resultCount"], 1)
        invalid = [
            {**language, "Class": "unknown"}, {**language, "Class": "config"},
            {**language, "Type": "alpine"}, {**os, "Type": "pom"}, {**language, "Type": "unknown"},
            {**language, "Packages": []}, {**language, "Packages": None},
            {**language, "Packages": [None]}, {**language, "Packages": [{}]},
            {**language, "Packages": "not-a-list"},
            {key: value for key, value in language.items() if key != "Packages"},
            {**os, "Packages": None}, {**os, "Packages": [{}]},
            {**language, "Target": 42}, {**language, "Target": ""},
            {**secret, "Packages": [package]}, {**language, "Class": "custom"},
            {**secret, "Type": "pom"}, {**secret, "Type": None},
            {**language, "MisconfSummary": {}}, {**language, "MisconfSummary": None},
        ]
        for key in ("Secrets", "Vulnerabilities", "Misconfigurations", "Licenses", "CryptoFindings",
                    "ExperimentalModifiedFindings", "CryptoAssets", "CustomResources"):
            invalid.extend([{**language, key: [{"fixture": True}]}, {**language, key: None}])
        for item in invalid:
            with self.subTest(item=item), self.assertRaises(ValueError):
                validate_scan_report({**report, "Results": [item]}, name, INPUTS, DIGEST)
        for changes in ({"ArtifactName": "other"}, {"ArtifactType": "container_image"}, {"Results": None}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_scan_report({**report, **changes}, name, INPUTS, DIGEST)

    def test_receipt_required_for_valid_clean_fs_report_and_report_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = root / ".local/release"
            reports.mkdir(parents=True)
            hashes = {}
            for name in SCANS:
                path = reports / name
                path.write_text(json.dumps(fixture_report(name)), encoding="utf-8")
                hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                verified_scan_summaries(root, INPUTS)
            receipt = {"execution": "all-original-scans-exited-zero", "inputs": {**INPUTS, "source": "f" * 40}, "reports": hashes}
            (reports / "scan-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
            with self.assertRaises(ValueError):
                verified_scan_summaries(root, INPUTS)
            receipt["inputs"] = INPUTS
            (reports / "scan-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
            summary = verified_scan_summaries(root, INPUTS)
            self.assertEqual(summary["reports"]["api-archive-scan.json"]["resultCount"], 0)
            self.assertEqual(summary["reports"]["api-archive-scan.json"]["scannedArchiveTreeSha256"], DIGEST)
            self.assertEqual(summary["reports"]["api-maven-scan.json"]["scannedSbomSha256"], DIGEST)
            (reports / "api-archive-scan.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                verified_scan_summaries(root, INPUTS)

    def test_sbom_receipt_rejects_missing_or_changed_document(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = root / ".local/release"
            reports.mkdir(parents=True)
            hashes = {}
            for name in SBOMS:
                doc = ({"bomFormat": "CycloneDX", "components": [{"group": "org.example", "name": "lib", "version": "1"}]}
                       if name == "api-maven.cdx.json" else
                       {"spdxVersion": "SPDX-2.3", "packages": [{"name": "fixture", "versionInfo": "1"}]})
                path = reports / name
                path.write_text(json.dumps(doc), encoding="utf-8")
                hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            receipt = reports / "scan-receipt.json"
            receipt.write_text(json.dumps({"sboms": {}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                verified_sbom_summaries(root)
            receipt.write_text(json.dumps({"sboms": hashes}), encoding="utf-8")
            self.assertEqual(set(verified_sbom_summaries(root)), set(SBOMS))
            (reports / "agent.spdx.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                verified_sbom_summaries(root)

    def test_sbom_summary_only_selected_fields_and_count(self):
        web = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "@vue/reactivity", "versionInfo": "3.0",
                 "downloadLocation": "synthetic-sensitive-field"}], "documentNamespace": "arbitrary"}
        summary = sbom_summary(web, "web-production.spdx.json", DIGEST)
        self.assertEqual(summary["packages"], [{"name": "@vue/reactivity", "version": "3.0"}])
        self.assertNotIn("synthetic-sensitive-field", json.dumps(summary))
        for name in ("web.spdx.json", "api-os.spdx.json", "agent.spdx.json"):
            self.assertNotIn("packages", sbom_summary(web, name, DIGEST))
        maven = {"bomFormat": "CycloneDX", "components": [{"group": "org.example", "name": "lib",
                   "version": "1.0", "externalReferences": ["synthetic-sensitive-field"]}]}
        self.assertEqual(sbom_summary(maven, "api-maven.cdx.json", DIGEST)["components"],
                         [{"group": "org.example", "name": "lib", "version": "1.0"}])
        self.assertNotIn("synthetic-sensitive-field", json.dumps(sbom_summary(maven, "api-maven.cdx.json", DIGEST)))
        with self.assertRaises(ValueError):
            sbom_summary({"spdxVersion": "SPDX-2.3", "packages": []}, "web.spdx.json", DIGEST)


if __name__ == "__main__":
    unittest.main()
