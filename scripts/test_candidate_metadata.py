import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from collect_candidate_metadata import (
    METADATA_NAMES, SBOMS, SCANS, bounded_layer_digest, historical_apk_inventory, read_apk_inventory, sbom_summary, validate_metadata_names,
    validate_scan_report, verified_scan_summaries, verified_sbom_summaries, write_bounded_inventory,
    DB_PACKAGES, DB_RECIPE_FILES, DB_SCANNER, validate_database_dependency_receipt,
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


class LocalDatabaseDependencyTest(unittest.TestCase):
    def fixture(self):
        ref = "manulattice-db:fixture"
        identity = {"ref": ref, "id": IMAGE_ID, "layers": LAYERS, "platform": "linux/amd64"}
        recipe = {name: DIGEST for name in DB_RECIPE_FILES}
        report = {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "ArtifactName": ref,
                  "ArtifactType": "container_image", "Metadata": {"ImageID": IMAGE_ID, "DiffIDs": LAYERS,
                  "ImageConfig": {"env": ["fixture-private"]}}, "Results": [
            {"Target": "fixture-private-os", "Class": "os-pkgs", "Packages": [
                {"Name": k, "Version": v, "FilePath": "fixture-private-path"} for k, v in DB_PACKAGES.items() if k in
                {"busybox", "busybox-binsh", "ssl_client", "krb5-libs"}]},
            {"Target": "fixture-private-lang", "Class": "lang-pkgs", "Type": "gobinary", "Packages": [
                {"Name": k, "Version": v} for k, v in DB_PACKAGES.items() if k not in
                {"busybox", "busybox-binsh", "ssl_client", "krb5-libs"}] + [{"Name": "github.com/tianon/gosu"}]},
        ]}
        receipt = {"kind": "local-database-runtime-acceptance", "image": ref, "imageId": IMAGE_ID,
                   "orderedDiffIds": LAYERS, "platform": "linux/amd64", "recipeInputs": recipe,
                   "scanner": DB_SCANNER, "scannerVersion": "0.77.0", "execution": "original-full-runtime-scan-exited-zero",
                   "reportSha256": DIGEST, "resultCount": 2, "vulnerabilities": 0, "secrets": 0, "promotionAllowed": False}
        return receipt, report, identity, recipe

    def test_local_db_summary_separate_and_allowlisted(self):
        receipt, report, identity, recipe = self.fixture()
        summary = validate_database_dependency_receipt(receipt, report, identity, recipe, SOURCE, DIGEST)
        self.assertEqual(summary["distribution"], "local-build-only")
        self.assertFalse(summary["promotionAllowed"])
        self.assertEqual(summary["resolvedPackages"], DB_PACKAGES)
        self.assertNotIn("fixture-private", json.dumps(summary))
        self.assertEqual(len(SCANS), 5)
        self.assertEqual(set(INPUTS["images"]), {"api", "web", "agent"})

    def test_db_receipt_and_report_fail_closed(self):
        cases = (
            lambda r, p, i, f: r.update(promotionAllowed=True),
            lambda r, p, i, f: r.update(execution="not-run"),
            lambda r, p, i, f: p.update(Results=[]),
            lambda r, p, i, f: r.update(rawOutput="fixture-private"),
            lambda r, p, i, f: p["Metadata"].update(ImageID="wrong"),
            lambda r, p, i, f: p["Results"][0].update(Secrets=[{}]),
            lambda r, p, i, f: p["Results"].pop(),
            lambda r, p, i, f: p["Results"][1]["Packages"][0].update(Version="wrong"),
            lambda r, p, i, f: p["Results"][1]["Packages"].pop(),
            lambda r, p, i, f: p["Results"][1]["Packages"][0].pop("Version"),
            lambda r, p, i, f: f.pop("Dockerfile"),
            lambda r, p, i, f: i.update(ref="docker.io/postgres:fixture"),
        )
        for mutate in cases:
            receipt, report, identity, recipe = self.fixture()
            mutate(receipt, report, identity, recipe)
            with self.assertRaises(ValueError):
                validate_database_dependency_receipt(receipt, report, identity, recipe, SOURCE, DIGEST)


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


def tar_bytes(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in entries:
            entry = tarfile.TarInfo(name)
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
    return buffer.getvalue()


def fixture_oci_archive(path, corrupt=False, unsupported=False, ambiguous=False, reordered=False, extra_entries=()):
    contents = {}
    def blob(payload, media_type):
        sha = hashlib.sha256(payload).hexdigest()
        contents["blobs/sha256/" + sha] = payload
        return {"digest": "sha256:" + sha, "size": len(payload), "mediaType": media_type}

    def json_blob(payload, media_type):
        return blob(json.dumps(payload).encode(), media_type)

    databases = [b"P:fixture\nV:1-r0\nR:synthetic-private-filename\n",
                 b"P:fixture\nV:2-r0\n"]
    plain = [tar_bytes([("lib/apk/db/installed", db), ("other/synthetic-private-path", b"private")]
                       + (list(extra_entries) if ordinal == len(databases) - 1 else []))
             for ordinal, db in enumerate(databases)]
    layers = [blob(gzip.compress(layer), "application/vnd.oci.image.layer.v1.tar+gzip") for layer in plain]
    diff_ids = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in plain]
    config = json_blob({"os": "linux", "architecture": "amd64", "rootfs": {
        "type": "layers", "diff_ids": diff_ids}, "config": {"Env": ["synthetic-private-config"]}},
        "application/vnd.oci.image.config.v1+json")
    if reordered:
        layers.reverse()
    if unsupported:
        layers[0]["mediaType"] = "unknown"
    if corrupt:
        contents["blobs/sha256/" + layers[0]["digest"].removeprefix("sha256:")] = b"x" * layers[0]["size"]
    manifest = json_blob({"schemaVersion": 2, "config": config, "layers": layers},
                         "application/vnd.oci.image.manifest.v1+json")
    manifest["platform"] = {"os": "linux", "architecture": "amd64"}
    index = json_blob({"schemaVersion": 2, "manifests": [manifest, manifest] if ambiguous else [manifest]},
                      "application/vnd.oci.image.index.v1+json")
    contents["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [index]}).encode()
    path.write_bytes(tar_bytes(list(contents.items())))
    return {"id": index["digest"], "os": "linux", "architecture": "amd64", "layers": diff_ids,
            "apkDatabaseSha256": hashlib.sha256(databases[-1]).hexdigest()}


class HistoricalCandidateMetadataTest(unittest.TestCase):
    def test_unsupported_database_whiteouts_and_parent_replacements_are_rejected(self):
        with tempfile.TemporaryDirectory() as dir:
            archive = Path(dir) / "candidate.tar"
            paths = (
                "lib/apk/db/.wh.installed", "lib/apk/.wh.db",
                "lib/.wh.apk", ".wh.lib", "lib/apk/db/.wh..wh..opq",
                "usr/lib/apk/.wh..wh..opq", ".wh..wh..opq", "lib/apk/db",
            )
            for path in paths:
                with self.subTest(path=path):
                    image = fixture_oci_archive(archive, extra_entries=[(path, b"")])
                    with self.assertRaisesRegex(ValueError, "unsupported deletion or replacement"):
                        historical_apk_inventory(archive, image, "api")
            image = fixture_oci_archive(archive, extra_entries=[("other/.wh.unrelated", b"")])
            self.assertEqual(len(historical_apk_inventory(archive, image, "api")["orderedLayers"]), 2)

    def test_inventory_output_limit_is_exclusive_and_uses_serialized_bytes(self):
        value = {"package": "fixture"}
        payload = (json.dumps(value, indent=2) + "\n").encode("utf-8")
        with tempfile.TemporaryDirectory() as dir:
            output = Path(dir) / "inventory.json"
            with patch("collect_candidate_metadata.MAX_INVENTORY_BYTES", len(payload) - 1):
                with self.assertRaisesRegex(ValueError, "inventory exceeds"):
                    write_bounded_inventory(output, value)
            self.assertFalse(output.exists())
            with patch("collect_candidate_metadata.MAX_INVENTORY_BYTES", len(payload)):
                write_bounded_inventory(output, value)
                self.assertEqual(output.read_bytes(), payload)
                with self.assertRaises(FileExistsError):
                    write_bounded_inventory(output, value)

    def test_decompressed_layer_digest_is_size_bounded(self):
        data = b"fixture"
        with patch("collect_candidate_metadata.MAX_LAYER_BYTES", len(data)):
            self.assertEqual(bounded_layer_digest(io.BytesIO(data)), hashlib.sha256(data).hexdigest())
        with patch("collect_candidate_metadata.MAX_LAYER_BYTES", len(data) - 1):
            with self.assertRaisesRegex(ValueError, "decompressed size"):
                bounded_layer_digest(io.BytesIO(data))


    def test_archived_inventory_binds_identity_and_preserves_historical_packages_only(self):
        with tempfile.TemporaryDirectory() as dir:
            archive = Path(dir) / "candidate.tar"
            image = fixture_oci_archive(archive)
            inventory = historical_apk_inventory(archive, image, "api")
            self.assertFalse(inventory["sourceClosureVerified"])
            self.assertFalse(inventory["distributionApproved"])
            self.assertEqual(inventory["ociManifestChain"][0], image["id"])
            layers = inventory["orderedLayers"]
            self.assertEqual([item["diffId"] for item in layers], image["layers"])
            self.assertEqual([item["apkDatabase"]["packages"][0]["version"] for item in layers],
                             ["1-r0", "2-r0"])
            self.assertEqual(layers[-1]["apkDatabase"]["sha256"], image["apkDatabaseSha256"])
            self.assertNotIn("synthetic-private", json.dumps(inventory))

    def test_archive_rejects_changed_blob_order_type_and_ambiguous_platform(self):
        with tempfile.TemporaryDirectory() as dir:
            archive = Path(dir) / "candidate.tar"
            for case in ("corrupt", "unsupported", "ambiguous", "reordered"):
                with self.subTest(case=case):
                    image = fixture_oci_archive(archive, **{case: True})
                    with self.assertRaises(ValueError):
                        historical_apk_inventory(archive, image, "api")

    def test_archive_rejects_mismatched_image_identity_platform_and_live_database(self):
        with tempfile.TemporaryDirectory() as dir:
            archive = Path(dir) / "candidate.tar"
            image = fixture_oci_archive(archive)
            for field, wrong in (("id", IMAGE_ID), ("architecture", "arm64"),
                                 ("apkDatabaseSha256", DIGEST), ("layers", LAYERS)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    historical_apk_inventory(archive, {**image, field: wrong}, "api")



if __name__ == "__main__":
    unittest.main()
