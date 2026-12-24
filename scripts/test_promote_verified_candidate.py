import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.request

import promote_verified_candidate as p


def valid_manifest():
    source_assets = [
        {"id": 101, "name": "source.tar.gz", "size": 240, "sha256": "a" * 64, "kind": "project-source"},
        {"id": 102, "name": "third-party.tar.gz", "size": 450, "sha256": "b" * 64, "kind": "third-party-source-notices"},
        {"id": 103, "name": "SHA256SUMS", "size": 100, "sha256": "c" * 64, "kind": "source-checksums"},
    ]
    images = []
    for index, component in enumerate(p.COMPONENTS):
        layers = {"api": 9, "web": 15, "agent": 9}[component]
        images.append({"component": component, "localRef": f"manulattice-private-{component}:v0.4.2-62f2267-01",
                       "registryRef": f"ghcr.io/wangjinyangx/manulattice-{component}:v0.4.2",
                       "indexDigest": "sha256:" + str(index + 1) * 64,
                       "configDigest": "sha256:" + str(index + 4) * 64,
                       "orderedDiffIDs": ["sha256:" + "f" * 64] * layers, "platform": "linux/amd64"})
    return {"schema": 1, "version": p.VERSION, "sourceCommit": p.SOURCE, "sourceTree": p.TREE,
            "sourceCiRun": p.SOURCE_CI, "releaseId": 201,
            "candidateAsset": {"id": 104, "name": p.CANDIDATE_NAME, "size": p.CANDIDATE_SIZE, "sha256": p.CANDIDATE_SHA, "kind": "candidate-oci"},
            "sourceAssets": source_assets, "images": images,
            "approvedEvidence": {k: "a" * 64 for k in ("originalSecurityReceiptSha256",
                "actualRealBusinessReceiptSha256", "materialReviewReceiptSha256", "independentReviewReceiptSha256")},
            "promotionAllowed": True}


class ManifestTests(unittest.TestCase):
    def test_valid_fixed_manifest(self):
        d = valid_manifest()
        self.assertEqual(p.validate_manifest(d), d)

    def reject(self, mutate):
        d = valid_manifest()
        mutate(d)
        with self.assertRaises(ValueError):
            p.validate_manifest(d)

    def test_unapproved(self):
        self.reject(lambda d: d.update(promotionAllowed=False))

    def test_wrong_source(self):
        self.reject(lambda d: d.update(sourceCommit="a" * 40))

    def test_wrong_candidate(self):
        self.reject(lambda d: d["candidateAsset"].update(sha256="b" * 64))

    def test_arbitrary_target(self):
        self.reject(lambda d: d["images"][0].update(registryRef="ghcr.io/someone/else:v0.4.2"))

    def test_extra_unapproved_field(self):
        self.reject(lambda d: d.update(dispatchOverride="some-other-artifact"))

    def test_duplicate_source_candidate_asset(self):
        self.reject(lambda d: d["sourceAssets"][0].update(id=d["candidateAsset"]["id"]))

    def test_missing_notice(self):
        self.reject(lambda d: d["sourceAssets"][1].update(kind="project-source"))

    def test_source_escape_name(self):
        self.reject(lambda d: d["sourceAssets"][1].update(name="../private"))

    def test_bound(self):
        self.reject(lambda d: d["sourceAssets"][0].update(size=p.MAX_SOURCE_BYTES))

    def test_wrong_ordered_layers(self):
        self.reject(lambda d: d["images"][1].update(orderedDiffIDs=[]))


def graph_fixture(directory, *, extra_blob=False, unexpected_archive_member=False, wrong_attestation=False):
    blobs = {}
    def make(raw, typ):
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        blobs[digest] = raw
        return {"mediaType": typ, "digest": digest, "size": len(raw)}
    def doc(data, typ):
        return make(json.dumps(data, sort_keys=True, separators=(",", ":")).encode(), typ)
    mt_index = "application/vnd.oci.image.index.v1+json"
    mt_manifest = "application/vnd.oci.image.manifest.v1+json"
    images, roots, legacy = [], [], []
    for c in p.COMPONENTS:
        layer_data = ("synthetic inert layer " + c).encode()
        layer = make(layer_data, "application/vnd.oci.image.layer.v1.tar")
        diff = layer["digest"]
        config = doc({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": [diff]},
                      "config": {"Labels": {"org.opencontainers.image.source": "https://github.com/" + p.REPO,
                            "org.opencontainers.image.revision": p.SOURCE, "org.opencontainers.image.version": p.VERSION}}},
                     "application/vnd.oci.image.config.v1+json")
        manifest = doc({"config": config, "layers": [layer]}, mt_manifest)
        platform = {**manifest, "platform": {"architecture": "amd64", "os": "linux"}}
        empty = doc({}, "application/vnd.oci.empty.v1+json")
        statement = doc({"kind": "synthetic inert statement", "component": c}, "application/vnd.in-toto+json")
        att = doc({"config": empty, "layers": [statement]}, mt_manifest)
        attref = {**att, "platform": {"architecture": "unknown", "os": "unknown"},
                  "annotations": {"vnd.docker.reference.digest": manifest["digest"],
                      "vnd.docker.reference.type": "attestation-manifest"}}
        if wrong_attestation:
            attref["annotations"]["vnd.docker.reference.digest"] = "sha256:" + "0" * 64
        index = doc({"manifests": [platform, attref]}, mt_index)
        roots.append(index)
        local = f"manulattice-private-{c}:v0.4.2-62f2267-01"
        images.append({"indexDigest": index["digest"], "configDigest": config["digest"],
                       "orderedDiffIDs": [diff], "localRef": local})
        legacy.append({"Config": "blobs/sha256/" + config["digest"][7:], "RepoTags": [local],
                       "Layers": ["blobs/sha256/" + layer["digest"][7:]]})
    if extra_blob:
        make(b"unreferenced", "application/vnd.oci.image.layer.v1.tar")
    path = directory / "oci.tar"
    with tarfile.open(path, "w") as tar:
        members = {f"blobs/sha256/{digest[7:]}": raw for digest, raw in blobs.items()}
        members.update({"oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                        "index.json": json.dumps({"manifests": roots}).encode(),
                        "manifest.json": json.dumps(legacy).encode()})
        if unexpected_archive_member:
            members["unapproved.txt"] = b"inert"
        for name, raw in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    return path, images


class GraphTests(unittest.TestCase):
    def test_valid_exact_graph(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d))
            p.verify_archive_graph(archive, images)

    def test_wrong_config(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d))
            images[0]["configDigest"] = "sha256:" + "a" * 64
            with self.assertRaises(ValueError):
                p.verify_archive_graph(archive, images)

    def test_wrong_layers(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d))
            images[1]["orderedDiffIDs"] = ["sha256:" + "a" * 64]
            with self.assertRaises(ValueError):
                p.verify_archive_graph(archive, images)

    def test_unreferenced_blob(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d), extra_blob=True)
            with self.assertRaises(ValueError):
                p.verify_archive_graph(archive, images)

    def test_unapproved_archive_member(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d), unexpected_archive_member=True)
            with self.assertRaises(ValueError):
                p.verify_archive_graph(archive, images)

    def test_wrong_attestation_identity(self):
        with tempfile.TemporaryDirectory() as d:
            archive, images = graph_fixture(Path(d), wrong_attestation=True)
            with self.assertRaises(ValueError):
                p.verify_archive_graph(archive, images)


class GuardTests(unittest.TestCase):
    def test_registry_unknown_only(self):
        with patch.object(p, "registry_manifest", return_value=(404, None, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')):
            p.ensure_absent("ghcr.io/wangjinyangx/manulattice-api:v0.4.2", {})

    def test_registry_name_unknown(self):
        with patch.object(p, "registry_manifest", return_value=(404, None, b'{"errors":[{"code":"NAME_UNKNOWN"}]}')):
            p.ensure_absent("ghcr.io/wangjinyangx/manulattice-web:v0.4.2", {})

    def test_permission_failure_not_absence(self):
        for status in (401, 403, 500):
            with self.subTest(status=status):
                with patch.object(p, "registry_manifest", return_value=(status, None, b'{"errors":[{"code":"DENIED"}]}')):
                    with self.assertRaises(ValueError):
                        p.ensure_absent("ghcr.io/wangjinyangx/manulattice-api:v0.4.2", {})

    def test_404_permission_or_other_error_not_absence(self):
        with patch.object(p, "registry_manifest", return_value=(404, None, b'{"errors":[{"code":"DENIED"}]}')):
            with self.assertRaises(ValueError):
                p.ensure_absent("ghcr.io/wangjinyangx/manulattice-api:v0.4.2", {})

    def test_404_without_genuine_error_not_absence(self):
        with patch.object(p, "registry_manifest", return_value=(404, None, b'{}')):
            with self.assertRaises(ValueError):
                p.ensure_absent("ghcr.io/wangjinyangx/manulattice-api:v0.4.2", {})

    def test_existing_registry_tag_rejected(self):
        with patch.object(p, "registry_manifest", return_value=(200, None, b'{}')):
            with self.assertRaises(ValueError):
                p.ensure_absent("ghcr.io/wangjinyangx/manulattice-api:v0.4.2", {})

    def test_registry_raw_digest_must_match(self):
        raw = b'{"config":{"digest":"synthetic"}}'
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        with patch.object(p, "registry_manifest", return_value=(200, digest, raw)):
            self.assertEqual(p.remote_manifest("ghcr.io/wangjinyangx/manulattice-api", digest, {})["config"]["digest"], "synthetic")
        with patch.object(p, "registry_manifest", return_value=(200, digest, b'{}')):
            with self.assertRaises(ValueError):
                p.remote_manifest("ghcr.io/wangjinyangx/manulattice-api", digest, {})

    def test_public_source_marked_prerelease_required(self):
        d = valid_manifest()
        tag = {"object": {"type": "commit", "sha": p.SOURCE}}
        release = {"id": d["releaseId"], "draft": False, "prerelease": False,
                   "tag_name": p.VERSION, "assets": []}
        with patch.object(p, "api", side_effect=[tag, release]):
            with self.assertRaises(ValueError):
                p.verify_release(d)

    def test_exact_public_prerelease_and_assets(self):
        d = valid_manifest()
        tag = {"object": {"type": "commit", "sha": p.SOURCE}}
        assets = [
            {"id": a["id"], "name": a["name"], "size": a["size"], "digest": "sha256:" + a["sha256"],
             "browser_download_url": f"https://github.com/{p.REPO}/releases/download/{p.VERSION}/{a['name']}",
             "state": "uploaded"} for a in d["sourceAssets"] + [d["candidateAsset"]]
        ]
        release = {"id": d["releaseId"], "draft": False, "prerelease": True,
                   "tag_name": p.VERSION, "assets": assets}
        with patch.object(p, "api", side_effect=[tag, release]):
            p.verify_release(d)
        release["assets"][0]["digest"] = "sha256:" + "0" * 64
        with patch.object(p, "api", side_effect=[tag, release]):
            with self.assertRaises(ValueError):
                p.verify_release(d)

    def test_unexpected_download_redirect_rejected(self):
        h = p.PublicDownloadRedirect()
        req = urllib.request.Request("https://github.com/fixed")
        with self.assertRaises(ValueError):
            h.redirect_request(req, None, 302, "", {}, "https://unrelated.invalid/file")

    def test_missing_ci_check_rejected(self):
        good = {"head_sha": p.SOURCE, "name": "ManuLattice checks", "event": "push",
                "status": "completed", "conclusion": "success"}
        checks = {"total_count": len(p.CHECK_NAMES) - 1,
                  "check_runs": [{"name": k, "status": "completed", "conclusion": "success"} for k in sorted(p.CHECK_NAMES)[1:]]}
        with patch.object(p, "api", side_effect=[good, checks]):
            with self.assertRaises(ValueError):
                p.verify_checks(p.SOURCE, p.SOURCE_CI)

    def test_exact_ci_success(self):
        good = {"head_sha": p.SOURCE, "name": "ManuLattice checks", "event": "push",
                "status": "completed", "conclusion": "success"}
        checks = {"total_count": len(p.CHECK_NAMES),
                  "check_runs": [{"name": k, "status": "completed", "conclusion": "success"} for k in p.CHECK_NAMES]}
        with patch.object(p, "api", side_effect=[good, checks]):
            p.verify_checks(p.SOURCE, p.SOURCE_CI)


if __name__ == "__main__":
    unittest.main()
