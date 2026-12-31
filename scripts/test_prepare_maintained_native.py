import hashlib
import http.client
import io
import json
import ssl
import urllib.error
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import prepare_maintained_native as native


class Response(io.BytesIO):
    def __init__(self, data, code, headers):
        super().__init__(data)
        self.code = code
        self.headers = headers


class FakePublic:
    def __init__(self, payload, partial=False):
        self.payload = payload
        self.partial = partial
        self.requests = []

    def open(self, req, timeout):
        value = req.get_header("Range")
        first, end = map(int, value.removeprefix("bytes=").split("-"))
        self.requests.append((first, end, req.get_header("If-range")))
        data = self.payload[first:end + 1]
        if self.partial:
            self.partial = False
            data = data[:2]
        return Response(data, 206, {"Content-Length": str(end-first+1),
                                    "Content-Range": f"bytes {first}-{end}/{len(self.payload)}",
                                    "ETag": '"stable-object"'})


def release_fixture():
    return {"id": native.RELEASE_ID, "tag_name": native.TAG, "target_commitish": native.TAG_COMMIT,
            "draft": False, "prerelease": True,
            "assets": [{"id": asset_id, "name": row["filename"], "size": row["size"],
                        "digest": "sha256:" + row["sha256"], "state": "uploaded",
                        "browser_download_url": native.public_url(row)} for row, asset_id in native.ROWS]}


class PrepareMaintainedNativeTest(unittest.TestCase):
    def test_exact_owner_release_and_tag(self):
        native.match_repo({"id": native.REPO_ID, "full_name": native.OWNER_REPO, "private": False})
        native.match_tag({"ref": "refs/tags/" + native.TAG, "object": {"type": "commit", "sha": native.TAG_COMMIT}})
        native.match_release(release_fixture())

    def test_wrong_release_or_asset_is_rejected(self):
        for key, val in (("id", -1), ("draft", True), ("prerelease", False), ("target_commitish", "0" * 40)):
            x = release_fixture()
            x[key] = val
            with self.assertRaises(ValueError):
                native.match_release(x)
        for key, val in (("id", -1), ("name", "other.whl"), ("size", 1), ("digest", "sha256:" + "0" * 64),
                         ("browser_download_url", "https://other.example/x"), ("state", "open")):
            x = release_fixture()
            x["assets"][0][key] = val
            with self.assertRaises(ValueError):
                native.match_release(x)
        x = release_fixture()
        x["assets"].append(x["assets"][0].copy())
        with self.assertRaises(ValueError):
            native.match_release(x)
        with self.assertRaises(ValueError):
            native.match_tag({"ref": "refs/tags/" + native.TAG, "object": {"type": "commit", "sha": "1"*40}})

    def test_metadata_request_uses_normal_anonymous_no_cache(self):
        class Metadata:
            def open(self, req, timeout):
                self.url = req.full_url
                self.headers = req.headers
                return Response(b'{"ok":true}', 200, {})
        op = Metadata()
        self.assertEqual(native.metadata(op, "/releases/tags/" + native.TAG), {"ok": True})
        self.assertEqual(op.url, native.API + "/releases/tags/" + native.TAG)
        self.assertEqual(op.headers.get("Cache-control"), "no-cache")
        self.assertNotIn("Authorization", op.headers)

    def test_only_exact_normal_official_asset_redirect(self):
        good = f"https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/{native.REPO_ID}/abcd-1234?sp=r"
        self.assertTrue(native.official_redirect(good))
        for bad in (good.replace("https", "http"),
                    good.replace("release-assets.githubusercontent.com", "other.example"),
                    good.replace(str(native.REPO_ID), "1"),
                    good.replace("?sp=r", ""),
                    good.replace("release-assets.githubusercontent.com", "u@release-assets.githubusercontent.com"),
                    good.replace("release-assets.githubusercontent.com", "release-assets.githubusercontent.com:444")):
            self.assertFalse(native.official_redirect(bad))

    def test_exact_range_and_etag(self):
        h = {"Content-Length": "4", "Content-Range": "bytes 0-3/10", "ETag": '"stable"'}
        self.assertEqual(native.response_identity(Response(b"abcd", 206, h), 0, 3, 10, None), '"stable"')
        for hdr in (dict(h, **{"Content-Range": "bytes 0-3/11"}), dict(h, **{"Content-Length": "5"}),
                    dict(h, ETag='W/"stable"'), dict(h, ETag='"changed"')):
            with self.assertRaises(ValueError):
                native.response_identity(Response(b"abcd", 206, hdr), 0, 3, 10, '"stable"')
        with self.assertRaises(ValueError):
            native.response_identity(Response(b"abcd", 200, h), 0, 3, 10, None)
        self.assertIsNone(native.response_identity(Response(b"abcd", 200, {"Content-Length": "4"}),
                                                   0, 3, 4, None))

    def test_verified_local_context_bypasses_network(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(native, "verified_maintained_context",
                return_value=native.CONTEXT) as checked:
            self.assertEqual(native.prepare(root=Path(temp), selected=native.CONTEXT,
                                             opener=object()), native.CONTEXT)
            checked.assert_called_once_with(native.CONTEXT, root=Path(temp))

    def test_bounded_ranges_actual_full_digest_and_partial_resume(self):
        data = b"abcdefghij"
        row = {"filename": "synthetic-test.bin", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "payload"
            op = FakePublic(data, partial=True)
            native.download(op, row, dest, chunk=4)
            self.assertEqual(dest.read_bytes(), data)
            self.assertEqual(op.requests, [(0,3,None), (2,3,'"stable-object"'),
                                          (4,7,'"stable-object"'), (8,9,'"stable-object"')])
        with tempfile.TemporaryDirectory() as temp:
            row["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                native.download(FakePublic(data), row, Path(temp) / "payload", chunk=4)

    def test_safe_diagnostic_reports_only_fixed_category(self):
        with self.assertRaises(ValueError) as failure:
            native.require(False, "maintained-asset-identity")
        self.assertEqual(native.safe_failure_category(failure.exception), "maintained-asset-identity")

        class MetadataFailure:
            def open(self, req, timeout):
                return Response(b'secret-body-must-not-be-reported', 503, {})
        with self.assertRaises(ValueError) as failure:
            native.metadata(MetadataFailure(), "/releases/tags/" + native.TAG)
        self.assertEqual(native.safe_failure_category(failure.exception), "maintained-metadata-http-503")

        for error, expected in (
            (ValueError("maintained-asset-http-502"), "maintained-asset-http-502"),
            (urllib.error.HTTPError("https://example.invalid/?credential=private", 429, "private", None, None),
             "maintained-http-error-429"),
            (urllib.error.URLError(TimeoutError("private")), "maintained-url-timeout"),
            (urllib.error.URLError(ssl.SSLError("private")), "maintained-url-tls"),
            (PermissionError("private"), "maintained-permission"),
            (FileNotFoundError("private"), "maintained-file-missing"),
            (http.client.IncompleteRead(b'private'), "maintained-http-transport"),
            (json.JSONDecodeError("private", "private", 0), "maintained-metadata-json"),
            (KeyError("private"), "maintained-metadata-or-input-shape"),
            (ValueError("https://example.invalid/?credential=private"), "maintained-other-validation"),
            (ValueError("maintained-asset-http-502?token=private"), "maintained-other-validation"),
            (ValueError("maintained-asset-http-999"), "maintained-other-validation"),
            (urllib.error.URLError("https://example.invalid/?credential=private"), "maintained-url-transport"),
        ):
            category = native.safe_failure_category(error)
            self.assertEqual(category, expected)
            self.assertNotIn("private", category)
            self.assertNotIn("https", category)
            self.assertNotIn("?", category)


if __name__ == "__main__":
    unittest.main()