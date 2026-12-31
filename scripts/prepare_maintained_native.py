"""Obtain the two exact, source-first owner-maintained public dependency assets."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

from build_candidate_stages import ROOT, verified_maintained_context
from python_wheel_evidence import MAINTAINED_CORE

OWNER_REPO = "WangJinyangX/ManuLattice"
REPO_ID = 1481669416
TAG = "native-pydantic-core-2.50.5-jy10.1"
RELEASE_ID = 504700047
TAG_COMMIT = "972bf6bdc814e5318723270a28d696878c9880f3"
CONTEXT = ".local/release/maintained-native/verified-900b7c6f"
CONTEXT_ENV = "MANULATTICE_MAINTAINED_NATIVE_CONTEXT"
API = f"https://api.github.com/repos/{OWNER_REPO}"
CHUNK = 32 * 1024 * 1024
ROWS = ((MAINTAINED_CORE["companion"], 974932540), (MAINTAINED_CORE, 974991913))


def require(ok, category):
    if not ok:
        raise ValueError(category)


# Diagnostics only: never print exception text, URLs, locations, credentials, or local paths.
_MAINTAINED_FIXED_CATEGORIES = frozenset((
    'maintained-asset-etag',
    'maintained-asset-id',
    'maintained-asset-identity',
    'maintained-asset-length',
    'maintained-asset-redirect',
    'maintained-asset-roster',
    'maintained-content-range',
    'maintained-context-overwrite',
    'maintained-metadata-duplicate-key',
    'maintained-metadata-http',
    'maintained-metadata-size',
    'maintained-public-repository',
    'maintained-range-overflow',
    'maintained-range-resume-identity',
    'maintained-release-identity',
    'maintained-staging-roster',
    'maintained-tag-identity',
    'maintained-transport-interrupted',
    'maintained-transport-path',
    'maintained-transport-sha',
))


def safe_failure_category(error):
    # Only an original fixed validator category or a bounded numeric HTTP status may escape.
    if type(error) is ValueError and len(error.args) == 1 and isinstance(error.args[0], str):
        category = error.args[0]
        if category in _MAINTAINED_FIXED_CATEGORIES or re.fullmatch(
                r"maintained-(?:asset|metadata)-http-[1-5][0-9]{2}", category):
            return category
    if isinstance(error, urllib.error.HTTPError):
        code = error.code
        return f"maintained-http-error-{code}" if type(code) is int and 100 <= code <= 599 else "maintained-http-error"
    if isinstance(error, urllib.error.URLError):
        if isinstance(error.reason, TimeoutError):
            return "maintained-url-timeout"
        if isinstance(error.reason, ssl.SSLError):
            return "maintained-url-tls"
        if isinstance(error.reason, ConnectionError):
            return "maintained-url-connection"
        return "maintained-url-transport"
    if isinstance(error, TimeoutError):
        return "maintained-timeout"
    if isinstance(error, ssl.SSLError):
        return "maintained-tls"
    if isinstance(error, PermissionError):
        return "maintained-permission"
    if isinstance(error, FileNotFoundError):
        return "maintained-file-missing"
    if isinstance(error, FileExistsError):
        return "maintained-file-exists"
    if isinstance(error, ConnectionError):
        return "maintained-connection"
    if isinstance(error, http.client.HTTPException):
        return "maintained-http-transport"
    if isinstance(error, OSError):
        return "maintained-os-error"
    if isinstance(error, json.JSONDecodeError):
        return "maintained-metadata-json"
    if isinstance(error, (TypeError, KeyError, AttributeError)):
        return "maintained-metadata-or-input-shape"
    return "maintained-other-validation"


def public_url(row):
    return f"https://github.com/{OWNER_REPO}/releases/download/{TAG}/" + urllib.parse.quote(row["filename"], safe="")


def match_release(data):
    require(data.get("id") == RELEASE_ID and data.get("tag_name") == TAG
            and data.get("target_commitish") == TAG_COMMIT and data.get("draft") is False
            and data.get("prerelease") is True, "maintained-release-identity")
    assets = data.get("assets")
    require(isinstance(assets, list) and len(assets) == 2, "maintained-asset-roster")
    for row, asset_id in ROWS:
        matches = [a for a in assets if a.get("id") == asset_id]
        require(len(matches) == 1, "maintained-asset-id")
        a = matches[0]
        require(a.get("name") == row["filename"] and a.get("state") == "uploaded"
                and a.get("size") == row["size"] and a.get("digest") == "sha256:" + row["sha256"]
                and a.get("browser_download_url") == public_url(row), "maintained-asset-identity")


def match_tag(data):
    require(data.get("ref") == "refs/tags/" + TAG and data.get("object", {}).get("type") == "commit"
            and data["object"].get("sha") == TAG_COMMIT, "maintained-tag-identity")


def match_repo(data):
    require(data.get("id") == REPO_ID and data.get("full_name") == OWNER_REPO
            and data.get("private") is False, "maintained-public-repository")


def no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "maintained-metadata-duplicate-key")
        result[k] = v
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(opener, url, headers):
    try:
        return opener.open(urllib.request.Request(url, headers=headers), timeout=90)
    except urllib.error.HTTPError as exc:
        # Caller validates only fixed HTTP statuses or the one standard asset redirect.
        return exc


def metadata(opener, suffix):
    with request(opener, API + suffix, {"Accept": "application/vnd.github+json",
                                        "X-GitHub-Api-Version": "2022-11-28",
                                        "User-Agent": "ManuLattice-maintained-dependency",
                                        "Cache-Control": "no-cache"}) as rsp:
        require(rsp.code == 200, f"maintained-metadata-http-{rsp.code}")
        body = rsp.read(512 * 1024 + 1)
        require(len(body) <= 512 * 1024, "maintained-metadata-size")
        return json.loads(body, object_pairs_hook=no_duplicates)


def official_redirect(location):
    p = urllib.parse.urlsplit(location)
    return (p.scheme == "https" and p.netloc == "release-assets.githubusercontent.com"
            and not p.fragment and bool(p.query)
            and re.fullmatch(r"/github-production-release-asset(?:-[a-z0-9]+)?/"
                             rf"{REPO_ID}/[0-9A-Za-z-]+", p.path) is not None)


def asset_response(opener, url, headers):
    rsp = request(opener, url, headers)
    if rsp.code in (301, 302, 303, 307, 308):
        location = rsp.headers.get("Location", "")
        rsp.close()
        require(official_redirect(location), "maintained-asset-redirect")
        return request(opener, location, headers)
    return rsp


def response_identity(rsp, first, last, total, previous_etag):
    code = rsp.code
    require(code == 206 or (code == 200 and first == 0 and last == total - 1 and not previous_etag),
            f"maintained-asset-http-{code}")
    require(rsp.headers.get("Content-Length") == str(last - first + 1)
            and rsp.headers.get("Content-Encoding") in (None, "identity"), "maintained-asset-length")
    if code == 206:
        require(rsp.headers.get("Content-Range") == f"bytes {first}-{last}/{total}", "maintained-content-range")
    etag = rsp.headers.get("ETag")
    strong = isinstance(etag, str) and re.fullmatch(r'"[^"]+"', etag) is not None
    if code == 206 or previous_etag:
        require(strong and (previous_etag is None or etag == previous_etag), "maintained-asset-etag")
    return etag if strong else None


def ordinary(path, directory=False):
    for q in (*reversed(path.parents), path):
        st = q.lstat()
        require(not q.is_symlink() and not getattr(st, "st_file_attributes", 0) & 0x400
                and (stat.S_ISDIR(st.st_mode) if q != path or directory
                     else stat.S_ISREG(st.st_mode) and st.st_nlink == 1), "maintained-transport-path")
    return st


def identity(path, row):
    before = ordinary(path)
    key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    with path.open("rb") as f:
        fd = os.fstat(f.fileno())
        require(key(before)[:6] == key(fd)[:6] and fd.st_size == row["size"]
                and hashlib.file_digest(f, "sha256").hexdigest() == row["sha256"]
                and key(before) == key(path.lstat()) and key(fd) == key(os.fstat(f.fileno())),
                "maintained-transport-sha")


def download(opener, row, path, chunk=CHUNK):
    """Bounded public ranges; retain bytes already received within this invocation."""
    size = row["size"]
    etag = None
    offset = 0
    with path.open("xb") as output:
        while offset < size:
            last = min(offset + chunk - 1, size - 1)
            attempts = 0
            while offset <= last:
                attempts += 1
                require(attempts <= 3, "maintained-transport-interrupted")
                headers = {"User-Agent": "ManuLattice-maintained-dependency",
                           "Range": f"bytes={offset}-{last}"}
                if etag:
                    headers["If-Range"] = etag
                start = offset
                with asset_response(opener, public_url(row), headers) as rsp:
                    etag = response_identity(rsp, offset, last, size, etag)
                    while offset <= last:
                        try:
                            body = rsp.read(min(1024 * 1024, last - offset + 1))
                        except (http.client.HTTPException, OSError):
                            # Only after a successfully verified actual response header.
                            break
                        if not body:
                            break
                        require(offset + len(body) <= last + 1, "maintained-range-overflow")
                        output.write(body)
                        offset += len(body)
                output.flush()
                if offset <= last:
                    require(etag is not None and offset >= start, "maintained-range-resume-identity")
        output.flush()
        os.fsync(output.fileno())
    identity(path, row)


def ensure_dir(path):
    if not path.exists():
        ensure_dir(path.parent)
        path.mkdir()
    ordinary(path, True)


def prepare(root=ROOT, selected=None, opener=None):
    # Successful local preparation is entirely offline, including both real hashes.
    chosen = selected or CONTEXT
    target = root / chosen
    if selected or target.exists():
        return verified_maintained_context(chosen, root=root)
    ordinary(root, True)
    target = root / CONTEXT
    parent = target.parent
    ensure_dir(parent)
    staging = parent / "transport-900b7c6f"
    ensure_dir(staging)
    require({p.name for p in staging.iterdir()} <= {row["filename"] for row, _ in ROWS},
            "maintained-staging-roster")
    # Only the public, already source-first owner release is accepted.
    opener = opener or urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    match_repo(metadata(opener, ""))
    match_tag(metadata(opener, "/git/ref/tags/" + TAG))
    match_release(metadata(opener, "/releases/tags/" + TAG))
    for row, _ in ROWS:
        path = staging / row["filename"]
        if path.exists():
            identity(path, row)  # Reuse exact complete prior bytes, never trust a partial.
        else:
            download(opener, row, path)
    # Fresh context, exactly the two immutable verified files, no temp fragments.
    target.mkdir(exist_ok=False)
    ordinary(target, True)
    for row, _ in ROWS:
        p = target / row["filename"]
        require(not p.exists(), "maintained-context-overwrite")
        (staging / row["filename"]).rename(p)
    staging.rmdir()
    return verified_maintained_context(CONTEXT, root=root)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--github-env", action="store_true")
    args = parser.parse_args()
    value = prepare(selected=os.environ.get(CONTEXT_ENV))
    if args.github_env:
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf8") as file:
            file.write(f"{CONTEXT_ENV}={value}\n")
    print(value)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException) as error:
        # Do not print a signed URL, an arbitrary response, or a local traceback.
        print("Maintained native dependency verification failed; no fallback wheel is allowed.", file=sys.stderr)
        print("Maintained native failure category: " + safe_failure_category(error), file=sys.stderr)
        sys.exit(1)