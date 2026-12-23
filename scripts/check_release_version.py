"""Require a release input to match application package identities."""

import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


def release_version(root):
    pom = ET.parse(root / "backend/pom.xml").getroot()
    api = pom.findtext("{http://maven.apache.org/POM/4.0.0}version")
    package = json.loads((root / "web/package.json").read_text(encoding="utf-8"))
    lock = json.loads((root / "web/package-lock.json").read_text(encoding="utf-8"))
    version = package.get("version")
    if (not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or api != version or lock.get("version") != version
            or lock.get("packages", {}).get("", {}).get("version") != version):
        raise ValueError("API and Web root application versions differ")
    return f"v{version}"


def check_version(root, expected):
    if expected != release_version(root):
        raise ValueError("Release input differs from application versions")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Expected one release version")
    try:
        check_version(Path.cwd(), sys.argv[1])
    except (ValueError, OSError, ET.ParseError):
        sys.exit("Application version check failed")
    print("Release input matches API and Web root versions.")
