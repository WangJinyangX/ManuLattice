"""Version consistency contract; no builds or external services."""
import json
from pathlib import Path
import tempfile
import unittest

from check_release_version import check_version, release_version


class ReleaseVersionTest(unittest.TestCase):
    def fixture(self, root, api="1.2.3", web="1.2.3", lock="1.2.3", lock_root="1.2.3"):
        (root / "backend").mkdir()
        (root / "web").mkdir()
        (root / "backend/pom.xml").write_text(
            f'<project xmlns="http://maven.apache.org/POM/4.0.0">'
            f'<parent><version>4.1.3</version></parent><version>{api}</version></project>', encoding="utf-8")
        (root / "web/package.json").write_text(json.dumps({"version": web}), encoding="utf-8")
        (root / "web/package-lock.json").write_text(json.dumps({
            "version": lock, "packages": {"": {"version": lock_root}, "node_modules/example": {"version": "0.4.1"}}
        }), encoding="utf-8")

    def test_matching_application_versions_and_release_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            self.assertEqual(release_version(root), "v1.2.3")
            check_version(root, "v1.2.3")
            with self.assertRaises(ValueError):
                check_version(root, "v1.2.4")

    def test_each_root_version_mismatch_is_rejected(self):
        for field in ("api", "web", "lock", "lock_root"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.fixture(root, **{field: "1.2.4"})
                with self.assertRaises(ValueError):
                    release_version(root)

    def test_current_repository_versions_are_consistent(self):
        self.assertRegex(release_version(Path(__file__).resolve().parents[1]), r"^v[0-9]+\.[0-9]+\.[0-9]+$")


if __name__ == "__main__":
    unittest.main()
