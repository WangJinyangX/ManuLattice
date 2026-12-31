"""Offline synthetic tests for the single public runtime APK preparation path."""
import hashlib,json,pathlib,re,shutil,subprocess,sys,tempfile,unittest
from unittest.mock import patch
import prepare_api_runtime_apk as m

class RuntimeApkMaterialTests(unittest.TestCase):
    def test_local_reuse_and_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix='manulattice-runtime-apk-test-') as tmp:
            root=pathlib.Path(tmp).resolve()
            assert root.is_relative_to(pathlib.Path(tempfile.gettempdir()).resolve())
            dest=root/'materials';dest.mkdir()
            lock=root/'lock.json';src=root/'public.apk';src.write_bytes(b'abc')
            sha=hashlib.sha256(b'abc').hexdigest()
            lock.write_text(json.dumps({'filename':m.NAME,'bytes':3,'sha256':sha,'officialURL':m.URL,'branch':'3.24','arch':'x86_64','package':'sqlite-libs','version':'3.54.1-r2'}),encoding='utf8')
            with patch.multiple(m,DEST=dest,LOCK=lock,SIZE=3,SHA=sha), patch.object(m,'fresh_official',side_effect=AssertionError('must not fetch')):
                with patch.object(sys,'argv',['prepare','--from-local',str(src)]):
                    m.main()
                out=dest/m.NAME
                self.assertEqual(out.read_bytes(),b'abc')
                with patch.object(sys,'argv',['prepare','--official-fetch-if-absent']):
                    m.main()
                out.write_bytes(b'bad')
                with patch.object(sys,'argv',['prepare','--official-fetch-if-absent']):
                    with self.assertRaises(ValueError):m.main()
                self.assertEqual(out.read_bytes(),b'bad')
    def test_missing_and_mismatch_do_not_write(self):
        with tempfile.TemporaryDirectory(prefix='manulattice-runtime-apk-test-') as tmp:
            root=pathlib.Path(tmp).resolve()
            assert root.is_relative_to(pathlib.Path(tempfile.gettempdir()).resolve())
            dest=root/'materials';dest.mkdir()
            lock=root/'lock.json';src=root/'public.apk';src.write_bytes(b'bad')
            sha=hashlib.sha256(b'abc').hexdigest()
            lock.write_text(json.dumps({'filename':m.NAME,'bytes':3,'sha256':sha,'officialURL':m.URL,'branch':'3.24','arch':'x86_64','package':'sqlite-libs','version':'3.54.1-r2'}),encoding='utf8')
            with patch.multiple(m,DEST=dest,LOCK=lock,SIZE=3,SHA=sha), patch.object(m,'fresh_official',side_effect=AssertionError('must not fetch')):
                with patch.object(sys,'argv',['prepare']):
                    with self.assertRaises(ValueError):m.main()
                with patch.object(sys,'argv',['prepare','--from-local',str(src)]):
                    with self.assertRaises(ValueError):m.main()
                self.assertFalse((dest/m.NAME).exists())

    def test_canonical_installed_sqlite_record(self):
        awk=shutil.which('awk')
        if not awk:
            self.skipTest('POSIX awk is required for the Alpine installed-record parser test')
        dockerfile=(m.ROOT/'backend/Dockerfile').read_text(encoding='utf8')
        match=re.findall(r"awk '([^']+)' /lib/apk/db/installed;",dockerfile)
        self.assertEqual(len(match),1)
        program=match[0]
        def parse(raw):
            return subprocess.run([awk,program],input=raw,text=True,capture_output=True,check=False)
        for version in ('3.54.1-r1','3.54.1-r2'):
            p=parse('P:other-package\nV:1.0-r0\n\nP:sqlite-libs\nV:'+version+'\n\n')
            self.assertEqual(p.returncode,0)
            self.assertEqual(p.stdout.strip(),version)
        for raw in ('P:other\nV:3.54.1-r2\n\n','P:sqlite-libs\n\n',
                    'P:sqlite-libs\nP:other\nV:3.54.1-r2\n\n',
                    'P:sqlite-libs\nV:3.54.1-r1\nV:3.54.1-r2\n\n',
                    'P:sqlite-libs\nV:3.54.1-r1\n\nP:sqlite-libs\nV:3.54.1-r2\n\n'):
            p=parse(raw)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(p.stdout,'')
        self.assertIn('case "$installed" in 3.54.1-r1) apk add --no-network --no-cache "$apkfile" ;; 3.54.1-r2) : ;; *)',dockerfile)
        self.assertIn('test "$(installed_sqlite_version)" = 3.54.1-r2',dockerfile)
