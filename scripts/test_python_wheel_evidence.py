import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import ssl
import unittest
from unittest.mock import patch
import urllib.error
import zipfile
import python_wheel_evidence as evidence


ROOT=Path(__file__).resolve().parents[1]
LOCK=(ROOT/'agent/requirements-wheels.json').read_bytes()
SPEC=importlib.util.spec_from_file_location('agent_locked_installer',ROOT/'agent/install-locked.py')
installer=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(installer)
REMOVE=importlib.util.spec_from_file_location('agent_remove_pip',ROOT/'agent/remove-bundled-pip.py')
remove=importlib.util.module_from_spec(REMOVE);REMOVE.loader.exec_module(remove)


def hash_bytes(b):return hashlib.sha256(b).hexdigest()


class ExactInstallerTests(unittest.TestCase):
    def test_exact_original_version_set_and_new_tools(self):
        req=(ROOT/'agent/requirements.txt').read_bytes();roots=(ROOT/'agent/requirements.in').read_bytes()
        apps,tools,direct=installer.load_lock(LOCK,req,roots)
        self.assertEqual(len(apps),17);self.assertEqual(set(tools),{'installer','packaging'});self.assertEqual(set(direct),{'fastapi','httpx','uvicorn'})
        self.assertEqual(installer.load_lock(LOCK.replace(b'\r\n',b'\n').replace(b'\n',b'\r\n'),req,roots),(apps,tools,direct))
        for data in (LOCK.replace(b'26.3',b'26.2'),LOCK+b'\n'):
            with self.subTest(data=len(data)),self.assertRaises(ValueError):installer.load_lock(data,req,roots)
        with self.assertRaises(ValueError):installer.load_lock(LOCK,req.replace(b'0.0.7',b'0.0.6'),roots)

    def test_wrong_wheel_origin_or_hash_not_permitted(self):
        apps,_=evidence.lock_sets(LOCK);row=copy.deepcopy(next(iter(apps.values())));row.pop('filename')
        for invalid in (dict(row,url=row['url'].replace('files.pythonhosted.org','untrusted.invalid')),dict(row,sha256='bad'),dict(row,url=row['url']+'?different')):
            with self.assertRaises(ValueError):installer.wheel_identity(invalid)

    def test_archive_path_and_pip_alias_rejected(self):
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as archive:archive.writestr('../unexpected.txt','test')
        with zipfile.ZipFile(data) as archive,self.assertRaises(ValueError):installer.safe_archive(archive)
        remove.validate_alias('pip','pip3')
        for name,target in [('pip','../pip3'),('other','pip3')]:
            with self.assertRaises(ValueError):remove.validate_alias(name,target)

    def test_retry_only_same_exact_official_connection(self):
        from unittest.mock import Mock
        req=urllib.request.Request('https://files.pythonhosted.org/packages/exact.whl',headers={'Range':'bytes=1-3'})
        errors=(urllib.error.URLError(ssl.SSLEOFError(8,'synthetic')),)
        response=object();m=Mock();m.open.side_effect=[*errors,response]
        with patch.object(installer.time,'sleep') as sleep:
            self.assertIs(installer.open_locked_wheel_range(m,req,'exact.whl'),response);sleep.assert_called_once_with(1)
        self.assertEqual(m.open.call_count,2)
        assert all(c.args==(req,) and c.kwargs=={'timeout':90} for c in m.open.call_args_list)
        for err in (urllib.error.HTTPError(req.full_url,429,'limited',{},None),urllib.error.URLError(ssl.SSLCertVerificationError(1,'bad cert')),urllib.error.URLError('unknown')):
            m=Mock();m.open.side_effect=err
            with patch.object(installer.time,'sleep') as sleep,self.assertRaises(urllib.error.URLError):installer.open_locked_wheel_range(m,req,'exact.whl')
            self.assertEqual(m.open.call_count,1);sleep.assert_not_called()


class PhysicalWheelProofTests(unittest.TestCase):
    def setUp(self):
        self.apps,self.tools=evidence.lock_sets(LOCK)
        def rows(values):return {f'{n}-{r["version"]}.dist-info/METADATA':{'name':n,'version':r['version'],'sha256':hash_bytes(n.encode())} for n,r in values.items()}
        def materials(values):return {n:{'name':n,'version':r['version'],'file':r['filename'],'sha256':r['sha256'],'size':r['size'],'licenseFiles':{'LICENSE':'f'*64}} for n,r in values.items()}
        self.app_rows=rows(self.apps);self.tool_rows=rows(self.tools);self.files={p:'sha256:'+v['sha256'] for p,v in self.app_rows.items()}
        self.report={'sourceLockSha256':'sha256:'+hash_bytes(LOCK),'environment':{'sys_platform':'linux','python_version':'3.13','platform_machine':'x86_64'},'installed':{'versions':{n:r['version'] for n,r in self.apps.items()},'files':self.files},'wheels':materials(self.apps),'tools':materials(self.tools)}
        def envelope(raw):return {'sha256':hash_bytes(raw),'base64':base64.b64encode(raw).decode()}
        self.envelope=envelope
        self.build={'appRows':self.app_rows,'appFiles':self.files,'toolRows':self.tool_rows,'wheels':{r['filename']:{'size':r['size'],'sha256':r['sha256']} for r in list(self.apps.values())+list(self.tools.values())},'installerReport':envelope(json.dumps(self.report).encode())}
        self.final={**self.build,'toolRows':{},'wheels':{},'installerReport':None}

    def test_build_final_exact_count_and_same_files(self):
        b=evidence.proof(LOCK,self.build,'agent-build');f=evidence.proof(LOCK,self.final,'agent-final')
        self.assertEqual((b['appDistributions'],b['toolDistributions'],b['wheelOriginals']),(17,2,19));self.assertEqual((f['appDistributions'],f['toolDistributions'],f['wheelOriginals']),(17,0,0));self.assertEqual(b['appFileSHA256'],f['appFileSHA256']);self.assertEqual(len(evidence.expected_coordinates(self.build)),19)

    def test_original_wheel_missing_substituted_extra_is_rejected(self):
        wheel=next(iter(self.build['wheels']))
        miss=copy.deepcopy(self.build);miss['wheels'].pop(wheel)
        bad=copy.deepcopy(self.build);bad['wheels'][wheel]['sha256']='0'*64
        extra=copy.deepcopy(self.build);extra['wheels']['unexpected.whl']=extra['wheels'][wheel]
        for row in (miss,bad,extra):
            with self.assertRaises(ValueError):evidence.proof(LOCK,row,'agent-build')

    def test_missing_app_or_report_and_build_only_material_in_final_rejected(self):
        missing=copy.deepcopy(self.final);missing['appRows'].pop(next(iter(missing['appRows'])))
        foreign=copy.deepcopy(self.final);foreign['toolRows']=self.build['toolRows']
        bad=copy.deepcopy(self.build);bad['installerReport']['sha256']='0'*64
        file_changed=copy.deepcopy(self.build);file_changed['appFiles']['unknown.txt']='sha256:'+'0'*64
        for row,stage in [(missing,'agent-final'),(foreign,'agent-final'),(bad,'agent-build'),(file_changed,'agent-build')]:
            with self.assertRaises(ValueError):evidence.proof(LOCK,row,stage)
