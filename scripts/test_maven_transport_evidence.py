"""Exercise actual seed/verify POSIX entrypoints and the independent stage receipt checker."""
from pathlib import Path
import hashlib
import os
import subprocess
import tempfile
import unittest
import zipfile

from test_agent_apk_transport import command
import maven_transport_evidence as material

ROOT=Path(__file__).resolve().parents[1]


class MavenTransportTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.pom=self.root/'pom.xml';self.pom.write_bytes(b'<project/>')
        self.ctx=self.root/'materials';self.ctx.mkdir();(self.ctx/'.gitignore').write_bytes(b'*\n!.gitignore\n')
        self.repo=self.root/'repo';self.state=self.root/'state';self.receipt=self.root/'receipt'
        self.lock=self.root/'lock.tsv';self.rows={}
        for name in ('alpha','beta'):
            rel=f'com/example/{name}/1.0/{name}-1.0.jar'
            sample=self.root/(name+'.jar')
            with zipfile.ZipFile(sample,'w') as z:z.writestr('ordinary.txt',name)
            data=sample.read_bytes();record={'bytes':len(data),'sha1':hashlib.sha1(data).hexdigest(),'sha256':hashlib.sha256(data).hexdigest()}
            (self.ctx/(record['sha256']+'.jar')).write_bytes(data);self.rows[rel]=record
        lines=['pom-sha256\t'+hashlib.sha256(self.pom.read_bytes()).hexdigest()]
        for rel,row in self.rows.items():lines.append('\t'.join([rel,str(row['bytes']),row['sha1'],row['sha256']]))
        self.lock.write_bytes(('\n'.join(lines)+'\n').encode('ascii'))

    def run_script(self,mode,receipt=None):
        sh=Path(command('sh'));env=os.environ.copy();env['PATH']=str(sh.parent)+os.pathsep+env.get('PATH','')
        paths=[ROOT/'backend/docker/maven-materials.sh',self.lock,self.pom,self.ctx,self.repo,self.state,receipt or self.receipt]
        return subprocess.run([str(sh),paths[0].as_posix(),mode,*[p.as_posix() for p in paths[1:]]],env=env,capture_output=True,check=False)

    def test_source_and_actual_seeded_bytes_match_without_remote_metadata(self):
        for mode in ('seed','verify'):
            result=self.run_script(mode);self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        proof=material.proof(self.lock.read_bytes(),self.pom.read_bytes(),self.receipt.read_bytes(),self.rows)
        self.assertEqual(proof['physicalMatches'],2);self.assertEqual(proof['mode'],'verified-public-context')
        self.assertFalse(list(self.repo.rglob('_remote.repositories')))
        broken=next(iter(self.rows));(self.repo/broken).write_bytes(b'bad')
        self.assertNotEqual(self.run_script('verify',self.root/'another-receipt').returncode,0)

    def test_partial_or_added_raw_context_fails_before_repo_write(self):
        row=next(iter(self.rows.values()));(self.ctx/(row['sha256']+'.jar')).unlink()
        (self.ctx/'unrelated.jar').write_bytes(b'unrelated')
        self.assertNotEqual(self.run_script('seed').returncode,0)
        self.assertFalse(self.repo.exists())

    def test_marker_only_standard_maven_mode_records_actual_subset_explicitly(self):
        for row in self.rows.values():(self.ctx/(row['sha256']+'.jar')).unlink()
        result=self.run_script('seed');self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        path,row=next(iter(self.rows.items()));actual=self.repo/path;actual.parent.mkdir(parents=True)
        actual.write_bytes((self.root/'alpha.jar').read_bytes())
        result=self.run_script('verify');self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        proof=material.proof(self.lock.read_bytes(),self.pom.read_bytes(),self.receipt.read_bytes(),{path:row})
        self.assertEqual(proof['physicalMatches'],1);self.assertEqual(len(proof['notResolvedInThisRun']),1)
        with self.assertRaises(ValueError):material.proof(self.lock.read_bytes(),self.pom.read_bytes(),self.receipt.read_bytes(),self.rows)

    def test_rejects_wrong_source_shape_and_physical_receipt(self):
        lock=self.lock.read_bytes();pom=self.pom.read_bytes()
        with self.assertRaises(ValueError):material.plan(lock,pom+b'other')
        with self.assertRaises(ValueError):material.plan(lock.replace(b'com/example/',b'../example/',1),pom)
        self.assertEqual(len(material.plan((ROOT/'backend/docker/maven-materials.tsv').read_bytes(),(ROOT/'backend/pom.xml').read_bytes())),176)
        result=self.run_script('seed');self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        result=self.run_script('verify');self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        receipt=self.receipt.read_bytes()
        rows=dict(self.rows);key=next(iter(rows));rows[key]=dict(rows[key],sha256='0'*64)
        with self.assertRaises(ValueError):material.proof(lock,pom,receipt,rows)
        with self.assertRaises(ValueError):material.proof(lock,pom,receipt.replace(b'present',b'absent',1),self.rows)
