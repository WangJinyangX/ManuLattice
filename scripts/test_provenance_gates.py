import base64
import hashlib
import json
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
import acceptance_helpers as helpers
import registry_image_evidence as registry
import stage_package_coverage as coverage
import seal_stage_reports as seal


class ProvenanceGatesTest(unittest.TestCase):
    def test_os_only_report_does_not_clear_maven_or_python_ecosystems(self):
        rock={'Class':'os-pkgs','Packages':[{'Name':'alpine-baselayout'}]}
        expected={('maven','org.apache.maven.plugins:maven-compiler-plugin','3.15.0'),('pypi','typing-extensions','4.15.0')}
        for rows in ([],[rock]):
            with self.assertRaises(ValueError):coverage.check({'Results':rows},expected)
        entries=[{'Identifier':{'PURL':'pkg:maven/org.apache.maven.plugins/maven-compiler-plugin@3.15.0'}},
                 {'Identifier':{'PURL':'pkg:pypi/typing_extensions@4.15.0'}}]
        receipt=coverage.check({'Results':[rock,{'Class':'lang-pkgs','Packages':entries}]},expected)
        self.assertEqual(receipt['expectedCount'],2)
        self.assertEqual(coverage.purl_pair({'Identifier':{'PURL':'pkg:npm/%40vue/compiler-core@3.5.12'}}),('npm','@vue/compiler-core','3.5.12'))

    def test_spdx_cannot_replace_full_image_inventory_with_one_or_with_a_stale_version(self):
        purls=['pkg:apk/alpine/p@1?arch=x86_64','pkg:golang/example.com/lib@v1.2.0']
        raw={'Results':[{'Packages':[{'Identifier':{'PURL':p}} for p in purls]}]}
        def doc(refs):
            return {'spdxVersion':'SPDX-2.3','packages':[{'externalRefs':[{'referenceType':'purl','referenceLocator':p}]} for p in refs]}
        self.assertEqual(coverage.spdx_coverage(raw,doc(purls))['rawUniquePurls'],2)
        for incomplete in (doc(purls[:1]),doc([purls[0],purls[1].replace('1.2.0','1.1.0')]),doc([])):
            with self.assertRaises(ValueError):coverage.spdx_coverage(raw,incomplete)
        with self.assertRaises(ValueError):coverage.spdx_coverage({'Results':[{'Packages':[{'Name':'unresolved'}]}]},doc(purls))

    def test_helpers_link_exact_engine_platform_and_config_identities(self):
        for name,(tag,idx,platform,config,_) in helpers.HELPERS.items():
            repo=tag.rsplit(':',1)[0]
            digest=repo+'@sha256:'+idx
            for value in (idx,platform,config):
                self.assertEqual(helpers.bind(name,'sha256:'+value,[digest])['configDigest'],'sha256:'+config)
            for value,refs in ((idx,[]),('0'*64,[digest]),(config,['other/registry@sha256:'+idx])):
                with self.assertRaises(ValueError):helpers.bind(name,'sha256:'+value,refs)

    def test_registry_index_platform_and_config_are_distinct_and_must_correspond(self):
        top,plat,config,layer,diff=[('sha256:'+str(i)*64) for i in range(1,6)]
        ref='repo@'+top
        objs={ref:{'manifests':[{'digest':plat,'platform':{'os':'linux','architecture':'amd64'}}]},
              'repo@'+plat:{'schemaVersion':2,'config':{'digest':config},'layers':[{'digest':layer}]}}
        reg=registry.resolve(ref,objs.__getitem__)
        actual={'imageId':top,'platformEngineId':plat,'orderedDiffIds':[diff]}
        self.assertEqual(registry.link(actual,reg)['configDigest'],config)
        with self.assertRaises(ValueError):registry.link(dict(actual,platformEngineId=top),reg)
        with self.assertRaises(ValueError):registry.link(dict(actual,orderedDiffIds=[]),reg)
        objs[ref]['manifests']*=2
        with self.assertRaises(ValueError):registry.resolve(ref,objs.__getitem__)

    def test_only_package_roots_belong_to_installed_node_tree(self):
        for name in ('vite/package.json','@vue/shared/package.json','vite/node_modules/pkg/package.json'):
            self.assertTrue(coverage.npm_manifest(name.split('/')))
        for name in ('vite/docs/package.json','vite/templates/hello/package.json','.cache/package.json'):
            self.assertFalse(coverage.npm_manifest(name.split('/')))

    def test_complete_official_maven_tool_distribution_lock_and_wrapper(self):
        root=Path(__file__).resolve().parents[1];raw=(root/'scripts/maven_distribution_lock.json').read_bytes()
        locked=coverage.maven_dist_lock(raw);actual={path:{k:d[k] for k in ('sha256','package','version')} for path,d in locked.items()}
        proof=coverage.maven_distribution_proof(raw,actual)
        self.assertEqual(proof['physicalJars'],51)
        self.assertEqual(actual['lib/guava-33.8.0-jre.jar']['version'],'33.8.0-jre')
        self.assertIn('distributionSha256Sum='+proof['officialDistributionSha256'],(root/'backend/.mvn/wrapper/maven-wrapper.properties').read_text())
        wrong=dict(actual);wrong.pop('lib/guava-33.8.0-jre.jar')
        with self.assertRaises(ValueError):coverage.maven_distribution_proof(raw,wrong)
        wrong=dict(actual,unexpected={})
        with self.assertRaises(ValueError):coverage.maven_distribution_proof(raw,wrong)
        wrong=dict(actual);wrong['lib/guava-33.8.0-jre.jar']=dict(actual['lib/guava-33.8.0-jre.jar'],version='33.6.0-jre')
        with self.assertRaises(ValueError):coverage.maven_distribution_proof(raw,wrong)
        with self.assertRaises(ValueError):coverage.maven_dist_manifest('lib/guava-33.8.0-jre.jar',b'wrong bytes',locked)
        changed=json.loads(raw);next(row for row in changed['jars'] if row['source']!='embedded pom.properties')['source']='https://repo.maven.apache.org/maven2/wrong.jar'
        with self.assertRaises(ValueError):coverage.maven_dist_lock(json.dumps(changed))

    def test_current_web_lock_has_exact_gnu_and_production_physical_plans(self):
        raw=(Path(__file__).resolve().parents[1]/'web/package-lock.json').read_bytes()
        full,excluded=coverage.npm_lock_plan(raw,False)
        prod,prod_excluded=coverage.npm_lock_plan(raw,True)
        self.assertEqual((len(full),len(excluded),len(prod),len(prod_excluded)),(57,27,26,58))
        for name in ('@rolldown/binding-linux-x64-gnu','lightningcss-linux-x64-gnu'):
            path='node_modules/'+name;self.assertIn(path,full);self.assertNotIn(path,prod)
        self.assertNotIn('node_modules/fsevents',full)
        self.assertEqual(excluded['node_modules/@rolldown/binding-linux-x64-musl'],'inapplicable-optional-platform')
        def manifest(plan):return {path:{'name':name,'version':v,'manifestSha256':'a'*64} for path,(name,v) in plan.items()}
        self.assertEqual(coverage.npm_physical_proof(raw,manifest(full),'web-frontend-build')['actualPaths'],57)
        self.assertEqual(coverage.npm_physical_proof(raw,manifest(prod),'web-build')['actualPaths'],26)
        # Even an applicable optional native package cannot silently disappear from this locked installation.
        for missing in ('node_modules/vue','node_modules/@rolldown/binding-linux-x64-gnu'):
            altered=manifest(full);del altered[missing]
            with self.assertRaises(ValueError):coverage.npm_physical_proof(raw,altered,'web-frontend-build')
        altered=manifest(full);altered['node_modules/vue']['version']='0.0.0'
        with self.assertRaises(ValueError):coverage.npm_physical_proof(raw,altered,'web-frontend-build')
        altered=manifest(full);altered['node_modules/@rolldown/binding-linux-x64-musl']={'name':'@rolldown/binding-linux-x64-musl','version':'1.6.0','manifestSha256':'a'*64}
        with self.assertRaises(ValueError):coverage.npm_physical_proof(raw,altered,'web-frontend-build')

    def test_npm_lock_unbound_required_or_nested_path_is_rejected(self):
        entry={'version':'1.0.0','integrity':'sha512-'+base64.b64encode(b'a'*64).decode()}
        def raw(rows):return json.dumps({'lockfileVersion':3,'packages':{'':{},**rows}}).encode()
        for invalid in ({'node_modules/p':dict(entry,os=['darwin'])},
                        {'node_modules/p/node_modules/q':entry},
                        {'node_modules/../x':entry},
                        {'node_modules/p':dict(entry,integrity='sha512-invalid')},
                        {'node_modules/p':dict(entry,name='other')}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):coverage.npm_lock_plan(raw(invalid),False)
        full,excluded=coverage.npm_lock_plan(raw({'node_modules/p':dict(entry,os=['darwin'],optional=True),'node_modules/p/node_modules/q':entry,'node_modules/z':entry}),False)
        self.assertEqual(full,{'node_modules/z':('z','1.0.0')})
        self.assertEqual(excluded,{'node_modules/p':'inapplicable-optional-platform','node_modules/p/node_modules/q':'excluded-ancestor'})

    def test_can_reopen_local_raw_evidence_and_detect_wrong_hash_size_or_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.tar.gz'
            with tarfile.open(p,'w:gz') as tf:
                m=tarfile.TarInfo('scan/r.json');m.size=3;tf.addfile(m,io.BytesIO(b'raw'))
            good={'privateFiles':{'scan/r.json':{'bytes':3,'sha256':hashlib.sha256(b'raw').hexdigest()}}}
            seal.verify_archive(p,good)
            for bad in ({'scan/r.json':{'bytes':2,'sha256':good['privateFiles']['scan/r.json']['sha256']}},
                        {'scan/r.json':{'bytes':3,'sha256':'0'*64}}, {'extra.json':{'bytes':3,'sha256':'0'*64}}):
                with self.assertRaises(ValueError):seal.verify_archive(p,{'privateFiles':bad})
