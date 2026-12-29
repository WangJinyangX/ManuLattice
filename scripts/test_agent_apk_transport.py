"""Exercise the same awk classifier used inside both signed Agent stages."""
from pathlib import Path
import re
import shutil
import subprocess
import unittest
ROOT=Path(__file__).resolve().parents[1]
AGENT=ROOT/'agent'


def command(name):
    found=shutil.which(name)
    if found:return found
    git=shutil.which('git')
    if git:
        candidate=Path(git).resolve().parents[1]/'usr/bin'/(name+'.exe')
        if candidate.is_file():return str(candidate)
    raise RuntimeError('Required POSIX test utility missing: '+name)


TRANSIENT=("WARNING: fetching https://dl-3.alpinelinux.org/alpine/v3.25/community/x86_64/APKINDEX.tar.gz: I/O error\n"
           "ERROR: Refusing to use untrusted repository indexes: I/O error\n"
           "ERROR: Failed to open apk database: I/O error\n")


class AgentApkTransportTests(unittest.TestCase):
    def classify(self,log,release='3.25',arch='x86_64'):
        result=subprocess.run([command('awk'),'-v','release='+release,'-v','arch='+arch,'-f',str(AGENT/'apk-retry-classifier.awk')],input=log.encode(),capture_output=True,check=False)
        return result.returncode

    def test_observed_temporary_index_io_retriable_only_on_exact_official_source(self):
        self.assertEqual(self.classify(TRANSIENT),0)
        self.assertEqual(self.classify(TRANSIENT.replace('community','main')),0)
        self.assertEqual(self.classify('Preupgrading:\n(1/2) Upgrading libapk (3.0.12-r0 -> 3.0.15-r0)\n'+TRANSIENT),0)
        self.assertNotEqual(self.classify(TRANSIENT.replace('dl-3.alpinelinux.org','other.invalid')),0)
        self.assertNotEqual(self.classify(TRANSIENT,release='3.24'),0)
        self.assertNotEqual(self.classify(TRANSIENT,arch='aarch64'),0)
        self.assertNotEqual(self.classify('OK: 17 MiB in 38 packages\n'),0)

    def test_cert_signature_auth_rate_and_unknown_errors_remain_fail_closed(self):
        for extra in ('ERROR: UNTRUSTED signature\n','error: TLS certificate validation failed\n','HTTP 429 Too Many Requests\n','WARNING: packet rejected\n','warning: unknown condition\n','error: unknown condition\n','  Error: unknown condition\n','ERROR: permission denied\n','WARNING: fetching https://dl-3.alpinelinux.org/alpine/v3.25/community/x86_64/other.apk: I/O error\n'):
            with self.subTest(extra=extra):self.assertNotEqual(self.classify(TRANSIENT+extra),0)
        self.assertNotEqual(self.classify('ERROR: Refusing to use untrusted repository indexes: I/O error\n'),0)

    def test_shell_and_shared_first_layers_preserve_signed_and_bounded_behavior(self):
        script=(AGENT/'upgrade-apk.sh').read_text('utf8')
        self.assertEqual(subprocess.run([command('sh'),'-n',str(AGENT/'upgrade-apk.sh')],capture_output=True).returncode,0)
        self.assertIn('"$status" != 99',script);self.assertIn('"$attempt" -ge 3',script)
        for token in ('--allow-untrusted','--force','--no-check-certificate','http://'):
            self.assertNotIn(token,script)
        self.assertIn('upgrade --no-cache',script);self.assertIn('cat "$log" >&2',script)
        recipe=(AGENT/'Dockerfile').read_text('utf8');stages=recipe.split('\nFROM ');self.assertEqual(len(stages),2)
        def start_body(stage):return stage.split('\n',1)[1].split('WORKDIR /opt/agent',1)[0]
        self.assertEqual(start_body(stages[0]),start_body(stages[1]))
        self.assertEqual(recipe.count('RUN sh /tmp/upgrade-apk.sh && python -B /tmp/remove-bundled-pip.py'),2)
        self.assertIn('COPY --from=build /opt/requirements /opt/requirements',recipe)
        self.assertIn('USER 10002:10002',recipe)

if __name__=='__main__':unittest.main()
