"""Cross-check detected language ecosystems against the bytes installed in each candidate stage."""
import base64
from contextlib import contextmanager
from email.parser import BytesHeaderParser
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import subprocess
import tarfile
import tempfile
from urllib.parse import unquote
import zipfile


# Audit every actual tool JAR against the publisher's fixed distribution lock.
# The five jars without pom.properties were independently identified by
# exact official Maven Central byte equality, not inferred from filenames.
def maven_dist_lock(raw):
    lock=json.loads(raw);expected={}
    if lock.get('version')!='3.10.3' or lock.get('bytes')!=9439663 or lock.get('sha256')!='2de8fb0ea3128cf57d070602a2aa05821647943e1e09bd36f29eb1f7b2bd935d' or lock.get('source')!='https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.10.3/apache-maven-3.10.3-bin.zip':
        raise ValueError('Unexpected fixed official Maven release identity')
    for entry in lock.get('jars',[]):
        path=entry.get('path','');source=entry.get('source','')
        if not re.fullmatch(r'(?:lib|boot)/[A-Za-z0-9_.-]+\.jar',path) or path in expected or not re.fullmatch(r'[0-9a-f]{64}',entry.get('sha256','')) or not re.fullmatch(r'[^:/]+:[^:/]+',entry.get('package','')) or not entry.get('version'):
            raise ValueError('Invalid official Maven distribution JAR identity')
        if source!='embedded pom.properties':
            group,artifact=entry['package'].split(':',1)
            target='https://repo.maven.apache.org/maven2/'+group.replace('.','/')+'/'+artifact+'/'+entry['version']+'/'+path.rsplit('/',1)[-1]
            if source!=target:raise ValueError('Unresolved exact official Maven tool source')
        expected[path]=entry
    if len(expected)!=51:raise ValueError('Incomplete Maven tool physical lock')
    return expected


def maven_dist_manifest(path,raw,lock):
    if path not in lock:raise ValueError('Unexpected Maven distribution JAR path')
    expected=lock[path];sha=hashlib.sha256(raw).hexdigest()
    if sha!=expected['sha256']:raise ValueError('Actual Maven tool JAR does not match official archive: '+path)
    coordinates=set()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for prop in z.namelist():
            if re.fullmatch(r'META-INF/maven/[^/]+/[^/]+/pom\.properties',prop):
                row=dict(x.split('=',1) for x in z.read(prop).decode('utf8').splitlines() if x and not x.startswith(('#','!')) and '=' in x)
                if {'groupId','artifactId','version'}<=row.keys():coordinates.add((row['groupId']+':'+row['artifactId'],row['version']))
    pair=(expected['package'],expected['version'])
    if (expected['source']=='embedded pom.properties' and coordinates!={pair}) or (expected['source']!='embedded pom.properties' and coordinates):
        raise ValueError('Embedded Maven tool identity differs from independently identified official bytes')
    return {'sha256':sha,'package':pair[0],'version':pair[1]}


def maven_distribution_proof(raw,actual):
    expected=maven_dist_lock(raw)
    if not isinstance(actual,dict) or set(actual)!=set(expected):raise ValueError('Incomplete physical Maven distribution or extra JAR')
    for path,row in expected.items():
        wanted={k:row[k] for k in ('sha256','package','version')}
        if actual[path]!=wanted:raise ValueError('Reopened Maven distribution differs: '+path)
    return {'lockSha256':hashlib.sha256(raw).hexdigest(),'physicalJars':len(actual),'officialDistributionSha256':json.loads(raw)['sha256'],
            'physicalInventorySha256':hashlib.sha256(json.dumps(actual,sort_keys=True,separators=(',',':')).encode()).hexdigest()}



def norm(kind,name):
    return re.sub(r'[-_.]+','-',name).lower() if kind=='pypi' else name


def purl_pair(p):
    text=(p.get('Identifier') or {}).get('PURL') or (p.get('PkgIdentifier') or {}).get('PURL') or ''
    if not text.startswith('pkg:') or '/' not in text:return None
    kind,path=text[4:].split('/',1)
    path=unquote(path).split('?',1)[0].split('#',1)[0]
    if '@' not in path:return None
    name,version=path.rsplit('@',1)
    if kind=='maven':name=name.replace('/',':',1)
    return (kind,norm(kind,name),version)


def check(report,expected,required_os=True):
    rows=report.get('Results') or []
    if required_os and not any(r.get('Class')=='os-pkgs' and bool(r.get('Packages')) for r in rows):
        raise ValueError('Missing recognized OS inventory')
    found={entry for r in rows if r.get('Class')=='lang-pkgs' for p in r.get('Packages',[]) if (entry:=purl_pair(p))}
    missing=sorted(set(expected)-found)
    if missing:raise ValueError(f'Missing {len(missing)} expected installed package identity/identities: {missing[:8]}')
    return {'expectedCount':len(expected),'expectedSha256':hashlib.sha256(json.dumps(sorted(expected)).encode()).hexdigest()}


def spdx_coverage(report, sbom):
    if sbom.get('spdxVersion') not in {'SPDX-2.2','SPDX-2.3'}:
        raise ValueError('Unexpected SBOM format')
    expected=set()
    for r in report.get('Results',[]):
        for p in r.get('Packages') or []:
            ident=(p.get('Identifier') or {}).get('PURL') or (p.get('PkgIdentifier') or {}).get('PURL')
            if not isinstance(ident,str) or not ident.startswith('pkg:'):
                raise ValueError('Scan package needs reconciliation: missing a canonical package URL')
            expected.add(ident)
    actual={ref.get('referenceLocator') for p in (sbom.get('packages') or [])
            for ref in p.get('externalRefs',[]) if ref.get('referenceType','').lower()=='purl'}
    if not expected or not expected<=actual:
        raise ValueError('SPDX misses scan inventory; expected %d, missing %d'%(len(expected),len(expected-actual)))
    return {'rawUniquePurls':len(expected),'matchedPurlsSha256':hashlib.sha256(json.dumps(sorted(expected)).encode()).hexdigest()}


@contextmanager
def stage(ref):
    cid=subprocess.check_output(['docker','create','--network','none','--entrypoint','/bin/true',ref],text=True).strip()
    if not re.fullmatch(r'[0-9a-f]{64}',cid):raise ValueError('Invalid inspection container')
    try:yield cid
    finally:subprocess.run(['docker','rm','-v',cid],check=True,stdout=subprocess.DEVNULL)


def strict_inventory_member(item,path,nodes,seen):
    # The new maintained license directory is a complete actual ordinary tree.
    # Accept Docker tar's explicit root and optional leading ./ only.
    n=item.name
    if n.startswith("./"):n=n[2:]
    if item.isdir() and n.endswith("/"):n=n[:-1]
    pp=PurePosixPath(n)
    if not n or pp.is_absolute() or pp.as_posix()!=n or ".." in pp.parts or chr(92) in n or ":" in n or any(ord(c)<32 or ord(c)==127 for c in n) or pp.parts[0]!=PurePosixPath(path).name:
        raise ValueError('Unexpected maintained license inventory path')
    if n in seen or (not item.isfile() and not item.isdir()) or (item.isdir() and item.size!=0) or item.issparse():
        raise ValueError('Unexpected maintained license inventory type or duplicate')
    seen.add(n)
    for i in range(1,len(pp.parts)+1):
        p='/'.join(pp.parts[:i]);k=p.casefold();kind='dir' if i<len(pp.parts) or item.isdir() else 'file'
        if k in nodes and nodes[k]!=(p,kind):raise ValueError('Maintained license path collision')
        nodes[k]=(p,kind)
    return pp

def files(cid,path,visit,strict_tree=False):
    nodes={};seen=set()
    with subprocess.Popen(['docker','cp',f'{cid}:{path}','-'],stdout=subprocess.PIPE) as cp:
        try:
            with tarfile.open(fileobj=cp.stdout,mode='r|*') as tar:
                for item in tar:
                    pp=strict_inventory_member(item,path,nodes,seen) if strict_tree else PurePosixPath(item.name)
                    if pp.is_absolute() or '..' in pp.parts or not pp.parts:raise ValueError('Unexpected inventory path')
                    if item.isfile():visit(pp.parts[1:],tar,item)
        finally:cp.stdout.close()
        if cp.wait()!=0:raise ValueError('Could not read installed stage inputs')


def small(tar,item,limit=4*1024*1024):
    if item.size>limit:raise ValueError('Unexpected metadata size')
    with tar.extractfile(item) as fd:return fd.read()


def npm_manifest(parts):
    if len(parts)<2 or parts[-1]!='package.json':return False
    parent=list(parts[:-1]);i=(max((i for i,v in enumerate(parent) if v=='node_modules'),default=-1))
    tail=parent[i+1:]
    return (len(tail)==1 and not tail[0].startswith(('.','@'))) or (len(tail)==2 and tail[0].startswith('@'))


def npm_lock_name(path):
    if not isinstance(path,str) or not path.startswith('node_modules/'):
        raise ValueError('Unexpected npm lock path')
    packages=path[len('node_modules/'):].split('/node_modules/')
    pattern=r'(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*'
    if not all(re.fullmatch(pattern,p) for p in packages):
        raise ValueError('Unsafe or unsupported npm lock physical path')
    return packages[-1], ('node_modules/'+'/node_modules/'.join(packages[:-1]) if len(packages)>1 else None)


def npm_selector(values,actual):
    if values is None:return True
    if not isinstance(values,list) or not values or any(not isinstance(v,str) or not re.fullmatch(r'!?[a-z0-9_-]+',v) for v in values):
        raise ValueError('Unrecognized npm platform selector')
    include={v for v in values if not v.startswith('!')}
    return '!'+actual not in values and (not include or actual in include)


def npm_lock_plan(raw,production,system='linux',cpu='x64',libc='glibc'):
    lock=json.loads(raw)
    if lock.get('lockfileVersion')!=3 or not isinstance(lock.get('packages'),dict) or '' not in lock['packages']:
        raise ValueError('Expected current npm v3 physical lock')
    packages=lock['packages']; selected={}; excluded={}
    for path,row in sorted(packages.items(),key=lambda item:(item[0].count('/node_modules/'),item[0])):
        if not path:continue
        name,parent=npm_lock_name(path)
        if row.get('link') or not isinstance(row.get('version'),str) or not row['version']:
            raise ValueError('Only exact registry package lock entries are supported')
        integrity=row.get('integrity','')
        try:digest=base64.b64decode(integrity.removeprefix('sha512-'),validate=True)
        except (AttributeError,ValueError) as e:raise ValueError('Invalid locked npm integrity') from e
        if not integrity.startswith('sha512-') or len(digest)!=64 or row.get('name',name)!=name:
            raise ValueError('Unbound locked npm identity or alias')
        if parent and parent not in packages:raise ValueError('Missing ancestor package in physical lock')
        if parent in excluded:
            excluded[path]='excluded-ancestor'
        elif production and row.get('dev') is True:
            excluded[path]='development-only'
        elif not all(npm_selector(row.get(key),actual) for key,actual in [('os',system),('cpu',cpu),('libc',libc)]):
            if row.get('optional') is not True:raise ValueError('An obligatory lock entry is incompatible with the actual platform')
            excluded[path]='inapplicable-optional-platform'
        else:selected[path]=(name,row['version'])
    if not selected or len(selected)+len(excluded)!=len(packages)-1:
        raise ValueError('Incomplete physical npm lock planning')
    return selected,excluded


def npm_physical_proof(raw,observed,stage):
    if stage not in ('web-frontend-build','web-build'):raise ValueError('Unknown npm build stage')
    selected,excluded=npm_lock_plan(raw,production=stage=='web-build')
    if not isinstance(observed,dict):raise ValueError('Missing physical npm manifest map')
    missing=set(selected)-set(observed);unexpected=set(observed)-set(selected)
    if missing or unexpected:
        raise ValueError('Installed physical npm paths differ from same-source lock: missing %d, unexpected %d'%(len(missing),len(unexpected)))
    for path,(name,version) in selected.items():
        meta=observed[path]
        if not isinstance(meta,dict) or set(meta)!={'name','version','manifestSha256'} or (meta['name'],meta['version'])!=(name,version) or not isinstance(meta['manifestSha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',meta['manifestSha256']):
            raise ValueError('Installed manifest identity differs from exact npm lock: '+path)
    def proof_hash(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return {'lockSha256':hashlib.sha256(raw).hexdigest(),'platform':'linux/amd64/glibc','actualPaths':len(observed),
            'declaredPaths':len(selected)+len(excluded),'excludedPaths':excluded,'physicalManifestSha256':proof_hash(observed)}


import acceptance_helpers as helpers
import python_wheel_evidence as python_wheels


def inventory(name,image,root,siblings=None,maven_poms=None,npm_rows=None,maven_tool_rows=None,python_rows=None,npm_materials=None,maven_materials=None):
    if name not in {'api-build','api-final','api-toolchain','web-build','web-frontend-build','agent-build','agent-final','db-compiler','db-final',*helpers.HELPERS}:return set()
    expected=set()
    def record(kind,package,version):
        if not package or not version:raise ValueError('Installed package identity incomplete')
        expected.add((kind,norm(kind,package),version))
    with stage(image) as cid:
        if name in ('api-toolchain','api-build'):
            if maven_tool_rows is None:raise ValueError('Require physical Maven distribution output')
            locked=(root/'scripts/maven_distribution_lock.json').read_bytes();tool_lock=maven_dist_lock(locked)
            def visit_tool(parts,tar,item):
                if not parts or not parts[-1].endswith('.jar'):return
                path='/'.join(parts[-2:])
                if path in maven_tool_rows:raise ValueError('Duplicate actual Maven tool JAR path')
                observed=maven_dist_manifest(path,small(tar,item,80*1024*1024),tool_lock)
                maven_tool_rows[path]=observed;record('maven',observed['package'],observed['version'])
            files(cid,'/root/.m2/wrapper/dists',visit_tool)
            maven_distribution_proof(locked,maven_tool_rows)
        if name in ('web-build','web-frontend-build'):
            if npm_rows is None:raise ValueError('Require physical npm inventory output')
            def visit(parts,tar,item):
                if npm_manifest(parts):
                    raw=small(tar,item);data=json.loads(raw);path='node_modules/'+'/'.join(parts[:-1])
                    if path in npm_rows:raise ValueError('Duplicate physical npm manifest')
                    npm_rows[path]={'name':data['name'],'version':data['version'],'manifestSha256':hashlib.sha256(raw).hexdigest()}
                    record('npm',data['name'],data['version'])
            files(cid,'/build/node_modules',visit)
            if npm_materials is None:raise ValueError('Require original npm archive input receipt')
            def original(parts,tar,item):
                if parts or npm_materials:raise ValueError('Unexpected original npm archive receipt shape')
                npm_materials.append(small(tar,item))
            files(cid,'/build/npm-materials-evidence.json',original)
            if len(npm_materials)!=1:raise ValueError('Missing original npm archive input receipt')
            if name=='web-frontend-build' and not {'vite','typescript'}<={x[1] for x in expected}:raise ValueError('Missing frontend development tools')
        elif name in ('agent-build','agent-final'):
            if python_rows is None:raise ValueError('Require physical Python wheel/output inventory')
            python_rows.update(appRows={},appFiles={},toolRows={},wheels={},installerReport=None,maintainedNoticeFiles={})
            def meta(parts,raw,group):
                headers=BytesHeaderParser().parsebytes(raw);path='/'.join(parts)
                if path in group:raise ValueError('Duplicate physical Python metadata')
                group[path]={'name':norm('pypi',headers['Name']),'version':headers['Version'],'sha256':hashlib.sha256(raw).hexdigest()}
            def visit(parts,tar,item):
                path='/'.join(parts)
                if path in python_rows['appFiles']:raise ValueError('Duplicate installed Python file')
                if len(parts)==2 and parts[0].endswith('.dist-info') and parts[1]=='METADATA':
                    raw=small(tar,item);meta(parts,raw,python_rows['appRows']);digest=hashlib.sha256(raw).hexdigest()
                else:
                    with tar.extractfile(item) as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
                python_rows['appFiles'][path]='sha256:'+digest
            files(cid,'/opt/requirements',visit)
            locked={(norm('pypi',a),b) for line in (root/'agent/requirements.txt').read_text('utf8').splitlines()
                    if line.strip() and not line.startswith('#') for a,b in [line.strip().split('==')]}
            core=python_wheels.MAINTAINED_CORE
            if ('pydantic-core','2.50.5') not in locked:raise ValueError('Unexpected original core requirement')
            locked.remove(('pydantic-core','2.50.5'));locked.add(('pydantic-core',core['version']))
            if {(r['name'],r['version']) for r in python_rows['appRows'].values()}!=locked:
                raise ValueError('Installed Python tree differs from exact requirements')
            def unexpected_pip(parts,tar,item):
                if parts and (parts[0]=='pip' or parts[0].startswith('pip-')):raise ValueError('Unused bundled pip still physically installed in an Agent derivative')
            files(cid,'/usr/local/lib/python3.13/site-packages',unexpected_pip)
            def unexpected_bootstrap(parts,tar,item):
                if parts and parts[-1].startswith('pip-') and parts[-1].endswith('.whl'):raise ValueError('Unused bootstrap wheel still physically present')
            files(cid,'/usr/local/lib/python3.13/ensurepip/_bundled',unexpected_bootstrap)
            if name=='agent-build':
                def tool_meta(parts,tar,item):
                    if len(parts)==2 and parts[0].endswith('.dist-info') and parts[1]=='METADATA':meta(parts,small(tar,item),python_rows['toolRows'])
                def raw_wheel(parts,tar,item):
                    if len(parts)!=1 or parts[0] in python_rows['wheels']:raise ValueError('Unexpected or duplicate raw original wheel path')
                    with tar.extractfile(item) as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
                    python_rows['wheels'][parts[0]]={'size':item.size,'sha256':sha}
                def report(parts,tar,item):
                    if python_rows['installerReport'] is not None:raise ValueError('Multiple installer output files')
                    raw=small(tar,item);python_rows['installerReport']={'sha256':hashlib.sha256(raw).hexdigest(),'base64':base64.b64encode(raw).decode('ascii')}
                files(cid,'/opt/agent-build-tools/tool-root',tool_meta)
                files(cid,'/opt/agent-build-tools/wheels',raw_wheel)
                files(cid,'/opt/agent-build-tools/installer-inputs.json',report)
            def notice(parts,tar,item):
                path='/'.join(parts)
                if not path or path in python_rows['maintainedNoticeFiles']:raise ValueError('Duplicate maintained license file')
                python_rows['maintainedNoticeFiles'][path]=hashlib.sha256(small(tar,item,limit=1024*1024)).hexdigest()
            notice_root='/opt/maintained-native-notices' if name=='agent-build' else '/usr/share/licenses/manulattice/maintained-pydantic-core'
            files(cid,notice_root,notice,strict_tree=True)
            python_wheels.proof((root/'agent/requirements-wheels.json').read_bytes(),python_rows,name)
            expected.update(python_wheels.expected_coordinates(python_rows))
        elif name=='api-build':
            import maven_transport_evidence as maven_transport
            if maven_materials is None:raise ValueError('Require original Maven archive transport evidence')
            wanted=maven_transport.plan((root/'backend/docker/maven-materials.tsv').read_bytes(),(root/'backend/pom.xml').read_bytes())
            maven_materials.update(rows={},receipt=None)
            def material_receipt(parts,tar,item):
                if parts or maven_materials['receipt'] is not None:raise ValueError('Unexpected original Maven material receipt shape')
                maven_materials['receipt']=small(tar,item)
            files(cid,'/build/maven-materials.receipt.tsv',material_receipt)
            if maven_materials['receipt'] is None:raise ValueError('Missing original Maven transport receipt')
            def visit(parts,tar,item):
                path='/'.join(parts)
                if path in wanted:
                    if path in maven_materials['rows']:raise ValueError('Duplicate physical Maven transport artifact')
                    h1=hashlib.sha1();h256=hashlib.sha256()
                    with tar.extractfile(item) as stream:
                        for block in iter(lambda:stream.read(1024*1024),b''):h1.update(block);h256.update(block)
                    maven_materials['rows'][path]={'bytes':item.size,'sha1':h1.hexdigest(),'sha256':h256.hexdigest()}
                if maven_poms is not None and parts and parts[-1].endswith('.pom'):
                    from maven_input_evidence import observe
                    with tar.extractfile(item) as stream:observe(parts,stream,maven_poms)
                if len(parts)>=4 and parts[-1].endswith('.jar'):
                    artifact,version,fn=parts[-3:]
                    stem=artifact+'-'+version
                    if fn==stem+'.jar' or fn.startswith(stem+'-'):record('maven','.'.join(parts[:-3])+':'+artifact,version)
                    else:raise ValueError('Unmapped Maven JAR in actual repository: '+fn)
            files(cid,'/root/.m2/repository',visit)
            maven_transport.proof((root/'backend/docker/maven-materials.tsv').read_bytes(),(root/'backend/pom.xml').read_bytes(),maven_materials['receipt'],maven_materials['rows'])
            required={'org.apache.maven.plugins:maven-compiler-plugin','org.springframework.boot:spring-boot-maven-plugin'}
            if not required<={x[1] for x in expected}:raise ValueError('Maven compiler or packaging plugins missing')
        elif name=='api-final':
            # Do not infer nested runtime GAVs from filenames: bind lib bytes to the same candidate's Maven repository.
            by_digest={}
            def depot(parts,tar,item):
                if len(parts)<4 or not parts[-1].endswith('.jar'):return
                artifact,version,fn=parts[-3:]
                if not (fn==artifact+'-'+version+'.jar' or fn.startswith(artifact+'-'+version+'-')):raise ValueError('Unmapped Maven repository input')
                with tar.extractfile(item) as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
                by_digest.setdefault(sha,set()).add(('.'.join(parts[:-3])+':'+artifact,version))
            with stage(siblings['api-build'][1]['imageId']) as build_cid:files(build_cid,'/root/.m2/repository',depot)
            def jar(parts,tar,item):
                with tempfile.SpooledTemporaryFile(max_size=8*1024*1024) as stream:
                    with tar.extractfile(item) as raw:
                        for block in iter(lambda:raw.read(1024*1024),b''):stream.write(block)
                    stream.seek(0)
                    with zipfile.ZipFile(stream) as z:
                        for name_in in z.namelist():
                            if name_in.startswith('BOOT-INF/lib/') and name_in.endswith('.jar'):
                                with z.open(name_in) as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
                                ids=by_digest.get(sha,set())
                                if len(ids)!=1:raise ValueError('Unresolved nested runtime JAR bytes: '+name_in)
                                record('maven',*next(iter(ids)))
            files(cid,'/opt/app/manulattice.jar',jar)
        elif name=='api-toolchain':
            # Already measured the complete source-bound tool distribution above.
            pass
        elif name in ('db-compiler','db-final',*helpers.HELPERS):
            remote=helpers.HELPERS[name][4] if name in helpers.HELPERS else ('/out/gosu' if name=='db-compiler' else '/usr/local/bin/gosu')
            with tempfile.TemporaryDirectory() as tmp:
                from pathlib import Path
                dest=Path(tmp)/'gosu'
                subprocess.run(['docker','cp',f'{cid}:{remote}',str(dest)],check=True)
                output=subprocess.check_output(['go','version','-m',str(dest)],text=True)
                version=re.search(r': go([0-9]+\.[0-9]+\.[0-9]+)',output)
                if not version:raise ValueError('Missing Go compiler identity')
                record('golang','stdlib','v'+version[1])
                for line in output.splitlines():
                    words=line.split()
                    if len(words)>=3 and words[0]=='dep':record('golang',words[1],words[2])
                if len(expected)<3:raise ValueError('Missing actual linked Go dependency identities')
        else:return set()
    if not expected:raise ValueError('Expected language inventory was empty for '+name)
    return expected
