"""Install the current exact Linux Agent wheel closure using official PyPA tools.

The normal developer requirements files remain the source of the version set.
No new dependency resolution, source build, unreviewed extras, or pip execution.
Official range/resume method adapted from the owner's CareContinuo 5c85183.
"""
import email
import hashlib
import http.client
import importlib.metadata
import json
from pathlib import Path, PurePosixPath
import platform
import re
import ssl
import os
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile

DOWNLOAD_EVENTS=[]
LOCK_SHA256="1a17cc5678a5010f3936508c6cb02cdcabd8c4d99860596c3fcae8507e1f726f"
TOOL_VERSIONS={"installer":"1.1.0","packaging":"26.3"}
MAINTAINED_CORE={'name': 'pydantic-core', 'version': '2.50.5+jy10.1', 'origin': 'owner-maintained-source', 'filename': 'pydantic_core-2.50.5+jy10.1-cp313-cp313-musllinux_1_2_x86_64.whl', 'sha256': '900b7c6f3b59766fd2c9920c386d26d93eac8c23815515693c52f9007bac7988', 'size': 2377340, 'companion': {'filename': 'pydantic_core-2.50.5+jy10.1-source-notices.zip', 'size': 111085004, 'sha256': 'be09264a557053e81cbd886d079709dd61cc2c2ab5459ea03d14e8a99c3f8ced', 'manifestSha256': 'a57498f1a9347b47d60dbe256d7d525c80d9c2c57ee1a7de6a8ddb11384676d8', 'noticeRolesSha256': '04eff3368d3fd2032930aa78984841697838af86355a1c1e90bee9e41741dd3e', 'rebuildSha256': 'f1c8096af10daa13b6a6b5455c3ee036cfc73137a5bde61315459776b11f9fb7', 'nativeSBOMSha256': '0138f36675baf74ccdabb08a7ee633bea30af94f2951f93d8e1bb85f8e34d576'}}
MAINTAINED_CONTEXT=Path("/opt/maintained-native")
MAINTAINED_NOTICES=Path("/opt/maintained-native-notices")
MAINTAINED_EVIDENCE=None

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def file_sha(path):
    with path.open("rb") as stream:return "sha256:"+hashlib.file_digest(stream,"sha256").hexdigest()

def open_locked_wheel_range(opener,request,filename):
    # The actual official-host TLS handshake occasionally closes before any
    # bytes arrive. Reattempt only that same locked source and byte range;
    # certificate failures, HTTP errors (including rate limits), unknown
    # causes, and exhausted attempts fail closed without switching identity.
    for attempt in range(1,5):
        try:return opener.open(request,timeout=90)
        except urllib.error.HTTPError:raise
        except (urllib.error.URLError,ssl.SSLEOFError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected) as error:
            reason=getattr(error,"reason",error)
            retryable=(not isinstance(reason,ssl.SSLCertVerificationError) and
                       (isinstance(reason,(ssl.SSLEOFError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected)) or
                        getattr(reason,"errno",None) in (54,104,10054)))
            retry=retryable and attempt<4
            DOWNLOAD_EVENTS.append({"wheel":filename,"connectionAttempt":attempt,"category":type(reason).__name__,"retrySameOfficialRange":retry})
            print("Locked official wheel transport",filename,type(reason).__name__,"attempt",attempt,"retry",retry,flush=True)
            if not retry:raise
            time.sleep(2**(attempt-1))


def verified_wheel(item, cache):
    parsed=urlsplit(item["url"])
    filename=PurePosixPath(parsed.path).name
    if (parsed.scheme!="https" or parsed.netloc!="files.pythonhosted.org" or parsed.query or
            parsed.fragment or not parsed.path.startswith("/packages/") or not filename.endswith(".whl") or
            not item["hash"].startswith("sha256:") or len(item["hash"])!=71 or
            not isinstance(item["size"],int) or item["size"]<=0):
        raise ValueError("Unexpected locked wheel source/identity")
    p=cache/filename;partial=p.with_suffix(".whl.partial")
    if p.exists():
        if p.stat().st_size!=item["size"] or file_sha(p)!=item["hash"]:raise ValueError("Cached wheel differs from lock")
        DOWNLOAD_EVENTS.append({"wheel":filename,"verifiedReuse":item["size"],"sha256":item["hash"]})
        return p
    done=partial.stat().st_size if partial.exists() else 0
    if done<0 or done>item["size"]:raise ValueError("Invalid partial wheel")
    opener=urllib.request.build_opener(NoRedirect())
    short_reads=0
    while done<item["size"]:
        start=done
        end=min(done+4*1024*1024,item["size"])-1
        headers={"Accept-Encoding":"identity"}
        full=done==0 and end+1==item["size"]
        if not full:headers["Range"]=f"bytes={done}-{end}"
        req=urllib.request.Request(item["url"],headers=headers)
        with open_locked_wheel_range(opener,req,filename) as response:
            if full and response.status!=200:raise ValueError("Expected complete official wheel response")
            if not full and (response.status!=206 or response.headers.get("Content-Range")!=f"bytes {done}-{end}/{item['size']}"):
                raise ValueError("Official server did not honor the exact wheel range")
            with partial.open("ab") as stream:
                while True:
                    short=False
                    try:block=response.read(256*1024)
                    except http.client.IncompleteRead as error:block=error.partial;short=True
                    if not block:break
                    done+=len(block)
                    if done>end+1:raise ValueError("Wheel response exceeded locked length")
                    stream.write(block)
                    if short:break
        DOWNLOAD_EVENTS.append({"wheel":filename,"rangeStart":start,"rangeReceivedEnd":done-1,"expectedEnd":end})
        if done!=end+1:
            short_reads+=1
            if done==start or short_reads>8:raise ValueError("Wheel response was incomplete without further safe progress")
            print("Resuming verified-source wheel partial",filename,done,flush=True)
    if done!=item["size"] or file_sha(partial)!=item["hash"]:raise ValueError("Wheel checksum differs from exact lock")
    partial.rename(p)
    return p


def canonical(raw):
    value=raw.replace(b"\r\n",b"\n")
    if raw not in (value,value.replace(b"\n",b"\r\n")):
        raise ValueError("Mixed or unknown requirement file line endings")
    return value


def normalize(value):
    return re.sub(r"[-_.]+","-",value).lower()


def requirements(raw):
    rows={}
    for line in canonical(raw).decode("utf8").splitlines():
        if not line.strip() or line.startswith("#"):continue
        if not re.fullmatch(r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.!+-]+",line):
            raise ValueError("Only reviewed exact requirement lines are supported")
        name,version=line.split("==");name=normalize(name)
        if name in rows:raise ValueError("Duplicate requirement")
        rows[name]=version
    if not rows:raise ValueError("Empty requirement set")
    return rows


def wheel_identity(row):
    if row==MAINTAINED_CORE:return row["filename"]
    if row.get("name")=="pydantic-core":raise ValueError("Unexpected maintained Pydantic core identity")
    if set(row)!={"name","version","url","sha256","size"}:raise ValueError("Unexpected wheel lock field")
    u=urlsplit(row["url"]);name=PurePosixPath(u.path).name
    if (u.scheme!="https" or u.netloc!="files.pythonhosted.org" or u.query or u.fragment or
        not re.fullmatch(r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/[A-Za-z0-9_.+-]+\.whl",u.path) or
        not re.fullmatch(r"[0-9a-f]{64}",row["sha256"]) or type(row["size"]) is not int or row["size"]<1 or
        normalize(row["name"])!=row["name"]):raise ValueError("Unreviewed official wheel identity")
    return name


def load_lock(lock_raw,req_raw,roots_raw):
    clean=canonical(lock_raw)
    if hashlib.sha256(clean).hexdigest()!=LOCK_SHA256:raise ValueError("Review changed wheel lock before accepting")
    doc=json.loads(clean)
    if doc["schema"]!=2 or (doc["python"],doc["os"],doc["cpu"],doc["abi"])!=("3.13","linux","x86_64","musllinux"):
        raise ValueError("Unexpected locked build environment")
    if hashlib.sha256(canonical(req_raw)).hexdigest()!=doc["requirementsSha256"] or hashlib.sha256(canonical(roots_raw)).hexdigest()!=doc["rootsSha256"]:
        raise ValueError("Current dependency source differs from the reviewed exact lock")
    req= requirements(req_raw);roots=requirements(roots_raw)
    if roots!=doc["roots"] or any(req.get(n)!=v for n,v in roots.items()):raise ValueError("Root requirements differ")
    def map_rows(rows):
        if not isinstance(rows,list):raise ValueError("Missing lock rows")
        result={};filenames=set()
        for row in rows:
            filename=wheel_identity(row)
            if filename in filenames or row["name"] in result:raise ValueError("Duplicate locked wheel")
            result[row["name"]]=row;filenames.add(filename)
        return result
    apps,tools=map_rows(doc["packages"]),map_rows(doc["tools"])
    # The ordinary official version requirement ==2.50.5 accepts this exact
    # owner-maintained local version under PEP 440; other lines remain exact.
    if req.get("pydantic-core")!="2.50.5" or apps.get("pydantic-core")!=MAINTAINED_CORE:raise ValueError("Unexpected maintained core source")
    req=dict(req);req["pydantic-core"]=MAINTAINED_CORE["version"]
    if len(apps)!=17 or {n:r["version"] for n,r in apps.items()}!=req or {n:r["version"] for n,r in tools.items()}!=TOOL_VERSIONS or set(apps)&set(tools):
        raise ValueError("Exact original package set or build-tool set changed")
    return apps,tools,roots


def _fixed_material(path,size,expected):
    for q in (*reversed(path.parents),path):
        x=q.lstat()
        if q.is_symlink() or (not stat.S_ISREG(x.st_mode) or x.st_nlink!=1 if q==path else not stat.S_ISDIR(x.st_mode)):
            raise ValueError("Unexpected maintained source material type")
    if x.st_size!=size:raise ValueError("Wrong maintained source material size")
    key=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
    stream=path.open("rb");fd=os.fstat(stream.fileno())
    try:
        if key(fd)!=key(x) or hashlib.file_digest(stream,"sha256").hexdigest()!=expected:
            raise ValueError("Maintained source material differs")
        stream.seek(0);return stream,x,fd,key
    except BaseException:
        stream.close();raise

def _unchanged(path,stream,x,fd,key):
    if key(path.lstat())!=key(x) or key(os.fstat(stream.fileno()))!=key(fd):
        raise ValueError("Maintained source material changed")

def _safe_member(n):
    p=PurePosixPath(n)
    if not n or p.is_absolute() or p.as_posix()!=n or ".." in p.parts or chr(92) in n or ":" in n or any(ord(c)<32 or ord(c)==127 for c in n):
        raise ValueError("Unexpected maintained notice path")
    return p

def _strict_json(raw):
    def pairs(rows):
        result={}
        for k,v in rows:
            if k in result:raise ValueError("Duplicate maintained notice data")
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def maintained_fetch(row,cache):
    # This exact private named input context is supplied by the reviewed caller.
    # No URL fallback, no public-PyPI impersonation and no arbitrary file path.
    global MAINTAINED_EVIDENCE
    if row!=MAINTAINED_CORE or MAINTAINED_EVIDENCE is not None:raise ValueError("Unexpected duplicate maintained source")
    co=row["companion"];names={row["filename"],co["filename"]}
    if {p.name for p in MAINTAINED_CONTEXT.iterdir()}!=names:raise ValueError("Maintained input context must contain only the two exact files")
    src=MAINTAINED_CONTEXT/row["filename"];target=cache/row["filename"]
    f,x,fd,key=_fixed_material(src,row["size"],row["sha256"])
    with f:
        b=f.read(row["size"]+1)
        if len(b)!=row["size"] or hashlib.sha256(b).hexdigest()!=row["sha256"]:raise ValueError("Wrong copied maintained wheel")
        _unchanged(src,f,x,fd,key)
        with target.open("xb") as out:out.write(b)
    bundle=MAINTAINED_CONTEXT/co["filename"]
    f,x,fd,key=_fixed_material(bundle,co["size"],co["sha256"])
    with f,zipfile.ZipFile(f) as z:
        members=z.infolist();rows={};casefold=set()
        for a in members:
            n=a.filename;_safe_member(n)
            if n.casefold() in casefold or a.is_dir() or (a.external_attr>>16)&0o170000!=stat.S_IFREG:
                raise ValueError("Unexpected maintained companion member")
            casefold.add(n.casefold());rows[n]=a
        if len(rows)!=204:raise ValueError("Unexpected exact maintained companion roster")
        def read(n,size,h):
            a=rows[n]
            if a.file_size!=size or not 0<size<=1024*1024:raise ValueError("Maintained notice body size")
            b=z.read(a)
            if len(b)!=size or hashlib.sha256(b).hexdigest()!=h:raise ValueError("Maintained notice content identity")
            return b
        manifest_raw=read("manifest.json",rows["manifest.json"].file_size,co["manifestSha256"])
        manifest=_strict_json(manifest_raw);material=manifest["files"]
        if len(material)!=201 or set(rows)!=set(material)|{"manifest.json","NOTICE-ROLES.json","REBUILD.md"} or manifest["wheel"]["sha256"]!=row["sha256"] or manifest["wheel"]["bytes"]!=row["size"]:
            raise ValueError("Maintained source companion binding")
        roles_raw=read("NOTICE-ROLES.json",rows["NOTICE-ROLES.json"].file_size,co["noticeRolesSha256"])
        roles=_strict_json(roles_raw)["noticeRoles"]
        if len(roles)!=157 or sum(x["ownerKind"]=="cargo-crate" for x in roles)!=152:
            raise ValueError("Unexpected maintained notice occurrence roster")
        selected={"manifest.json":manifest_raw,"NOTICE-ROLES.json":roles_raw,"REBUILD.md":read("REBUILD.md",rows["REBUILD.md"].file_size,co["rebuildSha256"])}
        for r in roles:
            n=r["bodyPath"];a=material[n]
            if (a["bytes"],a["sha256"])!=(r["bytes"],r["sha256"]):raise ValueError("Maintained notice attribution")
            selected[n]=read(n,r["bytes"],r["sha256"])
        bodies={n for n in material if n.startswith("notices/bodies/")}
        if len(bodies)!=59:raise ValueError("Maintained notice body denominator")
        # Include every actual deduplicated body even if a root/GCC text has
        # its own separately preserved role elsewhere in the companion.
        for n in bodies:
            a=material[n];selected[n]=read(n,a["bytes"],a["sha256"])
        cd=material["sbom/native-graft.cdx.json"]
        if cd["sha256"]!=co["nativeSBOMSha256"]:raise ValueError("Maintained native SBOM identity")
        selected["sbom/native-graft.cdx.json"]=read("sbom/native-graft.cdx.json",cd["bytes"],cd["sha256"])
        _unchanged(bundle,f,x,fd,key)
    MAINTAINED_NOTICES.mkdir(exist_ok=False)
    for n,b in sorted(selected.items()):
        fp=MAINTAINED_NOTICES/_safe_member(n);fp.parent.mkdir(parents=True,exist_ok=True)
        with fp.open("xb") as out:out.write(b)
    MAINTAINED_EVIDENCE={"wheelSHA256":row["sha256"],"sourceCompanionSHA256":co["sha256"],"sourceCompanionBytes":co["size"],"sourceCompanionFilename":co["filename"],"manifestSHA256":co["manifestSha256"],"nativeSBOMSHA256":co["nativeSBOMSha256"],"noticeRoles":157,"noticeBodyFiles":59,"files":{n:hashlib.sha256(b).hexdigest() for n,b in sorted(selected.items())}}
    DOWNLOAD_EVENTS.append({"wheel":row["filename"],"verifiedOwnerMaintainedContext":True,"verifiedReuse":row["size"],"sha256":"sha256:"+row["sha256"]})
    return target

def wheel_fetch(row,cache):
    wheel_identity(row)
    if row==MAINTAINED_CORE:return maintained_fetch(row,cache)
    return verified_wheel({"url":row["url"],"hash":"sha256:"+row["sha256"],"size":row["size"]},cache)


def safe_archive(archive):
    seen=set()
    for row in archive.infolist():
        path=PurePosixPath(row.filename)
        if not path.parts or path.is_absolute() or ".." in path.parts or "\\" in row.filename or row.filename in seen or (row.external_attr>>16)&0o170000==0o120000:
            raise ValueError("Unsafe/duplicate wheel member")
        seen.add(row.filename)


def bootstrap(tools,wheels,tool_root):
    tool_root.mkdir(exist_ok=False)
    for name,row in tools.items():
        with zipfile.ZipFile(wheels[name]) as archive:
            safe_archive(archive)
            for member in archive.infolist():
                path=tool_root/PurePosixPath(member.filename)
                if not member.is_dir() and path.exists():raise ValueError("Overlapping tool wheel files")
            archive.extractall(tool_root)
    sys.path.insert(0,str(tool_root))
    import packaging,installer
    if not all(Path(module.__file__).resolve().is_relative_to(tool_root) for module in (packaging,installer)):
        raise ValueError("Did not select the verified official tools")
    rows={normalize(d.metadata["Name"]):d.version for d in importlib.metadata.distributions(path=[str(tool_root)])}
    if rows!=TOOL_VERSIONS:raise ValueError("Actual PyPA tool inventory differs")
    return rows


def metadata_proof(row,wheel,group,environment,accepted_tags):
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.utils import parse_wheel_filename
    from installer.sources import WheelFile
    filename=wheel_identity(row)
    name,version,_,tags=parse_wheel_filename(filename)
    if normalize(name)!=row["name"] or str(version)!=row["version"] or not tags.intersection(accepted_tags):
        raise ValueError("Exact locked wheel incompatible with the actual interpreter")
    with zipfile.ZipFile(wheel) as archive:
        safe_archive(archive)
        names=[x for x in archive.namelist() if x.endswith(".dist-info/METADATA")]
        if len(names)!=1:raise ValueError("Expected one actual wheel metadata identity")
        raw=archive.read(names[0]);meta=email.message_from_bytes(raw)
        notices={x:hashlib.sha256(archive.read(x)).hexdigest() for x in archive.namelist() if not x.endswith('/') and any(word in PurePosixPath(x).name.lower() for word in ('license','notice','copying'))}
    if normalize(meta["Name"])!=row["name"] or meta["Version"]!=row["version"] or not notices:
        raise ValueError("Wheel name, version or license material differs")
    if meta.get("Requires-Python") and not SpecifierSet(meta["Requires-Python"]).contains(environment["python_full_version"]):
        raise ValueError("Wheel does not support actual Python")
    dependencies=set()
    for raw in meta.get_all("Requires-Dist",[]):
        r=Requirement(raw)
        if r.marker and not r.marker.evaluate(environment={**environment,"extra":""}):continue
        name=normalize(r.name)
        if r.url or r.extras or name not in group or not r.specifier.contains(group[name]["version"],prereleases=True):
            raise ValueError("Actual active wheel dependency not in the exact locked closure: "+row["name"])
        dependencies.add(name)
    with WheelFile.open(wheel) as item:item.validate_record(validate_contents=True)
    return {"name":row["name"],"version":row["version"],"file":filename,"sha256":row["sha256"],"size":row["size"],"dependencies":sorted(dependencies),"licenseFiles":notices}


def closure(apps,roots,proofs):
    visited=set();todo=list(roots)
    while todo:
        n=todo.pop()
        if n in visited:continue
        if n not in apps or n not in proofs:raise ValueError("Missing active locked edge")
        visited.add(n);todo.extend(proofs[n]["dependencies"])
    if visited!=set(apps):raise ValueError("Actual active dependency closure differs from requirements")


def materialize(wheels,target,interpreter):
    from installer import install
    from installer.destinations import SchemeDictionaryDestination
    from installer.sources import WheelFile
    target.mkdir(exist_ok=False)
    for wheel in wheels:
        # pip --target's original import root and bin layout, not a new venv.
        dest=SchemeDictionaryDestination({"purelib":str(target),"platlib":str(target),"scripts":str(target/"bin"),"data":str(target),"headers":str(target/"include")},interpreter,"posix",bytecode_optimization_levels=())
        with WheelFile.open(wheel) as src:
            src.validate_record(validate_contents=True)
            install(src,dest,{"INSTALLER":b"installer\n"})


def installed_inventory(target,expected):
    import base64
    distributions=list(importlib.metadata.distributions(path=[str(target)]));actual={};covered=set()
    for d in distributions:
        name=normalize(d.metadata["Name"])
        if name in actual or d.files is None:raise ValueError("Duplicate or missing installed distribution RECORD")
        actual[name]=d.version
        for row in d.files:
            p=d.locate_file(row)
            if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(target):raise ValueError("Installed RECORD path escaped or is missing")
            rel=p.relative_to(target).as_posix();covered.add(rel)
            if row.hash:
                if row.hash.mode!="sha256" or base64.urlsafe_b64encode(hashlib.sha256(p.read_bytes()).digest()).decode().rstrip('=')!=row.hash.value:
                    raise ValueError("Installed file differs from generated RECORD")
                if row.size!=p.stat().st_size:raise ValueError("Installed file length differs from RECORD")
            elif not rel.endswith('.dist-info/RECORD'):raise ValueError("Missing installed file integrity")
    if actual!=expected or len(distributions)!=len(expected):raise ValueError("Actual installed distribution set differs")
    physical={p.relative_to(target).as_posix():file_sha(p) for p in target.rglob('*') if p.is_file()}
    if set(physical)!=covered:raise ValueError("Extra or missing installed physical file")
    return {"versions":actual,"files":physical}


def main():
    if sys.platform!="linux" or sys.version_info[:2]!=(3,13) or platform.machine()!="x86_64":raise ValueError("Expected pinned Linux CPython3.13/amd64")
    lock,req,roots_raw=[Path(n).read_bytes() for n in ("requirements-wheels.json","requirements.txt","requirements.in")]
    apps,tools,roots=load_lock(lock,req,roots_raw)
    work=Path('/opt/agent-build-tools');target=Path('/opt/requirements');work.mkdir(exist_ok=False)
    cache=work/'wheels';cache.mkdir();tool_root=work/'tool-root'
    tool_wheels={n:wheel_fetch(r,cache) for n,r in tools.items()};bootstrap(tools,tool_wheels,tool_root)
    from packaging.tags import sys_tags
    from packaging.markers import default_environment
    tags=set(sys_tags());env=default_environment()
    if not any(t.platform.startswith('musllinux_') and t.platform.endswith('_x86_64') for t in tags):raise ValueError("Exact musllinux build ABI not present")
    tool_proof={n:metadata_proof(r,tool_wheels[n],tools,env,tags) for n,r in tools.items()}
    app_wheels={n:wheel_fetch(r,cache) for n,r in apps.items()};app_proof={n:metadata_proof(r,app_wheels[n],apps,env,tags) for n,r in apps.items()};closure(apps,roots,app_proof)
    materialize(app_wheels.values(),target,sys.executable)
    actual=installed_inventory(target,{n:r['version'] for n,r in apps.items()})
    subprocess.run([sys.executable,'-I','-S','-B','-c',"import sys; sys.path.insert(0,'/opt/requirements'); import pydantic_core,fastapi,httpx,uvicorn; print('Actual runtime imports passed')"],check=True)
    if MAINTAINED_EVIDENCE is None:raise ValueError('Missing actual maintained source companion')
    report={'maintainedSourceCompanion':MAINTAINED_EVIDENCE,'sourceLockSha256':file_sha(Path('requirements-wheels.json')),'environment':env,'tools':tool_proof,'wheels':app_proof,'installed':actual,'downloads':DOWNLOAD_EVENTS}
    with (work/'installer-inputs.json').open('x',encoding='utf8') as f:json.dump(report,f,sort_keys=True,indent=2)
    print('Actual original Python target:',len(actual['versions']),'packages',len(actual['files']),'files; official build tools:',len(tools),flush=True)


if __name__=='__main__':main()
