/*
Read-only public legal evidence collector for the single isolated scanner
build. Design preview, not compiled or executed here.

Uses only the official Go standard library already present in the scanner
build. Reads the actual module cache after the unmodified binary build and
mod verify. Writes candidate public notice bytes and exact source inventory
to a new private stage directory; no network, no tool execution, no archive
extraction and no publication. Legal review is a later mandatory guard.
*/
package main

import (
    "archive/zip"
    "archive/tar"
    "compress/gzip"
    "bufio"
    "crypto/sha256"
    "debug/buildinfo"
    "debug/elf"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "path"
    "path/filepath"
    "regexp"
    "sort"
    "strings"
    "syscall"
)

const expectedBinary = "46af8d7b0ecfcd274103e29e90a935e862bf9707159f8faee8219e4763021e52"
const expectedProjection = "811abe8b8b16c069e2cf8995c59f0d086059220d10d13a2b381455f7b93807dc"
const maxZip int64 = 512 * 1024 * 1024
const goArchiveSHA = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
const goArchiveSize int64 = 70771336
const maxUnpacked int64 = 512 * 1024 * 1024
const maxNotice int64 = 8 * 1024 * 1024
const totalNoticeLimit int64 = 96 * 1024 * 1024

var moduleName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._~+/-]{0,299}$")
var moduleVersion = regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+([-+][A-Za-z0-9.+-]+)?$")
var moduleCacheRoot = regexp.MustCompile("^/mods/actual-[a-f0-9]{64}$")

type module struct {
    Module string `json:"module"`
    Version string `json:"version"`
    H1 string `json:"h1"`
}
type expected struct {
    Schema int `json:"schema"`
    BinarySHA256 string `json:"binarySHA256"`
    OriginBuildInfoSHA256 string `json:"originBuildInfoSHA256"`
    Scope string `json:"scope"`
    Modules []module `json:"modules"`
}
type notice struct {
    Path string `json:"path"`
    Bytes int64 `json:"bytes"`
    SHA string `json:"sha256"`
}
type sourceRequest struct {
    module
    ArchiveSHA256 string `json:"archiveSHA256"`
    Destination string `json:"destination"`
}
type proof struct {
    module
    ArchiveBytes int64 `json:"archiveBytes"`
    ArchiveSHA256 string `json:"archiveSHA256"`
    AllCRCAndH1Verified bool `json:"allCRCAndH1Verified"`
    RegularFiles int `json:"regularFiles"`
    UnpackedBytes int64 `json:"unpackedBytes"`
    LicenseCandidates []notice `json:"licenseCandidates"`
    LegalScopeReviewed bool `json:"legalScopeReviewed"`
}

var privateFailureStage = "entry"

func need(ok bool) {
    if !ok { panic("public module legal evidence rejected") }
}
func must(e error) { need(e == nil) }

func validH1(x string) bool {
    if !strings.HasPrefix(x,"h1:") { return false }
    b,e:=base64.StdEncoding.DecodeString(x[3:])
    return e==nil && len(b)==32 && base64.StdEncoding.EncodeToString(b)==x[3:]
}
func cleanRelative(x string) bool {
    if x=="" || len(x)>800 || path.IsAbs(x) || path.Clean(x)!=x || strings.ContainsAny(x,"\\:\x00\n\r") { return false }
    for _,p:=range strings.Split(x,"/") { if p=="" || p=="." || p==".." { return false } }
    for _,r:=range x { if r<32 || r==127 {return false} }
    return true
}
func validModule(x module) bool {
    return moduleName.MatchString(x.Module) && cleanRelative(x.Module) &&
        strings.Contains(strings.Split(x.Module,"/")[0],".") && moduleVersion.MatchString(x.Version) && validH1(x.H1)
}
func escaped(x string) string {
    var b strings.Builder
    for _,r:=range x {
        if r>='A' && r<='Z' {b.WriteRune('!');b.WriteRune(r-'A'+'a')} else {b.WriteRune(r)}
    }
    return b.String()
}
func canonicalFile(p string, max int64) (*os.File, os.FileInfo) {
    need(filepath.IsAbs(p) && filepath.Clean(p)==p)
    resolved,e:=filepath.EvalSymlinks(p);must(e);need(resolved==p)
    st,e:=os.Lstat(p);must(e);need(st.Mode().IsRegular() && st.Size()>0 && st.Size()<=max)
    sys,ok:=st.Sys().(*syscall.Stat_t);need(ok && sys.Nlink==1)
    fd,e:=syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0);must(e)
    f:=os.NewFile(uintptr(fd),p);need(f!=nil)
    current,e:=f.Stat();must(e);need(os.SameFile(st,current) && st.Size()==current.Size() && st.ModTime()==current.ModTime())
    return f,st
}
func sameAfter(f *os.File, before os.FileInfo, p string) {
    st,e:=f.Stat();must(e);named,e:=os.Lstat(p);must(e)
    need(st.Mode().IsRegular() && named.Mode().IsRegular() && os.SameFile(before,st) && os.SameFile(before,named) &&
         before.Size()==st.Size() && before.Size()==named.Size() && before.ModTime()==st.ModTime() && before.ModTime()==named.ModTime())
    sys,ok:=st.Sys().(*syscall.Stat_t);need(ok && sys.Nlink==1)
    resolved,e:=filepath.EvalSymlinks(p);must(e);need(resolved==p)
}
func rawSHA(f *os.File, size int64) string {
    _,e:=f.Seek(0,io.SeekStart);must(e)
    h:=sha256.New();n,e:=io.Copy(h,io.LimitReader(f,size+1));must(e);need(n==size)
    return hex.EncodeToString(h.Sum(nil))
}
func noticeCandidate(rel string) bool {
    parts:=strings.Split(strings.ToLower(rel),"/")
    for _,p:=range parts[:len(parts)-1] {if p=="licenses" {return true}}
    name:=parts[len(parts)-1]
    for _,p:=range []string{"license","licence","copying","notice","copyright","authors","patents","third-party","third_party"} {
        if strings.HasPrefix(name,p) {return true}
    }
    return false
}
func freshNotice(root,relative string, value []byte) {
    need(cleanRelative(relative));target:=filepath.Join(root,filepath.FromSlash(relative))
    rel,e:=filepath.Rel(root,target);must(e);need(rel!=".." && !strings.HasPrefix(rel,"../"))
    must(os.MkdirAll(filepath.Dir(target),0700))
    resolved,e:=filepath.EvalSymlinks(filepath.Dir(target));must(e);need(resolved==filepath.Dir(target))
    out,e:=os.OpenFile(target,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);must(e)
    n,e:=out.Write(value);must(e);need(n==len(value));must(out.Close())
}
func sourceKey(m module) string {return m.Module+"@"+m.Version}
func requestPath(m module) string {
    if m.Module=="github.com/aquasecurity/trivy" && m.Version=="v0.77.0" {
        return "source/root/upstream-trivy-and-maintenance/original-trivy-module.zip"
    }
    return "source/modules/"+m.Module+"/"+m.Version+"/module.zip"
}
func copyActualRequiredArchive(stage string, req sourceRequest, m module, f *os.File, size int64, actualSHA string) {
    need(req.module==m && req.ArchiveSHA256==actualSHA && req.Destination==requestPath(m) && cleanRelative(req.Destination))
    p:=filepath.Join(stage,filepath.FromSlash(req.Destination))
    must(os.MkdirAll(filepath.Dir(p),0700))
    resolved,e:=filepath.EvalSymlinks(filepath.Dir(p));must(e);need(resolved==filepath.Dir(p))
    _,e=f.Seek(0,io.SeekStart);must(e)
    out,e:=os.OpenFile(p,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);must(e)
    h:=sha256.New();n,e:=io.Copy(io.MultiWriter(out,h),io.LimitReader(f,size+1));must(e);must(out.Close())
    need(n==size && hex.EncodeToString(h.Sum(nil))==actualSHA)
}
func archiveProof(cache,stage string,m module,totalNotice *int64,requests map[string]sourceRequest) proof {
    privateFailureStage = "module-input-identity"
    need(validModule(m))
    filename:=filepath.Join(cache,"cache","download",filepath.FromSlash(escaped(m.Module)),"@v",escaped(m.Version)+".zip")
    relative,e:=filepath.Rel(cache,filename);must(e);need(relative!=".." && !strings.HasPrefix(relative,"../"))
    f,before:=canonicalFile(filename,maxZip);defer f.Close()
    privateFailureStage = "module-zip-identity"
    archiveSHA:=rawSHA(f,before.Size())
    z,e:=zip.NewReader(f,before.Size());must(e);need(len(z.File)>0 && len(z.File)<=250000)
    prefix:=m.Module+"@"+m.Version+"/"
    rows:=map[string]string{}; notices:=[]notice{}; var total int64
    for _,entry:=range z.File {
        privateFailureStage = "module-zip-entry"
        need(strings.HasPrefix(entry.Name,prefix) && entry.Mode().IsRegular())
        rel:=strings.TrimPrefix(entry.Name,prefix);need(cleanRelative(rel))
        _,duplicate:=rows[entry.Name];need(!duplicate && entry.UncompressedSize64<=uint64(maxUnpacked))
        declared:=int64(entry.UncompressedSize64);total+=declared;need(total<=maxUnpacked)
        privateFailureStage = "module-entry-crc"
        in,e:=entry.Open();must(e);hash:=sha256.New()
        if noticeCandidate(rel) {
            need(declared<=maxNotice)
            data,e:=io.ReadAll(io.LimitReader(in,declared+1));must(e);need(int64(len(data))==declared)
            _,e=hash.Write(data);must(e);value:=hex.EncodeToString(hash.Sum(nil))
            *totalNotice+=declared;need(*totalNotice<=totalNoticeLimit)
            privateFailureStage = "module-notice-write"
            freshNotice(stage,"licenses/modules/"+m.Module+"/"+m.Version+"/"+rel,data)
            notices=append(notices,notice{rel,declared,value})
            rows[entry.Name]=value
        } else {
            n,e:=io.Copy(hash,io.LimitReader(in,declared+1));must(e);need(n==declared)
            rows[entry.Name]=hex.EncodeToString(hash.Sum(nil))
        }
        must(in.Close())
    }
    privateFailureStage = "module-h1"
    names:=make([]string,0,len(rows));for x:=range rows {names=append(names,x)};sort.Strings(names)
    hash:=sha256.New();for _,name:=range names {_,e=fmt.Fprintf(hash,"%s  %s\n",rows[name],name);must(e)}
    need("h1:"+base64.StdEncoding.EncodeToString(hash.Sum(nil))==m.H1)
    sort.Slice(notices,func(i,j int)bool{return notices[i].Path<notices[j].Path})
    if request,ok:=requests[sourceKey(m)];ok {
        // Only a previously independently reviewed exact source obligation
        // may materialize source. No source request means no source ZIP copy.
        privateFailureStage = "module-reviewed-source-copy"
        copyActualRequiredArchive(stage,request,m,f,before.Size(),archiveSHA)
        delete(requests,sourceKey(m))
    }
    privateFailureStage = "module-same-file"
    sameAfter(f,before,filename)
    return proof{m,before.Size(),archiveSHA,true,len(names),total,notices,false}
}
func actualLinked(binary string,want []module) {
    privateFailureStage = "binary-file-identity"
    f,st:=canonicalFile(binary,maxZip);need(rawSHA(f,st.Size())==expectedBinary)
    // Read physical ELF headers and Go metadata through the same exact
    // descriptor. Collection-only never runs the binary; its original version probe is deferred to independent tool clearance.
    privateFailureStage = "binary-elf-identity"
    efile,e:=elf.NewFile(f);must(e)
    need(efile.Class==elf.ELFCLASS64 && efile.Data==elf.ELFDATA2LSB && efile.Machine==elf.EM_X86_64 &&
         (efile.Type==elf.ET_EXEC || efile.Type==elf.ET_DYN))
    executableEntry:=false
    for _,ph:=range efile.Progs {
        need(ph.Type!=elf.PT_INTERP && ph.Type!=elf.PT_DYNAMIC && ph.Off<=uint64(st.Size()) &&
             ph.Filesz<=uint64(st.Size())-ph.Off && ph.Filesz<=ph.Memsz)
        if ph.Type==elf.PT_LOAD && ph.Flags&elf.PF_X!=0 && efile.Entry>=ph.Vaddr && efile.Entry-ph.Vaddr<ph.Filesz {executableEntry=true}
    }
    need(executableEntry);must(efile.Close())
    privateFailureStage = "binary-build-info"
    b,e:=buildinfo.Read(f);must(e);need(b.GoVersion=="go1.27.5")
    sameAfter(f,st,binary);must(f.Close())
    privateFailureStage = "binary-linked-roster"
    all:=make([]module,0,len(b.Deps))
    for _,d:=range b.Deps {need(d.Replace==nil);x:=module{d.Path,d.Version,d.Sum};need(validModule(x));all=append(all,x)}
    sort.Slice(all,func(i,j int)bool{return all[i].Module<all[j].Module})
    need(len(all)==378 && len(want)==378)
    for i,m:=range all {need(m==want[i]);if i>0 {need(all[i-1].Module!=m.Module)}}
}
type roleNotice struct {
    Role string `json:"role"`
    notice
}
func goLegalCandidates(destination string,totalNotice *int64) []roleNotice {
    privateFailureStage = "go-archive-identity"
    const origin="/work/go.tar.gz"
    f,st:=canonicalFile(origin,goArchiveSize)
    defer f.Close()
    need(st.Size()==goArchiveSize && rawSHA(f,st.Size())==goArchiveSHA)
    _,e:=f.Seek(0,io.SeekStart);must(e)
    gz,e:=gzip.NewReader(f);must(e)
    t:=tar.NewReader(gz);rows:=[]roleNotice{};names:=map[string]bool{};var total int64
    for {
        privateFailureStage = "go-archive-header"
        header,e:=t.Next()
        if e==io.EOF {break};must(e)
        name:=strings.TrimSuffix(header.Name,"/")
        need((name=="go" || strings.HasPrefix(name,"go/")) && !names[name])
        names[name]=true
        if name=="go" {need(header.Typeflag==tar.TypeDir);continue}
        rel:=strings.TrimPrefix(name,"go/");need(cleanRelative(rel) && header.Size>=0)
        total+=header.Size;need(total<=768*1024*1024)
        rootName:=strings.ToLower(rel)
        selected:=(strings.HasPrefix(rel,"src/") && noticeCandidate(rel)) ||
          rootName=="license" || rootName=="patents" || rootName=="authors" || rootName=="contributors" || rootName=="notice"
        if !selected {continue}
        privateFailureStage = "go-notice-kind"
        // The exact official 1.27.5 archive contains two selected, empty
        // directories. They are containers, not notice files. Their actual
        // regular notice descendants are still visited by this same loop.
        if header.Typeflag==tar.TypeDir {
            need(header.Size==0 &&
                (rel=="src/cmd/vendor/github.com/google/pprof/third_party" ||
                 rel=="src/internal/copyright"))
            continue
        }
        need(header.Typeflag==tar.TypeReg || header.Typeflag==tar.TypeRegA)
        privateFailureStage = "go-notice-size"
        need(header.Size>0 && header.Size<=maxNotice)
        data,e:=io.ReadAll(io.LimitReader(t,header.Size+1));must(e);need(int64(len(data))==header.Size)
        privateFailureStage = "go-notice-physical"
        target:=filepath.Join("/opt/go",filepath.FromSlash(rel))
        physical,fileInfo:=canonicalFile(target,maxNotice)
        need(fileInfo.Size()==header.Size)
        fileSHA:=rawSHA(physical,fileInfo.Size());sameAfter(physical,fileInfo,target);must(physical.Close())
        h:=sha256.Sum256(data);value:=hex.EncodeToString(h[:]);need(value==fileSHA)
        role:="go-standard-library"
        if strings.HasPrefix(rel,"src/vendor/") || strings.HasPrefix(rel,"src/cmd/vendor/") {role="actual-embedded-go-vendor"}
        *totalNotice+=header.Size;need(*totalNotice<=totalNoticeLimit)
        privateFailureStage = "go-notice-write"
        freshNotice(destination,"licenses/root/"+role+"/"+rel,data)
        rows=append(rows,roleNotice{role,notice{rel,header.Size,value}})
    }
    // Complete the gzip stream so its actual checksum is checked, even after
    // the tar end markers. No extraction from the official Go archive here.
    privateFailureStage = "go-archive-completion"
    tail,e:=io.Copy(io.Discard,io.LimitReader(gz,1024*1024+1));must(e);need(tail<=1024*1024);must(gz.Close())
    need(len(rows)>0);sameAfter(f,st,origin)
    sort.Slice(rows,func(i,j int)bool{if rows[i].Role==rows[j].Role{return rows[i].Path<rows[j].Path};return rows[i].Role<rows[j].Role})
    return rows
}
func publicModuleChangeInputs(destination string) []notice {
    privateFailureStage = "maintenance-lock-inputs"
    stem:="/opt/scanner/provenance/"
    actual:=[]struct{source,target string}{{"original-go.mod","original-go.mod"},{"original-go.sum","original-go.sum"},{"go.mod","maintained-go.mod"},{"go.sum","maintained-go.sum"}}
    out:=[]notice{}
    for _,x:=range actual {
        p:=stem+x.source
        f,st:=canonicalFile(p,4*1024*1024)
        data,e:=io.ReadAll(io.LimitReader(f,st.Size()+1));must(e);need(int64(len(data))==st.Size())
        sameAfter(f,st,p);must(f.Close())
        h:=sha256.Sum256(data);value:=hex.EncodeToString(h[:])
        if x.target=="original-go.mod" {need(value=="530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52")}
        rel:="source/modifications/root/upstream-trivy-and-maintenance/"+x.target
        freshNotice(destination,rel,data)
        out=append(out,notice{rel,st.Size(),value})
    }
    return out
}
func main() {
    defer func(){if recover()!=nil {fmt.Fprintln(os.Stderr,"public legal evidence collector failed:",privateFailureStage);os.Exit(1)}}()
    // Fixed future usage: exact build's root/cache/provenance path only.
    // Actual job authorization, source-review proof and risk preconditions
    // are required by the planned outer workflow, not granted by this code.
    need(len(os.Args)==5 || len(os.Args)==6)
    cache,binary,projection,destination:=os.Args[1],os.Args[2],os.Args[3],os.Args[4]
    need(moduleCacheRoot.MatchString(cache) &&
        binary=="/opt/scanner/bin/trivy" &&
        projection=="/usr/local/share/dot7/expected-public-linked-modules.json" &&
        destination=="/opt/scanner/provenance/dot7-public-legal-candidates")
    resolved,e:=filepath.EvalSymlinks(cache);must(e);need(resolved==cache)
    privateFailureStage = "projection-identity"
    pf,st:=canonicalFile(projection,256*1024);need(rawSHA(pf,st.Size())==expectedProjection)
    _,e=pf.Seek(0,io.SeekStart);must(e)
    var spec expected;dec:=json.NewDecoder(bufio.NewReader(pf));dec.DisallowUnknownFields();must(dec.Decode(&spec))
    var extra any;need(dec.Decode(&extra)==io.EOF)
    sameAfter(pf,st,projection);must(pf.Close())
    need(spec.Schema==1 && spec.BinarySHA256==expectedBinary && len(spec.Modules)==378)
    actualLinked(binary,spec.Modules)
    // No full arbitrary module cache copy; only candidate notice bytes and
    // typed source identities. Presence is not a legal approval or claim
    // that any corresponding-source obligation is satisfied.
    privateFailureStage = "reviewed-source-requests"
    requests:=map[string]sourceRequest{}
    if len(os.Args)==6 {
        // Optional, only when a future independently reviewed, source-pinned
        // actual legal roster explicitly requires exact corresponding ZIPs.
        expectedRequestsSHA:=os.Args[5]
        need(regexp.MustCompile("^[a-f0-9]{64}$").MatchString(expectedRequestsSHA))
        const rf="/usr/local/share/dot7/reviewed-source-requests.json"
        rfile,rst:=canonicalFile(rf,256*1024);need(rawSHA(rfile,rst.Size())==expectedRequestsSHA)
        _,e=rfile.Seek(0,io.SeekStart);must(e)
        var records []sourceRequest;rd:=json.NewDecoder(rfile);rd.DisallowUnknownFields();must(rd.Decode(&records))
        var extra any;need(rd.Decode(&extra)==io.EOF)
        sameAfter(rfile,rst,rf);must(rfile.Close())
        need(len(records)<=379);allowed:=map[string]module{}
        for _,m:=range spec.Modules {allowed[sourceKey(m)]=m}
        upstreamModule:=module{"github.com/aquasecurity/trivy","v0.77.0","h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="}
        allowed[sourceKey(upstreamModule)]=upstreamModule
        for _,request:=range records {
            k:=sourceKey(request.module);m,ok:=allowed[k];_,duplicate:=requests[k]
            need(ok && !duplicate && m==request.module && request.Destination==requestPath(m) &&
                 regexp.MustCompile("^[a-f0-9]{64}$").MatchString(request.ArchiveSHA256))
            requests[k]=request
        }
    }
    privateFailureStage = "private-destination"
    must(os.Mkdir(destination,0700));totalNotice:=int64(0)
    records:=make([]proof,0,len(spec.Modules))
    for _,m:=range spec.Modules {records=append(records,archiveProof(cache,destination,m,&totalNotice,requests))}
    upstream:=archiveProof(cache,destination,module{"github.com/aquasecurity/trivy","v0.77.0","h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="},&totalNotice,requests)
    privateFailureStage = "reviewed-source-completion"
    need(len(requests)==0)
    goNotices:=goLegalCandidates(destination,&totalNotice)
    changes:=publicModuleChangeInputs(destination)
    privateFailureStage = "private-candidate-write"
    output,e:=os.OpenFile(filepath.Join(destination,"module-source-candidates.json"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);must(e)
    must(json.NewEncoder(output).Encode(map[string]any{"scope":"private actual public legal candidates only; no legal or publication approval",
        "binarySHA256":expectedBinary,"projectionSHA256":expectedProjection,"actualLinkedModules":378,"physicalStaticELF":true,"noticeBytes":totalNotice,
        "allCRCAndH1Verified":true,"records":records,"upstreamTrivy":upstream,"officialGoArchiveSHA256":goArchiveSHA,
        "goSourceNoticeCandidates":goNotices,"publicModificationInputs":changes,"legalScopeReviewed":false}))
    must(output.Close())
}
