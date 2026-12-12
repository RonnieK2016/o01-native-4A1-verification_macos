import argparse, hashlib, json, os, pathlib, platform, shutil, subprocess, tarfile, urllib.request, datetime, re, sys
P=pathlib.Path

def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--out',required=True); ap.add_argument('--readelf'); a=ap.parse_args()
    out=P(a.out).resolve(); out.mkdir(parents=True,exist_ok=False)
    m=json.loads(P(__file__).with_name('manifest.json').read_text()); rows=[]
    def record(name,status,detail):
        rows.append(dict(name=name,status=status,detail=str(detail))); print(status,name,flush=True)
        (out/'results.json').write_text(json.dumps(rows,indent=2))
    def download(name,url,expected=None):
        p=out/name
        try:
            with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'O01-verifier'}),timeout=90) as r, p.open('wb') as f: shutil.copyfileobj(r,f)
            actual=sha(p); ok=expected is None or actual==expected
            record(name,'PASS' if ok and expected else 'COLLECTED' if ok else 'FAIL',f'url={url}; expected={expected}; actual={actual}')
            return p if ok else None
        except Exception as e: record(name,'FAIL',repr(e)); return None
    def cmd(name,args):
        try:
            exe=shutil.which(args[0]) or (args[0] if P(args[0]).is_file() else None)
            if not exe: record(name,'BLOCKED','tool unavailable: '+args[0]); return None
            # Windows SDK wrappers are trusted local tools, not downloaded commands.
            argv=[exe,*args[1:]]
            if os.name=='nt' and exe.lower().endswith(('.bat','.cmd')): argv=['cmd.exe','/d','/c',*argv]
            r=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180,encoding='utf-8',errors='replace')
            (out/(name+'.txt')).write_text(r.stdout,encoding='utf-8'); record(name,'COLLECTED' if r.returncode==0 else 'FAIL',f'exit={r.returncode}; {argv}'); return r.stdout if r.returncode==0 else None
        except Exception as e: record(name,'FAIL',repr(e)); return None
    (out/'environment.json').write_text(json.dumps(dict(platform=platform.platform(),machine=platform.machine(),python=sys.version,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),sdk={k:os.environ.get(k) for k in ['ANDROID_HOME','ANDROID_SDK_ROOT','JAVA_HOME','FLUTTER_ROOT','ImageOS','ImageVersion','RUNNER_ARCH']}),indent=2))
    shutil.copyfile(P(__file__).with_name('manifest.json'),out/'manifest.json')
    shutil.copyfile(__file__,out/'verify.py')
    base='https://github.com/simolus3/sqlite3.dart/releases/download/'+m['tag']+'/'
    pkg=download('sqlite3-3.6.0.tar.gz','https://pub.dev/api/archives/sqlite3-3.6.0.tar.gz',m['package_sha256'])
    release=download('release.json','https://api.github.com/repos/simolus3/sqlite3.dart/releases/tags/'+m['tag'])
    if release:
        try:
            data=json.loads(release.read_text()); remote={x['name']:x.get('digest') for x in data['assets']}
            for n,h in m['assets'].items(): record('publisher:'+n,'PASS' if remote.get(n)=='sha256:'+h else 'FAIL',remote.get(n))
        except Exception as e: record('publisher inventory','FAIL',repr(e))
    sources={}
    if pkg:
        with tarfile.open(pkg) as t:
            for f in t.getmembers():
                if f.isfile() and f.name.endswith(('.dart','.yaml','.md')) and f.size<5_000_000:
                    sources[f.name]=t.extractfile(f).read().decode('utf-8',errors='replace')
        for n,h in m['assets'].items():
            hits=[{'file':k,'line':i+1,'text':line.strip()} for k,v in sources.items() if k.endswith('.dart') for i,line in enumerate(v.splitlines()) if h in line.lower()]
            record('embedded:'+n,'REVIEW' if hits else 'BLOCKED',json.dumps(hits))
        # Preserve source context for independent mapping review, not merely digest occurrence.
        (out/'hook-source.json').write_text(json.dumps({k:v for k,v in sources.items() if 'hook/' in k or any(h in v.lower() for h in m['assets'].values())},indent=2))
    for n,h in m['assets'].items():
        p=download(n,base+n,h)
        if not p: continue
        if n.endswith('.so'):
            s=cmd(n+'-elf',[a.readelf or 'llvm-readelf','-h','-l','-d','-W',str(p)])
            if s:
                aligns=[int(x.split()[-1],16) for x in s.splitlines() if re.match(r'^\s*LOAD\s',x)]
                record(n+'-16k','PASS' if aligns and min(aligns)>=16384 else 'FAIL',aligns)
                record(n+'-architecture','REVIEW','Inspect ELF Machine, class, dependencies and deployment metadata')
        elif platform.system()=='Darwin':
            for suffix,args in [('file',['file']),('arch',['lipo','-info']),('link',['otool','-L']),('build',['xcrun','vtool','-show-build'])]: cmd(n+'-'+suffix,args+[str(p)])
            record(n+'-platform','REVIEW','Inspect architecture, LC_BUILD_VERSION platform/minos and linkage')
        else: record(n+'-macho','DEFERRED','macOS inspection required')
    for n,args in [('flutter',['flutter','--version','--machine']),('dart',['dart','--version']),('java',['java','-version']),('adb',['adb','version']),('sdkmanager',['sdkmanager','--list_installed'])]: cmd(n,args)
    if platform.system()=='Darwin':
        for n,args in [('xcode',['xcodebuild','-version']),('sdks',['xcodebuild','-showsdks']),('simulators',['xcrun','simctl','list','devices','available','-j'])]: cmd(n,args)
    record('compatibility','REVIEW','Inventory only; compare exact Flutter 3.50.3 / Dart 3.14.3 and toolchain requirements. No builds performed.')
    return 1 if any(r['status']=='FAIL' for r in rows) else 2 if any(r['status'] in ('BLOCKED','REVIEW','DEFERRED') for r in rows) else 0
if __name__=='__main__': sys.exit(main())
