"""Pinned local-input builder. No device, installer or implicit workspace path.

Builder plumbing follows the sibling Pilot Fork modules (MIT), while the
precapture adaptation retains the donor research-only noncommercial license.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

STOCK_SHA256=('2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b',
              'f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428')
sha=lambda data:hashlib.sha256(data).hexdigest()
file_sha=lambda path:sha(Path(path).read_bytes())
MODULE_STEM='PCAP'
MODULE_FILENAME=MODULE_STEM+'.so'
CONFIG_PATH='pilot/modules/'+MODULE_STEM+'/config.txt'

def card_path_is_83(path):
    return all(re.fullmatch(r'[A-Za-z0-9_]{1,8}(?:\.[A-Za-z0-9_]{1,3})?', part)
               for part in path.split('/'))

class Build:
    def __init__(self,here,argv=None):
        if not __debug__:raise RuntimeError('Do not use python -O: generator invariants must remain enabled')
        self.here=Path(here).resolve();self.repo=self.here.parents[1]
        p=argparse.ArgumentParser(description='Build the fixed A7C II 2.01 pre-capture module locally; no camera I/O')
        p.add_argument('--ap',type=Path,required=True,help='Unmodified 2.01 appFw.so')
        p.add_argument('--cp',type=Path,required=True,help='Unmodified 2.01 CPAPP-B.BIN')
        p.add_argument('--tools-source',type=Path,required=True,help='Pinned cjryrx/a7c2-precapture checkout (not a7c2-tools)')
        p.add_argument('--zig',required=True,help='Zig 0.14.1 executable; Linux path when using WSL')
        p.add_argument('--wsl-distro');p.add_argument('--wsl-user')
        p.add_argument('--out',type=Path,default=self.here/'build')
        p.add_argument('--verify-host',action='store_true',help='Build/load host variant and exercise API failure fixtures')
        p.add_argument('--verify-native',action='store_true',help='Execute relocated ARM/A64 payloads with Unicorn stubs')
        self.args=p.parse_args(argv)
        if self.args.wsl_user and not self.args.wsl_distro:p.error('--wsl-user requires --wsl-distro')
        self.out=self.args.out.resolve();self.private=self.out/'private'
        self.tools=self.args.tools_source.resolve(strict=True)
        self.ap_path=self.args.ap.resolve(strict=True);self.cp_path=self.args.cp.resolve(strict=True)
        if self.out.is_relative_to(self.tools) or any(x.is_relative_to(self.out) for x in (self.here,self.tools,self.ap_path,self.cp_path)):
            raise ValueError('Output must not overwrite or contain source/input directories')
        if self.out.is_relative_to(self.repo) and not self.out.is_relative_to(self.here/'build'):
            raise ValueError('Inside this repository, use only this module ignored build/ directory')
        self.ap,self.cp=self.ap_path.read_bytes(),self.cp_path.read_bytes()
        for path,raw,expected in zip((self.ap_path,self.cp_path),(self.ap,self.cp),STOCK_SHA256):
            if sha(raw)!=expected:raise ValueError('Unsupported stock component SHA-256: '+str(path))
        self.lock=json.loads((self.here/'upstream-lock.json').read_text(encoding='utf-8'))
        for name,expected in self.lock['files'].items():
            path=(self.tools/name).resolve(strict=True)
            if not path.is_relative_to(self.tools) or file_sha(path)!=expected:
                raise ValueError('Pinned upstream source mismatch: '+name)
        self.prefix=['wsl.exe','-d',self.args.wsl_distro] if self.args.wsl_distro else []
        if self.args.wsl_user:self.prefix+=['-u',self.args.wsl_user]
        if self.prefix:self.prefix+=['--']
        version=subprocess.run([*self.prefix,self.args.zig,'version'],capture_output=True,check=True,timeout=30).stdout.decode('ascii').strip()
        if version!='0.14.1':raise ValueError('This recipe pins Zig 0.14.1; found '+version)
        if self.prefix:
            self.compiler_sha=subprocess.run([*self.prefix,'sha256sum',self.args.zig],capture_output=True,check=True,timeout=30).stdout.decode('ascii').split()[0]
        else:self.compiler_sha=file_sha(self.args.zig)
        config=self.out/CONFIG_PATH
        if config.exists() and config.read_bytes()!=b'{"mode":"audit"}\n':
            raise ValueError('Existing non-audit output; choose a fresh --out directory')
        self.private.mkdir(parents=True,exist_ok=True);self.commands=[]
    def path(self,path):
        path=Path(path).resolve()
        if not self.args.wsl_distro:return str(path)
        if len(path.drive)!=2 or path.drive[1]!=':':raise ValueError('WSL compilation needs a local drive path')
        return '/mnt/'+path.drive[0].lower()+'/'+path.as_posix()[3:]
    def compile_args(self,args,output):
        output=Path(output);output.parent.mkdir(parents=True,exist_ok=True)
        if not output.resolve().is_relative_to(self.out):raise ValueError('Compiler output escaped --out')
        cache={'ZIG_GLOBAL_CACHE_DIR':self.path(self.private/'zig-global'),'ZIG_LOCAL_CACHE_DIR':self.path(self.private/'zig-local')}
        env=os.environ.copy();env.update(cache)
        prefix=[*self.prefix,'env',*(k+'='+v for k,v in cache.items())] if self.prefix else []
        cmd=[*prefix,self.args.zig,'cc',*args,'-o',self.path(output)]
        result=subprocess.run(cmd,capture_output=True,timeout=180,env=env)
        if result.returncode:raise RuntimeError(result.stdout.decode(errors='replace')+result.stderr.decode(errors='replace'))
        report=dict(command=cmd,sha256=file_sha(output),bytes=output.stat().st_size,output=str(output))
        self.commands.append(report);return report
    def finish(self,details):
        runtime=self.out/'pilot';config=self.out/CONFIG_PATH;config.parent.mkdir(parents=True,exist_ok=True)
        config.write_bytes(b'{"mode":"audit"}\n')
        (runtime/'modules.txt').write_bytes((json.dumps({'modules':[MODULE_FILENAME]},separators=(',',':'))+'\n').encode('ascii'))
        (self.out/'config.apply.txt').write_bytes(b'{"mode":"apply"}\n')
        sources={p.relative_to(self.here).as_posix():file_sha(p) for p in self.here.rglob('*') if p.is_file()
                 and not any(x in ('build','private','__pycache__') for x in p.relative_to(self.here).parts)
                 and not p.is_relative_to(self.out)}
        report=dict(schema='pilot-module-local-build/1',stem=MODULE_STEM,source_module='pilot_precapture',compiler='Zig 0.14.1',compiler_sha256=self.compiler_sha,
                    stock_inputs={str(self.ap_path):STOCK_SHA256[0],str(self.cp_path):STOCK_SHA256[1]},upstream_source=str(self.tools),
                    upstream_commit=self.lock['commit'],sources=sources,
                    sdk_inputs={n:file_sha(self.repo/'patch'/n) for n in ('pilot.h','pilot_model.h')},
                    private_generated={p.relative_to(self.private).as_posix():file_sha(p) for p in self.private.rglob('*') if p.is_file()
                                       and not any(x in ('zig-global','zig-local') for x in p.relative_to(self.private).parts)},
                    commands=self.commands,details=details,default_mode='audit',camera_io=False,qemu=False)
        (self.out/'build.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        # Explicitly enumerate package files: stale files in --out never enter it.
        names=('pilot/modules.txt','pilot/'+MODULE_FILENAME,CONFIG_PATH)
        assert all(card_path_is_83(name) for name in names)
        assert card_path_is_83('pilot/modules/'+MODULE_STEM+'/state.txt')
        entries={n:(self.out/n).read_bytes() for n in names}
        entries.update({'source/'+n:(self.here/n).read_bytes() for n in sources})
        entries['SHA256SUMS']=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(entries.items())).encode('ascii')
        archive=self.out/'pilot_precapture.zip'
        with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
            for n,b in sorted(entries.items()):
                info=zipfile.ZipInfo(n,(2026,12,4,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
                z.writestr(info,b)
        with zipfile.ZipFile(archive) as z:
            assert set(z.namelist())==set(entries)
            assert all(z.read(n)==b for n,b in entries.items())
        print(json.dumps(dict(module_sha256=file_sha(runtime/MODULE_FILENAME),module_bytes=(runtime/MODULE_FILENAME).stat().st_size,
                             zip=str(archive),zip_sha256=file_sha(archive),camera_io=False),indent=2))
        return report
