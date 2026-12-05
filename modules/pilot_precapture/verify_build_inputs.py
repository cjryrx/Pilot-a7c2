"""Targeted rejection checks for the new explicit-input builder; no compilation."""
from pathlib import Path
import argparse
import contextlib
import io
import json
import shutil
import tempfile
from types import SimpleNamespace
from unittest import mock
from build_support import Build,file_sha,CONFIG_PATH
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ap',type=Path,required=True);p.add_argument('--cp',type=Path,required=True)
    p.add_argument('--tools-source',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    args=p.parse_args();cases=[]
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp);bad=tmp/'bad-component';bad.write_bytes(b'not firmware')
        common=['--ap',str(args.ap),'--cp',str(args.cp),'--tools-source',str(args.tools_source),'--zig','never-executed','--out',str(tmp/'out')]
        def changed(key,value):
            values=list(common);values[values.index(key)+1]=str(value);return values
        def reject(name,values,version=False):
            with mock.patch('build_support.subprocess.run',return_value=SimpleNamespace(stdout=b'0.0.0\n')) as run:
                try:Build(HERE,values)
                except (ValueError,RuntimeError):pass
                else:raise AssertionError('Unexpectedly accepted '+name)
                assert run.call_count==(1 if version else 0),(name,run.call_count)
            cases.append(dict(name=name,status='PASS'))
        reject('wrong_ap_hash_before_tool',changed('--ap',bad))
        reject('wrong_cp_hash_before_tool',changed('--cp',bad))
        reject('output_is_source_before_tool',changed('--out',HERE))
        reject('output_inside_donor_before_tool',changed('--out',args.tools_source/'build'))
        reject('repository_output_outside_ignored_module_build',changed('--out',HERE.parent/'untracked-output'))
        donor=tmp/'donor';donor.mkdir()
        lock=json.loads((HERE/'upstream-lock.json').read_text())
        for relative in lock['files']:
            dst=donor/relative;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(args.tools_source/relative,dst)
        asm=next(donor/relative for relative in lock['files'] if relative.endswith('.S'))
        asm.write_bytes(asm.read_bytes()+b'\n/* changed source */\n')
        reject('modified_pinned_assembly_before_tool',changed('--tools-source',donor))
        reject('wrong_zig_version',common,True)
        with contextlib.redirect_stderr(io.StringIO()):
            try:Build(HERE,common+['--wsl-user','user-without-distro'])
            except SystemExit as e:assert e.code==2
            else:raise AssertionError('Accepted WSL user without distribution')
        cases.append(dict(name='wsl_user_requires_distribution',status='PASS'))
        config=tmp/'out'/CONFIG_PATH;config.parent.mkdir(parents=True)
        config.write_bytes(b'{"mode":"apply"}\n')
        with mock.patch('build_support.subprocess.run',side_effect=[SimpleNamespace(stdout=b'0.14.1\n'),SimpleNamespace(stdout=(b'0'*64)+b'  fixture\n')]):
            try:Build(HERE,common+['--wsl-distro','fixture'])
            except ValueError as e:assert 'non-audit' in str(e)
            else:raise AssertionError('Overwrote non-audit output')
        assert config.read_bytes()==b'{"mode":"apply"}\n'
        cases.append(dict(name='non_audit_output_is_not_overwritten',status='PASS'))
    report=dict(status='PASS',cases=cases,build_support_sha256=file_sha(HERE/'build_support.py'),test_sha256=file_sha(Path(__file__)),camera_io=False)
    output=args.build/'private/build-input-tests.json';output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=len(cases),camera_io=False)))
if __name__=='__main__':main()
