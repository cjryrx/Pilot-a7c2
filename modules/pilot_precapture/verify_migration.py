"""Compare the rebuilt module with an explicitly supplied reviewed baseline.

The baseline is needed only for this one-time migration check, never for a
normal build. This checks code/data equivalence, not physical functionality.
"""
from pathlib import Path
import argparse
import hashlib
import io
import json
from elftools.elf.elffile import ELFFile
from build_support import MODULE_FILENAME
sha=lambda data:hashlib.sha256(data).hexdigest()
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline',type=Path,required=True)
    p.add_argument('--baseline-plan',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True)
    args=p.parse_args();build=args.build.resolve()
    original=args.baseline.read_bytes();current=(build/'pilot'/MODULE_FILENAME).read_bytes()
    a,b=ELFFile(io.BytesIO(original)),ELFFile(io.BytesIO(current))
    assert [dict(s.header) for s in a.iter_segments()]==[dict(s.header) for s in b.iter_segments()]
    changes={k:[a.header[k],b.header[k]] for k in a.header if a.header[k]!=b.header[k]}
    assert set(changes)<= {'e_shoff'},changes
    loads=[]
    for x,y in zip(a.iter_segments(),b.iter_segments()):
        if x['p_type']!='PT_LOAD':continue
        old,new=x.data(),bytearray(y.data())
        if x['p_offset']==0:
            # e_shoff addresses the non-allocated debug/symbol section directory.
            # Code, dynamic tables, phdrs and every other mapped byte must match.
            new[40:48]=old[40:48]
        assert old==bytes(new)
        loads.append(dict(va=hex(x['p_vaddr']),file_bytes=x['p_filesz'],memory_bytes=x['p_memsz'],
                          bytes_equal_except_nonruntime_section_offset=True))
    sections=[]
    for s in a.iter_sections():
        if not s['sh_flags']&2:continue
        t=b.get_section_by_name(s.name)
        assert t and dict(s.header)==dict(t.header) and s.data()==t.data(),s.name
        sections.append(dict(name=s.name,va=hex(s['sh_addr']),bytes=s['sh_size'],sha256=sha(s.data())))
    old_plan=json.loads(args.baseline_plan.read_text());new_plan=json.loads((build/'private/runtime_plan.private.json').read_text())
    fields=('id','chip','runtime_va','size','phase','old_hex','new_hex')
    assert [{k:r[k] for k in fields} for r in old_plan]==[{k:r[k] for k in fields} for r in new_plan]
    provenance=json.loads((HERE/'source-provenance.json').read_text())
    assert provenance['files']['pilot_precapture.c']['reviewed_source_sha256']==sha((HERE/'pilot_precapture.c').read_bytes())
    report=dict(schema='pilot-module-migration-validation/1',status='PASS',original_binary_sha256=sha(original),integrated_binary_sha256=sha(current),
                runtime_c_byte_identical=True,all_program_headers_equal=True,elf_header_changes=changes,load_segments=loads,
                all_allocated_sections_byte_equal=sections,runtime_plan_entries_equal=len(new_plan),
                host_tests=json.loads((build/'private/host_test_results.json').read_text())['passed'],
                actual_payload_cases=len(json.loads((build/'private/instruction_test_results.json').read_text())['cases']),
                camera_io=False,qemu=False,hardware_function_verified=False)
    (HERE/'migration-validation.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','original_binary_sha256','integrated_binary_sha256','runtime_plan_entries_equal','host_tests','actual_payload_cases')}))
if __name__=='__main__':main()
