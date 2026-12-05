"""Build the reviewed relocated pre-capture module from explicit pinned inputs.

No input firmware is modified. No container, updater or device tool is called.
Generated firmware preimages and executable payload tables remain in --out.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from elftools.elf.elffile import ELFFile
from build_support import Build,sha,file_sha,MODULE_FILENAME
AP_NEW=0x51A7300
STATE_NEW=0x1B86000
STATE_OLD=0x1209000


def coordinate_audit(ctx,recipe):
    mapping=json.loads((ctx.here/'recipe-coordinates.json').read_text())
    assert mapping['recipe_sha256']==file_sha(ctx.tools/'patches/recipe.json')
    coordinates=mapping['entries'];excluded=set(mapping['excluded_wbi_ids'])
    rows=[];seen=set()
    items=[(e['name'],e) for e in recipe['payloads']]+[(f'scalar_{i:02}',e) for i,e in enumerate(recipe['scalar_edits'])]
    for identity,e in items:
        assert identity not in seen;seen.add(identity)
        if identity in excluded:continue  # No WBI replay or persistent header changes.
        c=coordinates[identity];off=int(c['file_offset'],0)
        assert int(c['plain_offset'],0)==e['offset']
        chip=c['chip'];assert chip in ('ap','cp')
        source=ctx.ap if chip=='ap' else ctx.cp
        before=source[off:off+e['size']]
        assert len(before)==e['size'] and sha(before)==e['old_sha256'],identity
        row=dict(id=identity,kind='payload' if 'name' in e else 'scalar',plain_offset=e['offset'],
                 size=e['size'],old_sha256=sha(before),old_hex=before.hex(),file_offset=off,
                 component='/lib/appFw.so' if chip=='ap' else 'cpapp-b.bin',runtime_va=int(c['runtime_va'],0))
        if 'value_le' in e:row['new_hex']=e['value_le'].to_bytes(e['size'],'little').hex()
        else:row['code_sha256']=e['code_sha256']
        rows.append(row)
    assert seen==set(coordinates)|excluded
    return dict(source_commit=ctx.lock['commit'],pilot_commit='6d95d1ceae346bcb86ed902ec951ccb7f897b758',entries=rows)

def elf(path):
    with path.open("rb") as f:
        e = ELFFile(f)
        text = e.get_section_by_name(".text")
        symbols = {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()}
        assert not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_size"] for s in e.iter_sections())
        return text["sh_addr"], text.data(), symbols


def branch(site, target):
    delta = target - site
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return struct.pack("<I", 0x14000000 | ((delta // 4) & 0x3FFFFFF))


def ranges_overlap(a, b):
    return a["chip"] == b["chip"] and max(a["start"], b["start"]) < min(a["end"], b["end"])


def main():
    HERE=Path(__file__).resolve().parent
    ctx=Build(HERE)
    OUT,SRC,PILOT=ctx.private,ctx.tools,ctx.repo
    linux,compile_one=ctx.path,ctx.compile_args
    copied = OUT / "relocated_sources"
    copied.mkdir(exist_ok=True)
    recipe = json.loads((SRC / "patches/recipe.json").read_text())
    audit = coordinate_audit(ctx, recipe)
    builds, payloads, syms = {}, {}, {}
    for entry in recipe["payloads"]:
        name = entry["name"]
        source = SRC / "patches" / (name + ".S")
        link = SRC / "patches" / (name + ".ld")
        assert sha(source.read_bytes()) == entry["source_sha256"]
        assert sha(link.read_bytes()) == entry["linker_sha256"]
        s, ld = source.read_text(), link.read_text()
        # Every address substitution is explicit and checked. No upstream file
        # is changed; unchanged payloads must retain the pinned byte digest.
        if name == "cp_bridge":
            assert s.count("0x01209000") == 1
            s = s.replace("0x01209000", "0x01b86000")
        elif name == "cp_vdf_token":
            assert s.count("movw r0,#0x9040") == 1 and s.count("movt r0,#0x120") == 1
            s = s.replace("movw r0,#0x9040", "movw r0,#0x6040").replace("movt r0,#0x120", "movt r0,#0x1b8")
        elif name == "cp_receiver_pair":
            assert s.count("0x01209fe0") == 1 and s.count("#0x9fe0") == 3 and s.count("#0x120") == 3
            s = s.replace("0x01209fe0", "0x01b86fe0").replace("#0x9fe0", "#0x6fe0").replace("#0x120", "#0x1b8")
        elif name == "cp_fastoff":
            assert s.count("0x01209000") == 1 and s.count("0x01209fe0") == 1
            s = s.replace("0x01209000", "0x01b86000").replace("0x01209fe0", "0x01b86fe0")
        if name == "ap_bridge":
            assert ld.count("0x51a6d00") == 1
            ld = ld.replace("0x51a6d00", "0x51a7300")
        source_out, linker_out = copied / source.name, copied / link.name
        source_out.write_text(s, encoding="utf-8", newline="\n")
        linker_out.write_text(ld, encoding="utf-8", newline="\n")
        args = ["-target", "arm-freestanding-eabi", "-mcpu=cortex_a9", "-mthumb"] if entry["target"] == "arm" else ["-target", "aarch64-freestanding-none"]
        output = OUT / (name + ".elf")
        builds[name] = compile_one([*args, "-nostdlib", "-Wl,--build-id=none", "-Wl,-T," + linux(linker_out), linux(source_out)], output)
        address, code, symbols = elf(output)
        assert address == (AP_NEW if name == "ap_bridge" else entry["link_address"])
        assert len(code) == entry["size"]
        if name in ("cp_prequeue", "cp_raw_pressure", "cp_lamp_filter"):
            assert sha(code) == entry["code_sha256"]
        (OUT / (name + ".bin")).write_bytes(code)
        payloads[name], syms[name] = code, symbols
        builds[name].update(text_sha256=sha(code), text_address=address, source_sha256=sha(source_out.read_bytes()),
                            linker_sha256=sha(linker_out.read_bytes()))

    ap_bytes = ctx.ap
    assert not any(ap_bytes[0x51A7200:0x51A7718])
    # Header edits belong to the basic firmware's reservations, never to the
    # runtime module. WBI edits have no RAM coordinate and are not replayed.
    ignored = {"scalar_00", "scalar_01", "scalar_20", "scalar_21"}
    runtime = []
    for entry in audit["entries"]:
        if entry["component"] == "WBI snapshot copy" or entry["id"] in ignored:
            continue
        row = dict(entry)
        row["chip"] = "ap" if entry["component"] == "/lib/appFw.so" else "cp"
        if entry["kind"] == "payload":
            row["new_hex"] = payloads[row["id"]].hex()
            row["phase"] = 0
            if row["id"] == "ap_bridge":
                row["runtime_va"] = AP_NEW
                row["file_offset"] = AP_NEW
                row["old_hex"] = ap_bytes[AP_NEW:AP_NEW + row["size"]].hex()
        elif STATE_OLD <= row["runtime_va"] < STATE_OLD + 0x40:
            # The full initialized context is emitted below as one owned record.
            continue
        elif row["chip"] == "cp":
            row["phase"] = 1
        elif row["runtime_va"] in (0x352D564, 0x352D56C, 0x338DB78):
            name = {0x352D564: "bridge_setting", 0x352D56C: "bridge_shooting", 0x338DB78: "bridge_exit_still"}[row["runtime_va"]]
            row["new_hex"] = branch(row["runtime_va"], syms["ap_bridge"][name]).hex()
            row["phase"] = 3
        else:
            row["phase"] = 4  # Menus/capability exposure after both processors.
        # Complete 32-bit Thumb instructions and function pointers: recipe's
        # 2/3-byte changes omit unchanged bytes, unsuitable for runtime updates.
        if row["chip"] == "cp" and row["size"] == 3:
            cp = ctx.cp
            row["old_hex"] += cp[row["file_offset"] + 3:row["file_offset"] + 4].hex()
            row["new_hex"] += cp[row["file_offset"] + 3:row["file_offset"] + 4].hex()
            row["size"] = 4
        runtime.append(row)
    # Initialize only our explicitly reserved page. ready stays zero until all
    # CP hooks are in place; the publisher is an independent last-stage write.
    initial = bytearray(0xFE8)
    for off, value in ((0, 0x43504231), (0x1C, 16), (0x20, 100), (0x34, 16), (0x38, 100)):
        struct.pack_into("<I", initial, off, value)
    runtime.append(dict(id="owned_state", chip="cp", runtime_va=STATE_NEW, size=len(initial),
                        old_hex=bytes(len(initial)).hex(), new_hex=initial.hex(), kind="state", phase=0))
    runtime.append(dict(id="publish_ready", chip="cp", runtime_va=STATE_NEW + 4, size=4,
                        old_hex="00000000", new_hex="01000000", kind="state", phase=2))
    runtime.sort(key=lambda r: (r["phase"], r["chip"] == "ap", r["runtime_va"]))

    # Public source-only ranges; the private patch plan contains local firmware
    # preimages and must remain outside redistribution and upstream repos.
    ranges = [dict(chip=r["chip"], id=r["id"], start=r["runtime_va"], end=r["runtime_va"] + r["size"], phase=r["phase"]) for r in runtime]
    pilot = json.loads((PILOT / "patch.a7c2-b24.json").read_text())
    other = [dict(chip="ap", id="pilot/" + r["id"], start=int(r.get("va", r["file_offset"]), 0), end=int(r.get("va", r["file_offset"]), 0) + r["length"]) for r in pilot["patches"]]
    other.extend(dict(chip="cp", id="pilot/" + r["id"], start=r["offset"] + 0x108000, end=r["offset"] + 0x108000 + len(bytes.fromhex(r["after"]))) for r in pilot["cp"]["patch"]["patches"])
    other.append(dict(chip="cp", id="pilot/status-reserved", start=0xC64218, end=0xC64240))
    other.extend(dict(chip=r["chip"], id=r["id"], start=int(r["start"],0), end=int(r["end"],0))
                 for r in json.loads((HERE / "peer-reservations.json").read_text())["ranges"])
    conflicts = [(a["id"], b["id"]) for a in ranges for b in other if ranges_overlap(a, b)]
    assert not conflicts, conflicts
    report = dict(schema="pilot-precapture-module-build-v1", physical_verified=False, qemu_used=False,
                  builds=builds, runtime_patch_count=len(runtime), relocated_ranges=ranges,
                  peer_conflicts=conflicts, dependencies=dict(ap_load0_size=0x51A7714, cp_bss_size=0x97D000,
                                                            state_start=STATE_NEW, state_end=0x1B87000),
                  source_commit=audit["source_commit"], pilot_commit=audit["pilot_commit"])
    (OUT / "runtime_plan.private.json").write_text(json.dumps(runtime, indent=2), encoding="utf-8")
    (OUT / "patch_ranges.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    # C private plan. Each span is split only for transfer limits; phase sorting
    # guarantees unreachable payloads are complete before publishing hooks.
    lines = ["/* Generated from pinned upstream sources; local private preimages. */"]
    for i, r in enumerate(runtime):
        for label in ("old", "new"):
            raw = bytes.fromhex(r[label + "_hex"])
            lines.append(f"static const unsigned char pc_{label}_{i}[] = {{" + ",".join(f"0x{x:02x}" for x in raw) + "};")
    lines.append("static const PcPatch pc_plan[] = {")
    for i, r in enumerate(runtime):
        lines.append(f'{{"{r["id"]}", {1 if r["chip"] == "cp" else 0}, {r["phase"]}, 0x{r["runtime_va"]:x}u, {r["size"]}, pc_old_{i}, pc_new_{i}}},')
    lines.append("};")
    (OUT / "precapture_plan.private.h").write_text("\n".join(lines) + "\n", encoding="utf-8")
    common = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
              "-fno-stack-protector", "-fvisibility=hidden", "-DPILOT_MODEL_A7C2", "-shared", "-nostdlib",
              "-I", linux(PILOT / "patch"), "-I", linux(OUT)]
    module=HERE/'pilot_precapture.c'
    # Keep the existing SONAME (not a filesystem lookup) so packaging-only
    # short-name migration does not change runtime ELF bytes or layout.
    builds['module']=compile_one(['-target','aarch64-linux-gnu.2.17',*common,
        '-Wl,--build-id=none','-Wl,-soname,pilot_precapture.so',linux(module)],ctx.out/'pilot'/MODULE_FILENAME)
    report['builds']=builds;report['module_source_sha256']=file_sha(module)
    (OUT/'patch_ranges.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    if ctx.args.verify_host:
        windows=os.name=='nt'
        if not windows and (sys.platform!='linux' or os.uname().machine not in ('x86_64','amd64')):
            raise RuntimeError('--verify-host currently requires Windows/Linux x86_64')
        entry=OUT/'host_entry.c'
        entry.write_text('int pc_dll_entry(void *h, unsigned long reason, void *reserved) {(void)h; (void)reason; (void)reserved; return 1;}\n')
        target='x86_64-windows-gnu' if windows else 'x86_64-linux-gnu.2.17'
        output=OUT/('pilot_precapture_host.dll' if windows else 'pilot_precapture_host.so')
        extra=['-Wl,--entry,pc_dll_entry','-Wl,--export-all-symbols'] if windows else []
        builds['host_module']=compile_one(['-target',target,*common,'-DPC_HOST_TEST',*extra,linux(module),linux(entry)],output)
        (OUT/'host-build.json').write_text(json.dumps(dict(path=output.name,sha256=file_sha(output)),indent=2)+'\n')
        subprocess.run([sys.executable,'-B',str(HERE/'verify_host.py'),'--build',str(ctx.out)],check=True)
    if ctx.args.verify_native:
        subprocess.run([sys.executable,'-B',str(HERE/'verify_payloads.py'),'--build',str(ctx.out)],check=True)
    ctx.finish(report)

if __name__=='__main__':main()
