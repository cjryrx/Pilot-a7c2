"""Execute rebuilt upstream payloads with declared native-call stubs in Unicorn."""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import sys
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as ar, arm64_const as aa

HERE = Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--build',type=Path,required=True)
OUT=parser.parse_args().build.resolve()/'private'
NEW, OLD = 0x1B86000, 0x1209000
STACK, DATA, STOP = 0x30000000, 0x31000000, 0x32000000


def symbols(name):
    with (OUT / (name + ".elf")).open("rb") as f:
        e = ELFFile(f)
        return {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()}


SYMS = {name: symbols(name) for name in ("cp_bridge", "cp_vdf_token", "cp_receiver_pair", "cp_fastoff", "ap_bridge")}


def word(m, a): return struct.unpack("<I", m.mem_read(a, 4))[0]
def put(m, a, v): m.mem_write(a, struct.pack("<I", v))


def cp_machine():
    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(ar.UC_CPU_ARM_CORTEX_A9)
    m.mem_map(0x100000, 0x1B00000)
    for base in (STACK, DATA, STOP): m.mem_map(base, 0x10000)
    for name, address in (("cp_bridge", 0xC2F480), ("cp_vdf_token", 0xC2F990), ("cp_receiver_pair", 0xC2FDA0), ("cp_fastoff", 0xC2FE68)):
        m.mem_write(address, (OUT / (name + ".bin")).read_bytes())
    m.mem_write(OLD, bytes([0xA6]) * 0x1000)
    m.reg_write(ar.UC_ARM_REG_SP, STACK + 0x8000)
    m.reg_write(ar.UC_ARM_REG_LR, STOP | 1)
    return m


def run_cp(m, name, function, native=None):
    native = native or {}
    seen = []
    def call(engine, addr, size, user):
        if addr in native:
            seen.append(hex(addr))
            native[addr](engine)
            engine.reg_write(ar.UC_ARM_REG_PC, engine.reg_read(ar.UC_ARM_REG_LR))
    m.hook_add(uc.UC_HOOK_CODE, call)
    saved = {r: 0x10100000 + r for r in range(4, 12)}
    # Callers may explicitly set r4..r11 for mid-function hooks; function-call
    # tests here use the usual AAPCS preserved-register fixture.
    for r, v in saved.items(): m.reg_write(getattr(ar, f"UC_ARM_REG_R{r}"), v)
    m.emu_start(SYMS[name][function] | 1, STOP, count=20000)
    assert m.reg_read(ar.UC_ARM_REG_PC) == STOP
    assert m.reg_read(ar.UC_ARM_REG_SP) == STACK + 0x8000
    for r, v in saved.items(): assert m.reg_read(getattr(ar, f"UC_ARM_REG_R{r}")) == v
    assert bytes(m.mem_read(OLD, 0x1000)) == bytes([0xA6]) * 0x1000
    return seen


def test_cp_setting():
    results = []
    for trigger, milliseconds, valid in ((1, 5, True), (2, 800, True), (3, 1000, True), (0, 800, False), (2, 1001, False)):
        m = cp_machine()
        m.mem_write(DATA, struct.pack("<BBHIII", 5, 0, 0x4172, 42, trigger, milliseconds))
        m.reg_write(ar.UC_ARM_REG_R0, DATA)
        run_cp(m, "cp_bridge", "cp_setting")
        assert word(m, NEW + 0x3C) == (0 if valid else 1)
        if valid:
            assert word(m, NEW + 0x1C) == (0x40 if trigger == 1 else 4 << trigger)
            assert word(m, NEW + 0x20) == milliseconds
        results.append(dict(name="cp_setting", trigger=trigger, milliseconds=milliseconds, valid=valid))
    return results


def test_cp_shooting():
    results = []
    for enabled, busy in ((0, False), (1, False), (1, True)):
        m = cp_machine(); packets = []
        for off, val in ((0, 0x43504231), (4, 1), (8, int(busy)), (0x1C, 16), (0x20, 800)): put(m, NEW + off, val)
        m.mem_write(DATA, struct.pack("<BBHII", 5, 0, 0x4173, 42, enabled))
        m.reg_write(ar.UC_ARM_REG_R0, DATA)
        def route(e): e.reg_write(ar.UC_ARM_REG_R0, 0x90030001)
        def enqueue(e):
            packets.append(bytes(e.mem_read(e.reg_read(ar.UC_ARM_REG_R2), e.reg_read(ar.UC_ARM_REG_R3))))
            e.reg_write(ar.UC_ARM_REG_R0, 0)
        def send(e):
            packets.append(bytes(e.mem_read(e.reg_read(ar.UC_ARM_REG_R0), e.reg_read(ar.UC_ARM_REG_R1))))
            e.reg_write(ar.UC_ARM_REG_R0, 0)
        calls = run_cp(m, "cp_bridge", "cp_shooting", {0xBEC02A: route, 0x4B5FE4: enqueue, 0x8DAA14: send})
        if busy:
            assert len(packets) == 1 and struct.unpack_from("<I", packets[0], 8)[0] == 0xF001
        else:
            assert len(packets) == 1 and len(packets[0]) == 32
            assert word(m, NEW + 8) == 1 and word(m, NEW + 0x24) == enabled
            assert word(m, NEW + 0x28) == 16 and word(m, NEW + 0x2C) == 800
            assert struct.unpack_from("<II", packets[0], 12) == (0x50434252, 1)
        results.append(dict(name="cp_shooting", enabled=enabled, busy=busy, packets=[p.hex() for p in packets], native_stubs=calls))
    return results


def test_token_slots():
    m = cp_machine()
    # Bounded complete 500-handle domain plus invalid boundaries.
    for index in range(500):
        m.reg_write(ar.UC_ARM_REG_SP, STACK + 0x8000)
        m.reg_write(ar.UC_ARM_REG_LR, STOP | 1)
        m.reg_write(ar.UC_ARM_REG_R0, 0x1A31F4C + index * 68)
        m.emu_start(SYMS["cp_vdf_token"]["token_slot"] | 1, STOP, count=1000)
        assert m.reg_read(ar.UC_ARM_REG_R0) == NEW + 0x40 + index * 8
    for address in (0, 0x1A31F4B, 0x1A31F4D, 0x1A31F4C + 500 * 68):
        m.reg_write(ar.UC_ARM_REG_LR, STOP | 1)
        m.reg_write(ar.UC_ARM_REG_R0, address)
        m.emu_start(SYMS["cp_vdf_token"]["token_slot"] | 1, STOP, count=1000)
        assert m.reg_read(ar.UC_ARM_REG_R0) == 0
    return [dict(name="token_slot_relocation", valid_handles=500, invalid_handles=4, last_slot=hex(NEW + 0x40 + 499 * 8))]


def test_ap(mode, option, time_index):
    m = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    m.mem_map(0x1000000, 0x5000000)
    for a in (STACK, DATA, STOP): m.mem_map(a, 0x10000)
    m.mem_write(0x51A7300, (OUT / "ap_bridge.bin").read_bytes())
    m.reg_write(aa.UC_ARM64_REG_SP, STACK + 0x8000)
    m.reg_write(aa.UC_ARM64_REG_X30, STOP)
    saved = {r: 0x10000000 + r for r in range(19, 30)}
    for r, v in saved.items(): m.reg_write(getattr(aa, f"UC_ARM64_REG_X{r}"), v)
    m.mem_write(DATA, struct.pack("<III", 42, 0, 0))
    put(m, DATA + 0x100, 1); put(m, DATA + 0x104, time_index)
    m.reg_write(aa.UC_ARM64_REG_X0, DATA)
    m.reg_write(aa.UC_ARM64_REG_X1, DATA + 0x80)
    packets, native = [], []
    stubs = {0x2867D24, 0x2867CFC, 0x27677BC, 0x2767864, 0x2E06CC0, 0x2E068CC, 0x35358B8}
    def call(e, a, size, user):
        if a not in stubs: return
        native.append(hex(a))
        if a == 0x2867D24: e.reg_write(aa.UC_ARM64_REG_X0, DATA + 0x100)
        elif a == 0x2867CFC: e.reg_write(aa.UC_ARM64_REG_X0, DATA + 0x104)
        elif a == 0x27677BC: e.reg_write(aa.UC_ARM64_REG_X0, mode)
        elif a == 0x2767864: e.reg_write(aa.UC_ARM64_REG_X0, option)
        elif a == 0x35358B8:
            assert e.reg_read(aa.UC_ARM64_REG_X0) == 0x90030001
            packets.append(bytes(e.mem_read(e.reg_read(aa.UC_ARM64_REG_X1), e.reg_read(aa.UC_ARM64_REG_X2))))
            if e.reg_read(aa.UC_ARM64_REG_X3) == 0x4173:
                put(e, e.reg_read(aa.UC_ARM64_REG_X4) + 8, 0xF000)
            e.reg_write(aa.UC_ARM64_REG_X0, 0)
        e.reg_write(aa.UC_ARM64_REG_PC, e.reg_read(aa.UC_ARM64_REG_X30))
    m.hook_add(uc.UC_HOOK_CODE, call)
    m.emu_start(SYMS["ap_bridge"]["bridge_shooting"], STOP, count=5000)
    assert m.reg_read(aa.UC_ARM64_REG_PC) == STOP and m.reg_read(aa.UC_ARM64_REG_SP) == STACK + 0x8000
    for r, v in saved.items(): assert m.reg_read(getattr(aa, f"UC_ARM64_REG_X{r}")) == v
    valid = time_index < 20
    assert word(m, DATA + 0x80) == (0 if valid else 1)
    if valid:
        assert len(packets) == 2 and struct.unpack_from("<I", packets[0], 12)[0] == 800
        assert struct.unpack_from("<I", packets[1], 8)[0] == int(mode == 2 and option == 0)
    else: assert not packets
    return dict(name="ap_shooting_relocation", mode=mode, option=option, time_index=time_index,
                packets=[p.hex() for p in packets], native_stubs=native)


def main():
    cases = [*test_cp_setting(), *test_cp_shooting(), *test_token_slots(),
             test_ap(2, 0, 14), test_ap(1, 0, 14), test_ap(2, 1, 14), test_ap(2, 0, 20)]
    report = dict(schema="pilot-precapture-relocated-instruction-tests-v1", passed_cases=len(cases), cases=cases,
                  binaries={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in OUT.glob("*.bin")},
                  unicorn_version=uc.__version__, hardware_verified=False, qemu_used=False,
                  limits=["Native AP transport/model calls and CP route/enqueue/send are explicit stubs.",
                          "No CP scheduler, real frame queues, interrupt concurrency, warm boot, sensor, UI, or imaging validation.",
                          "Token indexing covers all 500 handles; capture_done-token lifecycle is not fully exercised here."])
    (OUT / "instruction_test_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"passed_cases": len(cases), "token_handles": 500, "hardware_verified": False}))


if __name__ == "__main__": main()
