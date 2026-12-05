"""Load the compiled host variant and exercise Pilot API transaction failures.

This is a native host loader/API test, not an ARM or camera execution claim.
Every AP/CP operation below is backed by local synthetic RAM callbacks.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--build',type=Path,required=True)
OUT=parser.parse_args().build.resolve()/'private'
PLAN=json.loads((OUT/'runtime_plan.private.json').read_text())
HOST=json.loads((OUT/'host-build.json').read_text())
HOST_PATH=OUT/HOST['path']
assert hashlib.sha256(HOST_PATH.read_bytes()).hexdigest()==HOST['sha256']
STATUS, PTR, SZ, U32, U64 = C.c_int32, C.c_void_p, C.c_size_t, C.c_uint32, C.c_uint64
READ = C.CFUNCTYPE(STATUS, SZ, PTR, SZ)
WRITE = C.CFUNCTYPE(STATUS, SZ, PTR, SZ)
PATCH = C.CFUNCTYPE(STATUS, SZ, PTR, PTR, SZ)
FILE_READ = C.CFUNCTYPE(STATUS, PTR, C.c_char_p, PTR, SZ)
FILE_WRITE = C.CFUNCTYPE(STATUS, PTR, C.c_char_p, C.c_char_p)
LOG = C.CFUNCTYPE(STATUS, C.c_char_p)


class File(C.Structure):
    _fields_ = [("size", U32), ("context", PTR), ("read", FILE_READ), ("write", FILE_WRITE),
                ("append", PTR), ("read_bytes", PTR), ("write_bytes", PTR), ("append_bytes", PTR)]


class Cp(C.Structure):
    _fields_ = [("size", U32), ("reserved", U32), ("read", READ), ("write", WRITE),
                ("patch", PATCH), ("write_async", PTR), ("patch_async", PTR)]


class Log(C.Structure):
    _fields_ = [("print", LOG)]


class Api(C.Structure):
    _fields_ = [("version", U32), ("size", U32), ("features", U32), ("reserved", U32),
                ("time", PTR), ("read", READ), ("patch", PATCH), ("get_dir", PTR),
                ("file", C.POINTER(File)), ("log", C.POINTER(Log)), ("mlog", PTR),
                ("cp", C.POINTER(Cp)), ("version_string", C.c_char_p)]


DLL = C.CDLL(str(HOST_PATH))
DLL.pilot_module_init.argtypes = [C.POINTER(Api)]
DLL.pilot_module_init.restype = STATUS
DLL.precapture_host_set_base.argtypes = [SZ]
BASE = 0x1000000000


class Fixture:
    def __init__(self, mode=b'{"mode":"apply"}', fail_write=0, partial=False, corrupt_readback=False):
        self.memory, self.writes, self.logs, self.reports = {}, [], [], []
        self.file_names = []
        self.reads = 0
        self.mode, self.fail_write, self.partial, self.corrupt_readback = mode, fail_write, partial, corrupt_readback
        self.failed = False
        for p in PLAN:
            if p["id"] == "publish_ready": continue
            self.put(p["chip"], p["runtime_va"], bytes.fromhex(p["old_hex"]))
        self.put("cp", 0x1B86000, bytes([0xA5]) * 0xFE8)  # CRT does not clear new reserve.
        self.put("ap", 0x60, struct.pack("<QQ", 0x51A7714, 0x51A7714))
        self.put("cp", 0x12814C, struct.pack("<I", 0x97D000))
        self.put("cp", 0x128140, struct.pack("<I", 0x142AA0))
        self.put("cp", 0x4B3B0A, bytes.fromhex("b0f3cbb1"))
        def read(chip, address, out, length):
            self.reads += 1
            C.memmove(out, self.get(chip, address, length), length)
            return 0
        def write(chip, address, expected, replacement, length):
            data = C.string_at(replacement, length)
            if expected and self.get(chip, address, length) != C.string_at(expected, length): return -4
            self.writes.append(dict(chip=chip, address=address, length=length))
            if len(self.writes) == self.fail_write and not self.failed:
                self.failed = True
                if self.partial: self.put(chip, address, data[:max(1, length // 2)])
                return -5
            self.put(chip, address, data)
            if self.corrupt_readback and len(self.writes) == 2:
                self.put(chip, address, bytes([data[0] ^ 0x80]))
            return 0
        def fread(context, name, out, capacity):
            self.file_names.append(('read', name.decode()))
            if self.mode is None: return -8
            C.memmove(out, self.mode + b"\0", min(capacity, len(self.mode) + 1))
            return 0
        def fwrite(context, name, text):
            self.file_names.append(('write', name.decode()))
            self.reports.append(text.decode())
            return 0
        self.cb = [READ(lambda a, o, n: read("ap", a - BASE, o, n)),
                   PATCH(lambda a, e, p, n: write("ap", a - BASE, e, p, n)),
                   READ(lambda a, o, n: read("cp", a, o, n)),
                   WRITE(lambda a, p, n: write("cp", a, None, p, n)),
                   PATCH(lambda a, e, p, n: write("cp", a, e, p, n)),
                   FILE_READ(fread), FILE_WRITE(fwrite), LOG(lambda s: self.logs.append(s.decode()) or 0)]
        self.file = File(C.sizeof(File), None, self.cb[5], self.cb[6], None, None, None, None)
        self.cp = Cp(C.sizeof(Cp), 0, self.cb[2], self.cb[3], self.cb[4], None, None)
        self.log = Log(self.cb[7])
        self.api = Api(2, C.sizeof(Api), 0x34, 0, None, self.cb[0], self.cb[1], None,
                       C.pointer(self.file), C.pointer(self.log), None, C.pointer(self.cp), b"Pilot host mock")
        DLL.precapture_host_reset()
        DLL.precapture_host_set_base(BASE)

    def put(self, chip, address, data):
        self.memory.update(((chip, address + i), byte) for i, byte in enumerate(data))

    def get(self, chip, address, length):
        return bytes(self.memory.get((chip, address + i), 0) for i in range(length))

    def run(self):
        return DLL.pilot_module_init(C.byref(self.api))


def main():
    cases = []
    def record(name, fixture, status, writes=None, report=None):
        got = fixture.run()
        assert got == status, (name, got, fixture.logs)
        if writes is not None: assert len(fixture.writes) == writes, (name, fixture.writes)
        if report is not None: assert report in fixture.reports[-1], (name, fixture.reports)
        assert all(item in [('read', 'config.txt'), ('write', 'state.txt')] for item in fixture.file_names), fixture.file_names
        cases.append(dict(name=name, status=got, feature_writes=len(fixture.writes),
                          file_names=fixture.file_names, report=fixture.reports[-1] if fixture.reports else ""))
    for mode in (None, b'{"mode":"audit"}'):
        record("default_audit" if mode is None else "explicit_audit", Fixture(mode), 0, 0, "AUDIT_PASS")
    record("off", Fixture(b'{"mode":"off"}'), 0, 0, "OFF")
    for mode in (b'{"mode":"ap ply"}', b'{"mode":"apply","extra":1}', b'{"mode":"apply","mode":"audit"}', b'garbage'):
        record("invalid_config_" + str(len(cases)), Fixture(mode), -2, 0, "CONFIG_REJECTED")
    for name, target, value in (("abi_version", "version", 1), ("short_api", "size", 8), ("missing_cp_feature", "features", 4)):
        f = Fixture(); setattr(f.api, target, value); record(name, f, -7, 0)
    f = Fixture(); f.cp.size = 8; record("short_cp_api", f, -7, 0)
    f = Fixture(); f.file.size = 8; record("short_file_api", f, -7, 0)
    for chip, addr, raw, name in (("ap", 0x60, struct.pack("<Q", 0x51A7200), "no_ap_reservation"),
                                  ("cp", 0x12814C, struct.pack("<I", 0x97BF5C), "no_bss_reservation"),
                                  ("cp", 0x128140, struct.pack("<I", 0x141B80), "no_fl23_reservation"),
                                  ("cp", 0x4B3B0A, b"\0\0\0\0", "no_pilot_cp_channel")):
        f = Fixture(); f.put(chip, addr, raw); record(name, f, -7, 0, "PREFLIGHT_REJECTED")
    for chip in ("ap", "cp"):
        p = next(p for p in PLAN if p["chip"] == chip and p["kind"] == "payload")
        f = Fixture(); f.put(chip, p["runtime_va"], b"\x7f"); record("foreign_" + chip + "_payload", f, -4, 0)
    f = Fixture(); f.put("cp", 0x1A45C70 + 28, b"\x01"); record("busy_capture_controller", f, -4, 0)
    f = Fixture(); f.put("cp", 0x1A53495, b"\x01"); record("active_precapture_gate", f, -4, 0)
    f = Fixture(); record("complete_install_and_state_init", f, 0, report="INSTALLED RAM_ONLY")
    expected = {}
    for p in PLAN:
        expected.update(((p["chip"], p["runtime_va"] + i), byte) for i, byte in enumerate(bytes.fromhex(p["new_hex"])))
    assert all(f.memory[key] == value for key, value in expected.items())
    assert f.get("cp", 0x1B86040, 4000) == bytes(4000)
    successful_writes = list(f.writes)
    count = len(f.writes)
    assert f.run() == 0 and len(f.writes) == count
    cases.append(dict(name="idempotent_second_init", status=0, additional_writes=0))
    # Reject failure before any state is initialized; never publish hooks.
    record("state_write_failure", Fixture(fail_write=1), -5, 1, "STATE_INIT_FAILED")
    # Failure in unreachable payload staging must preserve accurate diagnostics.
    record("payload_partial_write_retained", Fixture(fail_write=2, partial=True), -5, report="CODE_RETAINED")
    record("payload_corrupt_readback_retained", Fixture(corrupt_readback=True), -5, report="CODE_RETAINED")
    # Find one CP hook and first AP entry write in the actual successful trace.
    cp_hooks = {p["runtime_va"] for p in PLAN if p["phase"] == 1}
    first_cp = next(i + 1 for i, w in enumerate(successful_writes) if w["chip"] == "cp" and w["address"] in cp_hooks)
    record("cp_hook_error_before_write_rollback", Fixture(fail_write=first_cp), -5, report="ROLLED_BACK")
    ap_hooks = {p["runtime_va"] for p in PLAN if p["phase"] == 3}
    first_ap = next(i + 1 for i, w in enumerate(successful_writes) if w["chip"] == "ap" and w["address"] in ap_hooks)
    record("ap_publication_failure_retains_code", Fixture(fail_write=first_ap), -5, report="CODE_RETAINED")
    report = dict(schema="pilot-precapture-host-load-test-v1", host_dll_sha256=hashlib.sha256(HOST_PATH.read_bytes()).hexdigest(),
                  module_source_sha256=hashlib.sha256((HERE / "pilot_precapture.c").read_bytes()).hexdigest(),
                  passed=len(cases), cases=cases, camera_io=False, qemu_used=False, arm_executed=False,
                  limits=["Native host library with simulated Pilot memory/file callbacks.", "Does not test camera CP scheduling, cache coherency, UI, shutter, rollback quiescence, or real ARM DSO loading."])
    (OUT / "host_test_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"passed": len(cases), "successful_api_writes": len(successful_writes), "hardware_verified": False}, indent=2))


if __name__ == "__main__":
    main()
