"""Portable host regression tests; no camera, firmware dump or QEMU needed.

Run on Linux: python3 patch/tests/test_a7c2_runtime.py
CC can select another native C compiler. The synthetic AArch64 ELF has no
section table and is never loaded or executed.
"""
import ctypes
import os
import shlex
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

PATCH = Path(__file__).resolve().parents[1]
BACKEND = PATCH / 'a7c2'


def synthetic_module():
    """A minimal ELF authored here, independent of host linker layout."""
    data = bytearray(0x10008)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0, ident, 3, 183, 1,
                     0, 64, 0, 0, 64, 56, 4, 0, 0, 0)
    headers = [(1, 4, 0, 0, 0, 0x400, 0x400, 0x10000),
               (1, 5, 0x10000, 0x10000, 0, 8, 8, 0x10000),
               (2, 4, 0x180, 0x180, 0, 96, 96, 8),
               (0x6474e551, 6, 0, 0, 0, 0, 0, 16)]
    for i, header in enumerate(headers):
        struct.pack_into('<IIQQQQQQ', data, 64 + i * 56, *header)
    names = b'\0pilot_module_model_a7c2\0pilot_module_init\0'
    fields = [(4, 0x200), (5, 0x250), (10, len(names)),
              (6, 0x280), (11, 24), (0, 0)]
    for i, field in enumerate(fields):
        struct.pack_into('<QQ', data, 0x180 + i * 16, *field)
    struct.pack_into('<6I', data, 0x200, 1, 3, 1, 0, 2, 0)
    data[0x250:0x250 + len(names)] = names
    struct.pack_into('<IBBHQQ', data, 0x280 + 24, 1, 0x11, 0, 1, 0x380, 5)
    struct.pack_into('<IBBHQQ', data, 0x280 + 48,
                     names.index(b'pilot_module_init'), 0x12, 0, 2, 0x10000, 8)
    data[0x380:0x385] = b'a7c2\0'
    data[0x10000:] = bytes.fromhex('00008052c0035fd6')  # mov w0,0; ret
    return data


class RuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='pilot-a7c2-tests-')
        cls.out = Path(cls.temp.name)
        cls.cc = shlex.split(os.environ.get('CC', 'cc')) + ['-std=c11', '-O2',
                  '-Wall', '-Wextra', '-Werror', '-DPILOT_MODEL_A7C2',
                  '-I' + str(BACKEND), '-I' + str(PATCH)]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def compile(self, sources, output, extra=()):
        subprocess.run(self.cc + list(map(str, sources)) + list(extra) +
                       ['-o', str(output)], check=True)

    def test_io_journal_faults(self):
        output = self.out / 'io'
        self.compile([PATCH / 'tests/a7c2_pilot_fsys_io_cases.c'], output,
                     ['-pthread'])
        subprocess.run([str(output)], check=True)

    def test_startup_and_media_loss(self):
        output = self.out / 'entry'
        self.compile([PATCH / 'tests/a7c2_pilot_fsys_entry_cases.c'], output,
                     ['-pthread'])
        subprocess.run([str(output)], check=True)

    def test_elf_parser(self):
        guard = self.out / 'guard.so'
        self.compile([BACKEND / 'pilot_elf_guard.c'], guard, ['-shared', '-fPIC'])
        library = ctypes.CDLL(str(guard))
        check = library.pilot_module_elf_check
        check.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        check.restype = ctypes.c_int
        data = synthetic_module()
        def accepted(raw):
            value = ctypes.create_string_buffer(bytes(raw))
            return bool(check(value, len(raw)))
        self.assertTrue(accepted(data))
        for field, value in ((0, 0), (4, 1), (5, 2), (16, 2), (18, 62)):
            with self.subTest(field=field):
                broken = bytearray(data)
                broken[field] = value
                self.assertFalse(accepted(broken))
        for size in (0, 16, 63, 128):
            self.assertFalse(accepted(data[:size]))
        broken = data.replace(b'pilot_module_model_a7c2', b'pilot_module_model_bad!')
        self.assertEqual(len(broken), len(data))
        self.assertFalse(accepted(broken))


if __name__ == '__main__':
    unittest.main()
