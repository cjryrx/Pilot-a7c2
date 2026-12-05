"""Portable host regression tests; no camera, firmware dump or QEMU needed.

Run on Linux: python3 patch/tests/test_a7c2_runtime.py
CC can select another native C compiler. The synthetic module is never loaded:
only its ELF header machine ID is changed to exercise the AArch64 parser.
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
        source = self.out / 'module.c'
        # A zero return can compile to only three x86 bytes with GCC, below
        # the parser's four-byte minimum for an AArch64 function. This fake
        # export is never called; keep its extent valid for either compiler.
        source.write_text('const char pilot_module_model_a7c2[]="a7c2";\n'
                          '__attribute__((aligned(4))) '
                          'int pilot_module_init(void *p) {(void)p;return 17;}\n')
        fixture = self.out / 'module.so'
        self.compile([source], fixture, ['-shared', '-fPIC', '-nostdlib',
                     '-Wl,--hash-style=both', '-Wl,-z,max-page-size=65536'])
        data = bytearray(fixture.read_bytes())
        struct.pack_into('<H', data, 18, 183)  # EM_AARCH64; never executed.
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
