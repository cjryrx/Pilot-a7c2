"""Reject firmware/compiled/archive files in the current tracked source tree.

This is an accidental-publication check, not a detector for arbitrarily encoded
firmware. Review patches and nested data before publication as well.
"""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
forbidden = {'.dat', '.bin', '.img', '.elf', '.so', '.zip', '.7z', '.tar',
             '.gz', '.xz', '.dll', '.exe'}
names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
errors = []
for name in filter(None, names):
    path = ROOT / name
    if not path.is_file():
        errors.append(name + ': missing tracked file')
        continue
    with path.open('rb') as stream:
        head = stream.read(16)
    if (path.suffix.lower() in forbidden or
            path.name.lower().startswith(('bodydata', 'cpapp')) or
            path.stat().st_size > 4 * 1024 * 1024 or
            head.startswith((b'\x7fELF', b'MZ', b'PK\x03\x04', b'7z\xbc\xaf\x27\x1c',
                             b'\x1f\x8b', b'\xfd7zXZ\x00'))):
        errors.append(name)
if errors:
    raise SystemExit('Source-only publication check failed:\n' + '\n'.join(errors))
print('PASS: no firmware, compiled binaries or archives in tracked source tree')
