"""Verify actual short-name ZIP, source/build bindings, and optional old ELF.

Only the pilot/ subtree is consumed by the camera. Source archive filenames
need not be DOS names. This checker performs no device or updater operation.
"""
import argparse
import io
import json
from pathlib import Path
import zipfile
from elftools.elf.elffile import ELFFile
from build_support import MODULE_STEM, MODULE_FILENAME, CONFIG_PATH, card_path_is_83, file_sha, sha

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--previous', type=Path, help='Preserved previous module binary; exact-byte comparison')
    args = parser.parse_args()
    build = args.build.resolve()
    receipt = json.loads((build/'build.json').read_text())
    assert receipt['stem'] == MODULE_STEM == 'PCAP'
    assert receipt['source_module'] == 'pilot_precapture' and receipt['default_mode'] == 'audit'
    for name, digest in receipt['sources'].items():
        assert file_sha(HERE/name) == digest, ('source changed after build', name)
    for name, digest in receipt['sdk_inputs'].items():
        assert file_sha(HERE.parents[1]/'patch'/name) == digest, ('SDK changed after build', name)
    module_path = build/'pilot'/MODULE_FILENAME
    module = module_path.read_bytes()
    command = receipt['details']['builds']['module']
    assert Path(command['output']).resolve() == module_path
    assert command['sha256'] == sha(module) and command['bytes'] == len(module)
    assert command in receipt['commands']
    assert file_sha(HERE/'pilot_precapture.c') == receipt['details']['module_source_sha256']
    contract = json.loads((HERE/'contract.json').read_text())
    assert contract['stem'] == MODULE_STEM and contract['abi'] == 2
    assert contract['module'] == '/pilot/'+MODULE_FILENAME
    assert contract['config'] == '/'+CONFIG_PATH and contract['status_file'] == 'state.txt'
    assert card_path_is_83('pilot/modules/'+MODULE_STEM+'/'+contract['status_file'])
    elf = ELFFile(io.BytesIO(module))
    assert elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_DYN'
    table = elf.get_section_by_name('.dynsym')
    symbols = {s.name: s for s in table.iter_symbols()}
    assert symbols['pilot_module_init']['st_shndx'] != 'SHN_UNDEF'
    tag = symbols['pilot_module_model_a7c2']
    section = elf.get_section(tag['st_shndx'])
    offset = tag['st_value']-section['sh_addr']
    assert section.data()[offset:offset+tag['st_size']] == b'a7c2\0'
    needed = [t.needed for t in elf.get_section_by_name('.dynamic').iter_tags() if t.entry.d_tag == 'DT_NEEDED']
    assert not needed
    archive = build/'pilot_precapture.zip'
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        assert len(names) == len(set(names)), 'duplicate ZIP entry'
        runtime = sorted(n for n in names if n.startswith('pilot/'))
        assert runtime == sorted(['pilot/modules.txt','pilot/'+MODULE_FILENAME,CONFIG_PATH])
        assert all(card_path_is_83(n) for n in runtime)
        assert z.read('pilot/modules.txt') == b'{"modules":["PCAP.so"]}\n'
        assert z.read(CONFIG_PATH) == b'{"mode":"audit"}\n'
        assert z.read('pilot/'+MODULE_FILENAME) == module
        for name, digest in receipt['sources'].items():
            assert sha(z.read('source/'+name)) == digest
        checksums = dict(line.split('  ',1)[::-1] for line in z.read('SHA256SUMS').decode('ascii').splitlines())
        assert set(checksums) == set(names)-{'SHA256SUMS'}
        assert all(sha(z.read(n)) == digest for n, digest in checksums.items())
    host = json.loads((build/'private/host_test_results.json').read_text())
    assert host['passed'] == 27
    paths = [tuple(pair) for case in host['cases'] for pair in case.get('file_names', [])]
    assert paths and set(paths) == {('read', 'config.txt'), ('write', 'state.txt')}
    assert host['module_source_sha256'] == file_sha(HERE/'pilot_precapture.c')
    assert not card_path_is_83('pilot/pilot_precapture.so')
    assert not card_path_is_83('pilot/modules/pilot_precapture/config.txt')
    same = None
    if args.previous:
        same = module == args.previous.read_bytes()
        assert same, 'Packaging-only change unexpectedly changed the module binary'
    report = dict(schema='pilot-precapture-package-validation/1',status='PASS',
                  module_sha256=sha(module),module_bytes=len(module),module_unchanged_from_previous=same,
                  previous_binary=str(args.previous.resolve()) if args.previous else None,
                  zip_sha256=file_sha(archive),zip_entries=len(names),runtime_paths=runtime,
                  status_path='pilot/modules/'+MODULE_STEM+'/state.txt',
                  sources_checked=len(receipt['sources']),model_tag='a7c2',abi=2,
                  host_tests=host['passed'],actual_file_api_names=sorted(set(paths)),
                  build_receipt_sha256=file_sha(build/'build.json'),test_sha256=file_sha(Path(__file__)),
                  camera_io=False,qemu=False,physical_load_verified=False)
    target=build/'private/package-validation.json'
    target.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
