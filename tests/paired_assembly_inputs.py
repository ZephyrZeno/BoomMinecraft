"""Check source sharing and refusal to overwrite or escape build storage."""
from pathlib import Path
import argparse
import importlib.util
import json
import os

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('paired_input_tests_API', ROOT / 'scripts/paired-assembly-inputs.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def run(args):
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    content = b'option casemap:none\n.code\nPUBLIC paired_source_fixture\npaired_source_fixture PROC\n ret\npaired_source_fixture ENDP\nEND\n'
    a, b = out / 'actual.asm', out / 'canonical.asm'
    result = F.write_sources(a, b, content)
    assert a.read_bytes() == b.read_bytes() == content and os.path.samefile(a, b)
    assert result['bytes'] == len(content) and result['separate_assembler_runs_and_objects_required']
    refused = []

    def refuse(label, left, right, data, error=ValueError):
        try:
            F.write_sources(left, right, data)
        except error:
            refused.append(label)
        else:
            raise AssertionError('Accepted ' + label)

    refuse('existing pair', a, b, content, FileExistsError)
    refuse('same path', out / 'same.asm', out / 'same.asm', content)
    refuse('different directories', out / 'left.asm', out / 'child/right.asm', content)
    refuse('outside ignored build tree', ROOT / 'outside-actual.asm', ROOT / 'outside-canonical.asm', content)
    refuse('non-assembly extension', out / 'left.bin', out / 'right.asm', content)
    refuse('empty source', out / 'empty-a.asm', out / 'empty-b.asm', b'')
    refuse('mutable source', out / 'mutable-a.asm', out / 'mutable-b.asm', bytearray(content))
    refuse('text source', out / 'text-a.asm', out / 'text-b.asm', content.decode())
    sentinel = out / 'sentinel.asm'
    sentinel.write_bytes(b'keep this existing input')
    fresh = out / 'not-created.asm'
    refuse('existing canonical preserves actual absence', fresh, sentinel, content, FileExistsError)
    assert not fresh.exists() and sentinel.read_bytes() == b'keep this existing input'
    refuse('existing actual preserves canonical absence', sentinel, fresh, content, FileExistsError)
    assert not fresh.exists() and sentinel.read_bytes() == b'keep this existing input'
    assert a.read_bytes() == b.read_bytes() == content
    receipt = dict(verified=True, shared_source_storage=True,
                   separate_assembler_runs_and_objects_required=True,
                   files_deleted=False, existing_paths_unchanged=True,
                   refused=refused, production_assembly_or_runtime_executed=False)
    (out / 'verification.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(dict(verified=True, refused=len(refused))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
