"""Validate real root-bank COFF aliases and reject changed proof inputs."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('root_alias_tests', ROOT / 'scripts/provider-native-roots.py')
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)


def run(args):
    args.output.mkdir(parents=True)
    spans = json.loads(args.spans.read_bytes())
    aliases = json.loads(args.aliases.read_bytes())
    pins = [N.artifact(path) for path in (__file__, N.__file__, args.object, args.assembly, args.spans, args.aliases)]
    actual = N.verify_object(args.object, spans, assembly=args.assembly, aliases=aliases)
    assert len(actual) == 1 and actual[0]['qualified_cell_aliases'] == aliases
    assert actual[0]['bytes'] == 8 * len(aliases) and actual[0]['initial_zero']
    rejected = []

    def reject(name, operation):
        try:
            operation()
        except ValueError:
            rejected.append(name)
            return
        raise ValueError('Unexpected acceptance: ' + name)

    reject('unqualified_aliases_still_rejected', lambda: N.verify_object(args.object, spans, assembly=args.assembly))
    reject('omitted_alias_is_foreign_metadata', lambda: N.verify_object(args.object, spans, assembly=args.assembly, aliases=aliases[:-1]))
    for name, key, value in [('wrong_cell', 'offset_cells', 1), ('outside_span', 'offset_cells', spans[0]['count']),
                             ('bool_offset', 'offset_cells', False), ('unknown_span', 'span', 'boom_unknown')]:
        changed = copy.deepcopy(aliases)
        changed[0][key] = value
        reject(name, lambda: N.verify_object(args.object, spans, assembly=args.assembly, aliases=changed))
    reject('duplicate_alias', lambda: N.verify_object(args.object, spans, assembly=args.assembly, aliases=aliases + aliases[:1]))
    changed = args.assembly.read_text(encoding='utf8')
    line = aliases[0]['symbol'] + ' EQU ' + aliases[0]['span'] + '+0'
    assert changed.count(line) == 1
    changed = changed.replace(line, line[:-1] + '8', 1)
    source = args.output / 'wrong-offset.asm'
    source.write_text(changed, encoding='utf8', newline='\n')
    reject('Source_alias_offset_changed', lambda: N.verify_object(args.object, spans, assembly=source, aliases=aliases))
    raw = args.object.read_bytes()
    symbols_at, count = struct.unpack_from('<II', raw, 8)
    strings = symbols_at + 18 * count
    position, index = None, 0
    while index < count:
        at = symbols_at + 18 * index
        name = raw[at:at + 8]
        if name[:4] == bytes(4):
            begin = strings + struct.unpack_from('<I', name, 4)[0]
            name = raw[begin:raw.index(b'\0', begin)]
        else:
            name = name.rstrip(b'\0')
        if name.decode('ascii') == aliases[0]['symbol']:
            assert position is None
            position = at
        index += 1 + raw[at + 17]
    assert position is not None
    for name, offset, payload in [('COFF_offset', 8, struct.pack('<I', 8)), ('COFF_section', 12, b'\0\0'),
                                  ('COFF_public_storage', 16, b'\x03')]:
        blob = bytearray(raw)
        blob[position + offset:position + offset + len(payload)] = payload
        path = args.output / (name + '.obj')
        path.write_bytes(blob)
        reject(name, lambda: N.verify_object(path, spans, assembly=args.assembly, aliases=aliases))
    assert pins == [N.artifact(path) for path in (__file__, N.__file__, args.object, args.assembly, args.spans, args.aliases)]
    return dict(verified=True, real_span=actual, qualified_alias_count=len(aliases), rejected=rejected,
                rejected_count=len(rejected), inputs=pins, inputs_before_after_equal=True,
                Native_or_JVM_executed=False, full_game_ready=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('object', 'assembly', 'spans', 'aliases', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    path = args.output / 'verification.json'
    with path.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(N.artifact(path)), flush=True)
