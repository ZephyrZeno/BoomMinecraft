"""Static Unsafe metadata growth preserves earlier bindings and root indices."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('tested_unsafe_directory_growth', ROOT / 'scripts/unsafe-static-memory-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def row(ident, holder, slot, ref, root=None):
    return dict(field_id=ident, holder=holder, field_index=slot, kind=9 if ref else 5,
                width=8 if ref else 4, reference=ref, access=9,
                storage_symbol='boom_s'+str(holder)+'_'+str(slot), registered_root_index=root,
                original_Field64_flags=3 if ref else 2, original_Field64_address_function=0)


def main():
    previous = M.project([row(2, 1, 0, True, 3), row(8, 1, 1, False)],
                         type_capacity=16, field_capacity=64, root_cells=4, source_sha256='a'*64)
    frozen = deepcopy(previous)
    addition = row(6, 2, 0, True, 4)
    current = M.extend_bindings(previous, [addition], root_cells=5, source_sha256='b'*64)
    assert previous == frozen and [r['field_id'] for r in current['rows']] == [2, 6, 8]
    assert current['rows'][0] == previous['rows'][0] and current['rows'][2] == previous['rows'][1]
    assert current['root_cells'] == 5 and current['source_sha256'] == 'b'*64
    cases = ['sorted insertion preserves all old binding facts and caller input']
    unchanged = M.extend_bindings(previous, [], root_cells=5, source_sha256='c'*64)
    assert unchanged['rows'] == previous['rows'] and unchanged['root_cells'] == 5
    cases.append('separately proved root growth without new binding rows')

    def reject(name, callback):
        try:
            callback()
        except ValueError:
            cases.append(name)
            return
        raise AssertionError('Invalid directory growth accepted: ' + name)

    reject('root span shrink', lambda: M.extend_bindings(previous, [], root_cells=3, source_sha256='b'*64))
    reject('duplicate field identity', lambda: M.extend_bindings(previous, [row(2, 2, 0, False)], root_cells=5, source_sha256='b'*64))
    reject('unregistered new root', lambda: M.extend_bindings(previous, [row(6, 2, 0, True, 5)], root_cells=5, source_sha256='b'*64))
    reject('outside original field namespace', lambda: M.extend_bindings(previous, [row(64, 2, 0, False)], root_cells=5, source_sha256='b'*64))
    reject('invalid source identity', lambda: M.extend_bindings(previous, [], root_cells=5, source_sha256='invalid'))
    for key, value in (('root_index', 2), ('original_Field64_offset', 0), ('storage_symbol', 'boom_s1_7')):
        changed = deepcopy(previous)
        changed['rows'][0][key] = value
        if key == 'root_index':
            # A prior binding can use any valid root, so its own canonical model
            # is legitimate; an addition must still never replace that field.
            reject('existing root index cannot be overwritten', lambda p=changed: M.extend_bindings(p, [addition, row(2, 1, 0, True, 3)], root_cells=5, source_sha256='b'*64))
        else:
            reject('noncanonical previous '+key, lambda p=changed: M.extend_bindings(p, [], root_cells=5, source_sha256='b'*64))
    print(json.dumps(dict(verified=True, source_only=True, cases=cases, count=len(cases), Native_executed=False)), flush=True)


if __name__ == '__main__':
    main()
