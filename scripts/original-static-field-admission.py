"""Bind successive original Class storage additions to the static Unsafe directory.

Each batch owns a contiguous tail of the existing root bank. A caller can
include an earlier, already allocated tail that has no Unsafe bindings yet.
The field numbers and the UTF-16 name offsets come from the original catalogue.
No storage, methods or field identities are synthesized here.
"""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('field_admission_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIELDS = _load('verify-batch-unsafe-fields')
STATIC = _load('unsafe-static-memory-source')
check = STATIC.check


def _field_record(row):
    check(row['access'] & 8 and row['address_map'] is None, 'Original unbound static field required')
    return (row['class_id'], row['field_index'], row['access'], row['kind'],
            row['name_offset'], row['name_units'], row['storage_bytes'], 2 | int(row['reference']),
            0, 0, row['id'], 0, 0)


def _match_field(pages, row):
    page, index = divmod(row['id'], FIELDS.PAGE)
    symbol = f'boom_java_unsafe_field_page{page}'
    anchor = f'PUBLIC {symbol}\n{symbol} LABEL BYTE\n'
    check(pages.count(anchor) == 1, 'Expected one original Field64 page')
    offset = pages.index(anchor) + len(anchor)
    for _ in range(index * 5):
        offset = pages.index('\n', offset) + 1
    values = _field_record(row)
    text = (' DWORD %d,%d,%d,%d\n DWORD %d,%d,%d,%d\n QWORD %d,%d\n DWORD %d,%d\n QWORD %d\n') % values
    check(pages.startswith(text, offset), 'Original Field64 declaration or address binding changed')
    return dict(page=symbol, offset=index * 64, values=list(values))


def project(classes, batches, previous, field_pages, *, source_sha256):
    return _project(classes, batches, previous, lambda row: _match_field(field_pages, row), source_sha256)


def project_image(classes, batches, previous, image, symbols, *, source_sha256):
    """Read the original unbound Field64 records directly from the installed PE."""
    def field(row):
        page, index = divmod(row['id'], FIELDS.PAGE)
        label = f'boom_java_unsafe_field_page{page}'
        values = _field_record(row)
        check(label in symbols and image.at(symbols[label] + 64 * index, 64) == struct.pack('<8I2Q2IQ', *values),
              'Different original Field64 in the active image')
        return dict(page=label, offset=index * 64, values=list(values))

    return _project(classes, batches, previous, field, source_sha256)


def _project(classes, batches, previous, match, source_sha256):
    """Admit complete sets of static fields from independently verified storage deltas."""
    check(classes and len({c['id'] for c in classes}) == len(classes), 'Unique original Classes required')
    # Instance maps do not alter static field positions. Check the actual unbound
    # address slot independently in the physical page for every selected field.
    rows, _, ranges = FIELDS.model(classes, [], [], previous['type_capacity'])
    owners = {c['id']: c for c in classes}
    check(batches and len(rows) <= previous['field_capacity'], 'Expected storage and a complete field namespace')
    seen, additions, physical = set(), [], []
    end = batches[0][1]['ordinary_roots_before']
    boundaries = {end}
    for states, storage in batches:
        check(storage['complete_source_inverse'] and storage['original_root_prefix_preserved']
              and [s['class_id'] for s in states] == storage['added_class_ids'] and states
              and storage['ordinary_roots_before'] == end, 'Discontinuous or mismatched Class storage')
        tail = []
        for state in states:
            cid = state['class_id']
            check(cid in owners and cid not in seen, 'Duplicate or unknown Class')
            seen.add(cid)
            owner = owners[cid]
            check(state['source_sha256'] == owner['origin']['sha256'] and state['name'] == owner['name'],
                  'Original Class identity changed')
            start, count = ranges[cid]
            fields = [r for r in rows[start:start + count] if r['access'] & 8]
            check([f['index'] for f in state['fields']] == [r['field_index'] for r in fields],
                  'Every declared static field must have storage in declaration order')
            for field, row in zip(state['fields'], fields):
                check(all(field[k] == row[k] for k in ('name', 'descriptor', 'access', 'reference'))
                      and field['declared_storage_bytes'] == row['storage_bytes'], 'Static field identity differs')
                label = f"boom_s{cid}_{row['field_index']}"
                root_index = None
                if row['reference']:
                    root_index = end + len(tail)
                    tail.append(label)
                physical.append(match(row))
                additions.append(dict(field_id=row['id'], holder=cid, field_index=row['field_index'],
                                      kind=row['kind'], width=row['storage_bytes'], reference=row['reference'],
                                      access=row['access'], storage_symbol=label, registered_root_index=root_index,
                                      original_Field64_flags=2 | int(row['reference']),
                                      original_Field64_address_function=0))
            tail.append(f'boom_batch_class_failure_root{cid}')
        end += len(tail)
        check(tail == storage['root_symbols'] and end == storage['ordinary_roots_after'],
              'Static references and failure roots must match the exact registered tail')
        boundaries.add(end)
    check(previous['root_cells'] in boundaries, 'Previous root count is not a batch boundary')
    model = STATIC.extend_bindings(previous, additions, root_cells=end, source_sha256=source_sha256)
    return model, dict(records=physical, additions=additions, root_cells=end)


def verify_linked(image, symbols, proof):
    """Read each original Field64 and its static binding from the same linked PE."""
    rows = proof['additions']
    check(len(rows) == len(proof['records']), 'Incomplete original Field64 proof')
    pool, directory = symbols['boom_unsafe_static_pool'], symbols['boom_unsafe_static_rows']
    count, stride, _, roots = struct.unpack('<4I', image.at(pool + 72, 16))
    check(stride == 48 and roots == proof['root_cells'] and
          struct.unpack('<3Q', image.at(pool + 24, 24)) == tuple(image.base + symbols[n] for n in
          ('boom_unsafe_static_rows', 'boom_probe_static_roots', 'boom_probe_static_root_count')),
          'Static directory header changed')
    check(image.at(symbols['boom_probe_static_root_count'], 8) == struct.pack('<Q', roots),
          'Static directory and active root count differ')
    for row, record in zip(rows, proof['records']):
        fid = row['field_id']
        page, index = divmod(fid, FIELDS.PAGE)
        check(record['page'] == f'boom_java_unsafe_field_page{page}' and record['offset'] == index * 64,
              'Field64 page identity changed')
        raw = symbols[record['page']] + record['offset']
        check(image.at(raw, 64) == struct.pack('<8I2Q2IQ', *record['values']), 'Linked Field64 differs')
        lo, hi = 0, count
        while lo < hi:
            mid = (lo + hi) // 2
            if struct.unpack('<I', image.at(directory + stride * mid, 4))[0] < fid:
                lo = mid + 1
            else:
                hi = mid
        cell = symbols[row['storage_symbol']]
        root = row['registered_root_index']
        if row['reference']:
            check(0 <= root < roots and cell == symbols['boom_probe_static_roots'] + root * 8,
                  'Reference is outside its registered root cell')
        else:
            check(root is None, 'Scalar cannot be an oop root')
        expected = struct.pack('<6IQ2IQ', fid, row['holder'], row['field_index'], row['kind'], row['width'],
                               int(row['reference']), image.base + cell, root if root is not None else 0xffffffff,
                               row['access'], image.base + raw)
        check(lo < count and image.at(directory + stride * lo, stride) == expected
              and image.initial_zero(cell, 8), 'Linked static storage or binding differs')
    return dict(verified=True, bindings=len(rows), root_cells=roots, total_bindings=count)
