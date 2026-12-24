"""Check cumulative static field bindings when linking another original Class batch."""
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'chain_admission', Path(__file__).with_name('original-static-field-admission.py'))
ADMISSION = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ADMISSION)
check = ADMISSION.check
COUNT = 'boom_probe_static_root_count'


def verify_linked(image, symbols, batches, *, previous_counters, counters):
    """Replay every admitted tail. Only the last batch is new to the parent image."""
    check(batches and COUNT in previous_counters, 'Expected a parent root count and an ordered history')
    rows, records, seen_fields, seen_classes = [], [], set(), set()
    start = batches[0][0]['ordinary_roots_before']
    check(type(start) is int and start >= 0, 'Invalid first root index')
    bank = symbols['boom_probe_static_roots']
    for storage, proof in batches:
        classes = storage['added_class_ids']
        check(classes and storage['complete_source_inverse'] and storage['original_root_prefix_preserved']
              and start == storage['ordinary_roots_before'], 'Missing or discontinuous static storage')
        check(len(proof['additions']) == len(proof['records']), 'Incomplete per-batch Field64 records')
        fields = {cid: [] for cid in classes}
        check(len(fields) == len(classes) and seen_classes.isdisjoint(fields), 'Repeated Class storage')
        seen_classes.update(fields)
        for row, record in zip(proof['additions'], proof['records']):
            cid, fid, index = row['holder'], row['field_id'], row['field_index']
            check(cid in fields and fid not in seen_fields and row['storage_symbol'] == f'boom_s{cid}_{index}',
                  'Repeated or unrelated static field')
            seen_fields.add(fid)
            values = record['values']
            check(len(values) == 13 and values[:4] == [cid, index, row['access'], row['kind']]
                  and values[6:] == [row['width'], 2 | int(row['reference']), 0, 0, fid, 0, 0],
                  'Field64 identity differs from the static binding')
            fields[cid].append(row)
        roots = []
        for cid, group in fields.items():
            last = -1
            for row in group:
                check(row['field_index'] > last, 'Static fields must retain declaration order')
                last = row['field_index']
                if row['reference']:
                    check(row['registered_root_index'] == start + len(roots), 'Moved static reference')
                    roots.append(row['storage_symbol'])
            roots.append(f'boom_batch_class_failure_root{cid}')
        end = start + len(roots)
        check(roots == storage['root_symbols'] and end == storage['ordinary_roots_after'] == proof['root_cells'],
              'Static fields and Class failure cells do not fill the registered tail')
        for slot, name in enumerate(roots, start):
            check(symbols.get(name) == bank + 8 * slot and image.initial_zero(bank + 8 * slot, 8),
                  'Incorrect linked root address or initial value')
        rows.extend(proof['additions'])
        records.extend(proof['records'])
        start = end
    check(batches[-1][0]['ordinary_roots_before'] == previous_counters[COUNT]
          and counters == {**previous_counters, COUNT: start}, 'Unexpected change to parent root counters')
    return ADMISSION.verify_linked(image, symbols, dict(additions=rows, records=records, root_cells=start))
