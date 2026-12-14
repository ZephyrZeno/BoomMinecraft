"""Check the complete set of appended Supplier and inherited Object rows."""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location(
    'bound_supplier_tables', Path(__file__).with_name('normal-lambda-supplier-linked-source.py'))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
require = S.require

writer_spec = importlib.util.spec_from_file_location(
    'bound_supplier_dispatch_writer', Path(__file__).with_name('select-batch-dispatch.py'))
writer = importlib.util.module_from_spec(writer_spec)
writer_spec.loader.exec_module(writer)


def project(records, normal, changes, inherited, selection, before, after):
    ids = [g['type_id'] for g in records]
    require(ids and ids == sorted(set(ids)), 'Ordered generated receiver identities required')
    by_id = {g['type_id']: g for g in records}
    sam_targets = {}
    for cid, g in by_id.items():
        p, facts = g['contract'], normal['per_record'][str(cid)]
        sam = g['methods'][2]
        require(p['interface']['name'] == 'java/util/function/Supplier'
                and p['interface']['class_id'] == facts['interface_type_id']
                and p['host']['class_id'] == facts['host_type_id']
                and sam['class_id'] == cid and (sam['name'], sam['descriptor']) == ('get', '()Ljava/lang/Object;'),
                'Generated Supplier receiver, host or method mismatch')
        sam_targets[cid] = sam['id']
    iface = {normal['per_record'][str(i)]['SAM_original_UID'] for i in ids}
    require(len(iface) == 1 and len(set(sam_targets.values())) == len(ids),
            'One original Supplier.get and distinct generated methods required')
    interface, = iface
    selected = selection['selected_dispatch_tables']
    wanted = {int(k) for k, t in selected.items() if t['resolved_method'] == interface}
    supplied, expected, tables = set(), [], {}
    for change in changes:
        tid, method = change['id'], change['resolved_method']
        n, count = change['old_rows'], change['new_rows']
        require(tid not in tables and selected[str(tid)]['id'] == tid
                and selected[str(tid)]['resolved_method'] == method
                and change['appended_receiver_types'] == ids and count == n + len(ids),
                'Each retained table must gain all generated receivers in order')
        if method == interface:
            require(selected[str(tid)]['interface'], 'Expected original interface dispatch')
            supplied.add(tid)
        old = S.table_prefix(before, tid, n)
        new = S.table_prefix(after, tid, count)
        rows = []
        for cid in ids:
            target = sam_targets[cid] if method == interface else method
            if method != interface:
                expected.append((cid, method, 'boom_m' + str(method)))
            rows.append(dict(receiver=cid, target=target))
        suffix = ''.join(f" DWORD {r['receiver']},0\n QWORD OFFSET boom_m{r['target']}\n" for r in rows)
        require(new == old + suffix, 'Retained table prefix or generated method pointer changed')
        tables[tid] = dict(id=tid, old_rows=n, new_rows=count, method=method, appended=rows,
                           prefix_sha256=hashlib.sha256(old.encode()).hexdigest())
    require(wanted and supplied == wanted, 'Missing original Supplier dispatch table')
    for row in inherited:
        cid = row['type_id']
        require(cid in by_id and row['host'] == by_id[cid]['contract']['host']['class_id']
                and row['CP'] == by_id[cid]['contract']['constant'] and row['normal_entry_not_body']
                and row['selected_target']['UID'] == row['resolved_UID']
                and row['selected_target']['holder'] == by_id[cid]['object_constructor']['class_id']
                and row['selection']['kind'] == 'original-Object-superclass',
                'Inherited method must resolve to its original Object entry')
    require(Counter(expected) == Counter((r['type_id'], r['resolved_UID'], r['entry']) for r in inherited),
            'Incomplete inherited method set')
    return dict(receivers=ids, interface=interface, tables=list(tables.values()))


def extend_original_tables(tables, plan):
    """Join overlapping original and generated dispatch projections before PE readback."""
    result = dict(tables)
    ids = plan['receivers']
    require(ids and ids == sorted(set(ids)), 'Ordered generated receivers required')
    seen = set()
    for change in plan['tables']:
        tid = change['id']
        require(tid not in seen, 'Duplicate Supplier table')
        seen.add(tid)
        key = str(tid)
        if key not in tables:
            continue
        table = tables[key]
        rows, extra = table['rows'], change['appended']
        require(table['id'] == tid and table['resolved_method'] == change['method']
                and len(rows) == change['old_rows'] and len(rows) + len(ids) == change['new_rows']
                and all(r['receiver'] < ids[0] for r in rows)
                and [r['receiver'] for r in extra] == ids,
                'Original table and Supplier receiver interval differ')
        prefix = S.table_prefix(writer.table_source(table), tid, len(rows))
        require(hashlib.sha256(prefix.encode()).hexdigest() == change['prefix_sha256'],
                'Original dispatch prefix differs from Supplier source')
        require(all(type(r['target']) is int and r['target'] >= 0 for r in extra),
                'Concrete Supplier target required')
        result[key] = dict(table, rows=rows + [
            dict(receiver=r['receiver'], target=r['target'], error=0) for r in extra])
    return result


def verify(image, symbols, plan):
    """Verify all receiver rows directly in a newly linked PE, including the first."""
    checked, seen = [], set()
    for table in plan['tables']:
        start = symbols['boom_batch_vtable' + str(table['id'])]
        n, first = table['new_rows'], table['old_rows']
        require(start > 0 and start % 8 == 0 and start not in seen
                and not image.virtual_section(start, 40 + 16 * n)['flags'] & 0xa0000000,
                'Separate read-only dispatch data required')
        seen.add(start)
        require(struct.unpack('<4IQ', image.at(start, 24)) == (0x56445350, 1, n, 0, image.base + start + 40)
                and n - first == len(plan['receivers'])
                and [row['receiver'] for row in table['appended']] == plan['receivers'],
                'Dispatch directory or receiver interval changed')
        for i, row in enumerate(table['appended'], first):
            at = start + 40 + i * 16
            target = symbols['boom_m' + str(row['target'])]
            require(target > 0 and image.virtual_section(target, 1)['flags'] & 0x20000000
                    and struct.unpack('<2IQ', image.at(at, 16)) == (row['receiver'], 0, image.base + target),
                    'Wrong generated receiver, error or target')
            checked.append(dict(table=table['id'], row_RVA=at, target_RVA=target, receiver=row['receiver']))
    return checked
