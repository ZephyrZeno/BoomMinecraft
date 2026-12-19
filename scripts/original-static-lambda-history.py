"""Verify static Lambda dispatch across successive batches in one linked image."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'static_lambda_link', Path(__file__).with_name('original-static-lambda-linked.py'))
LINK = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LINK)
require = LINK.require


def _tables(plans):
    """Fold each table separately, since different interfaces share Object methods."""
    merged = {}
    previous = -1
    generated = set()
    for plan in plans:
        ids, sam = plan['receivers'], plan['interface']
        require(ids and all(type(cid) is int for cid in ids)
                and ids == sorted(set(ids)) and ids[0] > previous,
                'Batches must introduce distinct receiver classes in order')
        previous = ids[-1]
        # project() emits constructor, factory and SAM edges for each receiver.
        edges = plan['edges']
        callers = {entry for entry, _ in edges}
        require(len(edges) == len(callers) == 3 * len(ids) and callers.isdisjoint(generated),
                'Missing or repeated generated methods')
        generated.update(callers)
        bridges = [entry for entry, _ in edges[2::3]]
        seen, has_sam = set(), False
        for change in plan['tables']:
            tid, method = change['id'], change['method']
            start, end = change['old_rows'], change['new_rows']
            rows = change['appended']
            require(tid not in seen and type(start) is int and type(end) is int
                    and start >= 0 and end == start + len(ids)
                    and [row['receiver'] for row in rows] == ids,
                    'Duplicate table or incomplete receiver interval')
            seen.add(tid)
            calls = [row['target'] for row in rows]
            if method == sam:
                require(calls == bridges,
                        'Functional method tables disagree on generated targets')
                has_sam = True
            else:
                require(all(target == method for target in calls),
                        'Inherited dispatch must retain the original implementation')
            if tid not in merged:
                merged[tid] = dict(id=tid, method=method, old_rows=start,
                                   new_rows=start, appended=[])
            table = merged[tid]
            require(table['method'] == method and table['new_rows'] == start,
                    'Discontinuous receiver history or changed method')
            table['appended'].extend(rows)
            table['new_rows'] = end
        require(has_sam, 'Missing functional method dispatch')
    require(merged, 'Expected at least one dispatch batch')
    return merged


def _extend_inherited(tables, plans, successor):
    """Include shared Object rows from a separately verified factory kind."""
    ids = successor['receivers']
    require(ids and all(type(cid) is int for cid in ids)
            and ids == sorted(set(ids)) and ids[0] > plans[-1]['receivers'][-1],
            'Expected subsequent receiver classes')
    functional = {plan['interface'] for plan in plans} | {successor['interface']}
    seen = set()
    for change in successor['tables']:
        tid = change['id']
        require(tid not in seen, 'Repeated successor table')
        seen.add(tid)
        if tid not in tables:
            continue
        table = tables[tid]
        method = table['method']
        start, end = change['old_rows'], change['new_rows']
        require(method not in functional and method == change['method']
                and type(start) is int and type(end) is int
                and table['new_rows'] == start and end == start + len(ids)
                and [(r['receiver'], r['target']) for r in change['appended']]
                == [(cid, method) for cid in ids],
                'Expected a continuous sequence of inherited receiver rows')
        table['appended'].extend(change['appended'])
        table['new_rows'] = end


def verify_rows(image, symbols, plans, *, successor=None):
    """Check every historical row against the final size and addresses in the PE."""
    plans = list(plans)
    tables = _tables(plans)
    if successor is not None:
        _extend_inherited(tables, plans, successor)
    ranges = []
    checked = {}
    for tid, table in tables.items():
        base = symbols[f'boom_batch_vtable{tid}']
        ranges.append((base, base + 40 + 16 * table['new_rows']))
        receivers = [row['receiver'] for row in table['appended']]
        rows = LINK.TABLES.verify(image, symbols, dict(receivers=receivers, tables=[table]))
        for row in rows:
            checked[tid, row['receiver']] = row
    ranges.sort()
    require(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])),
            'Overlapping dispatch tables')
    return [[checked[t['id'], cid] for t in plan['tables'] for cid in plan['receivers']]
            for plan in plans]


def verify(image, symbols, batches, *, successor=None):
    """Return one linked result per source plan, including its original row order."""
    batches = list(batches)
    rows = verify_rows(image, symbols, [plan for plan, _ in batches], successor=successor)
    results = []
    for (plan, materialized), checked in zip(batches, rows, strict=True):
        # The old header counts no longer exist. Verify calls and frames per object.
        result = LINK.verify(image, symbols, dict(plan, tables=[]), materialized)
        result['receiver_rows'] = checked
        results.append(result)
    return results
