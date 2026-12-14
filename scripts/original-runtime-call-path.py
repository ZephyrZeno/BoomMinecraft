"""Apply generated receiver rows to a qualified original call path before PE verification."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('runtime_path_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PATH = _load('original-call-path-linked')
BATCH = _load('original-dispatch-batch')
require = PATH.require


def _object_pair(source, other, sites, object_id):
    """Check two independently selected tables for the same public Object method."""
    uid = source['resolved_method']
    require(not source['interface'] and other['interface'] and source['id'] != other['id']
            and source['array_target'] == uid and not source['array_error']
            and all(source[k] == other[k] for k in ('resolved_method', 'array_target', 'array_error', 'rows'))
            and not source['diagnostic'] and not other['diagnostic'],
            'Class and interface tables disagree on original Object dispatch')
    declarations = set()
    for table in (source, other):
        callers = [s for s in sites.values() if s['table'] == table['id']]
        require(callers, 'Missing original Object call site')
        for site in callers:
            dispatch = site['dispatch']
            require(dispatch['resolved_owner'] == object_id and dispatch['interface'] is table['interface']
                    and site['opcode'] == (185 if table['interface'] else 182)
                    and site['resolved_method'] == uid, 'Different Object method or opcode')
            declarations.add((dispatch['resolved_index'], site['descriptor']))
    require(len(declarations) == 1, 'Object declaration slot or signature changed')


def extend(plan, runtime, object_id):
    """Keep site constraints separate even when the two opcodes need the same generated overrides."""
    original = plan['tables']
    tables = dict(original)
    symbols = set(plan['symbols'])
    companions = {}
    counts = {}
    for key, table in runtime.items():
        require(key in original, 'Unrelated runtime table')
        base = original[key]
        n = len(base['rows'])
        require(key == str(base['id']) and table == dict(base, rows=table['rows'])
                and table['rows'][:n] == base['rows'], 'Different original receiver rows or header')
        extra = table['rows'][n:]
        last = max((r['receiver'] for r in base['rows']), default=-1)
        for row in extra:
            require(type(row['receiver']) is int and row['receiver'] > last and not row['error']
                    and type(row['target']) is int and row['target'] >= 0,
                    'Invalid generated receiver or override')
            last = row['receiver']
            symbols.add('boom_m' + str(row['target']))
        tables[key] = table
        if not extra:
            continue
        counts[key] = len(extra)
        if base['interface'] or base['array_target'] is None:
            continue
        for other_key, other in original.items():
            if not other['interface'] or other['resolved_method'] != base['resolved_method']:
                continue
            _object_pair(base, other, plan['sites'], object_id)
            require(other_key not in companions, 'Ambiguous Object companion table')
            expanded = dict(other, rows=other['rows'] + extra)
            require(other_key not in runtime or runtime[other_key] == expanded,
                    'Independent interface receiver extension disagrees')
            tables[other_key] = expanded
            counts[other_key] = len(extra)
            companions[other_key] = key
    return dict(plan, tables=tables, symbols=sorted(symbols), generated_row_counts=counts,
                object_companions=companions, execution_inferred=False)


def project(selection, incoming, outgoing, proof, changes, *, object_id):
    """Join source-qualified calls with the dispatch batch's digest-checked runtime tables."""
    require(proof['verified'] and proof['linked_receiver_check_required'] and not proof['receiver_pruning'],
            'Verified, unpruned dispatch source required')
    plan = PATH.project(selection, incoming, outgoing)
    sites = changes['selected_dispatch_sites']
    require(set(sites) == set(proof['sites']) and all(plan['sites'].get(k) == v for k, v in sites.items()),
            'Dispatch sites differ from qualified callers')
    new = BATCH._extended_tables(changes['selected_dispatch_tables'], proof['new_interface_rows'])
    runtime = BATCH.R.runtime_tables(new, proof['retained_tables'])
    require(runtime.keys() == {str(site['table']) for site in sites.values()},
            'Incomplete emitted and retained dispatch tables')
    return extend(plan, runtime, object_id)
