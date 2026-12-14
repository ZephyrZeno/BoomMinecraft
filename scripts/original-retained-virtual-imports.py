"""Plan missing invokevirtual adapters for already installed class dispatch tables."""
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'retained_virtual_sources', Path(__file__).with_name('original-entry-dispatch-batch.py'))
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)
require = SOURCE.require


def _index(rows, key):
    result = {row[key]: row for row in rows}
    require(result and len(result) == len(rows), 'Empty or duplicated caller inventory')
    return result


def _table(site, selection, groups):
    table = selection['selected_dispatch_tables'].get(str(site['table']))
    require(site['table_selected'] and table and table['id'] == site['table']
            and not table['interface'] and not table['diagnostic'] and table['array_target'] is None,
            'Expected a retained class table without an Object array target')
    require([r for r in table['rows'] if r['target'] is None] == site['error_rows'],
            'Virtual error rows changed')
    expected = defaultdict(list)
    for receiver, target in SOURCE._receivers(table).items():
        if target is not None:
            expected[target].append(receiver)
    require(expected and len(groups) == len(expected), 'Wrong number of receiver groups')
    for group in groups:
        uid = group['UID']
        require(group['table'] == site['table'] and group['site'] == site['site']
                and group['status'] == 'selected' and str(uid) in selection['selected_methods']
                and expected.pop(uid, None) == group['receivers'], 'Different or unresolved receiver group')
    return table


def plan(batch, methods, selection, machine):
    """Compare a complete source batch, compiler bindings and COFF imports before linking.

    Each PC needs its own binding. Repeated calls sharing one label need only one
    adapter. Other missing imports remain separate work for the linker.
    """
    require(batch['verified'] and not batch['deferred_UIDs'] and not batch['dispatch_rows_pruned']
            and not selection['dispatch_rows_pruned'] and machine['verified'] and machine['complete_COFF_equal']
            and not machine['linked'] and not machine['executed'], 'Expected an unlinked complete batch')
    roots = _index(batch['original_method_roots'], 'UID')
    units = _index(machine['units'], 'UID')
    compiled = _index(methods, 'UID')
    require(roots.keys() == compiled.keys() == units.keys(), 'Different compiled method set')
    sites, groups = {}, defaultdict(list)
    for site in batch['virtual_sites']:
        key = site['caller'], site['PC']
        require(key not in sites, 'Repeated virtual PC')
        sites[key] = site
    for group in batch['dispatch_sources']:
        groups[group['caller'], group['PC']].append(group)
    require(sites and groups.keys() == sites.keys(), 'Missing or unrelated receiver evidence')
    calls, adapters, tables = [], {}, {}
    available = set(machine['available_imports'])
    absent = set(machine['absent_imports'])
    require(not available.intersection(absent) and not machine['diagnostic_imports'],
            'Ambiguous or diagnostic imports')
    for uid, method in compiled.items():
        root, unit = roots[uid], units[uid]
        code = bytes.fromhex(method['Code_hex'])
        ops = list(SOURCE.CALLS.IR.stream(code))
        require(root['ClassID'] == method['Class'] and root['origin']['sha256'] == method['Class_SHA256']
                and root['Code_SHA256'] == method['Code_SHA256'] == sha256(code).hexdigest()
                and method['emitted_PCs'] == [op['pc'] for op in ops]
                and unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256'],
                'Different caller code, assembly or PC trace')
        bindings = Counter()
        details = {}
        for b in method['bindings']:
            if b['kind'] != 'virtual_dispatch' or b['opcode'] != 182:
                continue
            label = b['label']
            require(details.setdefault(label, b) == b, 'Conflicting bindings for one virtual symbol')
            bindings[label] += 1
        for op in ops:
            if op['opcode'] != 182:
                continue
            pc, end = op['pc'], op['next']
            site = sites.pop((uid, pc), None)
            cp = int.from_bytes(code[pc + 1:end], 'big')
            label = f"boom_batch_call_{method['Class']}_{cp}_182"
            require(site and site['site'] == label and bindings[label] > 0 and label in unit['imports'],
                    'Missing virtual source, binding or import')
            bindings[label] -= 1
            b = details[label]
            table = _table(site, selection, groups[uid, pc])
            dispatch = b['dispatch']
            require(b['caller_class'] == method['Class'] and b['caller_method'] == uid and b['constant'] == cp
                    and b['descriptor'] == site['member']['descriptor'] and not site['member']['interface']
                    and not dispatch['interface'] and table['resolved_method'] == b['resolved_method'],
                    'Virtual declaration differs')
            if 'inherited' in site:
                require(site['inherited'] == dict(symbolic_owner=dispatch['symbolic_owner'],
                        resolved_owner=dispatch['resolved_owner'], resolved_index=dispatch['resolved_index'],
                        resolved_method=b['resolved_method']) and dispatch['receiver_constraint'] == dispatch['symbolic_owner'],
                        'Inherited receiver or declaration differs')
            installed = selection['selected_dispatch_sites'].get(label)
            require(site['site_selected'] == (installed is not None), 'Wrong adapter selection state')
            if installed is None:
                require(label in absent, 'New adapter must be an unresolved import')
                adapter = dict(label=label, table=table['id'], dispatch=dispatch, member=site['member'])
                require(adapters.setdefault(label, adapter) == adapter, 'Conflicting adapter requests')
            else:
                require(label in available and installed['table'] == table['id'] and installed['dispatch'] == dispatch
                        and uid in installed['caller_methods'], 'Installed adapter differs')
            tables[str(table['id'])] = table
            calls.append(dict(caller=uid, PC=pc, end_PC=end, label=label, table=table['id']))
        require(not +bindings, 'Extra invokevirtual binding')
    require(not sites, 'Virtual source outside original code')
    return dict(calls=calls, adapters=[adapters[k] for k in sorted(adapters)], tables=tables,
                other_missing=sorted(absent - adapters.keys()), linked=False, execution_inferred=False)
