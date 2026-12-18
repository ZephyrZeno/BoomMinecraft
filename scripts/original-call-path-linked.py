"""Join qualified callers on both sides of an original method batch for PE verification."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('call_path_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
INCOMING = _load('original-incoming-dispatch')
BRIDGES = _load('original-virtual-bridge-linked')
TABLES = _load('original-mixed-dispatch-source')
EXPANDED = _load('original-dispatch-expanded-source')
require = CALLS.require


def project(selection, incoming, outgoing, *, retained_tables=()):
    """Combine original-incoming-dispatch and original-dispatch-callers-linked records.

    Keep repeated PCs in different methods and count an internal virtual call
    only once when it has both an incoming and an outgoing record.
    Validate original call sites before applying source-verified generated
    receivers. The final symbol list must include their overrides.
    """
    require(selection['dispatch_rows_pruned'] is False and not incoming['execution_inferred'],
            'Expected complete original receiver tables')
    selected = selection['selected_methods']
    tables, sites, positions = {}, {}, {}
    remaining = set()
    for key, table in incoming['tables'].items():
        require(table == selection['selected_dispatch_tables'][key] and key == str(table['id']),
                'Incoming receiver table differs from selection')
    for label, site in incoming['sites'].items():
        require(selection['selected_dispatch_sites'][label] == site and str(site['table']) in incoming['tables'],
                'Incoming site differs from selection')
        for uid in site['caller_methods']:
            require((label, uid) not in remaining, 'Duplicate incoming caller identity')
            remaining.add((label, uid))

    def include(row, side):
        uid, pc, label = row['caller'], row['PC'], row['label']
        site = selection['selected_dispatch_sites'][label]
        key = str(site['table'])
        table = selection['selected_dispatch_tables'][key]
        method = selected[str(uid)]
        size = 5 if site['opcode'] == 185 else 3
        require(site['opcode'] in (182, 185) and site['label'] == label and site['diagnostic'] is None
                and site['caller_methods'].count(uid) == 1 and site['caller_class'] == method['class_id']
                and site['class_sha256'] == method['source_sha256'] and site['table'] == table['id'] == row['table']
                and table['diagnostic'] is None and site['resolved_method'] == table['resolved_method']
                and site['dispatch']['interface'] is table['interface'] is (size == 5)
                and type(pc) is int and 0 <= pc and pc + size == row['end_PC'],
                'Inconsistent call position, host or receiver table')
        tables[key], sites[label] = table, site
        entry = positions.setdefault((uid, pc), dict(caller=uid, PC=pc, end_PC=pc+size, label=label,
                                                     table=site['table'], incoming=False, outgoing=False))
        require(entry['label'] == label and not entry[side], 'Conflicting or duplicate source position')
        entry[side] = True

    for mode in ('selected_calls', 'unselected_calls'):
        for record in incoming[mode]:
            label, uid = record['label'], record['UID']
            require((label, uid) in remaining and record['PCs']
                    and (str(uid) in selected) == (mode == 'selected_calls'), 'Unexpected caller selection')
            remaining.remove((label, uid))
            if mode == 'unselected_calls':
                continue
            require(selected[str(uid)]['code_sha256'] == record['Code_SHA256'], 'Incoming method Code differs')
            site = incoming['sites'][label]
            for pc in record['PCs']:
                include(dict(caller=uid, PC=pc, end_PC=pc + (5 if site['opcode'] == 185 else 3),
                             label=label, table=site['table']), 'incoming')
    require(not remaining and sites == incoming['sites'] and tables == incoming['tables'],
            'Incomplete incoming coverage')
    for row in outgoing:
        include(row, 'outgoing')
    require(positions, 'No selected virtual or interface calls')
    expanded = set()
    for retained in retained_tables:
        key = str(retained['table_id'])
        require(key in tables and key not in expanded and
                tables[key] == retained['original_table'],
                'Retained table must match one selected call path')
        original = tables[key]
        last = max((row['receiver'] for row in original['rows']), default=-1)
        for row in retained['extension_rows']:
            require(type(row['receiver']) is int and row['receiver'] > last,
                    'Generated receivers must follow the original table in order')
            last = row['receiver']
        tables[key] = EXPANDED.runtime_table(retained)
        expanded.add(key)
    ordered = [positions[k] for k in sorted(positions)]
    symbols = {'boom_batch_virtual_invoke'}
    symbols.update(f"boom_m{row['caller']}_body" for row in ordered)
    for key, table in tables.items():
        symbols.add(TABLES.TABLE + key)
        targets = [table['array_target'], *(r['target'] for r in table['rows'])]
        symbols.update('boom_m' + str(uid) for uid in targets if uid is not None)
    for label, site in sites.items():
        symbols.update((label, TABLES.CONSTRAINT + label))
        symbols.update('boom_t' + str(site['dispatch'][k]) for k in ('symbolic_owner', 'receiver_constraint'))
    return dict(tables=tables, sites=sites, calls=ordered, symbols=sorted(symbols), execution_inferred=False)


def _check_direct_calls(selection, methods, calls):
    """Prove that a batch reached by virtual dispatch makes only direct calls."""
    positions = set()
    for method in methods:
        uid = method['UID']
        chosen = selection['selected_methods'][str(uid)]
        code = bytes.fromhex(method['Code_hex'])
        require(code and sha256(code).hexdigest() == method['Code_SHA256'] == chosen['code_sha256']
                and method['Class'] == chosen['class_id'] and method['Class_SHA256'] == chosen['source_sha256'],
                'Original caller changed')
        require(not any(b['kind'] == 'virtual_dispatch' for b in method['bindings']),
                'Unexpected dispatch binding in direct calls')
        ops = list(INCOMING.INVOCATION.C.IR.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete emitted instruction coverage')
        for op in ops:
            opcode = op['opcode']
            if 182 <= opcode <= 186:
                require(opcode in (183, 184), 'Missing outgoing dispatch or dynamic invocation')
                positions.add((uid, op['pc'], opcode, op['operand']['Constant']))
    require(len(positions) == len(calls)
            and positions == {(c['caller'], c['PC'], c['opcode'], c['constant']) for c in calls},
            'Different direct call positions')


def replay(sources, selection, methods, calls, *, retained_tables=()):
    """Join original callers and the virtual calls emitted by the same batch.

    A forwarding method can call the interface that selected it. Both passes
    must then find the same instruction, even when the receiver will change.
    """
    ids = {method['UID'] for method in methods}
    require(ids and len(ids) == len(methods), 'Expected distinct replayed methods')
    require(all(call['caller'] in ids for call in calls), 'Call outside replayed methods')
    incoming = INCOMING.qualify(sources, selection, sorted(ids))
    direct = all(c.get('opcode') in (183, 184) and c['kind'] not in CALLS.KINDS for c in calls)
    if incoming['selected_calls'] and direct:
        require(all(row['UID'] not in ids for row in incoming['selected_calls']),
                'Incomplete internal dispatch path')
        _check_direct_calls(selection, methods, calls)
        outgoing = []
    else:
        outgoing = CALLS.qualify(methods, selection, calls, sources=sources)
    plan = project(selection, incoming, outgoing, retained_tables=retained_tables)
    for call in plan['calls']:
        if call['caller'] in ids and str(call['table']) in incoming['tables']:
            require(call['incoming'] and call['outgoing'], 'Incomplete internal dispatch path')
    return plan


def verify(image, symbols, plan, materialized):
    """Require original tables and bridges, and tie all outgoing calls to the new object."""
    require(set(plan['symbols']) <= symbols.keys(), 'Missing linked call path symbols')
    dispatch = TABLES.verify_linked(image, symbols, plan['tables'], plan['sites'])
    bridges = BRIDGES.verify(image, symbols, plan['sites'])
    starts = {symbols[f"boom_m{r['caller']}_body"] for r in plan['calls']}
    frames = [r for r in image.frames if r[0] in starts]
    calls = CALLS.verify(image, symbols, dict(runtime_functions=frames), plan['calls'])
    outgoing = [r for r in plan['calls'] if r['outgoing']]
    if outgoing:
        emitted = CALLS.verify(image, symbols, materialized, outgoing)
        require(emitted == [r for r in calls if r['outgoing']], 'Call differs in batch and PE unwind views')
    return dict(dispatch=dispatch, bridges=bridges, calls=calls, execution_inferred=False)
