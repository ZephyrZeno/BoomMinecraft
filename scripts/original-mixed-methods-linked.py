"""Validate mixed method batches from an observed virtual or interface call in a linked Windows image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('mixed_methods_' + name, Path(__file__).with_name(name + '.py'))
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BATCH = _load('original-method-batch-linked')
CTOR = _load('original-constructor-family-linked')
STATIC = _load('original-mixed-call-path')
require = BATCH.require


def check_source(methods, plans, selected, constructors):
    """Partition original methods between the two entry directories, including leaves."""
    by_id = {m['UID']: m for m in methods}
    require(by_id and len(by_id) == len(methods) and all(type(k) is int and k >= 0 for k in by_id)
            and plans.keys() == selected.keys() == {str(k) for k in by_id}, 'Different method inventories')
    ordinary, initializers, leaves = [], [], []
    for uid, m in by_id.items():
        code = bytes.fromhex(m['Code_hex'])
        item = selected[str(uid)]
        require(code and not m['original_handlers'] and not m['access'] & (0x100 | 0x400)
                and m['name'] != '<clinit>' and m['Code_SHA256'] == sha256(code).hexdigest()
                and (item['class_id'], item['name'], item['descriptor'], item['source_sha256'], item['code_sha256'])
                == (m['Class'], m['name'], m['descriptor'], m['Class_SHA256'], m['Code_SHA256']),
                'Expected original Code without handlers')
        if m['name'] == '<init>':
            require(not m['access'] & 8 and m['descriptor'].endswith(')V'), 'Invalid constructor')
            initializers.append(uid)
        else:
            ordinary.append(uid)
        ops = list(BATCH.IR.stream(code))
        require([op['pc'] for op in ops] == m['emitted_PCs'], 'Incomplete emitted PC trace')
        calls = plans[str(uid)]
        invokes = [op for op in ops if 182 <= op['opcode'] <= 186]
        require(len(invokes) == len(calls), 'Missing or extra call')
        if not invokes:
            leaves.append(uid)
        for op, call in zip(invokes, calls):
            pc, opcode = op['pc'], op['opcode']
            cp = int.from_bytes(code[pc + 1:pc + 3], 'big')
            require((uid, pc, opcode, op['next'], cp) ==
                    tuple(call[k] for k in ('caller', 'PC', 'opcode', 'end_PC', 'constant')),
                    'Different original call')
            if call['kind'] in ('interface-dispatch', 'virtual-dispatch'):
                require(opcode == (185 if call['kind'] == 'interface-dispatch' else 182)
                        and call['label'] == f"boom_batch_call_{m['Class']}_{cp}_{opcode}",
                        'Wrong dispatch site')
                continue
            target = call['target']
            require(opcode in (182, 183, 184) and call['label'] == f'boom_m{target}'
                    and call['kind'] == ('original-code' if target in by_id else 'selected'),
                    'Wrong direct method')
            if target in by_id:
                peer, member = by_id[target], call['member']
                require((peer['Class'], peer['name'], peer['descriptor']) ==
                        (call['defining_class'], member['name'], member['descriptor'])
                        and bool(peer['access'] & 8) == (opcode == 184)
                        and (peer['name'] != '<init>' or opcode == 183), 'Wrong direct method signature')
    sites = constructors['sites']
    require(len(sites) == len(initializers) and {s['row']['method'] for s in sites} == set(initializers),
            'Different constructor inventory')
    for site in sites:
        row = site['row']
        m = by_id[row['method']]
        require(row['available'] and row['target_emitted']
                and (row['owner'], row['descriptor'], row['modifiers'], row['source_sha256'], row['code_sha256']) ==
                (m['Class'], m['descriptor'], m['access'], m['Class_SHA256'], m['Code_SHA256']),
                'Different constructor record')
    return dict(ordinary=ordinary, constructors=initializers, leaves=leaves)


def direct_binding(methods, plans, changes, path_plan, binding, target):
    """Bind a direct helper graph to the prior dispatch without inventing new tables."""
    require(not changes['selected_dispatch_sites'] and not changes['selected_dispatch_tables']
            and not changes['selected_dispatch_data_sha256'], 'Missing new dispatch evidence')
    by_id = {m['UID']: m for m in methods}
    require(target in by_id and binding['verified'] and not binding['linked_new_body']
            and not binding['execution_inferred'] and binding['pending_diagnostic'] == f'boom_m{target}',
            'Expected the observed pending method')
    invoke, table, site = binding['invoke'], binding['table'], binding['site']
    position, member = binding['position'], invoke['member']
    require((position['UID'], position['PC']) == (invoke['caller'], invoke['PC'])
            and invoke['caller'] not in by_id and invoke['caller'] in site['caller_methods']
            and invoke['opcode'] == site['opcode'] in (182, 185)
            and invoke['constant'] == site['constant'] and invoke['label'] == site['label']
            and site == path_plan['sites'].get(site['label'])
            and table == path_plan['tables'].get(str(site['table'])) and table['id'] == site['table'],
            'Changed incoming call or receiver table')
    body = by_id[target]
    receivers = sorted(r['receiver'] for r in table['rows'] if not r['error'] and r['target'] == target)
    require(receivers and receivers == binding['possible_receivers']
            and not body['access'] & 8 and body['name'] != '<init>'
            and body['name'] == member['name'] and body['descriptor'] == member['descriptor'] == site['descriptor'],
            'Different receiver implementation')
    # Only the entry is reached by dispatch. Follow static and special calls,
    # including constructors, without inferring that all branches executed.
    pending, seen = [target], set()
    while pending:
        uid = pending.pop()
        if uid in seen:
            continue
        seen.add(uid)
        for call in plans[str(uid)]:
            require(call['opcode'] in (183, 184) and call['kind'] in ('original-code', 'selected'),
                    'Missing dispatch evidence for outgoing call')
            if call['kind'] == 'original-code':
                require(call['target'] in by_id, 'Missing direct helper')
                pending.append(call['target'])
    require(seen == by_id.keys(), 'Unreachable method in direct batch')
    return dict(verified=True, linked_invoke=invoke, runtime_table=table)


def verify(image, symbols, materialized, assembly, *, methods, changes, directory, constructors,
           dispatch, plans, path_plan, binding, target):
    """Require executable wrappers, original PC traces and the retained incoming call together."""
    selected = changes['selected_methods']
    groups = check_source(methods, plans, selected, constructors)
    require(not changes['selected_handler_data_sha256'], 'Unexpected handler tables')
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(frames) == len(materialized['runtime_functions']), 'Duplicate method frame')
    rows = BATCH.DIRECTORY.verify(image, symbols, directory, groups['ordinary'], selected)
    ctors = CTOR.verify(image, symbols, constructors) if groups['constructors'] else []
    if dispatch is None:
        binding = direct_binding(methods, plans, changes, path_plan, binding, target)
        tables = None
    else:
        tables = BATCH.DISPATCH.verify_linked(image, symbols, dispatch, changes)
    entries, calls = {}, []
    for m in methods:
        uid = m['UID']
        label = f'boom_m{uid}'
        if m['access'] & 8:
            row = dict(target=uid, label=label, owner=m['Class'])
            entries[uid] = STATIC.static_entry(image, symbols, frames, row)
        else:
            entries[uid] = BATCH.ENTRIES.instance_entry(image, symbols, uid, m['access'], frames)
        if uid in groups['leaves']:
            start = symbols[label + '_body']
            size = frames[start] - start
            require(size > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
                    'Expected an executable leaf')
            BATCH.STEPS._trace(image.at(start, size), uid, m['emitted_PCs'], assembly)
        else:
            calls.extend(BATCH.STEPS.verify(image, symbols, materialized, m, assembly, plans[str(uid)]))
    paths = BATCH.PATHS.verify(image, symbols, path_plan, materialized)
    incoming = BATCH.join(calls, paths['calls'], entries, binding, path_plan['tables'], target)
    return dict(directory=rows, constructors=ctors, entries=entries, leaves=groups['leaves'], calls=calls,
                paths=paths, dispatch=tables, retained_call=incoming, execution_inferred=False)
