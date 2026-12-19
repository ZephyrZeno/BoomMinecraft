"""Validate mixed method batches from an observed interface call in a linked Windows image."""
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
