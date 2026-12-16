"""Verify JNA MemoryDisposer.run, both cleanup paths and the installed free adapter."""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIXED = _load('original-mixed-call-path')
HANDLERS = _load('original-handler-linked')
ENTRY = _load('original-dispatch-entries-linked')
MEMORY = _load('jna-memory-linked')
BATCH, CALLS, F = MIXED.BATCH, MIXED.CALLS, MEMORY.F
require = CALLS.require


def qualify(sources, previous, selected, batch, methods, binding):
    """Derive all calls again, including the existing JNA native declaration."""
    F.validate(binding)
    release = binding['entries'][1]
    caller = binding['callers'][1]
    require(batch['verified'] and not batch['deferred_UIDs'] and not batch['dispatch_rows_pruned']
            and not previous['dispatch_rows_pruned'] and not selected['dispatch_rows_pruned'],
            'Complete disposer batch required')
    roots = {r['UID']: r for r in batch['original_method_roots']}
    require(len(roots) == len(batch['original_method_roots']) == len(methods) == 3
            and roots.keys() == {m['UID'] for m in methods}, 'Different disposer group')
    names = {(m['Class'], m['name'], m['descriptor'], m['access']): uid for uid, m in roots.items()}
    run = names.get(('com/sun/jna/Memory$MemoryDisposer', 'run', '()V', 33))
    free = names.get(('com/sun/jna/Memory', 'free', '(J)V', 12))
    access = names.get(('com/sun/jna/Memory', 'access$000', '()Ljava/util/Map;', 4104))
    require(None not in (run, free, access) and free == caller['UID'], 'Expected the locked JNA methods')
    edges = {(c['caller'], c['PC']): c for c in batch['calls']}
    require(len(edges) == len(batch['calls']) == 8, 'Expected eight distinct original call sites')
    steps = []
    for method in methods:
        uid = method['UID']
        cls = sources.classes[roots[uid]['ClassID']]
        original, raw, code = BATCH._method(sources, cls, cls['method_ids'].index(uid),
                                            previous['selected_methods'])
        require(code and not original['already_selected_Code']
                and roots[uid] == dict(original, loader=cls['origin']['loader'], owner=cls['name'])
                and code['bytes'] == bytes.fromhex(method['Code_hex'])
                and code['handlers'] == method['original_handlers'], 'Different original cleanup code')
        for op in BATCH.IR.stream(code['bytes']):
            if not 182 <= op['opcode'] <= 186:
                continue
            pc = op['pc']
            edge, _ = BATCH._resolve(sources, previous['selected_methods'], original, raw, op)
            require(edges.pop((uid, pc), None) == dict(edge, caller=uid)
                    and {pc, op['next']} <= set(method['emitted_PCs']), 'Changed cleanup invocation')
            if op['opcode'] == 185:
                require(uid == run and edge['member'] == dict(owner='java/util/Map', name='remove',
                        descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', interface=True),
                        'Expected Map.remove')
                continue
            require(op['opcode'] == 184 and not edge['member']['interface'], 'Expected static call')
            target = edge['target']
            if uid == free:
                require(edge['kind'] == 'native' and target == release['method']
                        and edge['defining_class'] == release['class_id']
                        and [op, edge['member']] == caller['invocation'], 'Different native release')
            elif target in (free, access):
                require(uid == run and edge['kind'] == 'original-code', 'Different helper')
            else:
                require(uid == run and edge['kind'] == 'selected' and edge['member'] == dict(
                    owner='java/lang/Long', name='valueOf', descriptor='(J)Ljava/lang/Long;',
                    interface=False), 'Expected selected Long.valueOf')
            steps.append(dict(caller=uid, PC=pc, end_PC=op['next'], target=target,
                              owner=edge['defining_class'], label='boom_m' + str(target)))
    require(not edges, 'Extra invocation in cleanup plan')
    maps = CALLS.qualify(methods, selected, batch['calls'], sources=sources)
    steps.extend(maps)
    steps.sort(key=lambda row: (row['caller'], row['PC']))
    order = [r.get('target') for r in steps if r['caller'] == run]
    require(len(order) == 7 and order[:2] == [free, access] and order[1:4] == order[4:]
            and order[2] not in (None, free, access) and len(maps) == 2
            and maps[0]['label'] == maps[1]['label'], 'Both cleanup paths must match')
    return dict(run=run, free=free, access=access, calls=steps)


def verify_paths(image, symbols, material, plan, handlers, selected):
    """Match the synchronized wrapper, static helpers, cleanup calls and catch-all table."""
    frames = {start: end for start, end, _ in material['runtime_functions']}
    uid = plan['run']
    require(ENTRY.instance_entry(image, symbols, uid, 33, set(frames)) == 'synchronized',
            'Missing synchronized disposer')
    calls = CALLS.verify(image, symbols, material, plan['calls'])
    helpers = {}
    for row in calls:
        if row.get('target') in (plan['free'], plan['access']):
            helpers[str(row['target'])] = MIXED.static_entry(image, symbols, frames, row)
    require(set(helpers) == {str(plan['free']), str(plan['access'])}, 'Missing helper')
    count = HANDLERS.verify(image, symbols, handlers['methods'], selected, expected_uids=[uid],
                            throwable_id=handlers['throwable_id'])
    require(count == 1, 'Expected one cleanup handler')
    handler = handlers['methods'][0]['handlers'][0]
    release, = [r for r in calls if r.get('target') == plan['free']]
    normal, exceptional = [r for r in calls if 'table' in r]
    require(handler['catch_type'] is None and handler['start'] <= release['PC']
            and release['end_PC'] == handler['end'] <= normal['PC'] < handler['target'] < exceptional['PC']
            and normal['adapter_RVA'] == exceptional['adapter_RVA'], 'Wrong cleanup handler coverage')
    start = symbols[f'boom_m{uid}_body']
    body = image.at(start, frames[start] - start)
    header = reference(body, start, b'\x4c\x8d\x05', symbols[f'boom_handlers{uid}'])
    match = reference(body, start, b'\xe8', symbols['boom_exception_match32'])
    require(header < match, 'Exception matcher does not follow the handler load')
    return dict(calls=calls, helpers=helpers, handler=handler, header=header, match=match)


def reference(data, start, opcode, target):
    hits = [i for i in range(len(data) - len(opcode) - 3)
            if data.startswith(opcode, i) and data[i+len(opcode):i+len(opcode)+4]
            == MEMORY.relative(start, i+len(opcode), target)]
    require(len(hits) == 1, 'Missing or ambiguous memory service reference')
    return start + hits[0]


def verify_free(image, symbols, material, binding):
    """Bind Native.free to its trace, module, operation, memory service and owner."""
    F.validate(binding)
    uid = binding['entries'][1]['method']
    name = f'boom_m{uid}'
    leaf = symbols[name + '_native']
    expected = (b'\x4c\x8d\x05' + MEMORY.relative(leaf, 3, symbols[F.J.MODULE])
                + b'\x41\xb9' + struct.pack('<I', 4)
                + b'\xe9' + MEMORY.relative(leaf, 14, symbols[F.SERVICE]))
    require(image.at(leaf, 18) == expected and image.virtual_section(leaf, 18)['flags']
            & 0xa0000000 == 0x20000000, 'Wrong Native.free selector')
    frames = {start: end for start, end, _ in material['runtime_functions']}
    start = symbols[name]
    service = symbols[F.SERVICE]
    require(start in frames and service in frames, 'Missing free adapter or memory service')
    adapter = image.at(start, frames[start] - start)
    trace = reference(adapter, start, b'\x4c\x8d\x05', symbols[f'boom_trace_method{uid}'])
    invoke = reference(adapter, start, b'\xe8', leaf)
    code = image.at(service, frames[service] - service)
    owner = reference(code, service, b'\x48\x8d\x05', symbols[F.OWNER])
    submit = reference(code, service, b'\xe8', symbols[F.MEMORY])
    require(trace < invoke and owner < submit, 'Wrong native call order')
    return dict(method=uid, trace=trace, invoke=invoke, leaf=leaf, owner=owner, submit=submit)
