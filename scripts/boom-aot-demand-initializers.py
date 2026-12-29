"""Rebuild the original initialization entry points and classify the entire unlinked set."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('demand_storage', Path(__file__).with_name('boom-aot-demand-storage.py'))
STORE = module_from_spec(spec)
spec.loader.exec_module(STORE)
B, S, F = STORE.B, STORE.S, STORE.R.Q
INIT = B._load('class-initializer-source')
STATE = B._load('verify-batch-class-state')
read, checked, require = B.read, B.checked, B.require


def bodies(states, methods, units):
    callers = {m['UID']: m for m in methods}
    objects = {u['UID']: u for u in units}
    require(callers.keys() == objects.keys() and len(callers) == len(methods) == len(units),
            'Inconsistent method object list')
    paired, pending = [], []
    for state in states:
        init = state['initializer']
        if init is None:
            continue
        uid = init['method']
        require(uid not in paired and uid not in pending, 'Shared class initializer')
        if uid not in callers:
            pending.append(uid)
            continue
        row, unit = callers[uid], objects[uid]
        require(row['Class'] == state['class_id'] and row['name'] == '<clinit>' and row['descriptor'] == '()V'
                and row['access'] & 8 and row['Class_SHA256'] == state['source_sha256']
                and row['Code_SHA256'] == init['code_sha256'] and unit['complete_COFF_equal']
                and f'boom_m{uid}_body' in unit['exports']
                and row['assembly_SHA256'] == unit['assembly']['digest']['sha256'], 'Mismatched initializer body')
        paired.append(uid)
    return sorted(paired), sorted(pending)


def procedure(row, source):
    """Only insert the existing pending-exception checks into the exact cached thunk."""
    require(not row.get('vm_post_initializer') and row['diagnostic'] is None
            and '\n'.join(line.strip() for line in source.splitlines()) == STATE.initialization_body(row),
            'Changed class initialization sequence')
    cid = row['class_id']
    text, proof = INIT.guarded(source, cid)
    data, calls = set(), set()
    for field in row['fields']:
        if field['constant'] is None:
            continue
        data.add(f"boom_s{cid}_{field['index']}")
        if field['string_constant'] is not None:
            calls.add(f"boom_batch_literal_load_{cid}_{field['string_constant']}")
    for dep in row['dependencies']:
        data.add(f'boom_class{dep}')
        calls.add('boom_class_ensure32')
    if row['initializer']:
        calls.add(f"boom_m{row['initializer']['method']}_body")
    require(proof['complete_original_Source_inverse'] and proof['full_QWORD_pending'],
            'Unverified pending exception propagation')
    return text, calls, data


def thunks(output, sources, states, ml):
    cache = B.SPANS.Sources()
    inputs, bodies, calls, data = {}, {}, set(), set()
    with sources.archive_scope():
        for row in states:
            cid = row['class_id']
            INIT.original_state(sources, sources.classes[cid], row)
            label = f'boom_batch_initialize_{cid}'
            ref = sources.summary['class_state']['units'][row['assembly_unit']]['assembly']
            require(inputs.setdefault(ref['path'], ref) == ref and label not in bodies,
                    'Conflicting initializer source')
            raw = cache.function(checked(ref), label)
            text, functions, cells = procedure(row, raw)
            bodies[label] = text
            calls.update(functions)
            data.update(cells)
    code = ('option casemap:none\n' + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(data))
            + ''.join(f'EXTERN {n}:PROC\n' for n in sorted(calls))
            + ''.join(f'PUBLIC {n}\n' for n in sorted(bodies))
            + '.code\n' + '\n'.join(bodies.values()) + '\nEND\n')
    unit = F.pair_adapter(output, 'initialize', code, sorted(bodies), sorted(calls | data), ml)
    for ref in inputs.values():
        checked(ref)
    return dict(unit, inputs=list(inputs.values()))


def prepare(output, storage_ref, build, banks, sources, ml, methods, units, *, lookup=None):
    storage = read(storage_ref)
    dispatch = read(storage['dispatch'])
    states = read(dispatch['implicit'])['required_class_states']
    require(storage['verified'] and storage['unit']['complete_COFF_equal']
            and not storage['runtime_metadata_installed'] and not any(storage[k] for k in B.FLAGS)
            and build['objects'].count(storage['unit']['previous']) == 1, 'Different physical class owner')
    checked(storage['unit']['object'])
    if any(s.get('vm_post_initializer') for s in states):
        return dict(deferred='vm_post_initializer', **B.FLAGS)
    paired, pending = bodies(states, methods, units)
    labels = {f"boom_batch_initialize_{s['class_id']}" for s in states}
    if set(storage['initializer_stops']) != labels:
        return dict(deferred='initializer_ownership', **B.FLAGS)
    output.mkdir()
    unit = thunks(output, sources, states, ml)
    additions = [*dispatch.get('units', []), unit]
    names = {n for part in units + additions for key in ('imports', 'exports') for n in part[key]}
    provided = set(storage['unit']['add_exports'])
    wanted = names | provided
    known, stops = lookup(wanted) if lookup else B.active_providers(build, banks, wanted)
    require(labels <= stops and provided.isdisjoint(known | stops)
            and provided == set(storage['checks']['provided']) and not storage['unit']['add_imports']
            and not storage['unit']['removed_imports'], 'Overlapping class data or changed initialization imports')
    # Count only the verified additions of the replacement object. Its other symbols already belong to the image.
    result = F.dependencies(units, additions, known | provided, stops)
    require(set(result['retire']) == labels | set(dispatch['closure']['retire'])
            and {f'boom_m{uid}_body' for uid in pending} <= set(result['absent_imports']),
            'Different initializer replacement inventory')
    return B.write(output / 'verification.json', dict(verified=True, storage=storage_ref, unit=unit,
                   paired_initializers=paired, pending_initializers=pending, closure=result,
                   diagnostic_replacements_applied=False, **B.FLAGS))
