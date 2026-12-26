"""Collect original MASM bodies for direct and nested constructor factories."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load_batch_source():
    spec = spec_from_file_location('initializer_batch_source', Path(__file__).with_name('batch-source.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load_batch_source()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _callers(plan, selected):
    """Include the retained initializer for each synthetic caller, in receiver order."""
    traces = plan['traces']
    require(traces and len(traces) == len(plan['receivers']) and not plan['execution_inferred'],
            'Missing constructor caller traces')
    nested = []
    for trace in traces:
        caller = selected.get(str(trace['UID']))
        require(caller and trace['sites'] and all(site['caller'] == trace['UID'] for site in trace['sites']),
                'Different selected factory caller')
        if caller['name'] != '<clinit>':
            nested.append((trace['UID'], caller))
        yield trace['UID']
    parents = plan.get('enclosing', [])
    require(len(parents) == len(nested), 'Missing or extra retained initializer')
    for (uid, caller), parent in zip(nested, parents, strict=True):
        trace = parent['enclosing']
        outer = parent['outer']['contract']
        origin = outer['source_instruction']
        initializer = selected.get(str(trace['UID']))
        require(initializer and initializer['name'] == '<clinit>' and initializer['descriptor'] == '()V'
                and initializer['class_id'] == parent['owner'] == caller['class_id']
                and initializer['source_sha256'] == caller['source_sha256']
                and outer['implementation_member']['method'] == uid
                and origin['method'] == trace['UID'] and origin['code_sha256'] == initializer['code_sha256']
                and len(trace['sites']) == 1 and trace['sites'][0]['caller'] == trace['UID']
                and trace['sites'][0]['label'] == outer['binding_label'],
                'Different retained initializer or callback')
        yield trace['UID']


def collect(plan, selection, owners, guard, read_unit, read_source):
    """Read each owning object once. Match its source and every requested method to the selection."""
    require(guard['verified'] and not selection['dispatch_rows_pruned'], 'Incomplete method selection')
    callers = list(_callers(plan, selection['selected_methods']))
    require(len(callers) == len(set(callers)), 'Repeated initializer caller')
    groups = {}
    for uid in callers:
        matches = owners.get(f'boom_m{uid}_body', [])
        require(len(matches) == 1, 'Missing or ambiguous original body')
        owner = matches[0]
        obj, methods = groups.setdefault(owner['path'], (owner, []))
        require(obj == owner, 'Conflicting object identities')
        methods.append(uid)

    changes = {}
    for row in guard['changes']:
        key = row['object']['path']
        if key in groups:
            require(key not in changes, 'Ambiguous original guard policy')
            changes[key] = row
    bodies = {}
    for key, (obj, methods) in groups.items():
        row = changes.get(key)
        require(row and row['object'] == obj and guard['objects'].count(obj) == 1,
                'Caller object outside the guarded program')
        unit = read_unit(obj)
        source = unit['source']
        require(unit['verified'] and unit['object'] == obj and unit['plan']['assembly'] == source
                and unit['policy'] == row['policy'] and unit['normalized_sha256'] == unit['paired_sha256']
                and unit['policy']['original_sha256'] == source['digest']['sha256'],
                'Changed guarded caller or source')
        raw = read_source(source)
        require(len(raw) == source['digest']['size'] and sha256(raw).hexdigest() == source['digest']['sha256'],
                'Changed original assembly')
        text = raw.decode('utf8').replace('\r\n', '\n')
        spans = SOURCE.procedure_spans(text)
        for uid in methods:
            symbol = f'boom_m{uid}_body'
            require(symbol in spans, 'Missing caller procedure in original assembly')
            start, end = spans[symbol]
            body = text[start:end]
            require(sha256(body.encode('utf8')).hexdigest() == selection['selected_function_sha256'].get(symbol),
                    'Original caller procedure differs from the selection')
            bodies[uid] = body
    return bodies
