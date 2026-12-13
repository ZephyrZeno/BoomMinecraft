"""Compare a selected assembly batch with fresh per-method compiler outputs.

A class initializer has a regular body but uses its class initialization thunk
in the batch. Dispatch sites and array clone calls also have shared procedures.
Inputs here are the qualified source delta, replay records and parsed MASM
procedure maps. Object identity and relocation checks remain link-time checks.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location(
    'replayed_class_state', Path(__file__).with_name('verify-batch-class-state.py'))
STATE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STATE)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _body(procedures, name):
    text = procedures.get(name)
    require(isinstance(text, str) and text.startswith(name + ' PROC')
            and text.rstrip('\n').endswith(name + ' ENDP'), 'Missing complete procedure ' + name)
    return text


def _concat_entries(added, methods, combined, contract):
    """Bind selected StringConcatFactory procedures to their caller and read-only data."""
    sites = added.get('selected_String_concat_sites', {})
    digests = added.get('selected_concat_data_sha256', {})
    require(sites.keys() == digests.keys(), 'Concat procedure and data selection differ')
    if not sites:
        return set()
    require(contract and contract['abi'] == 1 and contract['context_bytes'] == 32
            and contract['pool_bytes'] == 80, 'Original concat ABI required')
    source = Path(__file__).with_name('verify-batch-concat.py')
    loader = importlib.util.spec_from_file_location('replay_concat', source)
    concat = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(concat)
    bindings = {name: set() for name in sites}
    for method in methods:
        for call in method['bindings']:
            name = call['label']
            if name not in sites:
                continue
            row = sites[name]
            require(call['kind'] == 'invokedynamic' and call['caller_method'] == method['UID']
                    and call['caller_class'] == method['Class'] == row['caller_class']
                    and method['Class_SHA256'] == row['class_sha256']
                    and call['constant'] == row['constant'] and call['opcode'] == row['opcode'] == 186
                    and call['descriptor'] == row['descriptor'], 'Mismatched original concat call')
            bindings[name].add(method['UID'])
    for name, row in sites.items():
        require(name == row['label'] == f"boom_batch_call_{row['caller_class']}_{row['constant']}_186"
                and row['diagnostic'] is None and bindings[name]
                and bindings[name] == set(row['caller_methods']).intersection(m['UID'] for m in methods),
                'Missing or unexpected concat caller')
        text = concat.body(name, row['plan'], contract['bootstrap']['class_id'], contract['source_layout'])
        data, code = text.split('.code\n')
        require(hashlib.sha256(data.encode('ascii')).hexdigest() == digests[name]
                and _body(combined, name) == code, 'Concat data or invocation procedure differs')
    return set(sites)


def verify(delta, methods, replayed, combined, *, explicit_initializers=False, explicit_initializer_ids=None,
           concat_contract=None):
    """Bind every ordinary, initializer and dispatch procedure to the same source selection."""
    require(delta['verified_unchanged_prefix_and_explicit_additions'] is True, 'Unverified source additions')
    added = delta['source_map_additions']
    selected = added['selected_methods']
    ids = delta['new_method_ids']
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids)
            and len(set(ids)) == len(ids) == len(methods)
            and set(ids) == set(replayed) == {r['UID'] for r in methods}
            and {str(uid) for uid in ids} == selected.keys(), 'Incomplete or repeated method selection')
    initializers, thunks = {}, set()
    # Directly requested <clinit> methods have public entries. Classes reached
    # only through initialization dependencies can supply their bodies alone.
    mixed = explicit_initializer_ids is not None
    require(type(explicit_initializers) is bool and (not mixed or not explicit_initializers),
            'Choose either all initializers or a set of explicit initializer IDs')
    requested = set()
    if mixed:
        requested = set(explicit_initializer_ids)
        require(len(requested) == len(explicit_initializer_ids)
                and all(type(uid) is int and uid >= 0 for uid in explicit_initializer_ids),
                'Distinct original initializer IDs required')
    for state in delta['new_Class_states']:
        init = state['initializer']
        if explicit_initializers or mixed or init is None:
            # Even a batch that uses only <clinit> bodies needs a class
            # thunk for a child without its own initializer. The dependency
            # calls and constant assignments are the entire initialization.
            name = 'boom_batch_initialize_' + str(state['class_id'])
            require(name not in thunks and state.get('diagnostic') is None,
                    'Expected one executable initialization procedure per Class')
            actual = '\n'.join(line.strip() for line in _body(combined, name).splitlines())
            require(actual == STATE.initialization_body(state), 'Class initialization sequence differs')
            thunks.add(name)
        if init is None:
            continue
        uid = init['method']
        require(uid in ids and uid not in initializers and init['assembly_emitted'] is True,
                'Class initializer must have one new method body')
        initializers[uid] = (state['class_id'], state['source_sha256'], init['code_sha256'])

    require(requested <= initializers.keys(), 'Explicit entry must belong to a new Class initializer')
    expected = set(thunks)
    clone_calls = {}
    for method in methods:
        uid = method['UID']
        owned = (method['Class'], method['Class_SHA256'], method['Code_SHA256'])
        require(selected[str(uid)] == dict(class_id=owned[0], source_sha256=owned[1],
                code_sha256=owned[2], name=method['name'], descriptor=method['descriptor']),
                'Replay and original class or method identity differ')
        entry = 'boom_m' + str(uid)
        body = entry + '_body'
        pair = replayed[uid]
        require(set(pair) == {entry, body}, 'Expected a fresh entry and body for each method')
        require(_body(pair, body) == _body(combined, body), 'Method body differs from fresh assembly')
        expected.add(body)
        if method['name'] == '<clinit>':
            require(method['descriptor'] == '()V' and method['access'] & 8
                    and initializers.get(uid) == owned, 'Initializer belongs to another class or method')
            if explicit_initializers or uid in requested:
                require(_body(pair, entry) == _body(combined, entry),
                        'Explicit initializer entry differs from fresh assembly')
                expected.add(entry)
            else:
                require(entry not in combined, 'Unexpected initializer entry')
            thunk = 'boom_batch_initialize_' + str(method['Class'])
            calls = re.findall(r'(?m)^\s*call[ \t]+(boom_m[0-9]+_body)[ \t]*$', _body(combined, thunk))
            require(calls == [body], 'Class initialization must call its own body exactly once')
            expected.add(thunk)
        else:
            require(uid not in initializers and _body(pair, entry) == _body(combined, entry),
                    'Ordinary method entry differs from fresh assembly')
            expected.add(entry)
        for site in method['bindings']:
            if site['kind'] != 'array_clone':
                continue
            name = site['label']
            require(site['caller_method'] == uid and site['caller_class'] == owned[0],
                    'Array clone caller differs from the recompiled method')
            clone_calls.setdefault(name, []).append((site, owned[1]))

    sites = added['selected_dispatch_sites']
    clones = added['selected_array_clone_contracts']
    require(not sites.keys() & clones.keys() and clones.keys() <= clone_calls.keys(),
            'Array clone and receiver dispatch must have separate bindings')
    for name, site in sites.items():
        require(site['label'] == name and name not in expected, 'Conflicting dispatch procedure')
        expected.add(name)
    for name, contract in clones.items():
        require(contract['label'] == name and contract['opcode'] == 182
                and contract['descriptor'] == '()Ljava/lang/Object;' and name not in expected,
                'Invalid array clone contract')
        callers = set()
        for site, digest in clone_calls[name]:
            require(digest == contract['class_sha256'] and all(site[k] == contract[k] for k in
                    ('caller_class', 'constant', 'opcode', 'descriptor', 'array_type')),
                    'Array clone binding differs from its original call')
            callers.add(site['caller_method'])
        require(callers == set(contract['caller_methods']), 'Missing or extra array clone caller')
        code = _body(combined, name).splitlines()
        require(code == [name + ' PROC', ' lea r8,boom_batch_array_clone_pool',
                         ' lea r9,boom_t' + str(contract['array_type']), ' jmp boom_array_clone',
                         name + ' ENDP'], 'Array clone must use the selected array type')
        expected.add(name)

    concat = _concat_entries(added, methods, combined, concat_contract)
    require(not concat & expected, 'Conflicting concat procedure')
    expected.update(concat)
    hashes = delta['new_original_function_sha256']
    require(expected == combined.keys() == hashes.keys(), 'Unexpected or missing selected procedure')
    for name in expected:
        require(hashlib.sha256(_body(combined, name).encode('ascii')).hexdigest() == hashes[name],
                'Procedure differs from the selected source ' + name)
    return dict(verified=True, methods=len(ids), ordinary_entries=len(ids) - len(initializers),
                initializers=len(initializers), dispatch_sites=len(sites), array_clones=len(clones),
                procedures=len(expected), linked=False, executed=False)
