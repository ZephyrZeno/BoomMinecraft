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


def verify(delta, methods, replayed, combined, *, explicit_initializers=False):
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
    for state in delta['new_Class_states']:
        init = state['initializer']
        if explicit_initializers:
            # A subclass can require an ordered superclass call without
            # declaring any Java initializer of its own.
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
            if explicit_initializers:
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

    hashes = delta['new_original_function_sha256']
    require(expected == combined.keys() == hashes.keys(), 'Unexpected or missing selected procedure')
    for name in expected:
        require(hashlib.sha256(_body(combined, name).encode('ascii')).hexdigest() == hashes[name],
                'Procedure differs from the selected source ' + name)
    return dict(verified=True, methods=len(ids), ordinary_entries=len(ids) - len(initializers),
                initializers=len(initializers), dispatch_sites=len(sites), array_clones=len(clones),
                procedures=len(expected), linked=False, executed=False)
