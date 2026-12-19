"""Verify original method groups that introduce class initializers and static storage."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('initialized_mixed', Path(__file__).with_name('original-mixed-methods-linked.py'))
MIXED = module_from_spec(spec)
spec.loader.exec_module(MIXED)
INIT = MIXED._load('original-initializer-linked-source')
require = MIXED.require


def partition(methods, plans, selected, states, initialization):
    """Separate implicit <clinit> bodies from callable Java method entries."""
    members = {m['UID']: m for m in methods}
    require(len(members) == len(methods) and all(type(k) is int and k >= 0 for k in members)
            and selected.keys() == plans.keys() == {str(k) for k in members}, 'Different method inventories')
    owners = {s['class_id']: s for s in states}
    require(owners and len(owners) == len(states) and initialization['descriptors'] == [
        dict(cid=k, call=f'boom_batch_initialize_{k}', failure=f'boom_batch_class_failure_root{k}')
        for k in owners], 'Different Class initialization descriptors')
    bodies = {}
    for cid, state in owners.items():
        init = state['initializer']
        require(type(cid) is int and cid >= 0 and init and init['assembly_emitted']
                and state.get('diagnostic') is None and not state.get('vm_post_initializer')
                and all(f['constant'] is None for f in state['fields']),
                'Expected translated Class initialization without constant field setup')
        uid = init['method']
        require(type(uid) is int and uid in members and uid not in bodies, 'Missing or duplicate initializer')
        method = members[uid]
        code = bytes.fromhex(method['Code_hex'])
        item = selected[str(uid)]
        require(code and method['name'] == '<clinit>' and method['descriptor'] == '()V'
                and method['Class'] == cid and method['access'] & 8 and not method['access'] & 0x500
                and not method['original_handlers'] and method['Class_SHA256'] == state['source_sha256']
                and method['Code_SHA256'] == init['code_sha256'] == sha256(code).hexdigest()
                and (item['class_id'], item['name'], item['descriptor'], item['source_sha256'], item['code_sha256'])
                == (cid, '<clinit>', '()V', state['source_sha256'], init['code_sha256']),
                'Different original class initializer')
        ops = list(MIXED.BATCH.IR.stream(code))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete initializer PC trace')
        calls = plans[str(uid)]
        invokes = [op for op in ops if 182 <= op['opcode'] <= 186]
        require(invokes and len(invokes) == len(calls), 'Incomplete class initializer calls')
        for op, call in zip(invokes, calls):
            pc, opcode = op['pc'], op['opcode']
            cp = int.from_bytes(code[pc+1:pc+3], 'big')
            require(opcode in (183, 184) and call['kind'] == 'original-code'
                    and (uid, pc, op['next'], opcode, cp) ==
                    tuple(call[k] for k in ('caller', 'PC', 'end_PC', 'opcode', 'constant')),
                    'Expected a direct invoke in the class initializer')
            target = call['target']
            require(target in members and call['label'] == f'boom_m{target}', 'Missing initializer target')
            peer = members[target]
            require(peer['name'] != '<clinit>' and (peer['name'] == '<init>') == (opcode == 183)
                    and bool(peer['access'] & 8) == (opcode == 184)
                    and (peer['Class'], peer['name'], peer['descriptor']) ==
                    (call['defining_class'], call['member']['name'], call['member']['descriptor']),
                    'Initializer target differs from the resolved method')
        bodies[uid] = state
    entries = [m for m in methods if m['UID'] not in bodies]
    require(entries and all(m['name'] != '<clinit>' for m in entries), 'Unbound initializer')
    require(not any(c.get('target') in bodies for rows in plans.values() for c in rows),
            'A class initializer cannot be invoked as a Java method')
    return entries, bodies


def check_thunk(image, symbols, frames, state):
    """Check every dependency call and its failure branch before entering the original body."""
    cid, uid = state['class_id'], state['initializer']['method']
    start = symbols[f'boom_batch_initialize_{cid}']
    body = symbols[f'boom_m{uid}_body']
    require(start > 0 and body > 0 and start != body and body in frames and start in frames,
            'Missing class initializer frames')
    size = frames[start] - start
    require(0 < size <= 46 + 25 * len(state['dependencies'])
            and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
            'Expected a read-only executable initializer')
    raw = image.at(start, size)
    code = bytearray.fromhex('48 83 ec 48 48 89 4c 24 30 48 89 54 24 38')
    tail = bytes.fromhex('4c 8b 54 24 30 41 8b 02 48 83 c4 48 c3')
    done = start + size - len(tail)

    def relative(prefix, target, width=4):
        require(target > 0, 'Missing initializer destination')
        code.extend(bytes.fromhex(prefix))
        offset = target - start - len(code) - width
        require(-(1 << (width * 8 - 1)) <= offset < 1 << (width * 8 - 1), 'Destination out of range')
        code.extend(offset.to_bytes(width, 'little', signed=True))

    for dep in state['dependencies']:
        relative('48 8d 0d', symbols[f'boom_class{dep}'])
        relative('48 8b 54 24 30 e8', symbols['boom_class_ensure32'])
        code.extend(bytes.fromhex('85 c0'))
        if raw[len(code):len(code)+1] == b'\x75':
            relative('75', done, 1)
        else:
            relative('0f 85', done)
    code.extend(bytes.fromhex('48 8b 4c 24 30 48 8b 54 24 38'))
    call = start + len(code)
    relative('e8', body)
    code.extend(tail)
    require(len(code) == size and raw == code, 'Different linked class initialization sequence')
    return dict(UID=uid, Class=cid, entry_RVA=start, call_RVA=call, body_RVA=body, done_RVA=done)


def verify(image, symbols, materialized, assembly, *, methods, changes, directory, constructors, dispatch,
           plans, path_plan, binding, target, states, initialization):
    """Check the incoming dispatch, callable entries, class records and implicit bodies in one PE."""
    entries, bodies = partition(methods, plans, changes['selected_methods'], states, initialization)
    ids = [str(m['UID']) for m in entries]
    callable_changes = dict(changes, selected_methods={k: changes['selected_methods'][k] for k in ids})
    result = MIXED.verify(image, symbols, materialized, assembly, methods=entries, changes=callable_changes,
                          directory=directory, constructors=constructors, dispatch=dispatch,
                          plans={k: plans[k] for k in ids}, path_plan=path_plan, binding=binding, target=target)
    result['initialization'] = INIT.verify_linked(image, symbols, initialization)
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    result['thunks'] = [check_thunk(image, symbols, frames, state) for state in bodies.values()]
    for m in methods:
        if m['UID'] in bodies:
            result['calls'].extend(MIXED.BATCH.STEPS.verify(image, symbols, materialized, m, assembly,
                                                            plans[str(m['UID'])]))
    sites = [r['call_RVA'] for r in result['calls'] + result['thunks']]
    require(len(set(sites)) == len(sites), 'Overlapping calls in linked methods')
    return result
