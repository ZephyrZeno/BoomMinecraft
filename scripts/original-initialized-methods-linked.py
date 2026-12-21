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


def _integral_constants(state):
    """Return the ConstantValue stores in original field order."""
    stores = {}
    for field in state.get('fields', []):
        if field['constant'] is None:
            continue
        index, bits = field.get('index'), field.get('initial_bits')
        width = {'I': 4, 'J': 8}.get(field.get('descriptor'))
        require(type(index) is int and index >= 0 and index not in stores
                and type(field['constant']) is int and 0 < field['constant'] < 65535
                and field.get('access', 0) & 8 and width and field.get('declared_storage_bytes') == width
                and field.get('reference') is False and field.get('string_constant') is None
                and type(bits) is int and 0 <= bits < 1 << (8 * width),
                'Expected an original static int or long constant')
        stores[index] = bits
    return stores


def partition(methods, plans, selected, states, initialization, *, previous=None):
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
                and state.get('diagnostic') is None and not state.get('vm_post_initializer'),
                'Expected translated Class initialization')
        _integral_constants(state)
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
            require(opcode in (183, 184) and call['kind'] in ('original-code', 'selected')
                    and (uid, pc, op['next'], opcode, cp) ==
                    tuple(call[k] for k in ('caller', 'PC', 'end_PC', 'opcode', 'constant')),
                    'Expected a direct invoke in the class initializer')
            target = call['target']
            require(call['label'] == f'boom_m{target}', 'Wrong initializer target')
            if call['kind'] == 'selected':
                old = previous and previous.get(str(target))
                require(old and target not in members and opcode == 184
                        and old['name'] not in ('<init>', '<clinit>') and old['class_id'] == call['defining_class']
                        and all(old[k] == call['member'][k] for k in ('name', 'descriptor'))
                        and old['source_sha256'] and old['code_sha256'], 'Wrong retained initializer target')
                continue
            require(target in members, 'Missing initializer target')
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
    stores = _integral_constants(state)
    require(0 < size <= 46 + 17 * len(stores) + 25 * len(state['dependencies'])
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

    for index, bits in stores.items():
        # The assembler uses a sign-extended imm32 when it fits the 64-bit value.
        if raw[len(code):len(code)+3] == b'\x48\xc7\xc0':
            signed = bits if bits < 1 << 63 else bits - (1 << 64)
            require(-(1 << 31) <= signed < 1 << 31, 'Truncated integral constant')
            code.extend(b'\x48\xc7\xc0' + struct.pack('<i', signed))
        else:
            code.extend(b'\x48\xb8' + struct.pack('<Q', bits))
        relative('48 89 05', symbols.get(f'boom_s{cid}_{index}', 0))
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


def _retained_static_entries(image, symbols, directory, previous, calls):
    """Check each reused invokestatic destination against its directory row and wrapper."""
    ids = sorted({c['target'] for c in calls})
    if not ids:
        return []
    rows = MIXED.BATCH.DIRECTORY.verify(image, symbols, directory, ids, previous)
    frames = {start: end for start, end, _ in image.frames}
    entries = []
    for row in rows:
        uid, owner, flags, _, label, _ = directory['rows'][row['index']]
        require(flags & 8 and not flags & 0x520 and row['state'] == 1,
                'Expected a ready nonsynchronized static method')
        entry = MIXED.STATIC.static_entry(image, symbols, frames, dict(target=uid, owner=owner, label=label))
        entries.append(entry)
    return entries


def verify(image, symbols, materialized, assembly, *, methods, changes, directory, constructors, dispatch,
           plans, path_plan, binding, target, states, initialization, previous=None,
           concat_data=None, concat_contract=None, callbacks=None, handlers=(), throwable_id=None,
           explicit_initializer_ids=(), native_declarations=None):
    """Check the incoming dispatch, callable entries, class records and implicit bodies in one PE."""
    entries, bodies = partition(methods, plans, changes['selected_methods'], states, initialization,
                                previous=previous)
    explicit = set(explicit_initializer_ids)
    require(len(explicit) == len(explicit_initializer_ids) and explicit <= bodies.keys()
            and all(type(uid) is int for uid in explicit), 'Different initializer entry inventory')
    ids = [str(m['UID']) for m in entries]
    callable_changes = dict(changes, selected_methods={k: changes['selected_methods'][k] for k in ids})
    result = MIXED.verify(image, symbols, materialized, assembly, methods=entries, changes=callable_changes,
                          directory=directory, constructors=constructors, dispatch=dispatch,
                          plans={k: plans[k] for k in ids}, path_plan=path_plan, binding=binding, target=target,
                          concat_data=concat_data, concat_contract=concat_contract, callbacks=callbacks,
                          handlers=handlers, throwable_id=throwable_id, native_declarations=native_declarations)
    result['initialization'] = INIT.verify_linked(image, symbols, initialization)
    retained = [c for uid in bodies for c in plans[str(uid)] if c['kind'] == 'selected']
    if retained:
        result['retained_initializer_entries'] = _retained_static_entries(
            image, symbols, directory, previous, retained)
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    result['thunks'] = [check_thunk(image, symbols, frames, state) for state in bodies.values()]
    for m in methods:
        if m['UID'] in bodies:
            uid = m['UID']
            label = f'boom_m{uid}'
            require((label in symbols) == (uid in explicit), 'Unexpected or missing initializer entry')
            if uid in explicit:
                row = dict(target=uid, label=label, owner=m['Class'])
                result.setdefault('initializer_entries', {})[uid] = MIXED.STATIC.static_entry(
                    image, symbols, frames, row)
            result['calls'].extend(MIXED.BATCH.STEPS.verify(image, symbols, materialized, m, assembly,
                                                            plans[str(m['UID'])]))
    sites = [r['call_RVA'] for r in result['calls'] + result['thunks']]
    require(len(set(sites)) == len(sites), 'Overlapping calls in linked methods')
    return result
