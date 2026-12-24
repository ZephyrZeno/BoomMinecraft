"""Verify an interface query on the object reached through successive reference fields."""
import hashlib
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'field_query_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require


def plan(method, fields, edge, site, allocation):
    """Bind a queued method to the allocated class, field types and final interface."""
    require(all(allocation[k] == v for k, v in (
        ('target_type', method['Class']), ('target_sha256', method['Class_SHA256']),
        ('label', 'boom_object_new'))), 'View allocation differs from query class')
    return _plan(method, fields, edge, site, allocation['target_name'])


def plan_from_dispatch(method, fields, edge, site, *, target, location, incoming, caller_site, table):
    """Check a retained interface call and its concrete receiver before following the fields."""
    uid, cid = method['UID'], method['Class']
    original, instruction, member = (location[k] for k in ('original', 'operation', 'member'))
    origin = target['origin']
    require(target['UID'] == uid and target['ClassID'] == cid
            and origin['binary_name'] == target['Class'] and origin['sha256'] == method['Class_SHA256']
            and not origin.get('generated') and not origin.get('transformed')
            and all(target[k] == method[k] for k in ('name', 'descriptor', 'access', 'Code_SHA256'))
            and not target['already_selected_Code'] and original['already_selected_Code'],
            'Different original caller or query implementation')
    require(instruction['opcode'] == caller_site['opcode'] == 185
            and instruction['operand'] == {'Interface': {'constant': caller_site['constant'], 'count': 1}}
            and member['interface'] is True and member['name'] == method['name']
            and member['descriptor'] == caller_site['descriptor'] == method['descriptor']
            and incoming['PC'] == instruction['pc']
            and incoming['end_PC'] == instruction['next'] == incoming['PC'] + 5
            and 0 <= incoming['PC'] < incoming['end_PC'] < original['Code_length'],
            'Different invokeinterface instruction or signature')
    require(incoming['caller'] == original['UID'] and caller_site['caller_methods'].count(original['UID']) == 1
            and original['ClassID'] == caller_site['caller_class']
            and original['origin']['sha256'] == caller_site['class_sha256']
            and incoming['label'] == caller_site['label']
            == f"boom_batch_call_{original['ClassID']}_{caller_site['constant']}_185"
            and caller_site['dispatch']['interface'] is True and caller_site['diagnostic'] is None
            and incoming['table'] == caller_site['table'] == table['id']
            and caller_site['resolved_method'] == table['resolved_method']
            and table['interface'] is True and table['diagnostic'] is None,
            'Different retained interface site or table')
    receivers = [row for row in table['rows'] if row['receiver'] == cid]
    require(len(receivers) == 1 and receivers[0]['target'] == uid and receivers[0]['error'] == 0,
            'Expected one concrete receiver mapped to the original query')
    return _plan(method, fields, edge, site, target['Class'])


def _plan(method, fields, edge, site, owner):
    code = bytes.fromhex(method['Code_hex'])
    uid, cid = method['UID'], method['Class']
    pc = 1 + 3 * len(fields)
    require(fields and not method['access'] & 0x52a and method['access'] & 1
            and method['descriptor'] == '()I' and not method['original_handlers']
            and not method['deferred_types'] and method['max_stack'] == method['max_locals'] == 1
            and method['emitted_PCs'] == [0, *range(1, pc, 3), pc, pc+5]
            and len(code) == pc + 6 and code[0] == 42 and code[pc] == 185
            and code[-3:] == b'\x01\x00\xac' and hashlib.sha256(code).hexdigest() == method['Code_SHA256'],
            'Expected an instance query with one operand slot')
    for offset, row in enumerate(fields):
        pos = 1 + 3 * offset
        field = row['field']
        desc = field['descriptor']
        require(row['caller'] == uid and row['PC'] == pos and row['end_PC'] == pos + 3
                and row['opcode'] == code[pos] == 180
                and row['constant'] == int.from_bytes(code[pos+1:pos+3], 'big') > 0
                and row['reference'] and row['storage_bytes'] == 8
                and row['label'] == 'boom_field_map' + str(row['map_id'])
                and field['owner'] == owner and desc.startswith('L') and desc.endswith(';') and len(desc) > 2,
                'Discontinuous view field path')
        owner = desc[1:-1]
    index = int.from_bytes(code[pc+1:pc+3], 'big')
    require(edge['caller'] == uid and edge['PC'] == pc and edge['end_PC'] == pc + 5
            and edge['kind'] == 'interface-dispatch' and edge['opcode'] == 185
            and edge['constant'] == index > 0 and edge['label'] == f'boom_batch_call_{cid}_{index}_185'
            and edge['member'] == dict(owner=owner, name=method['name'], descriptor='()I', interface=True),
            'Different interface receiver or result')
    require(site['class_sha256'] == method['Class_SHA256'] and site['caller_class'] == cid
            and site['caller_methods'].count(uid) == 1 and site['diagnostic'] is None
            and site['dispatch']['interface'] and site['descriptor'] == method['descriptor']
            and all(site[k] == edge[k] for k in ('label', 'constant', 'opcode')), 'Different interface site')
    return [{key: r[key] for key in ('caller', 'PC', 'end_PC', 'label')} for r in [*fields, edge]]


def _flow(body, start, uid, spans, steps, materialize):
    """Follow the Win64 operand slot through each dereference and the integer return."""
    hx = bytes.fromhex
    word = struct.Struct('<I').pack
    context = hx('4c8b542430')
    save = hx('48898424 c8000000')
    _, lo, hi = spans[0]
    require(body[lo:hi] == hx('488b8424 c0000000') + save, 'Wrong initial view receiver')
    query = steps[-1]
    pc = query['PC']
    _, lo, hi = spans[pc]
    at = query['call_RVA'] - start
    stamp = hx('41c74204') + word(pc) + hx('41c74208') + word(uid)
    null = (context + stamp + hx('4883bc24 c8000000 00 751e') + context
            + hx('41c702 04000000') + stamp + hx('eb43'))
    copy = hx('488b8424 c8000000 4889442440 488b4c2430 488d542440')
    require(body[lo:at] == null + copy and body[at+5:hi] == context + hx('41833a00 751c') + save,
            'Wrong final receiver or pending exception')
    result = hx('c78424 e8000000') + word(pc+5) + hx('8b8424 c8000000 eb0c')
    throw = hi + len(result)
    require(body[hi:throw] == result and body[throw:throw+6] == hx('488b4c2430 e8')
            and len(body) >= throw + 20
            and start + throw + 10 + struct.unpack_from('<i', body, throw+6)[0] == materialize
            and body[throw+10:throw+20] == hx('33c0 48898424 00010000'),
            'Wrong query result or shared exception path')
    loads = []
    for step in steps[:-1]:
        pos = step['PC']
        _, lo, hi = spans[pos]
        at = step['call_RVA'] - start
        # A failed read stamps its own bytecode PC before jumping to the common throw path.
        error = context + hx('41833a00 7415 41c74204') + word(pos) + hx('41c74208') + word(uid)
        jump = at + 5 + len(error)
        require(body[lo:at] == hx('488b8c24 c8000000 488b542430')
                and body[at+5:jump] == error and body[jump:jump+1] == b'\xe9'
                and jump + 5 <= hi and jump + 5 + struct.unpack_from('<i', body, jump+1)[0] == throw
                and body[jump+5:hi] == hx('488b00') + save, 'Wrong field operand or exception target')
        loads.append(start + jump + 5)
    return dict(dereference_RVAs=loads, throw_RVA=start+throw, spill_RVA=start+throw+12)


def verify(image, symbols, material, method, assembly, fields, edge, site, allocation):
    calls = plan(method, fields, edge, site, allocation)
    return _verify(image, symbols, material, method, assembly, calls)


def verify_from_dispatch(image, symbols, material, method, assembly, fields, edge, site, **dispatch):
    """Verify the linked implementation without assuming where its receiver was allocated."""
    calls = plan_from_dispatch(method, fields, edge, site, **dispatch)
    return _verify(image, symbols, material, method, assembly, calls)


def _verify(image, symbols, material, method, assembly, calls):
    steps = STEPS.verify(image, symbols, material, method, assembly, calls)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    result = _flow(body, start, uid, spans, steps, symbols['boom_exception_materialize'])
    return dict(verified=True, UID=uid, steps=steps, execution_inferred=False, **result)
