"""Check an erased virtual getter and a factory that passes one int field to a static helper."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('factory_call', Path(__file__).with_name('original-array-constant-call.py'))
BASE = module_from_spec(_spec)
_spec.loader.exec_module(BASE)
READ = BASE.READ
STEPS = READ.STEPS
require = STEPS.require


def _method(owner, raw, method, pcs):
    slot = method['declared_slot']
    require(owner['id'] == method['Class'] and raw.name == owner['name']
            and owner['origin']['sha256'] == method['Class_SHA256']
            and 0 <= slot < len(owner['method_ids']) and owner['method_ids'][slot] == method['UID'],
            'Different original factory slot')
    decl = raw.methods[slot]
    code = raw.code(decl)
    require(all(decl[key] == method[key] for key in ('access', 'name', 'descriptor'))
            and code and not code['handlers'] and not method['original_handlers']
            and code['max_stack'] == method['max_stack'] == code['max_locals'] == method['max_locals'] == 1
            and code['bytes'].hex() == method['Code_hex'] and sha256(code['bytes']).hexdigest() == method['Code_SHA256']
            and method['emitted_PCs'] == pcs, 'Changed factory method or trace')
    return code['bytes']


def _constant(index):
    require(type(index) is int and 0 < index <= 65535, 'Invalid constant pool index')
    return struct.pack('>H', index)


def project(sources, bridge, factory, virtual, site, table, field, call, target):
    """Resolve the two return widenings and the receiver-specific row in the original loader."""
    cid, uid, callee = bridge['Class'], bridge['UID'], factory['UID']
    owner = sources.classes[cid]
    loader = owner['origin']['loader']
    raw = sources.raw(owner)
    first = _method(owner, raw, bridge, [0, 1, 4])
    second = _method(owner, raw, factory, [0, 1, 4, 7])
    cp = virtual['constant']
    require(uid != callee and bridge['access'] == 0x1041 and factory['access'] == 1
            and bridge['name'] == factory['name'] and not raw.access & 0x200
            and first == b'\x2a\xb6' + _constant(cp) + b'\xb0'
            and (virtual['caller'], virtual['PC'], virtual['end_PC'], virtual['opcode']) == (uid, 1, 4, 182)
            and virtual['kind'] == 'virtual-dispatch' and virtual['target'] == callee
            and virtual['defining_class'] == cid, 'Different virtual factory invocation')
    dispatch = site['dispatch']
    require(raw.member(cp) == virtual['member'] == dict(owner=raw.name, name=factory['name'],
            descriptor=factory['descriptor'], interface=False)
            and site['constant'] == cp and site['label'] == virtual['label'] == f'boom_batch_call_{cid}_{cp}_182'
            and site['opcode'] == 182 and uid in site['caller_methods'] and site['class_sha256'] == bridge['Class_SHA256']
            and site['caller_class'] == dispatch['symbolic_owner'] == dispatch['receiver_constraint']
            == dispatch['resolved_owner'] == cid and dispatch['resolved_index'] == factory['declared_slot']
            and not dispatch['interface'] and site['descriptor'] == factory['descriptor']
            and site['table'] == table['id'] and site['resolved_method'] == table['resolved_method'] == callee
            and not table['interface'] and not site['diagnostic'] and not table['diagnostic'],
            'Different dispatch record')
    own_rows = [row for row in table['rows'] if row['receiver'] == cid]
    require(own_rows == [dict(receiver=cid, target=callee, error=0)], 'Missing or ambiguous factory receiver')
    require(second == b'\x2a\xb4' + _constant(field['constant']) + b'\xb8' + _constant(call['constant']) + b'\xb0'
            and (field['caller'], field['PC'], field['end_PC'], field['opcode']) == (callee, 1, 4, 180)
            and field['field'] == raw.member(field['constant']) and field['field']['owner'] == raw.name
            and field['field']['descriptor'] == 'I' and field['storage_bytes'] == 4 and not field['reference']
            and field['label'] == 'boom_field_map' + str(field['map_id']), 'Wrong factory argument')
    member = raw.member(call['constant'])
    require((call['caller'], call['PC'], call['end_PC'], call['opcode']) == (callee, 4, 7, 184)
            and call['kind'] == 'selected' and call['label'] == 'boom_m' + str(call['target'])
            and call['member'] == member and not member['interface'] and member['descriptor'].startswith('(I)L')
            and call['defining_class'] == target['class_id']
            and all(member[k] == target[k] for k in ('name', 'descriptor')), 'Different static factory call')
    cls = sources.lookup(loader, member['owner'])
    require(cls and cls['name'] == member['owner'] and cls['id'] == target['class_id']
            and cls['origin']['sha256'] == target['source_sha256'] and cls['method_ids'].count(call['target']) == 1,
            'Wrong factory helper owner')
    helper = sources.raw(cls)
    decl = helper.methods[cls['method_ids'].index(call['target'])]
    body = helper.code(decl)
    require(helper.name == cls['name'] and body and decl['access'] & 0x50f == 9
            and all(decl[k] == member[k] for k in ('name', 'descriptor'))
            and sha256(body['bytes']).hexdigest() == target['code_sha256'], 'Wrong factory helper Code')
    wide, narrow = bridge['descriptor'], factory['descriptor']
    require(wide != narrow and wide.startswith('()L') and narrow.startswith('()L')
            and READ.GETTER.valid_return(narrow[2:], wide[2:], sources=sources, loader=loader)
            and READ.GETTER.valid_return(member['descriptor'][3:], narrow[2:], sources=sources, loader=loader),
            'Incompatible factory return types')
    return dict(bridge=uid, factory=callee, virtual=virtual, call=call, field=field, table=table['id'],
                helper=dict(target=call['target'], owner=target['class_id'], label=call['label']),
                execution_inferred=False)


def _rel(start, target):
    return b'\xe8' + struct.pack('<i', target - start - 5)


def _body(image, symbols, material, assembly, method, sites, virtual):
    """Check the receiver or the integer argument, both exits and every call in the PC trace."""
    uid = method['UID']
    require(method['emitted_PCs'] == ([0, 1, 4] if virtual else [0, 1, 4, 7]), 'Different factory trace')
    edges = STEPS.verify(image, symbols, material, method, assembly, sites)
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    data = image.at(start, end - start)
    spans = STEPS._trace(data, uid, method['emitted_PCs'], assembly)
    _, lo, hi = spans[0]
    _, arg, after = spans[1]
    hx = bytes.fromhex
    load = hx('488b8424 c8000000')
    store = hx('48898424 c8000000')
    context = hx('4c8b542430')
    position = hx('41c74204 01000000 41c74208') + struct.pack('<I', uid)
    require(data[lo:hi] == hx('488b8424 c0000000') + store, 'Wrong factory receiver')
    _, prepare, finish = spans[1 if virtual else 4]
    result = finish + arg - hi
    failure = result + 10
    if virtual:
        edge, = edges
        null = context + hx('41c702 04000000') + position
        check = context + position + hx('4883bc24 c8000000 00')
        prefix = check + bytes((0x75, len(null) + 2)) + null
        prepare += len(prefix) + 2
        require(data[arg:prepare] == prefix + bytes((0xeb, failure - prepare)), 'Changed null handling')
    else:
        field, edge = edges
        invoke = field['call_RVA'] - start
        read = hx('8b00') + store
        fault = after - len(read)
        require(data[arg:invoke] == hx('488b8c24 c8000000 488b542430')
                and data[invoke + 5:after] == context + hx('41833a00 7412') + position
                + bytes((0xeb, failure - fault)) + read, 'Different int field or failure path')
    invoke = edge['call_RVA'] - start
    require(data[prepare:invoke] == load + hx('4889442440 488b4c2430 488d542440')
            and data[invoke + 5:finish] == context + hx('41833a00 751d') + store,
            'Different factory call argument or exception check')
    require(data[result:failure] == load + hx('eb0c') and data[failure:failure+20] == hx('488b4c2430')
            + _rel(start + failure + 5, symbols['boom_exception_materialize']) + hx('33c0 48898424 00010000'),
            'Different factory return path')
    return dict(UID=uid, calls=edges, return_RVA=start + result, failure_RVA=start + failure)


def verify(image, symbols, material, assembly, bridge, factory, plan, maps):
    require((bridge['UID'], factory['UID']) == (plan['bridge'], plan['factory'])
            and plan['virtual']['target'] == factory['UID'] and plan['call']['target'] == plan['helper']['target'],
            'Mismatched factory pair')
    field, helper = plan['field'], plan['helper']
    matching = [item for item in maps if item['id'] == field['map_id']]
    require(len(matching) == 1 and dict(receiver_class=factory['Class'], offset=field['offset']) in matching[0]['rows'],
            'Missing factory receiver field')
    linked_field = READ._field_map(image, symbols, field, matching[0]['rows'])
    steps = [{k: row[k] for k in ('caller', 'PC', 'end_PC', 'label')} for row in (field, plan['call'])]
    erased = _body(image, symbols, material, assembly, bridge, [plan['virtual']], True)
    typed = _body(image, symbols, material, assembly, factory, steps, False)
    wanted = {symbols[helper['label']], symbols[helper['label'] + '_body']}
    frames = {lo: hi for lo, hi, _ in image.frames if lo in wanted}
    linked_helper = BASE.CALL.static_entry(image, symbols, frames, helper)
    require(typed['calls'][1]['adapter_RVA'] == linked_helper['entry'], 'Wrong static factory entry')
    return dict(verified=True, bridge=erased, factory=typed, field=linked_field, helper=linked_helper,
                execution_inferred=False)
