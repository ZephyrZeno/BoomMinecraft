"""Verify original builder varargs, static declarations and actual x64 argument slots."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name('original-' + name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARRAYS = _load('array-steps-linked')
FIELDS = _load('inherited-field-calls')
require = ARRAYS.require


def _declaration(sources, root, member):
    """Search the named type, its direct superinterfaces recursively, then its superclass."""
    signature = member['name'], member['descriptor']
    seen = set()

    def visit(cls, raw, chain):
        cid = cls['id']
        require(cid not in chain, 'Cycle in static property hierarchy')
        if cid in seen:
            return None
        seen.add(cid)
        path = [*chain, cid]
        matches = [i for i, field in enumerate(raw.fields)
                   if (field['name'], field['descriptor']) == signature]
        if matches:
            require(len(matches) == 1, 'Ambiguous static property')
            return cls, raw, path, matches[0]
        loader = cls['origin']['loader']
        for name in raw.interfaces:
            parent, interface = FIELDS._class(sources, loader, name)
            require(interface.access & 0x200, 'Expected a superinterface')
            found = visit(parent, interface, path)
            if found:
                return found
        if raw.parent and not raw.access & 0x200:
            parent, base = FIELDS._class(sources, loader, raw.parent)
            require(not base.access & 0x200, 'Expected a superclass')
            return visit(parent, base, path)
        return None

    result = visit(root, sources.raw(root), [])
    require(result, 'No declaration for static property')
    return result


def _storage(sources, caller, member, classes):
    """Use the declaring class for getstatic, even for a reference through a subclass."""
    root, _ = FIELDS._class(sources, caller['origin']['loader'], member['owner'])
    owner, raw, path, index = _declaration(sources, root, member)
    cid = owner['id']
    access = raw.fields[index]['access']
    require(access & 8 and member['descriptor'].startswith('L') and member['descriptor'].endswith(';'),
            'Expected a static reference property')
    if root != caller:
        require(root['access'] & 1 and access & 1, 'Expected public external property')
    elif owner != caller:
        local = (owner['origin']['loader'] == caller['origin']['loader']
                 and owner['name'].rpartition('/')[0] == caller['name'].rpartition('/')[0])
        require(not access & 2 and (access & 5 or local), 'Inaccessible inherited property')
    storage = classes[cid]
    require(storage['class_id'] == cid and storage['source_sha256'] == owner['origin']['sha256']
            and storage['name'] == owner['name'] and storage['diagnostic'] is None,
            'Different property class or origin')
    hits = [f for f in storage['fields'] if f['index'] == index]
    require(len(hits) == 1 and hits[0]['reference'] and hits[0]['declared_storage_bytes'] == 8
            and hits[0]['access'] == access and hits[0]['name'] == member['name']
            and hits[0]['descriptor'] == member['descriptor'], 'Different static property storage')
    return dict(declaration=cid, index=index, path=path, ensure=cid != caller['id'], symbol=f'boom_s{cid}_{index}')


def _integer(body, pc, error):
    require(pc < len(body), error)
    op = body[pc]
    if 3 <= op <= 8:
        return op - 3, pc + 1
    require(op in (16, 17), error)
    end = pc + (2 if op == 16 else 3)
    require(end <= len(body), error)
    return int.from_bytes(body[pc + 1:end], 'big', signed=True), end


def _array(body, start):
    """Reconstruct the exact offsets independently from the registration planner."""
    error = 'Expected a fresh reference array'
    count, allocation = _integer(body, start, error)
    require(count > 0 and allocation + 3 <= len(body) and body[allocation] == 189, error)
    constant = int.from_bytes(body[allocation + 1:allocation + 3], 'big')
    pcs = [start, allocation]
    fields = []
    pc = allocation + 3
    error = 'Different property order or array store'
    for index in range(count):
        require(pc < len(body) and body[pc] == 89, error)
        value, load = _integer(body, pc + 1, error)
        require(value == index and load + 4 <= len(body) and body[load] == 178 and body[load + 3] == 83, error)
        fields.append((load, int.from_bytes(body[load + 1:load + 3], 'big')))
        pcs.extend([pc, pc + 1, load, load + 3])
        pc = load + 4
    return constant, fields, pcs, pc


def plan(sources, method, record, classes, call):
    """Re-read the class file independently of the compiler's bindings and the batch record."""
    uid = method['UID']
    cls = sources.classes[method['Class']]
    raw = sources.raw(cls)
    slot = cls['method_ids'].index(uid)
    declaration = raw.methods[slot]
    code = raw.code(declaration)
    require(cls['origin']['sha256'] == method['Class_SHA256'] and declaration['access'] == method['access']
            and declaration['name'] == method['name'] and declaration['descriptor'] == method['descriptor']
            and code and not code['handlers'] and code['max_locals'] == method['max_locals'] == 2
            and code['max_stack'] == method['max_stack'] == 5 and method['access'] in (1, 4)
            and uid == record['UID'] == call['caller'], 'Different registration declaration')
    body = code['bytes']
    require(body.hex() == method['Code_hex'] and sha256(body).hexdigest() == method['Code_SHA256']
            and body[:1] == b'\x2b', 'Different original registration code')
    const, loads, pcs, invoke = _array(body, 1)
    require(len(loads) == len(record['fields']) and invoke + 5 == len(body)
            and body[invoke] == 182 and body[-2:] == b'\x57\xb1', 'Different original registration code')
    target = int.from_bytes(body[-4:-2], 'big')
    element = raw.class_name(const)
    member = raw.member(target)
    builder = 'L' + member['owner'] + ';'
    require(record['element'] == element and len(body) - 5 == record['PC'] == call['PC']
            and target == record['constant'] == call['constant'] and member == call['member']
            and call['opcode'] == 182 and not member['interface'] and member['descriptor'] == f'([L{element};){builder}'
            and method['descriptor'] == f'({builder})V', 'Different array, builder or invocation')
    fields = []
    for index, (pc, cp) in enumerate(loads):
        item = record['fields'][index]
        require((item['index'], item['PC']) == (index, pc), 'Different property store or index')
        field = raw.member(cp)
        require(field == item['field'], 'Different property constant')
        fields.append(dict(PC=pc, position=index, **_storage(sources, cls, field, classes)))
    require(method['emitted_PCs'] == [0, *pcs, invoke, invoke + 3, invoke + 4],
            'Incomplete registration trace')
    return dict(UID=uid, fields=fields, constants={const: element}, PC=record['PC'], label=call['label'])


def _word(value):
    return struct.pack('<I', value)


def _load_slot(slot):
    return bytes.fromhex('488b8424') + _word(slot)


def _save_slot(slot):
    return bytes.fromhex('48898424') + _word(slot)


def _relative(op, at, target):
    opcode = bytes.fromhex(op)
    return opcode + struct.pack('<i', target - (at + len(opcode) + 4))


def _field(block, at, symbols, uid, field, failure):
    """A cross-class read must initialize its declaring class and branch to the same throw path."""
    hx = bytes.fromhex
    if field['ensure']:
        start = (_relative('488d0d', at, symbols['boom_class' + str(field['declaration'])])
                 + hx('488b542430') + _relative('e8', at + 12, symbols['boom_class_ensure32']) + hx('85c074'))
        fault = hx('4c8b542430 41c74204') + _word(field['PC']) + hx('41c74208') + _word(uid)
        jump = at + len(start) + 1 + len(fault)
        expected = start + bytes([len(fault) + 5]) + fault + _relative('e9', jump, failure)
        require(block.startswith(expected), 'Different property class initialization or failure path')
        at += len(expected)
        block = block[len(expected):]
    require(block == _relative('488b05', at, symbols[field['symbol']]) + _save_slot(240),
            'Unexpected static property reference')


def _branch(at, failure, short, near):
    displacement = failure - at - 2
    if -128 <= displacement <= 127:
        return bytes([short, displacement & 255])
    return _relative(near, at, failure)


def _builder(block, at, uid, request, call, failure):
    """Save the receiver for the next call only after both exception checks."""
    hx = bytes.fromhex
    fault = hx('41c74204') + _word(request['PC']) + hx('41c74208') + _word(uid)
    check = hx('4c8b542430') + fault + hx('4883bc24 d0000000 00')
    null = hx('4c8b542430 41c702 04000000') + fault
    null += _branch(at + len(check) + 2 + len(null), failure, 0xeb, 'e9')
    args = (_load_slot(208) + hx('4889442440') + _load_slot(216) + hx('4889442448')
            + hx('488b4c2430 488d542440'))
    expected = check + bytes([0x75, len(null)]) + null + args
    require(call['call_RVA'] == at + len(expected) and call['caller'] == uid and call['PC'] == request['PC']
            and call['label'] == request['label'], 'Different builder position')
    expected += _relative('e8', call['call_RVA'], call['adapter_RVA'])
    # A callee can set the pending Throwable independently of the error kind.
    for check in ('4c8b542430 41833a00', '49837a1000'):
        expected += hx(check)
        expected += _branch(at + len(expected), failure, 0x75, '0f85')
    require(block == expected + _save_slot(208), 'Changed builder arguments, result or exception path')


def verify(image, symbols, material, method, assembly, request, array, element, call):
    """Verify each array allocation, ordered getstatic/aastore pair, invocation and return."""
    uid = request['UID']
    fields = request['fields']
    require(uid == method['UID'] and call['adapter_RVA'] == symbols[request['label']],
            'Different builder target')
    proof = ARRAYS.verify(image, symbols, material, method, assembly, request['constants'], array, element)
    steps = proof['steps']
    pcs = method['emitted_PCs']
    previous = dict(zip(pcs[1:], pcs))
    require([(row['PC'], row['opcode'], row['slot']) for row in steps]
            == [(pcs[2], 189, 1)] + [(field['PC'] + 3, 83, 2) for field in fields],
            'Different allocation or property stores')
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = ARRAYS.STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    failure = steps[0]['failure_RVA']
    hx = bytes.fromhex

    def block(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    def constant(number, slot):
        return hx('48c7c0') + _word(number) + _save_slot(slot)

    require(body[:spans[0][1]].endswith(hx('488b9424 30010000 488b02') + _save_slot(192)
                                      + hx('488b4208') + _save_slot(200) + hx('c78424 10010000 00000000'))
            and block(0) == _load_slot(200) + _save_slot(208)
            and block(1) == constant(len(fields), 216), 'Different builder or array length')
    for index, field in enumerate(fields):
        pc = field['PC']
        index_pc = previous[pc]
        require(index == field['position'] and block(previous[index_pc]) == _load_slot(216) + _save_slot(224)
                and block(index_pc) == constant(index, 232), 'Different duplicated array or property index')
        _field(block(pc), start + spans[pc][1], symbols, uid, field, failure)
    pc = request['PC']
    _builder(block(pc), start + spans[pc][1], uid, request, call, failure)
    result = spans[pc + 3][2]
    require(not block(pc + 3) and result + start + 15 == failure
            and body[result:result + 15] == hx('c78424 10010000') + _word(pc + 4) + hx('33c0 eb0c'),
            'Expected discarded builder result and void return')
    return dict(proof, fields=fields, builder=call, original_argument=1, array_type=array['id'])
