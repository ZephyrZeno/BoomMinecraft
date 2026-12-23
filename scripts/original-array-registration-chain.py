"""Check chained builder calls that each consume a fresh array of static properties."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('registration', Path(__file__).with_name('original-array-registration-linked.py'))
REG = module_from_spec(_spec)
_spec.loader.exec_module(REG)
require = REG.require


def plan(sources, method, classes, calls):
    """Recover every array and invoke from Code, including repeated uses of one constant."""
    uid = method['UID']
    cls = sources.classes[method['Class']]
    raw = sources.raw(cls)
    declaration = raw.methods[cls['method_ids'].index(uid)]
    code = raw.code(declaration)
    require(cls['origin']['sha256'] == method['Class_SHA256'] and code and not code['handlers']
            and declaration['access'] == method['access'] in (1, 4)
            and declaration['descriptor'] == method['descriptor'] and declaration['name'] == method['name']
            and code['max_locals'] == method['max_locals'] == 2 and code['max_stack'] == method['max_stack'] == 5,
            'Different chained registration declaration')
    body = code['bytes']
    require(body.hex() == method['Code_hex'] and sha256(body).hexdigest() == method['Code_SHA256']
            and body[:1] == b'\x2b' and body[-2:] == b'\x57\xb1' and len(calls) >= 2,
            'Expected a builder argument, chained calls and a discarded result')

    groups, constants, pcs = [], {}, [0]
    pc = 1
    for call in calls:
        require(pc + 4 <= len(body) and 4 <= body[pc] <= 8 and body[pc + 1] == 189,
                'Expected a fresh reference array')
        size = body[pc] - 3
        const = int.from_bytes(body[pc+2:pc+4], 'big')
        element = raw.class_name(const)
        constants[const] = element
        pcs.extend([pc, pc + 1])
        start = pc
        pc += 4
        fields = []
        for index in range(size):
            require(pc + 6 <= len(body) and body[pc:pc+3] == bytes([89, 3 + index, 178]) and body[pc+5] == 83,
                    'Different property order or array store')
            member = raw.member(int.from_bytes(body[pc+3:pc+5], 'big'))
            fields.append(dict(PC=pc + 2, position=index, **REG._storage(sources, cls, member, classes)))
            pcs.extend([pc, pc + 1, pc + 2, pc + 5])
            pc += 6
        require(pc + 3 <= len(body) and body[pc] == 182, 'Expected a virtual builder invocation')
        cp = int.from_bytes(body[pc+1:pc+3], 'big')
        member = raw.member(cp)
        builder = 'L' + member['owner'] + ';'
        require(call['caller'] == uid and call['PC'] == pc and call['end_PC'] == pc + 3
                and call['opcode'] == 182 and call['constant'] == cp and call['member'] == member
                and call['label'] == f"boom_batch_call_{cls['id']}_{cp}_182"
                and not member['interface'] and member['descriptor'] == f'([L{element};){builder}'
                and method['descriptor'] == f'({builder})V', 'Changed builder signature or call position')
        groups.append(dict(PC=pc, label=call['label'], length_PC=start, fields=fields))
        pcs.append(pc)
        pc += 3
    require(pc + 2 == len(body) and method['emitted_PCs'] == pcs + [pc, pc + 1],
            'Incomplete chained registration trace')
    return dict(UID=uid, constants=constants, groups=groups, pop_PC=pc)


def _branch(at, failure, short, near):
    displacement = failure - at - 2
    if -128 <= displacement <= 127:
        return bytes([short, displacement & 255])
    return REG._relative(near, at, failure)


def _invoke(block, at, uid, group, call, failure):
    """A result saved in slot 208 must be the receiver of the next call."""
    hx = bytes.fromhex
    fault = hx('41c74204') + REG._word(group['PC']) + hx('41c74208') + REG._word(uid)
    check = hx('4c8b542430') + fault + hx('4883bc24 d0000000 00')
    null = hx('4c8b542430 41c702 04000000') + fault
    null += _branch(at + len(check) + 2 + len(null), failure, 0xeb, 'e9')
    args = (REG._load_slot(208) + hx('4889442440') + REG._load_slot(216) + hx('4889442448')
            + hx('488b4c2430 488d542440'))
    expected = check + bytes([0x75, len(null)]) + null + args
    require(call['call_RVA'] == at + len(expected) and call['caller'] == uid and call['PC'] == group['PC']
            and call['label'] == group['label'], 'Different chained builder site')
    expected += REG._relative('e8', call['call_RVA'], call['adapter_RVA']) + hx('4c8b542430 41833a00')
    expected += _branch(at + len(expected), failure, 0x75, '0f85')
    require(block == expected + REG._save_slot(208), 'Changed builder arguments, result or exception path')


def verify(image, symbols, material, method, assembly, request, array, element, calls):
    """Check the complete original argument flow against linked x64 instructions."""
    uid, groups = request['UID'], request['groups']
    require(uid == method['UID'] and len(calls) == len(groups) >= 2, 'Missing builder calls')
    proof = REG.ARRAYS.verify(image, symbols, material, method, assembly, request['constants'], array, element)
    expected = []
    for group in groups:
        expected.append((group['length_PC'] + 1, 189, 1))
        expected.extend((field['PC'] + 3, 83, 2) for field in group['fields'])
    require([(r['PC'], r['opcode'], r['slot']) for r in proof['steps']] == expected,
            'Different array allocation or store')
    failure = proof['steps'][0]['failure_RVA']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = REG.ARRAYS.STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    hx = bytes.fromhex

    def block(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    def constant(value, slot):
        return hx('48c7c0') + REG._word(value) + REG._save_slot(slot)

    require(body[:spans[0][1]].endswith(hx('488b9424 30010000 488b02') + REG._save_slot(192)
                                       + hx('488b4208') + REG._save_slot(200) + hx('c78424 10010000 00000000'))
            and block(0) == REG._load_slot(200) + REG._save_slot(208), 'Different initial builder argument')
    for group, call in zip(groups, calls):
        require(block(group['length_PC']) == constant(len(group['fields']), 216), 'Different array length')
        for index, field in enumerate(group['fields']):
            pc = field['PC']
            require(index == field['position'] and block(pc - 2) == REG._load_slot(216) + REG._save_slot(224)
                    and block(pc - 1) == constant(index, 232), 'Different array or property index')
            REG._field(block(pc), start + spans[pc][1], symbols, uid, field, failure)
        pc = group['PC']
        require(call['adapter_RVA'] == symbols[group['label']], 'Different builder adapter')
        _invoke(block(pc), start + spans[pc][1], uid, group, call, failure)
    pop = request['pop_PC']
    result = spans[pop][2]
    require(not block(pop) and start + result + 15 == failure
            and body[result:result+15] == hx('c78424 10010000') + REG._word(pop + 1) + hx('33c0 eb0c'),
            'Expected one final discarded result and void return')
    return dict(proof, groups=groups, builders=calls, array_type=array['id'], original_argument=1)
