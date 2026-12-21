"""Check an instance array and a signed short passed together to a static Java method."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('array_argument_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


READ = _load('original-int-getter-linked')
CALL = _load('original-mixed-call-path')
require = CALL.require


def plan(method, field, call, target):
    """Bind a resolved field and an existing static method to their individual constant pool slots."""
    code = bytes.fromhex(method['Code_hex'])
    uid = method['UID']
    require(len(code) == 11 and code[:2] == b'\x2a\xb4' and code[4] == 17 and code[7] == 184 and code[10] == 176
            and method['emitted_PCs'] == [0, 1, 4, 7, 10] and sha256(code).hexdigest() == method['Code_SHA256']
            and not method['original_handlers'] and not method['access'] & 0x528
            and method['max_locals'] == 1 and method['max_stack'] == 2, 'Expected a straight-line array factory')
    descriptor = method['descriptor']
    array = field['field']['descriptor']
    require(descriptor.startswith(('()L', '()[')) and array.startswith('[')
            and field['caller'] == uid and (field['PC'], field['end_PC'], field['opcode']) == (1, 4, 180)
            and field['constant'] == int.from_bytes(code[2:4], 'big') and field['reference']
            and field['storage_bytes'] == 8 and field['label'] == 'boom_field_map' + str(field['map_id']),
            'Different array field or caller')
    member = call['member']
    expected = '(' + array + 'I)' + descriptor[2:]
    require(call['caller'] == uid and (call['PC'], call['end_PC'], call['opcode']) == (7, 10, 184)
            and call['constant'] == int.from_bytes(code[8:10], 'big') and call['kind'] == 'selected'
            and call['label'] == 'boom_m' + str(call['target']) and not member['interface']
            and call['defining_class'] == target['class_id'] and member['name'] == target['name']
            and not member['name'].startswith('<') and member['descriptor'] == target['descriptor'] == expected,
            'Wrong static array method')
    steps = [{key: row[key] for key in ('caller', 'PC', 'end_PC', 'label')} for row in (field, call)]
    return dict(UID=uid, argument=int.from_bytes(code[5:7], 'big', signed=True), steps=steps,
                helper=dict(label=call['label'], target=call['target'], owner=target['class_id']))


def _arguments(body, start, calls, argument, uid, throw_helper):
    """Match the Win64 frame from aload_0 through the normal return and both exceptional paths."""
    first, second = [row['call_RVA'] - start for row in calls]
    hx = bytes.fromhex
    word = struct.Struct('<I').pack
    marker = hx('c78424 f0000000')
    before = (marker + word(0) + hx('488b8424 c0000000 48898424 c8000000')
              + marker + word(1) + hx('488b8c24 c8000000 488b542430'))
    require(first >= len(before) and body[first-len(before):first] == before, 'Different array field receiver')
    # A Java sipush sign extends its big-endian operand. The current backend uses mov rax, imm32.
    field = (hx('4c8b542430 41833a00 7415 41c74204 01000000 41c74208') + word(uid)
             + hx('e9 81000000 488b00 48898424 c8000000'))
    push = marker + word(4) + hx('48c7c0') + struct.pack('<i', argument) + hx('48898424 d0000000')
    copy = (marker + word(7) + hx('488b8424 c8000000 4889442440 488b8424 d0000000 4889442448'
                                  '488b4c2430 488d542440'))
    require(body[first+5:second] == field + push + copy, 'Different array load, constant or argument order')
    result = (hx('4c8b542430 41833a00 751d 48898424 c8000000') + marker + word(10)
              + hx('488b8424 c8000000 eb0c 488b4c2430 e8'))
    operand = second + 5 + len(result)
    require(body[second+5:operand] == result and len(body) >= operand + 14
            and start + operand + 4 + struct.unpack_from('<i', body, operand)[0] == throw_helper
            and body[operand+4:operand+14] == hx('33c0 48898424 08010000'),
            'Different array factory result or exception route')
    return dict(constant_RVA=start + first + 5 + len(field) + len(marker) + 4,
                arguments_RVA=start + second - len(copy) + len(marker) + 4, throw_call_RVA=start + operand - 1)


def verify(image, symbols, material, method, assembly, field, maps, call, target):
    """Link the source plan to code and receiver offsets in the same executable."""
    batch = plan(method, field, call, target)
    matching = [m for m in maps if m['id'] == field['map_id']]
    require(len(matching) == 1 and dict(receiver_class=method['Class'], offset=field['offset']) in matching[0]['rows'],
            'Missing or ambiguous receiver layout')
    record = READ._field_map(image, symbols, field, matching[0]['rows'])
    calls = READ.STEPS.verify(image, symbols, material, method, assembly, batch['steps'])
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    label = batch['helper']['label']
    wanted = {start, symbols[label], symbols[label + '_body']}
    frames = {lo: hi for lo, hi, _ in image.frames if lo in wanted}
    helper = CALL.static_entry(image, symbols, frames, batch['helper'])
    body = image.at(start, frames[start] - start)
    route = _arguments(body, start, calls, batch['argument'], uid, symbols['boom_exception_materialize'])
    return dict(verified=True, UID=uid, argument=batch['argument'], calls=calls, field=record, helper=helper,
                execution_inferred=False, **route)
