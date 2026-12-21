"""Bind original reference array operations to the x64 operand stack and exception path."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('array_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require
HELPERS = {50: 'boom_covariant_array', 83: 'boom_covariant_array',
           189: 'boom_typed_multi_new', 190: 'boom_typed_array_length'}


def plan(method, constants, array, element):
    """Infer reference slots before and after each operation from the original stack maps."""
    code = bytes.fromhex(method['Code_hex'])
    pcs = method['emitted_PCs']
    maps = method['reference_maps']
    require(sha256(code).hexdigest() == method['Code_SHA256'] and not method['original_handlers']
            and pcs == sorted(set(pcs)) and pcs and pcs[0] == 0 and pcs[-1] < len(code)
            and [m['pc'] for m in maps] == pcs and code[pcs[-1]] not in HELPERS,
            'Expected an original method with a complete reference map and no local handlers')
    rows = []
    for current, successor in zip(maps, maps[1:]):
        pc, end = current['pc'], successor['pc']
        op = code[pc]
        if op not in HELPERS:
            continue
        before, after = current['operand_values'], successor['operand_values']
        require(end == pc + (3 if op == 189 else 1), 'Wrong array instruction length')
        for slots in (before, after):
            require(slots == sorted(set(slots)) and all(type(s) is int and 0 <= s < method['max_stack']
                                                        for s in slots), 'Invalid reference stack slots')
        if op == 189:
            # A one-dimensional reference array replaces an int length at the same stack depth.
            name = constants.get(int.from_bytes(code[pc+1:end], 'big'))
            require(name and not name.startswith('[') and name == element['name']
                    and array['kind'] == 3 and array['name'] == '[L' + name + ';'
                    and array['parent_component'] == element['id'] != array['id']
                    and element['defining_loader'] == array['defining_loader'],
                    'Different array component or defining loader')
            require(after and after[:-1] == before, 'Invalid allocation result slot')
            slot = after[-1]
        elif op == 83:
            require(len(before) >= 2 and before[-2] + 2 == before[-1] and before[:-2] == after,
                    'Expected reference array, integer index and reference value')
            slot = before[-2]
        elif op == 50:
            require(before and before == after and before[-1] + 1 < method['max_stack'],
                    'Invalid reference array read')
            slot = before[-1]
        else:
            require(before and before[:-1] == after, 'Expected array length to replace a reference')
            slot = before[-1]
        rows.append(dict(caller=method['UID'], PC=pc, end_PC=end, opcode=op, label=HELPERS[op],
                         slot=slot, array_id=array['id'] if op == 189 else None))
    require(rows, 'No reference array operations')
    return rows


def _operation(body, start, span, symbols, locals_count, row):
    """Check the current Win64 backend's complete instruction interval for a single Java PC."""
    end, pos, hi = span
    op = row['opcode']
    offset = 192 + 8 * (locals_count + row['slot'])
    word = struct.Struct('<I').pack
    hx = bytes.fromhex

    def take(data):
        nonlocal pos
        require(pos + len(data) <= hi and body.startswith(data, pos),
                'Different array operation at PC ' + str(row['PC']))
        pos += len(data)

    def relative(instruction, name):
        take(hx(instruction))
        take(struct.pack('<i', symbols[name] - (start + pos + 4)))

    require(row['end_PC'] == end and op in HELPERS and row['label'] == HELPERS[op],
            'Unexpected array helper or successor')
    if op in (50, 83):
        for i in range(2 if op == 50 else 3):
            take(hx('488b8424') + word(offset + i * 8) + hx('48894424') + bytes([64 + i * 8]))
        take(hx('488b4c2430 488d542440'))
        relative('4c8d05', 'boom_runtime_type_map')
        take(hx('41b9') + word(1 if op == 50 else 2))
    elif op == 190:
        take(hx('488b8c24') + word(offset))
        relative('488d15', 'boom_runtime_type_map')
        take(hx('4c8b442430'))
    else:
        relative('488b0d', 'boom_heap_ptr')
        take(hx('488d9424') + word(offset))
        relative('4c8d05', 'boom_t' + str(row['array_id']))
        take(hx('41b9 01000000 488b442430 4889442420'))
    require(start + pos == row['call_RVA'] and symbols[row['label']] == row['adapter_RVA'],
            'Array call outside the prepared arguments')
    relative('e8', row['label'])
    take(hx('4c8b542430 41833a00 74'))
    require(pos < hi, 'Missing array success branch')
    success = pos + 1 + body[pos]
    pos += 1
    take(hx('41c74204') + word(row['PC']) + hx('41c74208') + word(row['caller']))
    require(pos < hi and body[pos] in (0xeb, 0xe9), 'Missing array failure jump')
    width = 1 if body[pos] == 0xeb else 4
    pos += 1
    require(pos + width == success <= hi, 'Incorrect array success branch')
    failure = success + int.from_bytes(body[pos:success], 'little', signed=True)
    pos = success
    if op != 83:
        take(hx('48898424') + word(offset))
    require(pos == hi and hi <= failure <= len(body) - 10
            and body[failure:failure+6] == hx('488b4c2430 e8')
            and start + failure + 10 + struct.unpack_from('<i', body, failure + 6)[0]
            == symbols['boom_exception_materialize'], 'Unexpected result or exception path')
    return dict(row, failure_RVA=start + failure, operand_offset=offset)


def verify(image, symbols, material, method, assembly, constants, array, element):
    planned = plan(method, constants, array, element)
    calls = STEPS.verify(image, symbols, material, method, assembly, planned)
    start = symbols[f"boom_m{method['UID']}_body"]
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, method['UID'], method['emitted_PCs'], assembly)
    steps = [_operation(body, start, spans[r['PC']], symbols, method['max_locals'], r) for r in calls]
    require(len({r['failure_RVA'] for r in steps}) == 1, 'Array exception handlers disagree')
    return dict(verified=True, UID=method['UID'], steps=steps, execution_inferred=False)
