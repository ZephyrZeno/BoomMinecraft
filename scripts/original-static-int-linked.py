"""Bind original getstatic/putstatic int instructions to Win64 static storage.

This verifier handles directly declared, non-volatile int fields. An inherited
field, a different loader or a different storage width needs its own check.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('static_int_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


IR = load('verify-translation-ir')
CALLS = load('original-dispatch-callers-linked')
require = CALLS.require


def plan(methods, classes, blobs, directory):
    """Recover each field reference from the caller's constant pool and original class."""
    owners, raw = {}, {}
    for cid, cls in classes.items():
        origin = cls['origin']
        key = origin['loader'], cls['name']
        require(key not in owners and cid == cls['id'] and not origin.get('generated')
                and sha256(blobs[cid]).hexdigest() == origin['sha256'], 'Original class identity differs')
        owners[key] = cid
        raw[cid] = IR.Source(blobs[cid])
        require(raw[cid].name == cls['name'] and raw[cid].access == cls['access']
                and len(raw[cid].methods) == len(cls['method_ids']),
                'Original declaration inventory differs')

    fields = {}
    for index, row in enumerate(directory['rows']):
        if row['holder'] in classes:
            key = row['holder'], row['field_index']
            require(key not in fields, 'Duplicate field directory slot')
            fields[key] = index, row
    operations = []
    for method in methods:
        cid, uid = method['Class'], method['UID']
        cls = classes[cid]
        slot = method['declared_slot']
        require(0 <= slot < len(cls['method_ids']) and cls['method_ids'][slot] == uid
                and cls['origin']['sha256'] == method['Class_SHA256'], 'Wrong caller identity')
        declaration = raw[cid].methods[slot]
        code = raw[cid].code(declaration)['bytes']
        require(declaration['name'] == method['name'] and declaration['descriptor'] == method['descriptor']
                and sha256(code).hexdigest() == method['Code_SHA256'] and code.hex() == method['Code_hex'],
                'Caller bytecode differs from replay')
        for op in IR.stream(code):
            opcode, pc = op['opcode'], op['pc']
            if opcode not in (178, 179):
                continue
            cp = op['operand']['Constant']
            member = raw[cid].member(cp)
            owner = owners.get((cls['origin']['loader'], member['owner']))
            require('interface' not in member and owner is not None and member['descriptor'] == 'I',
                    'Expected same-loader int declaration')
            candidates = [(i, f) for i, f in enumerate(raw[owner].fields)
                          if f['name'] == member['name'] and f['descriptor'] == 'I']
            require(len(candidates) == 1, 'Field is missing or inherited')
            field_index, field = candidates[0]
            require(field['access'] & 8 and not field['access'] & 64
                    and (owner, field_index) in fields, 'Missing non-volatile static field')
            index, binding = fields[owner, field_index]
            symbol = f'boom_s{owner}_{field_index}'
            require(binding['storage_symbol'] == symbol and binding['access'] == field['access']
                    and binding['kind'] == 5 and binding['width'] == 4 and not binding['reference']
                    and binding['root_index'] == 0xffffffff, 'Wrong static int binding')
            if opcode == 179 and field['access'] & 16:
                require(owner == cid and method['name'] == '<clinit>', 'Final field write outside initializer')
            require(pc in method['emitted_PCs'] and pc + 3 in method['emitted_PCs'], 'Missing bytecode boundary')
            operations.append(dict(caller=uid, PC=pc, opcode=opcode, slot=index, symbol=symbol,
                                   field=member['name'], owner=owner, foreign=owner != cid,
                                   field_id=binding['field_id'], field_index=field_index, access=field['access']))
    require(operations and len({(r['caller'], r['PC']) for r in operations}) == len(operations),
            'Missing or duplicate static accesses')
    return operations


def _reference(body, start, lo, hi, prefix, target):
    found = []
    for at in range(lo, hi - len(prefix) - 3):
        if body.startswith(prefix, at):
            operand = at + len(prefix)
            dest = start + operand + 4 + struct.unpack_from('<i', body, operand)[0]
            if dest == target:
                found.append(start + at)
    require(len(found) == 1, 'Missing or ambiguous linked reference in Java instruction')
    return found[0]


def verify(image, symbols, materialized, operations):
    """Check the actual int loads and full-slot stores, including external class initialization."""
    ends = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(ends) == len(materialized['runtime_functions']), 'Duplicate caller unwind interval')
    result = []
    for op in operations:
        start = symbols[f"boom_m{op['caller']}_body"]
        require(start in ends and ends[start] > start, 'Unknown static field caller')
        length = ends[start] - start
        require(start > 0 and image.virtual_section(start, length)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable caller')
        body = image.at(start, length)
        _, lo, slot = CALLS._marker(body, op['PC'])
        hi, _, next_slot = CALLS._marker(body, op['PC'] + 3)
        require(0 <= slot == next_slot and lo < hi and op['opcode'] in (178, 179), 'Invalid bytecode interval')
        cell = symbols[op['symbol']]
        directory = symbols['boom_unsafe_static_rows'] + op['slot'] * 48
        require(op['slot'] >= 0 and cell > 0 and cell % 8 == 0
                and image.virtual_section(cell, 8)['flags'] & 0xa0000000 == 0x80000000
                and not image.virtual_section(directory, 48)['flags'] & 0xa0000000
                and struct.unpack('<6IQ2I', image.at(directory, 40)) == (
                    op['field_id'], op['owner'], op['field_index'], 5, 4, 0, image.base + cell,
                    0xffffffff, op['access']),
                'Storage cell and static directory disagree')
        prefix = b'\x8b\x05' if op['opcode'] == 178 else b'\x48\x89\x05'
        access = _reference(body, start, lo, hi, prefix, cell)
        if op['foreign']:
            load = _reference(body, start, lo, hi, b'\x48\x8d\x0d', symbols[f"boom_class{op['owner']}"])
            call = _reference(body, start, lo, hi, b'\xe8', symbols['boom_class_ensure32'])
            require(load < call < access, 'Missing class initialization before static access')
        result.append(dict(op, access_RVA=access, cell_RVA=cell))
    require(result and len({r['access_RVA'] for r in result}) == len(result), 'Static accesses overlap')
    return result
