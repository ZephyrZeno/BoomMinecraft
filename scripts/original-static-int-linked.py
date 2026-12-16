"""Bind original int and boolean getstatic/putstatic instructions to Win64 storage.

Both types use an integer stack slot. Keep the original Class descriptor for
the field directory and check narrowing at each boolean store.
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
STEPS = load('original-method-steps-linked')
require = CALLS.require
FIELD_LAYOUT = {'I': (5, 4), 'Z': (1, 1)}


def _declaration(raw, owners, loader, member):
    """Resolve a same-loader superclass chain without skipping interface declarations."""
    seen = set()
    name = member['owner']
    while name:
        owner = owners.get((loader, name))
        require(owner is not None and owner not in seen, 'Missing or cyclic field owner')
        seen.add(owner)
        cls = raw[owner]
        matches = [(i, field) for i, field in enumerate(cls.fields)
                   if field['name'] == member['name'] and field['descriptor'] == member['descriptor']]
        if matches:
            require(len(matches) == 1, 'Ambiguous static field declaration')
            index, field = matches[0]
            require(len(seen) == 1 or field['access'] & 1, 'Expected a public inherited field')
            return owner, index, field
        # A matching superinterface would take precedence over the superclass.
        require(not cls.interfaces and not cls.access & 0x200, 'Interface field resolution required')
        name = cls.parent
    raise ValueError('Static field not found')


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
            loader = cls['origin']['loader']
            descriptor = member['descriptor']
            require('interface' not in member and descriptor in FIELD_LAYOUT,
                    'Expected same-loader int or boolean declaration')
            owner, field_index, field = _declaration(raw, owners, loader, member)
            require(field['access'] & 8 and not field['access'] & 64
                    and (owner, field_index) in fields, 'Missing non-volatile static field')
            index, binding = fields[owner, field_index]
            symbol = f'boom_s{owner}_{field_index}'
            require(binding['storage_symbol'] == symbol and binding['access'] == field['access']
                    and (binding['kind'], binding['width']) == FIELD_LAYOUT[descriptor]
                    and not binding['reference'] and binding['root_index'] == 0xffffffff,
                    'Wrong static field binding')
            if opcode == 179 and field['access'] & 16:
                require(owner == cid and method['name'] == '<clinit>', 'Final field write outside initializer')
            require(pc in method['emitted_PCs'] and pc + 3 in method['emitted_PCs'], 'Missing bytecode boundary')
            operations.append(dict(caller=uid, PC=pc, opcode=opcode, slot=index, symbol=symbol,
                                   field=member['name'], descriptor=descriptor, symbolic_owner=owners[loader, member['owner']],
                                   owner=owner, foreign=owner != cid,
                                   field_id=binding['field_id'], field_index=field_index, access=field['access'],
                                   emitted_PCs=method['emitted_PCs']))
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


def verify(image, symbols, materialized, operations, *, assembly=None):
    """Check integer loads, boolean narrowing, full-slot stores and class initialization."""
    ends = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(ends) == len(materialized['runtime_functions']), 'Duplicate caller unwind interval')
    result = []
    traces = {}
    for op in operations:
        start = symbols[f"boom_m{op['caller']}_body"]
        require(start in ends and ends[start] > start, 'Unknown static field caller')
        length = ends[start] - start
        require(start > 0 and image.virtual_section(start, length)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable caller')
        body = image.at(start, length)
        pc, uid = op['PC'], op['caller']
        if assembly is not None:
            # A prologue QWORD zero looks like PC 0 in a different stack slot.
            # Bind the entire trace to the DWORD slot in the emitted assembly.
            if uid not in traces:
                pcs = op['emitted_PCs']
                traces[uid] = pcs, STEPS._trace(body, uid, pcs, assembly)
            pcs, spans = traces[uid]
            require(pcs == op['emitted_PCs'] and pc in spans, 'Missing static field trace')
            successor, lo, hi = spans[pc]
            require(successor == pc + 3, 'Unexpected static field successor')
        else:
            _, lo, slot = CALLS._marker(body, pc)
            hi, _, next_slot = CALLS._marker(body, pc + 3)
            require(0 <= slot == next_slot, 'Different trace slot')
        require(lo < hi and op['opcode'] in (178, 179), 'Invalid bytecode interval')
        cell = symbols[op['symbol']]
        directory = symbols['boom_unsafe_static_rows'] + op['slot'] * 48
        require(op['descriptor'] in FIELD_LAYOUT, 'Unsupported static access descriptor')
        kind, width = FIELD_LAYOUT[op['descriptor']]
        require(op['slot'] >= 0 and cell > 0 and cell % 8 == 0
                and image.virtual_section(cell, 8)['flags'] & 0xa0000000 == 0x80000000
                and not image.virtual_section(directory, 48)['flags'] & 0xa0000000
                and struct.unpack('<6IQ2I', image.at(directory, 40)) == (
                    op['field_id'], op['owner'], op['field_index'], kind, width, 0, image.base + cell,
                    0xffffffff, op['access']),
                'Storage cell and static directory disagree')
        prefix = b'\x8b\x05' if op['opcode'] == 178 else b'\x48\x89\x05'
        access = _reference(body, start, lo, hi, prefix, cell)
        if op['opcode'] == 179 and op['descriptor'] == 'Z':
            offset = access - start
            require(offset >= lo + 3 and body[offset-3:offset] == b'\x83\xe0\x01',
                    'Boolean store must mask the low bit immediately before writing the cell')
        if op['foreign']:
            load = _reference(body, start, lo, hi, b'\x48\x8d\x0d', symbols[f"boom_class{op['owner']}"])
            call = _reference(body, start, lo, hi, b'\xe8', symbols['boom_class_ensure32'])
            require(load < call < access, 'Missing class initialization before static access')
        result.append(dict(op, access_RVA=access, cell_RVA=cell))
    require(result and len({r['access_RVA'] for r in result}) == len(result), 'Static accesses overlap')
    return result
