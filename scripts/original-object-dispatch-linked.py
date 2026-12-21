"""Check an expanded virtual table against each of its original x64 COFF inputs."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('table_link', Path(__file__).with_name('original-mixed-dispatch-source.py'))
LINK = module_from_spec(_spec)
_spec.loader.exec_module(LINK)
require = LINK.require


def verify_object(coff, table):
    """Match every receiver, error, target, pointer addend and relocation, including the array fallback."""
    key = str(table['id'])
    label = LINK.TABLE + key
    rows_name = 'boom_batch_vrows' + key
    require(label in coff.public and rows_name in coff.public, 'Missing table or row label')
    _, start, index = coff.public[label][:3]
    require(coff.public[rows_name][1:3] == (start + 40, index) and start % 8 == 0,
            'Wrong virtual table row offset')
    section = coff.sections[index]
    rows = table['rows']
    size = 40 + 16 * len(rows)
    raw = coff.bytes(section, start, size)
    require(rows and len(raw) == size and struct.unpack_from('<4I2Q2I', raw)
            == (0x56445350, 1, len(rows), 0, 0, 0, table['array_error'], 0),
            'Invalid virtual table header or pointer addend')
    expected = {16: rows_name}

    def target(at, uid, error):
        if uid is None:
            require(error != 0, 'Missing virtual target without error')
        else:
            require(type(uid) is int and uid >= 0 and error == 0, 'Invalid virtual method or error')
            expected[at] = 'boom_m' + str(uid)

    target(24, table['array_target'], table['array_error'])
    previous = -1
    for i, row in enumerate(rows):
        pos = 40 + i * 16
        receiver = row['receiver']
        require(type(receiver) is int and receiver > previous and struct.unpack_from('<IIQ', raw, pos)
                == (receiver, row['error'], 0), 'Wrong receiver, order, error or target addend')
        target(pos + 8, row['target'], row['error'])
        previous = receiver
    count = len(expected)
    for pos, kind, width, symbol in coff.relocations(section):
        if pos < start + size and pos + width > start:
            require(kind == 1 and width == 8 and expected.pop(pos - start, None) == symbol[0],
                    'Different or duplicate ADDR64 relocation in receiver table')
    require(not expected, 'Incomplete receiver table relocations')
    return dict(rows=len(rows), errors=sum(r['target'] is None for r in rows), relocations=count)


def verify(image, symbols, table, sites, objects):
    """Check independently assembled objects and the relocated PE against a single expanded table."""
    require(len(objects) == 2 and objects[0] is not objects[1], 'Expected two COFF objects')
    a, b = [verify_object(obj, table) for obj in objects]
    require(a == b and not table['interface'], 'Inconsistent virtual dispatch objects')
    key = str(table['id'])
    require(symbols['boom_batch_vrows' + key] == symbols[LINK.TABLE + key] + 40,
            'Linked receiver row label is misplaced')
    linked = LINK.verify_linked(image, symbols, {key: table}, sites)
    require(linked['rows'] == a['rows'], 'Receiver count changed during linking')
    return dict(verified=True, table=table['id'], objects=2, sites=linked['sites'],
                execution_inferred=False, **a)
