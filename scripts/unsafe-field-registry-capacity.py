"""Check the UFMP bounds embedded by ML64 in retained registry procedures."""
import importlib.util
from pathlib import Path
import re
import struct


path = Path(__file__).with_name('native-coff-prefix.py')
spec = importlib.util.spec_from_file_location('ufmp_prefix', path)
COFF = importlib.util.module_from_spec(spec)
spec.loader.exec_module(COFF)
require = COFF.check
PREFIX = {'nio-registry-derived-UFMP-capacity': 'WNID',
          'raf-ids-registry-derived-UFMP-capacity': 'RFID',
          'inflater-ids-registry-derived-UFMP-capacity': 'INID'}
DIMENSIONS = ('types', 'fields', 'name_units', 'pages')
# cmp ecx, fields / cmp edx, name_units, then the four pool header checks.
COMPARISONS = (('81f9', 'fields'), ('81fa', 'name_units'), ('41817a08', 'types'),
               ('41817a0c', 'fields'), ('41817a58', 'name_units'), ('41817a5c', 'pages'))


def check_source(role, before, after, previous, current):
    require(role in PREFIX, 'Unsupported registry')
    expected = before
    for key in DIMENSIONS:
        low, high = previous[key], current[key]
        require(type(low) is int and type(high) is int and 127 < low <= high < 2**31,
                'Expected a retained or expanded positive imm32 bound')
        name = PREFIX[role] + '_UFMP_' + key.upper()
        old = name + ' EQU ' + str(low)
        new = name + ' EQU ' + str(high)
        expected, count = re.subn('^' + re.escape(old) + '$', new, expected, flags=re.MULTILINE)
        require(count == 1, 'Expected one exact original UFMP dimension')
    require(expected == after, 'Only the four declared UFMP dimensions can change')


def check_code(before, after, previous, current):
    """Match all six typed comparison operands in both bodies. Protect every other byte."""
    expected = bytearray(before)
    offsets = []
    for prefix, key in COMPARISONS:
        opcode = bytes.fromhex(prefix)
        old = opcode + struct.pack('<I', previous[key])
        new = opcode + struct.pack('<I', current[key])
        require(before.count(old) == after.count(new) == 1 and before.index(old) == after.index(new),
                'Missing, ambiguous or displaced UFMP comparison')
        at = before.index(old) + len(opcode)
        require(not offsets or at >= offsets[-1] + 4 + len(opcode), 'Overlapping or reordered comparisons')
        offsets.append(at)
        expected[at:at+4] = new[len(opcode):]
    require(expected == after, 'Unexpected instruction change outside the six UFMP bounds')
    return offsets


def verify(io, plan, unit, model):
    require(unit['complete_COFF_equal'] and unit['role'] == plan['role']
            and plan['assembly']['digest'] == unit['assembly']['digest'], 'Expected the selected object pair')
    previous = model['previous_dimensions']
    current = dict(types=model['type_capacity'], fields=model['field_capacity'],
                   name_units=model['name_units'], pages=model['pages'])
    check_source(unit['role'], io.checked(plan['original_assembly']).read_text(encoding='utf8'),
                 io.checked(unit['assembly']).read_text(encoding='utf8'), previous, current)
    old = COFF.read_coff(io.checked(plan['replaced_object']))
    new = COFF.read_coff(io.checked(unit['object']))
    require(new['normalized'] == COFF.O.normalized_coff(io.checked(unit['canonical_object'])),
            'New objects disagree')
    names = [k for k, row in old['sections'].items() if k.startswith('.text') and row['size']]
    require(len(names) == 1, 'Exactly one nonempty registry code section required')
    name, = names
    offsets = check_code(old['sections'][name]['raw'], new['sections'][name]['raw'], previous, current)
    for obj in (old, new):
        # Equality of the normalized relocation tables below also checks the
        # addends. No loader relocation may own a byte of an immediate.
        for start, _, value, _ in obj['sections'][name]['relocations']:
            end = start + len(bytes.fromhex(value))
            require(all(end <= at or at + 4 <= start for at in offsets), 'Relocated UFMP immediate')
    expected = old['normalized']
    expected['sections'][name]['raw_sha256'] = new['normalized']['sections'][name]['raw_sha256']
    require(expected == new['normalized'], 'Unexpected section, symbol, flags or relocation change')
    return dict(verified=True, role=unit['role'], section=name, comparisons=offsets,
                changed_comparisons=sum(previous[k] != current[k] for _, k in COMPARISONS),
                previous=previous, current=current, other_instruction_bytes_exact=True,
                other_sections_symbols_and_relocations_exact=True)
