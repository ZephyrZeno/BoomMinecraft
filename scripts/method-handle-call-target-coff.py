"""Check the complete raw Java call-target directory in an AMD64 COFF object.

The source model is independently generated. Validate every field and ADDR64
relocation before any link, including unavailable methods and pending targets.
"""
from collections import Counter
import struct


POOL = 'boom_mhn_call_target_pool'
ROWS = 'boom_mhn_call_target_rows'


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(coff, model):
    rows = model['rows']
    _require(model['schema'] == 'mhn_raw_Java_call_target_source_v1'
             and (model['ABI'], model['pool_bytes'], model['row_bytes']) == (1, 128, 32),
             'Unexpected raw Java target ABI')
    sections = [s for s in coff.sections.values() if s['name'] == '.rdata']
    _require(len(sections) == 1, 'One call-target data section required')
    section = sections[0]
    sid = section['id']
    _require(section['size'] == 128 + 32 * len(rows) and
             section['flags'] & 0xe0000000 == 0x40000000, 'Wrong call-target section size or access')
    _require(coff.public == {POOL: (POOL, 0, sid, 0, 2), ROWS: (ROWS, 128, sid, 0, 2)},
             'Wrong call-target directory symbols')
    counts = model['row_counts']
    methods, classes = model['original_method_capacity'], model['original_Class_count']
    header = struct.pack('<4I5Q8I5Q', 0x5443484d, 1, 128, len(rows), model['source_epoch'],
                         model['namespace_token'], 0, 0, 0, methods, classes, 32, 144,
                         counts['ready'], counts['pending'], counts['gap'], 0, 0, 0, 0, 0, 0)
    _require(coff.bytes(section, 0, 128) == header, 'Wrong target header, counts or pointer addends')
    relocations = iter(coff.relocations(section))

    def pointer(at, symbol):
        _require(next(relocations, None) == (at, 1, 8, symbol),
                 f'Wrong ADDR64 relocation or target at offset {at}')

    pointer(32, ('boom_normal_method_pool', 0, 0, 0, 2))
    pointer(40, ('boom_mhn_method_pool', 0, 0, 0, 2))
    pointer(48, coff.public[ROWS])
    last, totals = -1, Counter()
    for index, (uid, owner, mods, state, entry, pending) in enumerate(rows):
        _require(last < uid < methods and 0 <= owner < classes and mods & ~0x1dff == 0
                 and state in (0, 1, 2), 'Invalid method or owner in call-target model')
        label = 'boom_m' + str(uid)
        _require((entry, pending) == ((None, None), (label, None), (None, label))[state],
                 'Target symbol does not match method state')
        offset = 128 + 32 * index
        row = struct.pack('<4I2Q', uid, owner, mods, state, 0, 0)
        _require(coff.bytes(section, offset, 32) == row, f'Wrong Row32 or pointer addend for {uid}')
        if state:
            pointer(offset + (16 if state == 1 else 24), (label, 0, 0, 0, 2))
        totals[state] += 1
        last = uid
    _require(next(relocations, None) is None and section['nrel'] == 3 + totals[1] + totals[2],
             'Extra or missing directory relocation')
    _require(counts == dict(ready=totals[1], pending=totals[2], gap=totals[0]),
             'Call-target states disagree with header totals')
    return dict(rows=len(rows), relocations=section['nrel'], **counts)
