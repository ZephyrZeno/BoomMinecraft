"""Append verified capture fields to UFMP and rebind the x64 field consumers."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import iter_unpack, pack, unpack_from


spec = spec_from_file_location('class_tables', Path(__file__).with_name('boom-aot-demand-directories.py'))
C = module_from_spec(spec)
spec.loader.exec_module(C)
B, R, ASM = C.B, C.R, C.ASM
read, checked, require = B.read, B.checked, B.require
SHAPES = B._load('normal-lambda-primitive-runtime-source')
RANGES, POOL = 'Unsafe-field-class-ranges', 'Unsafe-field-pool'
NAMES, SPANS, PAGES = ('boom_java_unsafe_field_' + k for k in ('names', 'ranges', 'pages'))
HEADER = 'boom_java_unsafe_field_pool'
PAGE = 'boom_java_unsafe_field_page'
CONSUMERS = {
    'nio-registry-derived-UFMP-capacity': ('WNID', 'boom_windows_nio_dispatcher_pool'),
    'raf-ids-registry-derived-UFMP-capacity': ('RFID', 'boom_random_access_file_init_ids_pool'),
    'inflater-ids-registry-derived-UFMP-capacity': ('INID', 'boom_provider_inflater_pool'),
}
SYMBOLS = {RANGES: [NAMES, SPANS, PAGES], POOL: [HEADER], **{r: [s] for r, (_, s) in CONSUMERS.items()}}


def dimensions(namespace):
    fields = namespace['field_capacity']
    require(fields > 0 and (fields + 1023) // 1024 == namespace['pages'], 'Wrong Field64 page count')
    return dict(TYPES=namespace['type_capacity'], FIELDS=fields,
                NAME_UNITS=namespace['name_units'], PAGES=namespace['pages'])


def field_record(field, declared, cid, index, cursor):
    shape = SHAPES.field_shape(field['descriptor'])
    require(declared['access'] == 0x1012 and field['index'] == index
            and all(field[k] == declared[k] for k in ('name', 'descriptor'))
            and all(field[k] == shape[k] for k in ('reference', 'storage_bytes')), 'Wrong capture field declaration')
    units = [u for u, in iter_unpack('<H', field['name'].encode('utf-16-le', 'surrogatepass'))]
    require(units, 'Empty field name')
    return dict(id=field['id'], class_id=cid, field_index=index, access=declared['access'], **shape,
                name_offset=cursor, name_units=len(units), address_map=field['id']), units


def captures(namespace, old, new):
    items = C.T.fields(namespace)
    rows, names, spans = [], [], []
    for g in namespace['new_normal_additions']:
        raw = R.Q.SOURCE.I.Source(checked(g['class_file']).read_bytes())
        require(raw.name == g['contract']['generated_name'], 'Wrong Field64 Class')
        spans.append((old['FIELDS'] + len(rows), len(raw.fields)))
        for i, (field, declared) in enumerate(zip(g['layout']['fields'], raw.fields, strict=True)):
            row, units = field_record(field, declared, g['type_id'], i, old['NAME_UNITS'] + len(names))
            rows.append(row)
            names.extend(units)
    require(len(items) == len(rows) == new['FIELDS'] - old['FIELDS']
            and len(names) == new['NAME_UNITS'] - old['NAME_UNITS']
            and len(spans) == new['TYPES'] - old['TYPES'], 'Wrong captured field extent')
    return rows, names, spans


def extend_ranges(edit, before, old, new, names, spans):
    arena = [n for n, in iter_unpack('<H', C.data(before, NAMES, 0, old['NAME_UNITS'] * 2))]
    ranges = list(iter_unpack('<II', C.data(before, SPANS, 0, old['TYPES'] * 8)))
    if names:
        edit.replace(ASM.names_body(arena), ASM.names_body(arena + names), 'Captured field names')
    edit.replace(ASM.ranges_body(ranges), ASM.ranges_body(ranges + spans), 'Captured field ranges')
    if new['PAGES'] != old['PAGES']:
        edit.replace(ASM.pages_body(old['PAGES']), ASM.pages_body(new['PAGES']), 'Field64 pages')
        edit.externs(PAGE + str(p) for p in range(old['PAGES'], new['PAGES']))


def extend_pool(edit, old, new, rows):
    start = old['PAGES'] - 1
    marker = PAGE + str(start) + ' LABEL BYTE\n'
    end = '\n.const\nALIGN 8\nPUBLIC ' + HEADER + '\n'
    last = C.D.region(edit.text, marker, end)
    require(len(last.splitlines()) == 5 * (old['FIELDS'] - start * 1024), 'Invalid retained Field64 page')
    if rows:
        tail = ''
        for i in range(start, new['PAGES']):
            if i > start:
                tail += f'\n.const\nALIGN 8\nPUBLIC {PAGE}{i}\n{PAGE}{i} LABEL BYTE\n'
            tail += ASM.field_rows([r for r in rows if r['id'] // 1024 == i])
        edit.replace(marker + last + end, marker + last + tail + end, 'Captured Field64 rows')
        edit.externs('boom_field_map' + str(r['id']) for r in rows)
    def header(d):
        return f"{HEADER} DWORD 055464D50h,2,{d['TYPES']},{d['FIELDS']}\n"
    edit.replace(header(old), header(new), 'UFMP type and field capacities')
    if old['NAME_UNITS'] != new['NAME_UNITS']:
        # A Field64 payload can itself start with the old pair of integers.
        start = edit.text.index(header(new))
        prefix = edit.text[start:edit.text.index('\n DWORD ', start) + 1]
        edit.replace(prefix + " DWORD %d,%d," % (old['NAME_UNITS'], old['PAGES']),
                     prefix + " DWORD %d,%d," % (new['NAME_UNITS'], new['PAGES']), 'UFMP names and pages')


def check_rows(ctx, old, new, rows, names, spans):
    before, after = ctx.object(RANGES, previous=True), ctx.object(RANGES)
    for label, prefix, tail in ((NAMES, old['NAME_UNITS'] * 2, b''.join(pack('<H', n) for n in names)),
                                (SPANS, old['TYPES'] * 8, b''.join(pack('<II', *r) for r in spans))):
        require(C.data(after, label, 0, prefix + len(tail)) == C.data(before, label, 0, prefix) + tail,
                'Wrong retained Field64 directory')
    after.pointers([(PAGES, 8 * i, PAGE + str(i)) for i in range(new['PAGES'])])
    before, after = ctx.object(POOL, previous=True), ctx.object(POOL)
    expect = bytearray(C.data(before, HEADER, 0, 128))
    for pos, key in ((8, 'TYPES'), (12, 'FIELDS'), (88, 'NAME_UNITS'), (92, 'PAGES')):
        require(unpack_from('<I', expect, pos)[0] == old[key], 'Different original UFMP extent')
        expect[pos:pos+4] = pack('<I', new[key])
    require(C.data(after, HEADER, 0, 128) == expect, 'Different UFMP header')
    last = PAGE + str(old['PAGES'] - 1)
    count = 64 * ((old['FIELDS'] - 1) % 1024 + 1)
    require(C.data(after, last, 0, count) == C.data(before, last, 0, count), 'Changed old Field64 records')
    pointers = []
    for r in rows:
        label, offset = PAGE + str(r['id'] // 1024), 64 * (r['id'] % 1024)
        body = pack('<8I16xI12x', r['class_id'], r['field_index'], r['access'], r['kind'],
                    r['name_offset'], r['name_units'], r['storage_bytes'], r['reference'], r['id'])
        require(C.data(after, label, offset, 64) == body, 'Wrong Field64 row')
        pointers.append((label, offset + 32, 'boom_field_map' + str(r['id'])))
    after.pointers(pointers)


def compare_code(code, old, new):
    """Only the immediate operands of the six UFMP comparisons may change."""
    out = bytearray(code)
    for pattern, key in (('81f9', 'FIELDS'), ('81fa', 'NAME_UNITS'), ('41817a08', 'TYPES'),
                         ('41817a0c', 'FIELDS'), ('41817a58', 'NAME_UNITS'), ('41817a5c', 'PAGES')):
        opcode = bytes.fromhex(pattern)
        value = opcode + pack('<I', old[key])
        require(code.count(value) == 1, 'Missing or ambiguous UFMP comparison')
        pos = code.index(value) + len(opcode)
        out[pos:pos+4] = pack('<I', new[key])
    return bytes(out)


def check_consumer(before, after, old, new):
    require(before.public == after.public and before.sections.keys() == after.sections.keys(),
            'UFMP registrar ABI changed')
    seen = 0
    for sid, part in before.sections.items():
        other = after.sections[sid]
        if part['name'] == '.debug$S' and part['flags'] == 0x42100040 and not part['nrel']:
            continue
        require(all(part[k] == other[k] for k in ('name', 'flags', 'size', 'nrel'))
                and list(before.relocations(part)) == list(after.relocations(other)), 'Changed UFMP registrar layout')
        data = before.bytes(part, 0, part['size'])
        if part['name'] == '.text$mn':
            data = compare_code(data, old, new)
            seen += 1
        require(after.bytes(other, 0, other['size']) == data, 'Unexpected UFMP registrar change')
    require(seen == 1, 'Missing UFMP text section')


def assemble(ctx):
    old, new = dimensions(ctx.old), dimensions(ctx.new)
    rows, names, spans = captures(ctx.new, old, new)
    maps = {'boom_field_map' + str(r['id']) for r in rows}
    require(all(ctx.proposal['symbol_owners'][k] == ctx.factory['group']['units'][0]['object'] for k in maps),
            'Wrong capture address owner')
    pages = {PAGE + str(i) for i in range(old['PAGES'], new['PAGES'])}
    edits = {}
    ranges = C.editor(ctx, RANGES)
    extend_ranges(ranges, ctx.object(RANGES, previous=True), old, new, names, spans)
    edits[RANGES] = C.pair(ctx, ranges, SYMBOLS[RANGES], imports=pages)
    pool = C.editor(ctx, POOL)
    extend_pool(pool, old, new, rows)
    edits[POOL] = C.pair(ctx, pool, SYMBOLS[POOL], imports=maps, exports=pages)
    check_rows(ctx, old, new, rows, names, spans)
    for role, (prefix, _) in CONSUMERS.items():
        edit = C.editor(ctx, role)
        for key in old:
            require(edit.text.count(f'\n{prefix}_UFMP_{key} EQU {old[key]}\n') == 1, 'Stale field registrar')
            C.D._registrar_dimension(edit, prefix, key, old[key], new[key])
        edits[role] = C.pair(ctx, edit, SYMBOLS[role])
        check_consumer(ctx.object(role, previous=True), ctx.object(role), old, new)
    return dict(verified=True, previous=old, current=new, edits=edits, rows=rows, added_pages=sorted(pages),
                references=sum(r['reference'] for r in rows), **B.FLAGS)
