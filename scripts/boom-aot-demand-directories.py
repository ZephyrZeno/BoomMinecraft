"""Resize the class, lookup, array and access-control tables for a batch of hidden types."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack
import json
import re
import zipfile


spec = spec_from_file_location('directory_types', Path(__file__).with_name('boom-aot-demand-types.py'))
T = module_from_spec(spec)
spec.loader.exec_module(T)
B, R, Z, ASM = T.B, T.R, T.Z, T.ASM
D, CF = B._load('derived-class-runtime-source'), B._load('class-flags-source')
read, checked, require = B.read, B.checked, B.require

SCALES = 'Unsafe-array-scales'
FOR_NAME = 'Class-forName-capacity'
FLAGS = 'class-flags-v1'
INIT = 'normal-unsafe-class-initialization-v1'
BUILTIN = 'G-builtin-capacity'
ARRAY = 'Array-capacity-and-range'
ACCESS = 'generated-access-context'
SYMBOLS = {
    SCALES: ['boom_java_unsafe_pool', 'boom_java_unsafe_scales'],
    FOR_NAME: ['boom_java_class_lookup_pool', 'boom_java_class_lookup_names', 'boom_java_class_lookup_rows'],
    FLAGS: ['boom_provider_class_flags_pool'],
    INIT: ['boom_provider_unsafe_class_init_pool'],
    BUILTIN: ['boom_class_lookup_loader_config'],
    ARRAY: ['boom_provider_reflection_array_pool', 'boom_provider_reflection_array_rows'],
    ACCESS: ['boom_provider_access_pool', 'boom_provider_access_domain_bound',
             'boom_provider_access_domain_roots', 'boom_provider_access_domain_root_count'],
}


def editor(ctx, role):
    source, = [row for row in ctx.active.record['units'] if row['role'] == role]
    owner = ctx.owner(role)
    require(source['projected_digest']['sha256'] == owner['projected_sha256'], 'Different installed ' + role)
    return ASM.Edit(dict(role=role, object=owner['object'], assembly=dict(digest=source['projected_digest'])),
                    original=Z.materialize(source))


def pair(ctx, edit, labels, *, imports=(), exports=()):
    role = edit.unit['role']
    plan = edit.plan()
    before, after = edit.original.encode(), edit.text.encode()
    require(plan['exact_complete_source_inverse'] and before != after, 'No reversible directory edit')
    R.verify_unchanged_procedures(before, after)
    guard = ctx.active.record['guard_inputs'].get(role)
    policy = None
    if guard:
        base = checked(guard['raw_base']).read_bytes().decode()
        raw = R.DELTA.apply(role + '-raw', base, read(guard['raw_delta'])).encode()
        require(ctx.owner(role)['policy'] == guard['policy'], 'Stale stack policy')
        _, policy = R.MEMBERS.before_guards(raw, before, after, guard['policy'])
    unit = ctx.pair(role, after, labels, imports=imports, exports=exports, policy=policy)
    require(unit['projected_sha256'] == sha256(after).hexdigest(), 'Different paired assembly')
    return plan['edits']


def scales(edit, old, new, summary):
    unsafe = summary['unsafe_bootstrap']
    api = ASM.module('verify-batch-unsafe')
    with zipfile.ZipFile(checked(unsafe['index'])) as archive:
        original = json.loads(archive.read('scales.json'))
        methods = [json.loads(row) for row in archive.open('methods.jsonl')]
    require(len(original) <= old < new, 'Invalid nonarray scale extension')
    def render(size):
        return api.data(unsafe['class_id'], unsafe['constants_class_id'], original + [0] * (size - len(original)), methods)
    edit.replace(render(old), render(new), 'Nonarray scales')


def flags(edit, old, records):
    header = 'boom_provider_class_flags_pool DWORD 04A434647h,1,'
    edit.replace(f'{header}{old},16', f'{header}{old + len(records)},16', 'Class flags capacity')
    marker = 'provider_class_flags_rows LABEL BYTE\n'
    before = D.region(edit.text, marker, '.code\n')
    require(len(before.rstrip().splitlines()) == old, 'Wrong installed Class flags count')
    rows = []
    for r in records:
        fact = CF.original(checked(r['class_file']).read_bytes())
        require(fact['raw_flags'] == r['class_mirror']['raw_access'], 'Class flags disagree with mirror')
        rows.append((fact['raw_flags'], fact['modifiers'], 1, 0))
    tail = ''.join(' DWORD %d,%d,%d,%d\n' % row for row in rows)
    edit.replace(marker + before + '.code\n', marker + before.rstrip('\n') + '\n' + tail + '.code\n', 'Class flags rows')
    return rows


def builtin(edit, old, new):
    header = 'boom_class_lookup_loader_config DWORD 0474C434Ah,1\n'
    block = D.region(edit.text, header, '\nALIGN 8\n')
    values, = re.findall(r'(?m)^ DWORD ([0-9]+(?:,[0-9]+){9})$', block)
    fields = values.split(',')
    require(fields[5] == str(old), 'Wrong builtin loader capacity')
    fields[5] = str(new)
    edit.replace(' DWORD ' + values + '\n', ' DWORD ' + ','.join(fields) + '\n', 'Builtin lookup capacity')


def access(edit, before, after, records):
    old, new = before['type_capacity'], after['type_capacity']
    methods = [m for r in records for m in r['methods']]
    aliases = [r['contract']['host']['class_id'] for r in records]
    require([m['id'] for m in methods] == list(range(before['method_capacity'], after['method_capacity']))
            and all(m['class_id'] == r['type_id'] for r in records for m in r['methods'])
            and all(0 <= host < old for host in aliases), 'Wrong access domain binding')
    rows = [(m['id'], m['class_id'], (2 if m['frame_flags'] & 8 else 0) | (4 if m['frame_flags'] & 64 else 0))
            for m in methods]
    marker = '.data\nALIGN 4\nPUBLIC boom_provider_access_domain_bound\n'
    tail = ''.join(f' QWORD OFFSET boom_trace_method{uid}\n DWORD {cid},{bits}\n SDWORD 0\n DWORD 0\n QWORD 0\n'
                   for uid, cid, bits in rows)
    edit.replace(marker, tail + marker, 'Access frames')
    D.extend_numbers(edit, 'boom_provider_access_domain_bound LABEL DWORD\n', '.data?\nALIGN 8\n',
                     old, [0] * len(records), 'Unbound domains')
    for name in ('boom_provider_access_domain_roots', 'boom_provider_access_domain_root_count'):
        edit.replace(f'{name} QWORD {old}', f'{name} QWORD {new}', 'Access root capacity')
    edit.replace(f' DWORD 0,8,48,49,16,{old}\n', f' DWORD 0,8,48,49,16,{new}\n', 'Access Class count')
    edit.replace(' DWORD %d,0\n' % before['method_capacity'], ' DWORD %d,0\n' % after['method_capacity'],
                 'Access method count')
    D.extend_numbers(edit, 'provider_access_domain_aliases LABEL DWORD\n', '.code\n', old, aliases, 'Lookup domains')
    edit.externs(f'boom_trace_method{uid}' for uid, _, _ in rows)
    return rows, aliases


def location(obj, name, size):
    _, at, sid, _, _ = obj.public[name]
    part = obj.sections[sid]
    require(0 <= at <= part['size'] - size, 'Truncated runtime table ' + name)
    return part, at


def data(obj, name, offset, size):
    part, at = location(obj, name, offset + size)
    return obj.bytes(part, at + offset, size)


def access_check(previous, current, prior, rows, aliases):
    count = prior['type_capacity']
    new = count + len(aliases)
    root = 'boom_provider_access_domain_root_count'
    storage, pos = location(current, 'boom_provider_access_domain_roots', new * 8)
    require(pos == 0 and storage['name'] == '.bss' and storage['size'] == 8 * new
            and data(current, root, 0, 8) == pack('<Q', new), 'Access root storage differs')
    bound = 'boom_provider_access_domain_bound'
    require(data(current, bound, 0, new * 4) == data(previous, bound, 0, count * 4) + bytes(4 * len(aliases))
            and data(current, root, 8, new * 4) == data(previous, root, 8, count * 4)
            + b''.join(pack('<I', host) for host in aliases), 'Wrong access domain aliases')
    first = prior['method_capacity'] * 32
    part, at = location(current, root, 8)
    old_part, old_end = location(previous, root, 8)
    require(old_end == first and at == first + 32 * len(rows)
            and current.bytes(part, 0, first) == previous.bytes(old_part, 0, first)
            and current.bytes(part, first, at - first) == b''.join(pack('<8xII16x', cid, bits) for _, cid, bits in rows),
            'Changed access frames')
    targets = {uid * 32: f'boom_trace_method{uid}' for uid, _, _ in rows}
    for offset, kind, width, symbol in current.relocations(part):
        if first <= offset < at:
            require((kind, width, symbol) == (1, 8, (targets.pop(offset, None), 0, 0, 0, 2)), 'Wrong access trace')
    require(not targets, 'Missing access trace')


def header_check(previous, current, role, old, new, flags_rows):
    label = SYMBOLS[role][0]
    if role == SCALES:
        name = SYMBOLS[role][1]
        require(data(current, name, 0, new * 4) == data(previous, name, 0, old * 4) + bytes(4 * (new - old)),
                'Wrong nonarray scales')
        require(data(current, label, 64, 4) == pack('<I', new), 'Wrong scale count')
        return
    left, pos = location(previous, label, 16)
    right, idx = location(current, label, 16)
    before = bytearray(previous.bytes(left, 0, left['size']))
    require(idx == pos and left['name'] == right['name'] == '.rdata', 'Moved capacity table')
    if role == BUILTIN:
        offsets = [i for i in range(8, 128, 4) if before[pos + i:pos + i + 4] == pack('<I', old)]
        require(len(offsets) == 1, 'Ambiguous builtin lookup capacity')
        offset, = offsets
    else:
        offset = 40 if role == ARRAY else 8
    require(before[pos + offset:pos + offset + 4] == pack('<I', old), 'Wrong Class capacity')
    before[pos + offset:pos + offset + 4] = pack('<I', new)
    if role == ARRAY:
        before.extend(bytes(16 * (new - old)))
    if role == FLAGS:
        before.extend(b''.join(pack('<4I', *row) for row in flags_rows))
    require(current.bytes(right, 0, right['size']) == before
            and list(previous.relocations(left)) == list(current.relocations(right)), 'Different Class data')


def array_capacity(edit, old, new, records):
    edit.replace(f' DWORD {old},0\n', f' DWORD {new},0\n', 'Array capacity')
    kernel = (ASM.installed_root() / 'native/providers/reflection_array_normal.asm.inc').read_text('utf8')
    edit.replace(kernel, ' QWORD 0\n DWORD 0,0\n' * len(records) + kernel, 'Unavailable array components')


def assemble(ctx):
    prior, namespace = ctx.old, ctx.new
    old, new = prior['type_capacity'], namespace['type_capacity']
    records = namespace['new_normal_additions']
    require(old + len(records) == new and all(r['type_id'] == old + i and r['class_mirror']['component'] is None
            and r['class_mirror']['flags'] & 2 for i, r in enumerate(records)), 'Wrong hidden Class domain')
    summary = read(read(ctx.feedback['inventory'])['batch'])
    R.localize(summary)
    changes = {}
    rows = []
    for role, labels in SYMBOLS.items():
        edit = editor(ctx, role)
        imports = set()
        if role == SCALES:
            scales(edit, old, new, summary)
        elif role == FLAGS:
            rows = flags(edit, old, records)
        elif role == FOR_NAME:
            header = 'boom_java_class_lookup_pool DWORD 04A43464Eh,1,'
            edit.replace(f'{header}{old},', f'{header}{new},', 'Hidden Class capacity')
        elif role == INIT:
            header = 'boom_provider_unsafe_class_init_pool DWORD 05543494Eh,1,'
            edit.replace(f'{header}{old},0', f'{header}{new},0', 'Class initialization capacity')
        elif role == BUILTIN:
            builtin(edit, old, new)
        elif role == ARRAY:
            array_capacity(edit, old, new, records)
        elif role == ACCESS:
            methods, aliases = access(edit, prior, namespace, records)
            imports = {f'boom_trace_method{uid}' for uid, _, _ in methods}
            trace = ctx.factory['frames']['unit']['object']
            require(ctx.previous['objects'].count(trace) == 1 and imports <= B.COFF.link_symbols(checked(trace))[0],
                    'Missing access trace owner')
        changes[role] = pair(ctx, edit, labels, imports=imports)
        before, after = ctx.object(role, previous=True), ctx.object(role)
        if role == ACCESS:
            access_check(before, after, prior, methods, aliases)
        else:
            header_check(before, after, role, old, new, rows)
    return dict(verified=True, edits=changes, type_capacity=new, method_capacity=namespace['method_capacity'],
                aliases=aliases, flags=rows, access_methods=len(methods), **B.FLAGS)
