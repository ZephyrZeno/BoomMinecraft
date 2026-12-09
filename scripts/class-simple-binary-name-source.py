"""Source-bound Class.getSimpleBinaryName0 metadata and assembly producer.

This is the native InnerClasses query, not Class.getSimpleName's Java fallback.
Only an own InnerClasses entry with a nonzero name index produces a String.
The method neither resolves an outer Class nor initializes the queried Class.
Unknown metadata stays an explicit failure, never an invented NULL result.
"""
from pathlib import Path
import importlib.util
import hashlib
import re
import struct
import json
import copy

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('simple_binary_' + name,
                                                 ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('original-source-delta')
I = load('verify-translation-ir')
Z = load('original-diagnostic-retirement-source')
T = load('windows-timezone-source')
need = A.require
KERNEL = ROOT / 'native/providers/class_simple_binary_name.asm.inc'
POOL = 'boom_class_simple_binary_name_pool'
SERVICE = 'boom_class_simple_binary_name_service'
SPEC = ('getSimpleBinaryName0', '()Ljava/lang/String;')


def raw_name(record):
    name = record.get('raw_class_name') or (record.get('type') or {}).get('name')
    if name is not None:
        return name
    runtime = record.get('runtime_class_name', '')
    need(re.fullmatch(r'.+/0x[0-9a-fA-F]{16}', runtime) is not None,
         'An explicit raw name or qualified reserved-hidden name is required')
    return runtime.rsplit('/0x', 1)[0].replace('.', '/')


def parse(blob, expected_name):
    raw = I.Source(blob)
    need(raw.name == expected_name, 'Exact own Class source name required')
    attrs = [data for name, data in raw.attrs if name == 'InnerClasses']
    need(len(attrs) <= 1, 'Duplicate InnerClasses attribute')
    matches = []
    if attrs:
        r = I.Reader(attrs[0])
        for _ in range(r.u2()):
            inner, outer, name, access = [r.u2() for _ in range(4)]
            # Resolve every encoded CP tag, not just the eventual own entry.
            inner_name = raw.class_name(inner) if inner else None
            if outer:
                raw.class_name(outer)
            if name:
                need(raw.cp[name][0] == 1, 'Inner name must be a UTF8 CP entry')
                units = raw.units(name)
            else:
                units = None
            if inner_name == raw.name:
                matches.append(dict(inner_index=inner, outer_index=outer,
                                    name_index=name, access=access, units=units))
        need(r.position == len(attrs[0]), 'Complete InnerClasses attribute required')
    need(len(matches) <= 1, 'Ambiguous own InnerClasses entries')
    own = matches[0] if matches else None
    units = own['units'] if own else None
    if units is not None:
        need(0 < len(units) <= 65535, 'Nonempty bounded original inner name required')
        need(all(type(u) is int and 0 <= u <= 65535 for u in units),
             'Exact modified-UTF8 decoded UTF16 units required')
    return dict(state=2 if units is not None else 1, utf16=units or [],
                own=own, InnerClasses_SHA256=hashlib.sha256(attrs[0]).hexdigest() if attrs else None,
                Class_SHA256=hashlib.sha256(blob).hexdigest())


def qualify(sources, trace, diagnostics):
    host = sources.lookup('bootstrap', 'java/lang/Class')
    need(host is not None and host['origin']['source_id'] == 'jdk:java.base',
         'Original bootstrap Class declaration required')
    raw = sources.raw(host)
    uid, method = next((uid, method) for uid, method in zip(host['method_ids'], raw.methods)
                       if (method['name'], method['descriptor']) == SPEC)
    need(method['access'] == 0x102 and raw.code(method) is None,
         'Original private instance native declaration required')
    row = f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n'
    need(trace.count(row) == 1, 'Complete original native Trace row required')
    stub, = [m for m in Z.STUB.finditer(diagnostics) if m[1] == 'boom_m' + str(uid)]
    ident = int(stub[2])
    need(diagnostics.count(f'boom_diagnostic_row{ident} DWORD {ident},2,{host["id"]},{uid},') == 1,
         'Exact unprovided native diagnostic identity required')
    string = sources.lookup('bootstrap', 'java/lang/String')
    shape = sources.summary['string_literals']['source_layout']
    need(string is not None and shape['class_id'] == string['id'] and
         shape['source_sha256'] == string['origin']['sha256'], 'Original String layout required')
    fields = sources.raw(string).fields
    need(any(f['name'] == 'value' and f['descriptor'] == '[B' and f['access'] == 0x12 for f in fields)
         and any(f['name'] == 'coder' and f['descriptor'] == 'B' and f['access'] == 0x12 for f in fields),
         'Original final compact String fields required')
    need(shape['value_offset'] == 0 and shape['reference_prefix'] == 1 and
         8 <= shape['coder_offset'] < shape['payload_bytes'], 'Nonoverlapping String field layout required')
    with A.checked(sources.summary['layouts']).open(encoding='utf8') as stream:
        layout = next(json.loads(line) for line in stream
                      if json.loads(line)['class_id'] == string['id'])
    need(layout['diagnostic'] is None and layout['source_sha256'] == string['origin']['sha256']
         and layout['candidate']['payload_bytes'] == shape['payload_bytes']
         and layout['candidate']['reference_prefix'] == 1, 'Exact normal String layout required')
    for name, descriptor, width, reference in [('value', '[B', 8, True), ('coder', 'B', 1, False)]:
        ordinal, = [i for i, field in enumerate(fields)
                    if (field['name'], field['descriptor']) == (name, descriptor)]
        field, = [f for f in layout['candidate']['fields']
                  if f['member']['owner'] == string['id'] and f['member']['index'] == ordinal]
        need(field['offset'] == shape[name+'_offset'] and field['storage_bytes'] == width
             and field['reference'] is reference, 'Original String field map differs')
    need(type(sources.summary['string_literals']['compact_strings']) is bool,
         'Explicit source compact-Strings setting required')
    inputs = [A.artifact(__file__), A.artifact(KERNEL), A.artifact(T.__file__),
              A.artifact(Z.__file__), sources.summary['layouts']]
    for cls in (host, string):
        _, backing = A.original_class(sources.summary, cls)
        inputs.extend(backing)
    return dict(verified=True, rule='original_Class_simple_binary_name_v1',
                method=uid, class_id=host['id'], name=SPEC[0], descriptor=SPEC[1], access=0x102,
                source_SHA256=host['origin']['sha256'], diagnostic_row=ident, trace_row=row,
                string_shape=shape, compact_strings=sources.summary['string_literals']['compact_strings'],
                inputs=inputs, native_Code_absent=True, native_execution_performed=False,
                no_queried_Class_initialization=True, fresh_noninterned_String=True, full_game_ready=False)


def catalogue(capacity, runtime_types, original_classes, generated, read_class):
    need(type(capacity) is int and 0 < capacity <= 1048576, 'Explicit bounded type capacity required')
    rows = [dict(type_id=i, state=0, utf16=[], source=dict(kind='unavailable')) for i in range(capacity)]
    directory = {}
    for typ in runtime_types:
        i = typ['id']
        need(type(i) is int and 0 <= i < capacity and i not in directory, 'Unique runtime type IDs required')
        directory[i] = typ
        need(typ['kind'] in (0, 1, 2, 3), 'Known original runtime type kind required')
        if typ['kind'] in (0, 3):
            rows[i] = dict(type_id=i, state=1, utf16=[],
                           source=dict(kind='non-instance', runtime_kind=typ['kind'], name=typ['name']))
    classes = []
    for cls in original_classes:
        i = cls['id']
        if cls.get('parse_error') or cls['access'] & 0x8000:
            continue
        typ = directory.get(i)
        if typ is None:
            continue
        need(typ['kind'] in (1, 2) and typ['name'] == cls['name'] and
             typ['source_sha256'] == cls['origin']['sha256'], 'Original runtime/Classfile identity differs')
        classes.append((i, cls['name'], cls['origin']['loader'], cls['origin']['sha256'], cls))
    for cls in generated:
        i = cls['type_id']
        need(i not in directory and type(i) is int and 0 <= i < capacity,
             'Generated Class cannot alias an original type')
        name = raw_name(cls)
        sha = cls.get('source_sha256', cls.get('origin', {}).get('sha256'))
        need(name and sha and cls.get('class_file'), 'Actual generated Classfile source required')
        classes.append((i, name, cls['class_mirror']['loader'], sha, cls))
    seen = set()
    for i, name, loader, sha, cls in sorted(classes):
        need(i not in seen, 'Duplicate source Class identity')
        seen.add(i)
        blob = read_class(cls)
        need(hashlib.sha256(blob).hexdigest() == sha, 'Original/generated Class bytes differ')
        parsed = parse(blob, name)
        rows[i] = dict(type_id=i, state=parsed['state'], utf16=parsed['utf16'],
                       source=dict(kind='Classfile', name=name, loader=loader, sha256=sha,
                                   InnerClasses_SHA256=parsed['InnerClasses_SHA256'], own=parsed['own']))
    return dict(verified=True, schema=1, type_capacity=capacity, rows=rows,
                qualified_Classfiles=len(seen), qualified_rows=sum(r['state'] != 0 for r in rows),
                unavailable_rows=[r['type_id'] for r in rows if r['state'] == 0],
                no_outer_Class_resolution=True, no_queried_Class_initialization=True,
                missing_metadata_is_not_NULL=True, full_game_ready=False)


def encode(model):
    need(model['verified'] and model['schema'] == 1 and len(model['rows']) == model['type_capacity'],
         'Complete source-qualified directory required')
    rows, arena = bytearray(), []
    for i, row in enumerate(model['rows']):
        state, units = row['state'], row['utf16']
        need(row['type_id'] == i and type(state) is int and state in (0, 1, 2), 'Dense explicit directory states required')
        need(isinstance(units, list) and all(type(u) is int and 0 <= u <= 65535 for u in units), 'UTF16 code units required')
        if state == 2:
            need(0 < len(units) <= 65535 and row['source']['kind'] == 'Classfile', 'Original nonempty inner name required')
            offset = len(arena)
            arena.extend(units)
        else:
            need(not units, 'Absent/unavailable rows cannot contain a name')
            offset = 0
        rows.extend(struct.pack('<IIQ', state, len(units), offset))
    need(len(arena) <= 0x7fffffff, 'Bounded readonly UTF16 arena required')
    return bytes(rows), b''.join(struct.pack('<H', unit) for unit in arena)


def append_generated(model, old_namespace, new_namespace, records, read_class):
    """Append a full namespace tail; redefinitions require a separate rebuild.

    Existing Class/source records, including hidden and ordinary ledgers, must
    remain exact. This is the invalidation boundary for later transforming
    loaders: a changed old Classfile is not treated as a harmless append.
    """
    old = model['type_capacity']
    new = new_namespace['type_capacity']
    need(old_namespace['type_capacity'] == new_namespace['old_type_capacity'] == old
         and new > old and [r['type_id'] for r in records] == list(range(old, new)),
         'Complete append-only type tail required')
    for key in ('all_slots', 'all_normal_additions', 'all_named_additions'):
        before = old_namespace.get(key, [])
        after = new_namespace.get(key, [])
        need(after[:len(before)] == before, 'Changed old Class source requires metadata invalidation')
    declared = [r for key in ('all_slots', 'all_normal_additions', 'all_named_additions')
                for r in new_namespace.get(key, []) if r['type_id'] >= old]
    need(sorted(declared, key=lambda r: r['type_id']) == records,
         'New source Classfiles must equal the complete namespace tail')
    before, old_arena = encode(model)
    generated = catalogue(new, [], [], records, read_class)
    result = copy.deepcopy(model)
    result.update(type_capacity=new, rows=result['rows']+generated['rows'][old:],
                  qualified_Classfiles=model['qualified_Classfiles']+len(records),
                  qualified_rows=model['qualified_rows']+len(records))
    result['unavailable_rows'] = [r['type_id'] for r in result['rows'] if r['state'] == 0]
    after, arena = encode(result)
    need(after[:len(before)] == before and arena[:len(old_arena)] == old_arena,
         'Every old row and UTF16 arena unit must remain exact')
    return result


def boundary(proof):
    text = T.boundary(proof['method'], proof['class_id'], 0)
    return text.replace(T.POOL, POOL).replace(T.SERVICE, SERVICE).replace('wtz_m', 'sbn_m')


def assembly(proof, model):
    need(proof['verified'] and proof['rule'] == 'original_Class_simple_binary_name_v1', 'Qualified native declaration required')
    directory, arena = encode(model)
    shape = proof['string_shape']
    text = f'''.const
ALIGN 8
PUBLIC {POOL}
{POOL} DWORD 04E424953h,1,96,{model['type_capacity']}
 QWORD OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET sbn_rows,OFFSET sbn_utf16
 QWORD {len(arena)//2},OFFSET boom_layout{shape['class_id']}
 DWORD {shape['value_offset']},{shape['coder_offset']},{shape['payload_bytes']},{int(proof['compact_strings'])}
 DWORD 16,0
 QWORD 0
ALIGN 8
sbn_rows LABEL BYTE
'''
    for at in range(0, len(directory), 16):
        state, length, offset = struct.unpack_from('<IIQ', directory, at)
        text += f' DWORD {state},{length}\n QWORD {offset}\n'
    text += 'ALIGN 2\nsbn_utf16 LABEL WORD\n'
    units = [v[0] for v in struct.iter_unpack('<H', arena)]
    text += ''.join(' WORD '+','.join(map(str, units[at:at+16]))+'\n' for at in range(0, len(units), 16)) or ' WORD 0\n'
    text += KERNEL.read_text('utf8') + '\n' + boundary(proof)
    defined = set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b', text))
    symbols = set(re.findall(r'\bboom_\w+\b', text))
    calls = set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$', text))
    head = 'option casemap:none\n' + ''.join('EXTERN '+name+':'+('PROC' if name in calls else 'QWORD' if name == 'boom_heap_ptr' else 'BYTE')+'\n' for name in sorted(symbols-defined))
    return head + text + '\nEND\n'
