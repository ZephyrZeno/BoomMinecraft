"""Bind the static reference CAS service to selected Java Code and original field maps."""
import importlib.util
import json
from pathlib import Path
import struct
import zipfile


ROOT = Path(__file__).resolve().parents[1]
FRAGMENT = ROOT / 'native/providers/varhandle_static_reference_cas.asm.inc'
SERVICE = 'boom_varhandle_static_reference_cas'
MAGIC = 0x52435356
RUNTIME = ('boom_heap_contains', 'boom_runtime_row', 'boom_object_check', 'boom_java_class_typeid',
           'boom_class_ensure32', 'boom_object_new', 'boom_exception_set32')
POINTER_TYPES = ('BYTE', 'BYTE', 'BYTE', 'BYTE', 'PROC', 'PROC', 'PROC', 'BYTE', 'BYTE', 'PROC', 'BYTE')
BASE = 'java/lang/invoke/VarHandleReferences$FieldStaticReadOnly'
WMT = 'java/lang/invoke/WrongMethodTypeException'
UNSAFE = 'jdk/internal/misc/Unsafe'


def _load(name):
    spec = importlib.util.spec_from_file_location('static_cas_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


Q = _load('varhandle-static-reference-cas-source')
IO = _load('original-source-delta')
require = Q.require


def _handle_fields(sources, family):
    require(sources.raw(family).parent == BASE, 'Static read-write handle must extend the static read-only family')
    owners = {name: sources.lookup('bootstrap', name) for name in (Q.HANDLE, BASE)}
    specs = dict(exact=(Q.HANDLE, 'Z', 1), fieldType=(BASE, 'Ljava/lang/Class;', 8),
                 base=(BASE, Q.OBJECT, 8), fieldOffset=(BASE, 'J', 8))
    wanted = {}
    for name, (owner, desc, width) in specs.items():
        cls = owners[owner]
        require(cls and cls['origin']['source_id'] == 'jdk:java.base', 'Original bootstrap handle field required')
        fields = sources.raw(cls).fields
        matches = [i for i, f in enumerate(fields) if f['name'] == name and f['descriptor'] == desc
                   and f['access'] == 16 and f['constant_value'] is None]
        require(len(matches) == 1, 'Exact original final handle field required')
        wanted[cls['id'], matches[0]] = (name, desc, width, cls['origin']['sha256'])
    imports = {}
    with zipfile.ZipFile(IO.checked(sources.summary['unsafe_fields']['index'])) as z:
        for line in z.open('fields.jsonl'):
            row = json.loads(line)
            identity = row['class_id'], row['field_index']
            if identity not in wanted:
                continue
            name, desc, width, sha = wanted[identity]
            index = row['address_map']
            require((row['name'], row['descriptor'], row['storage_bytes'], row['class_sha256']) ==
                    (name, desc, width, sha) and row['access'] == 16 and row['reference'] == desc.startswith('L')
                    and type(index) is int and index >= 0 and index not in imports, 'Original UFMP field mismatch')
            imports[index] = row
    result = {}
    with zipfile.ZipFile(IO.checked(sources.summary['runtime_metadata']['index'])) as z:
        for line in z.open('fields.jsonl'):
            entry = json.loads(line)
            index = entry['id']
            if index not in imports:
                continue
            field = imports[index]
            rows = [row for row in entry['rows'] if row['receiver_class'] == family['id']]
            require(len(rows) == 1 and entry['declaring_class'] == field['class_id']
                    and field['name'] not in result, 'Unique runtime receiver field map required')
            result[field['name']] = dict(field=field, offset=rows[0]['offset'], symbol='boom_field_map' + str(index))
    require(set(result) == set(specs) and len(imports) == len(specs), 'Static handle requires all field addresses')
    occupied = set()
    for f in result.values():
        width, offset = f['field']['storage_bytes'], f['offset']
        span = set(range(offset, offset + width))
        require(offset >= 0 and offset % width == 0 and not occupied.intersection(span),
                'Overlapping or unaligned static handle fields')
        occupied.update(span)
    return result


def plan(sources, selection, stop):
    site = Q.qualify(sources, selection, stop)
    selected = selection['selected_methods']
    family = sources.classes[site['callback']['ClassID']]
    fields = _handle_fields(sources, family)
    wmt, _, ctor = Q._method(sources, selected, sources.lookup('bootstrap', WMT), '<init>', '()V')
    require(ctor and wmt['already_selected_Code'] and
            selection['selected_function_sha256'].get('boom_m' + str(wmt['UID']) + '_body'),
            'Selected WrongMethodTypeException constructor required')
    unsafe, _, code = Q._method(sources, selected, sources.lookup('bootstrap', UNSAFE), 'compareAndSetReference',
                                '(Ljava/lang/Object;JLjava/lang/Object;Ljava/lang/Object;)Z')
    bound = selection['selected_Unsafe_memory_natives'].get(str(unsafe['UID']))
    require(code is None and bound and bound['operation'] == 73 and bound['method'] == unsafe['UID']
            and bound['class_id'] == unsafe['ClassID'] and bound['class_sha256'] == unsafe['origin']['sha256']
            and all(bound[k] == unsafe[k] for k in ('name', 'descriptor', 'access')),
            'Original Unsafe reference CAS must be provided')
    body = sources.raw(family)
    method = body.methods[family['method_ids'].index(site['callback']['UID'])]
    calls = [body.member(op['operand']['Constant']) for op in Q.IR.stream(body.code(method)['bytes'])
             if op['opcode'] == 182]
    require(calls == [dict(owner='java/lang/Class', name='cast', descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',
                           interface=False)] * 2 + [dict(owner=UNSAFE, name=unsafe['name'],
                                                         descriptor=unsafe['descriptor'], interface=False)],
            'Both original Class casts and the original Unsafe reference CAS are required')
    ids = []
    for desc in ('Ljava/lang/Void;', site['target']['descriptor'], 'Ljava/lang/Throwable;'):
        row = sources.ty('bootstrap', desc)
        require(row['defining_loader'] == 'bootstrap' and 'L' + row['name'] + ';' == desc,
                'Bootstrap reference TYPE identity required')
        ids.append(row['id'])
    pointers = ['boom_heap_ptr', 'boom_runtime_type_map', 'boom_java_class_pool', 'boom_layout' + str(family['id']),
                fields['exact']['symbol'], fields['fieldType']['symbol'], site['destination'],
                'boom_class' + str(wmt['ClassID']), 'boom_layout' + str(wmt['ClassID']), 'boom_m' + str(wmt['UID']),
                'boom_t' + str(ids[2])]
    return dict(verified=True, site=site, fields=fields, implementation=bound, wmt_constructor=wmt, pointers=pointers,
                record=site['symbol'] + '_static_cas_site', header=[MAGIC, 1, 160, 3, family['id'], *ids[:2], 1],
                trailer=[site['original']['ClassID'], site['constant'], 182, 1], linked=False, executed=False)


def service_source():
    imports = ''.join('EXTERN ' + name + ':PROC\n' for name in RUNTIME)
    return 'option casemap:none\n' + imports + FRAGMENT.read_text(encoding='ascii').rstrip() + '\nEND\n'


def site_source(model):
    name, label = model['record'], model['site']['symbol']
    lines = ['option casemap:none', 'EXTERN ' + SERVICE + ':PROC']
    for ptr, kind in zip(model['pointers'], POINTER_TYPES, strict=True):
        lines.append('EXTERN ' + ptr + ':' + kind)
    lines.extend(['.const', 'ALIGN 8', 'PUBLIC ' + name, name + ' LABEL BYTE',
                  ' DWORD ' + ','.join(map(str, model['header'])),
                  ' QWORD ' + ','.join(model['pointers']), ' DWORD ' + ','.join(map(str, model['trailer'])),
                  ' QWORD 3 DUP(0)', '.code', 'PUBLIC ' + label, label + ' PROC FRAME', ' .endprolog',
                  ' lea r8,' + name, ' jmp ' + SERVICE, label + ' ENDP', 'END', ''])
    return '\n'.join(lines)


def verify_linked(image, symbols, model):
    at = symbols[model['record']]
    expected = struct.pack('<8I11Q4I3Q', *model['header'], *(image.base + symbols[k] for k in model['pointers']),
                           *model['trailer'], 0, 0, 0)
    require(at % 8 == 0 and image.at(at, 160) == expected, 'Static CAS site or callback relocation differs')
    entry = symbols[model['site']['symbol']]
    prefix, site_delta, jump, service_delta = struct.unpack('<3siBi', image.at(entry, 12))
    require(prefix == b'\x4c\x8d\x05' and entry + 7 + site_delta == at and jump == 0xe9
            and entry + 12 + service_delta == symbols[SERVICE], 'The original CP must enter the verified static site')
    return dict(site_RVA=at, entry_RVA=entry, service_RVA=symbols[SERVICE],
                callback_RVA=symbols[model['site']['destination']])
