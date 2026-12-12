"""Render ordinary named Class descriptors and source-bound initialization glue.

No Java method is synthesized here. Code bodies come from the verified bytecode
compiler. The caller must register the reference-root bank and install complete
metadata, providers and definition authorization before runtime publication.
"""
import importlib.util
from pathlib import Path
import re

spec = importlib.util.spec_from_file_location('named_support_namespace', Path(__file__).with_name('named-generated-class-namespace-source.py'))
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)
need = N.need


def symbol(value):
    need(isinstance(value, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value), 'Explicit MASM identifier required')
    return value


def render(namespace, emission, *, root_symbol, external_storage=False):
    """Return a standalone ASM unit and its registration requirements.

    Only static references and the initialization failure cell are roots.
    A named Species uses its packed receiver layout for the other fields.
    Its address maps are independently verified before installation.
    """
    need(type(external_storage) is bool, 'Explicit static-storage ownership policy required')
    N.occupancy(namespace)
    record, = namespace['named_additions']
    need(record['definition_profile'] == N.PROFILE and not record['hidden'] and
         record['runtime_admission_complete'] is False and
         record['class_mirror']['flags'] == int(record['class_mirror']['module'] == 0) and
         record['access_domain_alias'] == record['type_id'], 'Unpublished ordinary bootstrap Class required')
    typ = record['type_id']; root_symbol = symbol(root_symbol)
    definition = emission['definition']
    need(emission['bytecode_type_verified'] and emission['assembly_emitted'] and
         not emission['runtime_admission_complete'] and definition['key'] == record['compiler_definition_key'] and
         definition['runtime_type_id'] == definition['logical_class_id'] == typ and
         definition['methods'] == [m['id'] for m in record['methods']] and
         definition['fields'] == [f['id'] for f in record['fields']], 'Exact compiler definition required')
    blob = N.A.checked(record['class_file']).read_bytes(); raw = N.I.Source(blob)
    need(N.hashlib.sha256(blob).hexdigest() == record['source_sha256'] and
         raw.name == record['raw_class_name'] and raw.access == record['class_mirror']['raw_access'] and
         len(raw.methods) == len(record['methods']) == len(emission['methods']) and
         len(raw.fields) == len(record['fields']), 'Complete original declarations required')
    frame_owner, frames = N.F.original_methods(blob)
    need(frame_owner == raw.name, 'Original Frame owner differs')
    for ordinal, (method, declared, compiled, frame) in enumerate(zip(raw.methods, record['methods'], emission['methods'], frames)):
        code = raw.code(method)
        need(code is not None and all(method[key] == declared[key] == compiled[key] for key in ('name', 'descriptor', 'access')) and
             declared['ordinal'] == compiled['ordinal'] == ordinal and declared['id'] == compiled['method_uid'] and
             declared['code_length'] == len(code['bytes']) and declared['code_sha256'] == compiled['original_code_sha256'] ==
             N.hashlib.sha256(code['bytes']).hexdigest() and declared['frame_flags'] == N.F.flags(raw.name, frame, True, False, False),
             'Original ordinary method Code/Frame binding differs')
    for ordinal, (field, declared) in enumerate(zip(raw.fields, record['fields'])):
        need(all(field[key] == declared[key] for key in ('name', 'descriptor', 'access')) and declared['index'] == ordinal,
             'Original field declaration differs')
    static = record['static_fields']
    need(static == [f for f in record['fields'] if f['access'] & 8] and
         all(f['reference'] and f['storage_bytes'] == 8 and N.shape(f['descriptor'])[2] for f in static),
         'Only static reference fields may use this Class storage')
    if record.get('definition_flags') == 4:
        packed = N.subclass_layout(typ, raw.fields, record['parent_layout'])
        own = {f['member']['index']: f for f in packed['fields'] if f['member']['owner'] == typ}
        expected = [f for f in record['fields'] if not f['access'] & 8]
        need(raw.name.startswith('java/lang/invoke/BoundMethodHandle$Species_') and
             raw.access & 0x10 and own and record['compact_layout'] == packed and
             record['inherited_fields'] == [f for f in packed['fields'] if f['member']['owner'] != typ] and
             record['own_instance_fields'] == expected and record['layout'] == dict(abi=2,
                 payload_bytes=packed['payload_bytes'], reference_prefix=packed['reference_prefix'],
                 fields=record['inherited_fields'] + expected), 'Exact packed Species layout required')
        seen = set()
        for binding in emission['bindings']:
            if binding['kind'] != 'OwnInstanceField':
                continue
            i = binding['declared_slot']
            need(i in own and binding['field_id'] == record['fields'][i]['id'] and
                 all(own[i][k] == binding[k] == record['fields'][i][k] for k in ('offset', 'storage_bytes')),
                 'Instance field binding differs from compact layout')
            seen.add(i)
        need(seen == set(own), 'Missing Species field binding')
    else:
        need(not record['own_instance_fields'] and record['fields'] == static,
             'Unqualified declared instance fields')
    own_bindings = [b for b in emission['bindings'] if b['kind'] == 'OwnStaticField']
    seen = set()
    for binding in own_bindings:
        index = binding['declared_slot']
        need(type(index) is int and 0 <= index < len(record['fields']) and
             record['fields'][index]['id'] == binding['field_id'], 'Static binding differs from declaration')
        seen.add(index)
    need(seen == {f['index'] for f in static}, 'Every declared static field requires its compiler binding')
    literals = [b for b in emission['bindings'] if b['kind'] == 'ClassLiteral']
    labels = [symbol(b['label']) for b in literals]
    need(len(set(labels)) == len(labels) and all(b['class_type'] == 4484 and type(b['represented_type']) is int and
         0 <= b['represented_type'] < namespace['type_capacity'] for b in literals), 'Unique source-bound Class literals required')
    parent = record['class_mirror']['superclass']; ancestors = record['type']['ancestors']
    need(ancestors == sorted(set(ancestors)) and parent in ancestors and typ not in ancestors,
         'Complete acyclic original ancestry required')
    dependencies = [parent] + record['initialization_interfaces']
    need(len(set(dependencies)) == len(dependencies) and all(i in ancestors for i in dependencies),
         'Ordered source-bound superclass/default-interface initialization required')
    initializer = record['initializer']
    need([m['id'] for m in record['methods'] if m['name'] == '<clinit>'] == ([] if initializer is None else [initializer]),
         'Actual original initializer required')
    static_symbols = [f'boom_s{typ}_{f["index"]}' for f in static]
    failure = f'boom_named_failure{typ}'
    exports = ([] if external_storage else [root_symbol, *static_symbols, failure]) + [f'boom_layout{typ}', f'boom_t{typ}', f'boom_class{typ}', *labels]
    need(len(exports) == len(set(exports)), 'Support symbol collision')
    procs = {'boom_class_ensure32', 'boom_java_class_load'}
    if initializer is not None: procs.add(f'boom_m{initializer}_body')
    imports = {'boom_java_class_pool'} | {f'boom_class{i}' for i in dependencies} | {f'boom_t{i}' for i in ancestors}
    if external_storage: imports |= set(static_symbols + [failure])
    need(not set(exports) & (procs | imports), 'Support export/import collision')
    out = ['option casemap:none\n', ''.join(f'EXTERN {s}:PROC\n' for s in sorted(procs)),
           ''.join(f'EXTERN {s}:BYTE\n' for s in sorted(imports))]
    if not external_storage:
        out.extend(['.data?\nALIGN 8\n', f'PUBLIC {root_symbol}\n{root_symbol} LABEL QWORD\n'])
        for label in [*static_symbols, failure]:out.append(f'PUBLIC {label}\n{label} QWORD ?\n')
    layout = record['layout']
    out.append(f'''.const
ALIGN 8
PUBLIC boom_layout{typ}
boom_layout{typ} DWORD 04F424A43h,2
 QWORD {layout['payload_bytes']}
 DWORD {layout['reference_prefix']},{len(layout['fields'])}
ALIGN 8
PUBLIC boom_t{typ}
boom_t{typ} DWORD 054595045h,1,1,0
 QWORD OFFSET boom_t{parent},OFFSET boom_named_ancestors{typ}
 DWORD {len(ancestors)},0
boom_named_ancestors{typ} QWORD {','.join('OFFSET boom_t'+str(i) for i in ancestors)}
.data
ALIGN 8
PUBLIC boom_class{typ}
boom_class{typ} DWORD 0434C4153h,2,0,0
 QWORD OFFSET boom_named_initialize{typ}
 DWORD {typ},0
 QWORD 0,0,0,OFFSET {failure}
.const
ALIGN 8
boom_named_source_binding{typ} DWORD 04E434C53h,1,{typ},{len(record['methods'])}
boom_named_source_sha{typ} BYTE {','.join(str(b) for b in bytes.fromhex(record['source_sha256']))}
.code
boom_named_initialize{typ} PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
''')
    for dep in dependencies:
        out.append(f' lea rcx,boom_class{dep}\n mov rdx,rbx\n call boom_class_ensure32\n test eax,eax\n jnz boom_named_initialize{typ}_done\n')
    if initializer is not None:
        out.append(f' mov QWORD PTR [rsp+32],0\n mov rcx,rbx\n lea rdx,[rsp+32]\n call boom_m{initializer}_body\n')
    out.append(f'boom_named_initialize{typ}_done:\n mov eax,DWORD PTR [rbx]\n add rsp,48\n pop rbx\n ret\nboom_named_initialize{typ} ENDP\n')
    for binding in literals:
        label = symbol(binding['label'])
        out.append(f'PUBLIC {label}\n{label} PROC FRAME\n .endprolog\n lea rdx,boom_java_class_pool\n mov r8d,{binding["represented_type"]}\n jmp boom_java_class_load\n{label} ENDP\n')
    out.append('END\n')
    model = dict(profile=N.PROFILE, type_id=typ, original_Class=record['class_file'],
        static_fields=len(static_symbols), inherited_fields=len(record['inherited_fields']),
        root_symbol=root_symbol, root_cells=len(static_symbols)+1, root_registration_required=True,
        external_static_storage=external_storage,
        failure_root=failure, static_symbols=static_symbols, exports=exports,
        superclass_and_default_interface_initialization=dependencies, initializer_body=None if initializer is None else f'boom_m{initializer}_body',
        class_literals=[dict(constant=b['constant'], label=b['label'], represented_type=b['represented_type']) for b in literals],
        Java_method_bodies_synthesized=False, runtime_publication_performed=False, full_game=False)
    return ''.join(out), model
