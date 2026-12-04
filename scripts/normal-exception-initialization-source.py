"""Source-bound initialization exception callbacks for ordinary Java layouts."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TYPE_NAMES = ('java/lang/Throwable', 'java/lang/Error',
              'java/lang/ExceptionInInitializerError', 'java/lang/NoClassDefFoundError')
METHODS = {
    'initializer_constructor': ('java/lang/ExceptionInInitializerError', '<init>', '(Ljava/lang/Throwable;)V', 1),
    'missing_constructor': ('java/lang/NoClassDefFoundError', '<init>', '()V', 1),
    'initialize_cause': ('java/lang/Throwable', 'initCause', '(Ljava/lang/Throwable;)Ljava/lang/Throwable;', 33),
}
FIELDS = (('backtrace', 'Ljava/lang/Object;', 8), ('depth', 'I', 4),
          ('detailMessage', 'Ljava/lang/String;', 8), ('cause', 'Ljava/lang/Throwable;', 8),
          ('stackTrace', '[Ljava/lang/StackTraceElement;', 8), ('suppressedExceptions', 'Ljava/util/List;', 8))


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


S = module('normal_initialization_exception_source_IO', 'runtime-provider-source.py')
IR = module('normal_initialization_exception_Class', 'verify-translation-ir.py')


def model(summary, classes):
    selected = [row for row in classes
                if row['name'] in TYPE_NAMES and row['origin']['loader'] == 'bootstrap']
    owners = {row['name']: row for row in selected}
    S.check(len(selected) == len(TYPE_NAMES) and set(owners) == set(TYPE_NAMES),
            'Exactly one of each original bootstrap exception class required')
    originals = {}
    methods = {}
    for name, row in owners.items():
        S.check(row['origin']['source_id'] == 'jdk:java.base' and not row['origin'].get('generated'),
                'Original untransformed java.base exception classes required')
        blob = S.original_class(summary, row)
        raw = IR.Source(blob)
        S.check(blob[:8] == bytes.fromhex('cafebabe00000041') and raw.name == name and
                hashlib.sha256(blob).hexdigest() == row['origin']['sha256'] and
                len(raw.methods) == len(row['method_ids']), 'Original exception Class or method inventory differs')
        originals[name] = raw
        for role, (owner, label, descriptor, access) in METHODS.items():
            if owner != name:
                continue
            found = [(slot, uid, method) for slot, (uid, method) in
                     enumerate(zip(row['method_ids'], raw.methods))
                     if (method['name'], method['descriptor']) == (label, descriptor)]
            S.check(len(found) == 1, 'One original exception callback declaration required')
            slot, uid, method = found[0]
            code = raw.code(method)
            S.check(method['access'] == access and code is not None, 'Original Java callback Code required')
            methods[role] = dict(owner=owner, class_id=row['id'], method=uid, slot=slot,
                name=label, descriptor=descriptor, access=access, class_sha256=row['origin']['sha256'],
                code_sha256=hashlib.sha256(code['bytes']).hexdigest(), code_length=len(code['bytes']))
    expected_parents = {'java/lang/Throwable': 'java/lang/Object', 'java/lang/Error': 'java/lang/Throwable',
                        'java/lang/ExceptionInInitializerError': 'java/lang/LinkageError',
                        'java/lang/NoClassDefFoundError': 'java/lang/LinkageError'}
    for name, parent in expected_parents.items():
        S.check(originals[name].parent == parent and owners[name]['superclass'] == parent,
                'Original exception inheritance differs')
    ids = {row['id'] for row in owners.values()}
    with zipfile.ZipFile(S.checked(summary['runtime_metadata']['index'])) as archive:
        types = {row['id']: row for line in archive.open('types.jsonl')
                 if (row := json.loads(line))['id'] in ids}
        shapes = {row['type_id']: row for line in archive.open('runtime.jsonl')
                  if (row := json.loads(line))['type_id'] in ids}
    layouts = {row['class_id']: row for line in S.checked(summary['layouts']).open(encoding='utf8')
               if (row := json.loads(line))['class_id'] in ids}
    root = owners['java/lang/Throwable']
    error = owners['java/lang/Error']['id']
    fields = {}
    for name, descriptor, width in FIELDS:
        found = [(index, field) for index, field in enumerate(originals[root['name']].fields)
                 if (field['name'], field['descriptor']) == (name, descriptor)]
        S.check(len(found) == 1, 'Original Throwable field declaration required')
        index, field = found[0]
        fields[name] = dict(owner=root['id'], index=index, name=name, descriptor=descriptor, access=field['access'])
    bindings = {}
    for name, row in owners.items():
        cid = row['id']
        typ, shape, layout = types[cid], shapes[cid], layouts[cid]
        candidate = layout['candidate']
        S.check((typ['name'], typ['defining_loader'], typ['source_sha256']) ==
                (name, 'bootstrap', row['origin']['sha256']) and typ['kind'] == 1 and
                (cid == root['id'] or root['id'] in typ['ancestors']), 'Original Throwable type identity differs')
        S.check(name in ('java/lang/Throwable', 'java/lang/Error') or error in typ['ancestors'],
                'Original initializer and missing-class exceptions must be Errors')
        S.check(candidate is not None and layout['diagnostic'] is None and
                layout['source_sha256'] == row['origin']['sha256'] and shape['kind'] == 0 and
                shape['tag_symbol'] == 'boom_layout' + str(cid) and
                (shape['payload_bytes'], shape['reference_prefix']) ==
                (candidate['payload_bytes'], candidate['reference_prefix']), 'Normal exception layout unavailable')
        inherited = {}
        for label, descriptor, width in FIELDS:
            matches = [field for field in candidate['fields'] if field['member'] == fields[label]]
            S.check(len(matches) == 1, 'Original inherited Throwable field required')
            field = matches[0]
            offset = field['offset']
            S.check(field['storage_bytes'] == width and field['reference'] == (width == 8) and
                    offset % width == 0 and offset + width <= candidate['payload_bytes'] and
                    (offset < 8 * candidate['reference_prefix']) == (width == 8), 'Inherited Throwable field shape differs')
            inherited[label] = dict(offset=offset, width=width)
        bindings[name] = dict(class_id=cid, type_id=cid, class_sha256=row['origin']['sha256'],
            payload_bytes=candidate['payload_bytes'], reference_prefix=candidate['reference_prefix'], fields=inherited)
    return dict(schema='normal_class_initialization_exception_SCEX160_v1', context_bytes=32, pool_bytes=160,
        types=bindings, methods=methods, raw_diagnostic_kinds_materialized=False,
        runtime_assembly_sha256=hashlib.sha256((ROOT / 'native/providers/normal_exception_initialization.asm.inc').read_bytes()).hexdigest(),
        original_Error_identity_preserved=True, constructor_binding='original_Java_Code',
        original_Java_callbacks_executed=False,
        failed_class_causes_use_existing_class_roots=True, additional_root_cells=0,
        implicit_VM_exception_factories=False, native_library_support_added=False)


def assembly(value):
    runtime_source = ROOT / 'native/providers/normal_exception_initialization.asm.inc'
    S.check(value['schema'] == 'normal_class_initialization_exception_SCEX160_v1' and
            value['context_bytes'] == 32 and value['pool_bytes'] == 160 and
            set(value['types']) == set(TYPE_NAMES) and set(value['methods']) == set(METHODS), 'Exact SCEX160 source model required')
    S.check(value['runtime_assembly_sha256'] == hashlib.sha256(runtime_source.read_bytes()).hexdigest(),
            'Initialization callback source changed after model generation')
    types, methods = value['types'], value['methods']
    for row in types.values():
        S.check(type(row['class_id']) is int and row['class_id'] >= 0 and
                row['class_id'] == row['type_id'], 'Normal exception class/type identity differs')
    for role, expected in METHODS.items():
        row = methods[role]
        S.check(tuple(row[key] for key in ('owner', 'name', 'descriptor', 'access')) == expected and
                row['class_id'] == types[row['owner']]['class_id'] and
                row['class_sha256'] == types[row['owner']]['class_sha256'] and
                type(row['method']) is int and row['method'] >= 0, 'Callback declaration identity differs')
    procs = {f'boom_m{row["method"]}' for row in methods.values()}
    data = {'boom_heap_ptr', 'boom_runtime_type_map'}
    for name in ('java/lang/Throwable', 'java/lang/Error'):
        data.add('boom_t' + str(types[name]['type_id']))
    for name in ('java/lang/ExceptionInInitializerError', 'java/lang/NoClassDefFoundError'):
        data |= {'boom_layout' + str(types[name]['class_id']), 'boom_class' + str(types[name]['class_id'])}
    text = 'option casemap:none\n' + ''.join(f'EXTERN {name}:PROC\n' for name in sorted(procs))
    text += ''.join(f'EXTERN {name}:BYTE\n' for name in sorted(data))
    text += '.const\nALIGN 8\nPUBLIC boom_normal_exception_initialization_pool\n'
    text += 'boom_normal_exception_initialization_pool DWORD 058454353h,1,160,0\n'
    text += ' QWORD OFFSET boom_normal_exception_init_failure,OFFSET boom_normal_exception_class_failed\n'
    text += ' QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map\n'
    text += f' QWORD OFFSET boom_t{types["java/lang/Throwable"]["type_id"]},OFFSET boom_t{types["java/lang/Error"]["type_id"]}\n'
    for name, role in [('java/lang/ExceptionInInitializerError', 'initializer_constructor'),
                       ('java/lang/NoClassDefFoundError', 'missing_constructor')]:
        cid = types[name]['class_id']
        text += f' QWORD OFFSET boom_layout{cid},OFFSET boom_class{cid},OFFSET boom_m{methods[role]["method"]}\n'
    text += f' QWORD OFFSET boom_m{methods["initialize_cause"]["method"]},0,0,0,0,0\n'
    text += runtime_source.read_text(encoding='utf8')
    return text + '\nEND\n'


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('summary', 'classes', 'output'):
        cli.add_argument('--' + key, type=Path, required=True)
    args = cli.parse_args()
    output = args.output.resolve()
    S.check(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored output required')
    summary = S.read(args.summary)
    classes = [json.loads(line) for line in args.classes.open(encoding='utf8')]
    value = model(summary, classes)
    output.mkdir(parents=True)
    S.write(output / 'model.json', value)
    (output / 'provider.asm').write_text(assembly(value), encoding='utf8', newline='\n')
    print(json.dumps(dict(model=S.artifact(output / 'model.json'), assembly=S.artifact(output / 'provider.asm'))), flush=True)
