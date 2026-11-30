"""Pure source binding for the original Windows ProcessEnvironment native.

This tool never reads the process environment. It projects the original
declaration/caller and normal String layout, then renders immutable PEBP128 and
PROP112 views plus the standard traced native adapter. Runtime snapshot/copy
execution belongs to the separately built ASM provider.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT/'native/providers/process_environment_block.asm.inc'
POOL = 'boom_process_environment_block_pool'
COPY_POOL = 'boom_process_environment_string_copy_pool'
SERVICE = 'boom_process_environment_block_service'
EXTERNAL = 'boom_process_environment_block_external'
OWNER = 'java/lang/ProcessEnvironment'
DESCRIPTOR = '()Ljava/lang/String;'
SYMBOLS = dict(pool=POOL, copy_pool=COPY_POOL, heap_cell='boom_heap_ptr',
    String_pool='boom_java_properties_string_pool', String_layout='boom_layout4680',
    copy='boom_java_property_copy', factory='boom_java_string_literal',
    get_W='GetEnvironmentStringsW', free_W='FreeEnvironmentStringsW',
    get_A='GetEnvironmentStringsA', free_A='FreeEnvironmentStringsA')
SHAPE = dict(class_id=4680, payload_bytes=14, reference_prefix=1, fields=4,
    value_offset=0, coder_offset=12, hash_offset=8, hash_is_zero_offset=13)
STRING_FIELDS = [('value', '[B', 0x12), ('coder', 'B', 0x12),
                 ('hash', 'I', 2), ('hashIsZero', 'Z', 2)]
POLICY = dict(maximum_UTF16_units=65535, ANSI_policy=0, legacy_ANSI_decode=False,
    legacy_ANSI_block_freed_then_error=20, over_limit_freed_then_error=20,
    both_OS_getters_null_error=3, failed_Free_without_prior_error=20,
    embedded_entry_NULs_preserved=True, final_empty_entry_NUL_excluded=True,
    unpaired_surrogates_preserved=True, empty_single_NUL_supported=True,
    normal_source_String=True, new_persistent_roots=[], environment_values_recorded=False,
    environment_mutated=False, collection_requires_quiescence=True,
    original_Java_clinit_unchanged=True, whole_game=False)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def original(row, raw, name, cid, reader):
    require(isinstance(row, dict) and isinstance(raw, bytes), 'Original Class record/bytes required')
    origin = row['origin']
    require(row['id'] == cid and row['name'] == name and origin['loader'] == 'bootstrap'
        and origin['source_id'] == 'jdk:java.base' and not origin.get('generated'),
        'Original bootstrap java.base Class domain required')
    require(origin['sha256'] == sha256(raw), 'Original Class SHA differs')
    source = reader(raw)
    require(source.name == name and
        [{k: f[k] for k in ('name', 'descriptor', 'access')} for f in source.fields] == row['fields'],
        'Complete original Class field inventory differs')
    return source


def project(class_row, raw_class, string_row, raw_string, string_shape, *,
            original_methods, source_reader, source_epoch, namespace_token):
    """Read original Class bytes; no OS queries, compilation, or managed oops."""
    for value in (source_epoch, namespace_token):
        require(type(value) is int and 0 < value < 2**64, 'Explicit source epoch/namespace required')
    raw = original(class_row, raw_class, OWNER, 4616, source_reader)
    owner, methods = original_methods(raw_class)
    require(owner == OWNER and class_row['method_ids'] == list(range(42560, 42586))
        and len(methods) == len(raw.methods) == 26, 'Complete original method namespace required')
    method = methods[17]
    require((method['name'], method['descriptor'], method['access'], method['code'],
             method['annotations']) == ('environmentBlock', DESCRIPTOR, 0x10a, None, []),
        'Original private static native UID42577/slot17/Code0 required')
    caller = methods[25]
    require((caller['name'], caller['descriptor'], caller['access'], caller['annotations']) ==
        ('<clinit>', '()V', 8, []) and caller['code'] is not None,
        'Original caller UID42585/slot25 clinit Code required')
    code = raw.code(raw.methods[25])
    require(code is not None and code['bytes'] == caller['code'][0] and
        len(code['bytes']) > 41 and code['bytes'][39:42] == bytes.fromhex('b800d0') and
        raw.member(208) == dict(owner=OWNER, name='environmentBlock', descriptor=DESCRIPTOR, interface=False),
        'Original clinit PC39 invokestatic CP208 must bind the native declaration')
    string = original(string_row, raw_string, 'java/lang/String', 4680, source_reader)
    require([(f['name'], f['descriptor'], f['access']) for f in string.fields if not f['access'] & 8]
        == STRING_FIELDS, 'Original normal String instance fields differ')
    require(all(string_shape[k] == v for k, v in SHAPE.items()) and
        string_shape['source_sha256'] == sha256(raw_string), 'Source String layout/identity differs')
    model = dict(schema='original_ProcessEnvironment_PEBP128_v1',
        source_epoch=source_epoch, namespace_token=namespace_token,
        native=dict(method=42577, class_id=4616, declared_slot=17, owner=OWNER,
            name='environmentBlock', descriptor=DESCRIPTOR, access=0x10a,
            class_sha256=sha256(raw_class), code_sha256=None, annotations=[], operation=0, Frame_flags=32),
        caller=dict(method=42585, class_id=4616, declared_slot=25, name='<clinit>',
            descriptor='()V', access=8, code_sha256=sha256(code['bytes']), pc=39,
            constant_pool_index=208, opcode=184, target_method=42577),
        String=dict(**SHAPE, source_sha256=sha256(raw_string),
            instance_fields=[dict(name=n, descriptor=d, access=a) for n, d, a in STRING_FIELDS]),
        PEBP=dict(magic=0x50424550, ABI=1, bytes=128),
        PROP=dict(magic=0x50524f50, ABI=2, bytes=112),
        symbols=copy.deepcopy(SYMBOLS), policy=copy.deepcopy(POLICY))
    validate(model)
    return model


def validate(model):
    require(model['schema'] == 'original_ProcessEnvironment_PEBP128_v1', 'PEBP source model required')
    for key in ('source_epoch', 'namespace_token'):
        require(type(model[key]) is int and 0 < model[key] < 2**64, 'Explicit source epoch/namespace required')
    n = model['native']
    expected = dict(method=42577, class_id=4616, declared_slot=17, owner=OWNER,
        name='environmentBlock', descriptor=DESCRIPTOR, access=0x10a, code_sha256=None,
        annotations=[], operation=0, Frame_flags=32)
    require(all(n[k] == v for k, v in expected.items()), 'Exact original native contract required')
    require(re.fullmatch('[0-9a-f]{64}', n['class_sha256']) is not None, 'Original Class SHA required')
    c = model['caller']
    require(all(c[k] == v for k, v in dict(method=42585, class_id=4616, declared_slot=25,
        name='<clinit>', descriptor='()V', access=8, pc=39, constant_pool_index=208,
        opcode=184, target_method=42577).items()) and
        re.fullmatch('[0-9a-f]{64}', c['code_sha256']) is not None, 'Exact direct caller source required')
    string = model['String']
    require(all(string[k] == v for k, v in SHAPE.items()) and
        re.fullmatch('[0-9a-f]{64}', string['source_sha256']) is not None and
        string['instance_fields'] == [dict(name=n, descriptor=d, access=a) for n, d, a in STRING_FIELDS],
        'Exact normal String shape required')
    require(model['PEBP'] == dict(magic=0x50424550, ABI=1, bytes=128) and
        model['PROP'] == dict(magic=0x50524f50, ABI=2, bytes=112) and
        model['symbols'] == SYMBOLS and model['policy'] == POLICY,
        'Exact bounded PEBP/PROP/source policy required')


def data_assembly(model):
    validate(model)
    procedures = {SYMBOLS[k] for k in ('get_W', 'free_W', 'get_A', 'free_A', 'copy', 'factory')}
    data = {SYMBOLS[k] for k in ('heap_cell', 'String_pool', 'String_layout')}
    text = 'option casemap:none\n'
    text += ''.join('EXTERN '+name+':'+('PROC' if name in procedures else 'BYTE')+'\n'
                    for name in sorted(procedures | data))
    return text+f'''.const
ALIGN 8
PUBLIC {COPY_POOL}
{COPY_POOL} DWORD 050524F50h,2,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool,0,0,0
 DWORD 0,0
 QWORD 0,0
 QWORD 0,OFFSET boom_java_property_copy,0,OFFSET boom_java_string_literal
ALIGN 8
PUBLIC {POOL}
{POOL} DWORD 050424550h,1,128,65535
 QWORD OFFSET {COPY_POOL},OFFSET GetEnvironmentStringsW,OFFSET FreeEnvironmentStringsW,OFFSET GetEnvironmentStringsA
 QWORD OFFSET FreeEnvironmentStringsA,OFFSET boom_java_property_copy,OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool
 QWORD OFFSET boom_layout4680
 DWORD 4680,0
 QWORD {model['source_epoch']},{model['namespace_token']},0,0
END
'''


def facade_assembly(model, native_adapter):
    validate(model)
    procedures = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', SERVICE}
    data = {POOL, 'boom_trace_pool', 'boom_class4616', 'boom_trace_method42577'}
    text = 'option casemap:none\n'
    text += ''.join('EXTERN '+name+':'+('PROC' if name in procedures else 'BYTE')+'\n'
                    for name in sorted(procedures | data))
    text += 'PUBLIC boom_m42577\nPUBLIC boom_m42577_native\nPUBLIC '+EXTERNAL+'\n'
    adapter = native_adapter(42577, 4616, POOL, SERVICE, 0)
    require(isinstance(adapter, str) and adapter.count('boom_m42577_native PROC\n') == 1 and
        ' lea rcx,boom_class4616\n' in adapter and adapter.count('call boom_class_ensure32') == 1 and
        adapter.count('call boom_trace_enter') == adapter.count('call boom_trace_leave') == 1 and
        (' lea r8,'+POOL+'\n mov r9d,0\n jmp '+SERVICE+'\n') in adapter,
        'Standard native Frame/declaring-Class initialization/leaf tail required')
    # Same-address alias: the standard adapter instructions remain byte-for-byte.
    alias = EXTERNAL+' LABEL BYTE\n'
    bound = adapter.replace('boom_m42577_native PROC\n', 'boom_m42577_native PROC\n'+alias)
    require(bound.replace(alias, '') == adapter, 'Complete standard adapter source inverse differs')
    return text+bound+'\nEND\n'


def runtime_assembly(kernel):
    require(isinstance(kernel, str) and kernel.endswith('\n') and '\r' not in kernel and
        not re.search(r'^\s*(?:END|EXTERN)\b', kernel, re.M | re.I),
        'Canonical standalone ASM kernel required')
    require(re.findall(r'^PUBLIC (\w+)$', kernel, re.M) == [SERVICE], 'One runtime service export required')
    require(not re.search(r'^\s*\.(?:const|data|data\?|bss)\b', kernel, re.M | re.I) and
        not re.search(r'^\s*(?:call|jmp) boom_\w+', kernel, re.M),
        'Kernel must use pool callbacks without imports or persistent data')
    return 'option casemap:none\n'+kernel+'\nEND\n'


def artifact(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), digest=dict(size=len(raw), sha256=sha256(raw)))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('class-row', 'class-file', 'string-row', 'string-class', 'string-shape', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--source-epoch', type=int, required=True)
    p.add_argument('--namespace-token', type=int, required=True)
    args = p.parse_args()
    out = args.output.resolve()
    require(not out.exists() and any(out.is_relative_to(ROOT/n) for n in ('.boom', 'target', 'dist')),
        'Fresh ignored output required')
    frames = load_module('process_environment_original_frames', ROOT/'scripts/verify-batch-frames.py')
    ir = load_module('process_environment_original_Class', ROOT/'scripts/verify-translation-ir.py')
    model = project(json.loads(args.class_row.read_text()), args.class_file.read_bytes(),
        json.loads(args.string_row.read_text()), args.string_class.read_bytes(),
        json.loads(args.string_shape.read_text()), original_methods=frames.original_methods,
        source_reader=ir.Source, source_epoch=args.source_epoch, namespace_token=args.namespace_token)
    units = {'process-environment-block-data': data_assembly(model),
        'process-environment-block-native': facade_assembly(model, frames.native_adapter)}
    out.mkdir(parents=True)
    for role, source in units.items():
        (out/(role+'.asm')).write_text(source, encoding='utf8', newline='\n')
    (out/'model.json').write_text(json.dumps(model, indent=2)+'\n', encoding='utf8')
    inputs = {k: artifact(v) for k, v in dict(source_API=__file__, native_Frame_API=frames.__file__,
        original_Class_API=ir.__file__, original_Class=args.class_file, original_Class_row=args.class_row,
        original_String=args.string_class, original_String_row=args.string_row, String_shape=args.string_shape).items()}
    proof = dict(verified=True, scope='source projection only; no environment snapshot or execution',
        inputs=inputs, native=model['native'], caller=model['caller'], String=model['String'],
        units={k: artifact(out/(k+'.asm')) for k in units}, environment_read=False,
        environment_values_recorded=False, ML_executed=False, Native_executed=False, Guest_executed=False)
    (out/'source-verification.json').write_text(json.dumps(proof, indent=2)+'\n', encoding='utf8')
    print(json.dumps(dict(model=artifact(out/'model.json'),
        source_verification=artifact(out/'source-verification.json'))), flush=True)


if __name__ == '__main__':
    main()
