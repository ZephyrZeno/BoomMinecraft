"""Bind the independent ASM JRT definition service to qualified original data.

Only build-time generation lives here. Runtime identity checks, byte validation,
parent acquisition and the existing definition transaction execute in assembly.
The archive fallback is before its ownership lock; old JAR paths stay intact.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/runtime_module_class_loading.asm.inc'
ENTRY = 'boom_runtime_module_class_find'
POOL = 'boom_runtime_module_class_pool'
ROWS = 'boom_runtime_module_class_rows'


def load(name):
    spec = importlib.util.spec_from_file_location('runtime_module_loading_' + name,
        Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


Q = load('runtime-module-definition-source')
need = Q.need


def procedures(text):
    matches = list(re.finditer(r'(?ms)^(\w+) PROC\b[^\n]*\n.*?^\1 ENDP\n', text))
    result = {match[1]: match[0] for match in matches}
    need(len(result) == len(matches), 'Unique complete procedure names required')
    return result


def project_definition(previous):
    need(previous.endswith('END\n') and ENTRY not in previous, 'Unextended whole current definition TU required')
    procs = procedures(previous)
    for name in ['cdb_pool_valid', 'cdbmeta_pool_valid', 'cdbmeta_known_loader', 'cdb_row_lookup',
        'cdb_bind_loader_module', 'cdb_dependencies_and_module', 'cdb_define_transaction',
        'boom_class_define_bootstrap_acquire']:
        need(name in procs, 'Current real VM helper required: ' + name)
    kernel = KERNEL.read_text('utf8').rstrip() + '\n'
    need(set(procedures(kernel)) == {ENTRY} and '.data' not in kernel,
        'One ASM service, no new mutable state or oop roots')
    addition = '\n' + kernel + '\n'
    text = previous.removesuffix('END\n') + addition + 'END\n'
    need(all(procedures(text)[name] == body for name, body in procs.items()),
        'Every original procedure, including native defineClass1, must remain exact')
    proof = dict(verified=True,Source_only=True,kind='definition-append',addition=addition,
        previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
        original_PROCs_preserved=len(procs),policy_grants=0,new_oop_roots=0,
        original_native_byte_array_validation_unchanged=True,Class_defined=False)
    need(restore(text, proof) == previous, 'Whole definition TU inverse required')
    return text, proof


def project_archive(previous):
    need(previous.endswith('END\n') and ENTRY not in previous, 'Unextended whole current archive TU required')
    procs = procedures(previous)
    name = 'boom_class_shared_archive_find'
    need(name in procs, 'Actual original-JAR query required')
    body = procs[name]
    before = ' call csar_row_lookup\n test rax,rax\n jz csar_find_gap\n mov r13,rax\n'
    after = before.replace('jz csar_find_gap', 'jz csar_find_runtime_module')
    fallback = '''csar_find_runtime_module:
 mov rcx,rbx
 mov rdx,r12
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,DWORD PTR [rsp+36]
 call boom_runtime_module_class_find
 mov QWORD PTR [rsp+40],rax
 jmp csar_find_done
'''
    marker = 'csar_find_bad:\n'
    need(body.count(before) == body.count(marker) == 1,
        'Exact missing-row boundary and original error handler required')
    need(body.index(before) < body.index(' lock cmpxchg DWORD PTR [csar_control],edi\n'),
        'Missing JAR row must precede owner-lock acquisition')
    changed = body.replace(before, after, 1).replace(marker, fallback + marker, 1)
    declaration = 'EXTERN ' + ENTRY + ':PROC\n'
    text = declaration + previous.replace(body, changed, 1)
    need(all(procedures(text)[key] == value for key, value in procs.items() if key != name),
        'All JAR acquisition/dependency/Manifest/owner helpers must remain exact')
    proof = dict(verified=True,Source_only=True,kind='archive-fallback',declaration=declaration,
        before=before,after=after,marker=marker,fallback=fallback,
        previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),only_changed_PROC=name,
        before_owner_lock=True,original_JAR_acquisition_and_Context_return_guards_retained=True,
        policy_grants=0,new_oop_roots=0,Class_defined=False)
    need(restore(text, proof) == previous, 'Whole archive TU inverse required')
    return text, proof


def restore(text, proof):
    if proof['kind'] == 'definition-append':
        suffix = proof['addition'] + 'END\n'
        need(text.endswith(suffix) and text.count(proof['addition']) == 1, 'Exact appended service required')
        result = text.removesuffix(suffix) + 'END\n'
    elif proof['kind'] == 'archive-fallback':
        need(text.startswith(proof['declaration']) and text.count(proof['after']) == 1
            and text.count(proof['fallback'] + proof['marker']) == 1, 'Exact archive inverse seams required')
        result = text.removeprefix(proof['declaration']).replace(proof['after'], proof['before'], 1)
        result = result.replace(proof['fallback'] + proof['marker'], proof['marker'], 1)
    else:
        raise ValueError('Unknown JRT source projection')
    need(hashlib.sha256(result.encode()).hexdigest() == proof['previous_SHA256'],
        'Complete original source, not only changed seams, must be preserved')
    return result


def data_model(definition, records, *, matcher_book, matcher_rows, matcher_blob):
    need(records and type(definition['Source_epoch']) is int and 0 < definition['Source_epoch'] < 2**64
        and 0 < definition['type_capacity'] <= 1048576, 'Qualified current definition cohort required')
    loading = Q.Q.load('named-generated-class-loading-source')
    indices = loading.validate_matcher(matcher_book, matcher_rows, matcher_blob)
    loading.validate_definition(definition, matcher_book, indices)
    directory = {row['class_id']: (index, row) for index, row in enumerate(definition['rows'])}
    need(len(directory) == len(definition['rows']) and list(directory) == sorted(directory),
        'Complete unique CID-sorted definition directory required')
    result, names, ids, counts = [], set(), set(), set()
    for record in records:
        cid = record['class_id']
        need(cid in directory and cid not in ids and 0 <= cid < definition['type_capacity'],
            'New JRT row must join one unique existing qualified definition')
        index, row = directory[cid]
        expected = Q.definition_row(record, matcher_index=row['matcher_index'], dependency_first=row['dependency_first'])
        need(row == expected and row['defining_loader'] == 1 and row['policy'] == 1,
            'Every definition field must equal the original JRT qualification')
        need(row['name_id'] not in names and 0 <= row['name_id'] < definition['name_capacity'],
            'Canonical platform NameIDs must be unique and bounded')
        need(all(dep in directory and directory[dep][1]['defining_loader'] == 0 for dep in row['dependencies']),
            'First JRT runtime profile requires bootstrap-only direct dependencies')
        Q.Q.dependency_order(definition, row['dependencies'])
        origin = record['runtime_module_origin']
        count, slot = origin['registered_PD_root_cells'], origin['PD_root_index']
        need(type(count) is int and 0 < count <= 17 * 1048576 and type(slot) is int and 0 <= slot < count,
            'Exact existing registered PD return slot required')
        counts.add(count); names.add(row['name_id']); ids.add(cid)
        result.append(dict(class_id=cid,name_id=row['name_id'],loader=1,module=row['module'],
            definition_index=index,PD_root_index=slot))
    need(len(counts) == 1 and len(result) <= 1048576, 'One actual PD root bank and bounded JRT rows required')
    return dict(schema='original_runtime_module_class_pool_v1',Source_only=True,Source_epoch=definition['Source_epoch'],
        type_capacity=definition['type_capacity'],PD_root_cells=counts.pop(),rows=sorted(result,key=lambda row:row['name_id']),
        row_bytes=32,pool_bytes=80,policy_grants=0,new_oop_roots=0,Class_defined=False)


def data_assembly(model):
    need(model['schema'] == 'original_runtime_module_class_pool_v1' and model['Source_only']
        and model['row_bytes'] == 32 and model['pool_bytes'] == 80 and model['policy_grants'] == 0
        and model['new_oop_roots'] == 0 and model['Class_defined'] is False,
        'Immutable source-only JRT data contract required')
    rows = model['rows']
    need(rows and rows == sorted(rows,key=lambda row:row['name_id'])
        and len({row['class_id'] for row in rows}) == len({row['name_id'] for row in rows}) == len(rows),
        'Unique sorted JRT directory required')
    need(type(model['Source_epoch']) is int and 0 < model['Source_epoch'] < 2**64
        and type(model['type_capacity']) is int and 0 < model['type_capacity'] <= 1048576
        and type(model['PD_root_cells']) is int and 0 < model['PD_root_cells'] <= 17 * 1048576,
        'Exact source pool dimensions required')
    text = 'OPTION CASEMAP:NONE\n'
    for name in ['boom_class_define_builtin_pool','boom_class_define_builtin_rows','boom_normal_protection_domain_roots','boom_heap_ptr']:
        text += 'EXTERN ' + name + ':BYTE\n'
    text += '.const\nALIGN 8\nPUBLIC ' + ROWS + '\n' + ROWS + ' LABEL BYTE\n'
    for row in rows:
        need(all(type(value) is int and 0 <= value < 2**32 for value in row.values())
            and row['class_id'] < model['type_capacity'] and row['loader'] == 1 and 0 < row['module'] < 128
            and row['PD_root_index'] < model['PD_root_cells'] and row['definition_index'] < 1048576,
            'Bounded original JRT Row32 fields required')
        text += ' DWORD ' + ','.join(str(row[key]) for key in ['class_id','name_id','loader','module']) + '\n'
        text += f" QWORD OFFSET boom_class_define_builtin_rows+{row['definition_index'] * 64}\n"
        text += f" DWORD {row['PD_root_index']},0\n"
    text += f'ALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 046444D52h,1,80,{len(rows)},{model["type_capacity"]},{model["PD_root_cells"]}\n'
    text += f' QWORD {model["Source_epoch"]},OFFSET boom_class_define_builtin_pool,OFFSET {ROWS},OFFSET boom_normal_protection_domain_roots,OFFSET boom_heap_ptr,0,0\nEND\n'
    return text
