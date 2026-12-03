"""Pure original-instance-native facade and canonical scalar-name Source contract.

No UID/ClassID, current output path or .boom fixture is part of this API.
The caller supplies original Class parsing, current source data and native frame
generation. This module does not assemble, load a DLL or execute guest code.
"""
import hashlib
import re


POOL = 'boom_class_loading_find_pool'
SERVICE = 'boom_class_loader_find_loaded'
IMPORTS = {'boom_heap_contains', 'boom_object_check', 'boom_runtime_instanceof', 'boom_class_loading_find'}


def require(value, message):
    if not value:
        raise ValueError(message)


def project(class_row, original_Class, original_methods):
    origin = class_row['origin']
    require(class_row['name'] == 'java/lang/ClassLoader' and origin['loader'] == 'bootstrap' and
            origin['source_id'] == 'jdk:java.base' and not origin.get('generated'), 'Original bootstrap ClassLoader source required')
    digest = hashlib.sha256(original_Class).hexdigest()
    require(digest == origin['sha256'], 'Original ClassLoader bytes differ')
    name, methods = original_methods(original_Class)
    require(name == class_row['name'] and len(methods) == len(class_row['method_ids']), 'Complete original ClassLoader method inventory')
    selected = [(uid, method) for uid, method in zip(class_row['method_ids'], methods)
                if (method['name'], method['descriptor']) == ('findLoadedClass0', '(Ljava/lang/String;)Ljava/lang/Class;')]
    require(len(selected) == 1, 'Unique original findLoadedClass0 declaration')
    uid, method = selected[0]
    require(method['access'] == 0x112 and method['code'] is None, 'Original private final INSTANCE native without Java Code')
    return validate_native(dict(method=uid, class_id=class_row['id'], owner=name, class_sha256=digest,
        name=method['name'], descriptor=method['descriptor'], access=method['access'], code_sha256=None,
        operation=0, argv_slots=2))


def validate_native(native):
    require((native['owner'], native['name'], native['descriptor'], native['access'], native['code_sha256'],
             native['operation'], native['argv_slots']) == ('java/lang/ClassLoader', 'findLoadedClass0',
             '(Ljava/lang/String;)Ljava/lang/Class;', 0x112, None, 0, 2), 'Exact original two-slot instance-native contract')
    require(all(type(native[key]) is int and 0 <= native[key] < 2**32 for key in ('method', 'class_id')) and
            re.fullmatch('[0-9a-f]{64}', native['class_sha256']), 'Source-owned IDs and original Class digest')
    return native


def full_Context_native_adapter(native, native_adapter):
    """Retain the standard Frame/Trace envelope with narrow full-status guards."""
    validate_native(native)
    uid = native['method']
    original = native_adapter(uid, native['class_id'], POOL, SERVICE, 0)
    guard = f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n'
    require(original.count(guard) == 2, 'Exact standard native entry/return guard shape')
    pending = f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n'
    changed = original.replace(guard, guard + pending)
    depth = f' mov rcx,QWORD PTR [rsp+32]\n cmp DWORD PTR [rcx+12],128\n'
    require(changed.count(depth) == 1, 'Exact post-ensure native envelope boundary')
    changed = changed.replace(depth, f' mov rcx,QWORD PTR [rsp+32]\n' + guard + pending + ' cmp DWORD PTR [rcx+12],128\n')
    entered = f' jnz boom_m{uid}_entered_error\n mov rcx,QWORD PTR [rsp+32]\n mov rdx,QWORD PTR [rsp+40]\n'
    require(changed.count(entered) == 1, 'Exact traced native invocation boundary')
    entered_guard = f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_entered_error\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_entered_error\n'
    changed = changed.replace(entered, f' jnz boom_m{uid}_entered_error\n mov rcx,QWORD PTR [rsp+32]\n' + entered_guard + ' mov rdx,QWORD PTR [rsp+40]\n')
    inverse = changed.replace(entered_guard, '', 1)
    inverse = inverse.replace(f' mov rcx,QWORD PTR [rsp+32]\n' + guard + pending + ' cmp DWORD PTR [rcx+12],128\n', depth, 1)
    inverse = inverse.replace(pending, '')
    require(inverse == original, 'Complete standard native Frame/Trace inverse')
    return changed, dict(original_sha256=hashlib.sha256(original.encode()).hexdigest(),
        changed_sha256=hashlib.sha256(changed.encode()).hexdigest(), full_Source_inverse=True,
        entry_after_ensure_before_raw_and_return_full_Context_guards=True)


def assembly(native, native_adapter):
    validate_native(native)
    body, proof = full_Context_native_adapter(native, native_adapter)
    procs = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', SERVICE}
    data = {POOL, 'boom_trace_pool', 'boom_class' + str(native['class_id']), 'boom_trace_method' + str(native['method'])}
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + name + ':' + ('PROC' if name in procs else 'BYTE') + '\n' for name in sorted(procs | data))
    text += f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n" + body + '\nEND\n'
    return text, dict(native=native, frame=proof, raw_service=SERVICE, pool=POOL,
        source_owned_argv=['receiver', 'name'], original_Java_wrapper_modified=False,
        archive_or_definition_or_target_clinit_provided=False)


def canonical_name_rows(names):
    """Derive a unique Source name directory; IDs follow explicit input order."""
    rows, units, seen = [], [], set()
    for values in names:
        require(isinstance(values, (list, tuple)) and values and all(type(x) is int and 0 <= x <= 0xFFFF for x in values), 'Finite nonempty UTF16 internal name')
        key = tuple(values)
        require(key not in seen and 46 not in key and key[0] != 91, 'Unique normalized internal scalar name')
        seen.add(key)
        length = sum(1 if 1 <= x <= 127 else 2 if x <= 2047 else 3 for x in key)
        require(length <= 65535, 'Class symbol modified-UTF8 byte limit')
        hash_ = 0
        for unit in key:
            hash_ = (hash_ * 31 + unit) & 0xFFFFFFFF
        rows.append(dict(offset=len(units), length=len(key), java_hash=hash_, reserved=0))
        units.extend(key)
    require(1 <= len(rows) <= 1048576 and len(units) <= 268435456, 'Bounded complete canonical name directory')
    return rows, units


def validate_kernel(kernel):
    require(isinstance(kernel, str), 'Exact reviewed kernel Source text')
    require(re.findall(r'^PUBLIC (\w+)$', kernel, re.M) == [SERVICE] and
            set(re.findall(r'^EXTERN (\w+):PROC$', kernel, re.M)) == IMPORTS and
            re.findall(r'^(\w+) PROC FRAME$', kernel, re.M) == [SERVICE], 'Exact query-only service export/import/FRAME scope')
    calls = set(re.findall(r'(?m)^[ ]*call (.+)$', kernel))
    require(calls <= IMPORTS | {'clfl_pool_valid', 'clfl_known_loader', 'clfl_error'} and
            'boom_class_loading_find' in calls, 'No loading/initialization/Java callback/publication calls')
    return 'OPTION CASEMAP:NONE\n' + kernel.rstrip() + '\nEND\n'
