"""Emit the Win64 management view of the single non-moving mark/sweep heap."""
import hashlib
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'memory_management_assembly', Path(__file__).with_name('management-library-assembly.py'))
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
M = B.M
require = M.require
OWNER = 'sun/management/MemoryImpl'
HELPER = 'sun/management/ManagementFactoryHelper'
KINDS = (
    ('getMemoryPools', 'pools', 'MemoryPool', 'MemoryPool', 'Boom Heap', 'boom_management_memory_pools'),
    ('getMemoryManagers', 'mgrs', 'MemoryManager', 'GarbageCollector', 'Boom Mark Sweep',
     'boom_management_memory_managers'),
)


def selected(cls, raw, selection, name, descriptor, flags):
    uid, method = M.next_method(cls, raw, name, descriptor)
    code = raw.code(method)['bytes']
    row = dict(class_id=cls['id'], name=name, descriptor=descriptor,
               source_sha256=cls['origin']['sha256'], code_sha256=hashlib.sha256(code).hexdigest())
    require(method['access'] == flags and selection['selected_methods'].get(str(uid)) == row,
            'Expected selected original management method ' + name)
    return uid, code


def array_type(arrays, component, descriptor):
    matches = [r for r in arrays if r['descriptor'] == descriptor]
    require(len(matches) == 1 and matches[0]['defining_loader'] == 'bootstrap'
            and matches[0]['component'] == dict(LinkedObject=component)
            and matches[0]['stack_type'] == dict(MetadataReference=matches[0]['id']),
            'Wrong management array component or loader')
    return matches[0]['id']


def getter(raw, code, name, field, descriptor):
    # Preserve the original synchronized getter as the sole cache publisher.
    ops = list(M.I.stream(code))
    require([op['opcode'] for op in ops] == [178, 199, 184, 179, 178, 176]
            and code[3:6] == b'\xc7\0\x09', 'Changed memory bean cache control flow')
    for i in (0, 3, 4):
        require(raw.member(ops[i]['operand']['Constant']) == dict(
            owner=OWNER, name=field, descriptor=descriptor), 'Different memory bean cache field')
    call = ops[2]['operand']['Constant']
    require(raw.member(call) == dict(owner=OWNER, name=name + '0', descriptor='()' + descriptor,
                                     interface=False), 'Wrong management native call')
    return call


def factory(raw, code, impl, params):
    ops = list(M.I.stream(code))
    sequence = [187, 89, 42, 27, 32, 22, 183, 176] if params == 'ZJJ' else [187, 89, 42, 183, 176]
    require([op['opcode'] for op in ops] == sequence and (not params or code[8] == 4)
            and raw.class_name(ops[0]['operand']['Constant']) == impl
            and raw.member(ops[-2]['operand']['Constant']) == dict(
                owner=impl, name='<init>', descriptor='(Ljava/lang/String;' + params + ')V', interface=False),
            'Unexpected management factory or constructor arguments')


def qualify(originals, arrays, selection, trace, diagnostics, management):
    B.checked(management)

    def read(name):
        cls, blob = originals[name]
        return cls, M.original(cls, blob, name)

    cls, raw = read(OWNER)
    helper, helper_raw = read(HELPER)
    cid = cls['id']
    stubs = {m[1]: int(m[2]) for m in M.Z.STUB.finditer(diagnostics)}
    rows = []
    for index, (name, field, iface, result, _, _) in enumerate(KINDS):
        component, _ = read('java/lang/management/' + iface + 'MXBean')
        desc = '[L' + component['name'] + ';'
        array = array_type(arrays, component['id'], desc)
        caller, code = selected(cls, raw, selection, name, '()' + desc, 0x28)
        cp = getter(raw, code, name, field, desc)
        uid, native = M.next_method(cls, raw, name + '0', '()' + desc)
        label = f'boom_m{uid}'
        require(native['access'] == 0x10a and raw.code(native) is None
                and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives']
                and label in stubs and selection['unprovided_diagnostic_symbols'].count(label) == 1,
                'Expected pending private static memory query')
        row = stubs[label]
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},{cp},184\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong memory query trace or stop')
        params = 'ZJJ' if index == 0 else 'Ljava/lang/String;'
        make, body = selected(helper, helper_raw, selection, 'create' + result,
                              '(Ljava/lang/String;' + params + ')Ljava/lang/management/' + result + 'MXBean;', 10)
        target, target_raw = read('sun/management/' + result + 'Impl')
        args = params if index == 0 else ''
        factory(helper_raw, body, target['name'], args)
        ctor, _ = selected(target, target_raw, selection, '<init>', '(Ljava/lang/String;' + args + ')V',
                           0 if index == 0 else 4)
        rows.append(dict(method=uid, class_id=cid, owner=OWNER, loader='bootstrap', source_id='jdk:java.management',
                         class_sha256=cls['origin']['sha256'], name=name + '0', descriptor='()' + desc,
                         access=native['access'], caller=caller, PC=6, constant=cp, diagnostic_row=row, operation=index,
                         factory=make, constructor=ctor, array=array, component=component['id']))
    proof = dict(verified=True, methods=rows, management=management, full_game_ready=False)
    checked(proof)
    return proof


def checked(proof):
    B.checked(proof['management'])
    methods = proof['methods']
    require(proof['verified'] and len(methods) == 2 and len({m['class_id'] for m in methods}) == 1
            and len({m['class_sha256'] for m in methods}) == 1, 'Missing memory query pair')
    for i, m in enumerate(methods):
        require(m['operation'] == i and m['owner'] == OWNER and m['loader'] == 'bootstrap'
                and m['source_id'] == 'jdk:java.management' and m['access'] == 0x10a
                and m['name'] == KINDS[i][0] + '0' and m['PC'] == 6
                and m['descriptor'] == '()[Ljava/lang/management/' + KINDS[i][2] + 'MXBean;',
                'Wrong memory query ABI')
    for fields in (('method', 'caller', 'factory', 'constructor'), ('array', 'component'), ('diagnostic_row',)):
        numbers = [m[field] for m in methods for field in fields]
        require(len(numbers) == len(set(numbers)) and all(type(v) is int and 0 < v < 2**32 for v in numbers),
                'Aliased or invalid management metadata')
    return methods


def install(selection, diagnostics, proof, source_ref):
    methods = checked(proof)
    pending = selection['unprovided_diagnostic_symbols']
    removed = {f"boom_m{m['method']}": m['diagnostic_row'] for m in methods}
    require(all(pending.count(s) == 1 for s in removed), 'Missing memory query stop')
    after, inverse = M.Z.retire(diagnostics, sorted(removed), factories=set(), allowed_missing=set())
    require(M.Z.restore(after, inverse) == diagnostics
            and {r['symbol']: r['row'] for r in inverse['retired']} == removed, 'Wrong memory query retirement')
    providers = dict(selection['selected_runtime_provider_natives'])
    for m in methods:
        uid = str(m['method'])
        require(uid not in providers and uid not in selection['selected_methods']
                and all(str(m[k]) in selection['selected_methods'] for k in ('caller', 'factory', 'constructor')),
                'Memory query already implemented or missing Java dependency')
        providers[uid] = dict(m, family='VM_management', qualified_Source=source_ref)
    current = dict(selection, selected_runtime_provider_natives=providers,
                   unprovided_diagnostic_symbols=[s for s in pending if s not in removed])
    delta = M.A.source_difference(selection, current)
    require(delta['source_map_added_counts']['selected_runtime_provider_natives'] == 2
            and not delta['new_method_ids'] and not delta['new_Class_states']
            and set(delta['removed_diagnostic_symbols']) == removed.keys(), 'Wrong memory provider delta')
    return current, after, inverse, delta


def service(m):
    index = m['operation']
    name, label = KINDS[index][-2:]
    words = ','.join(str(ord(c)) for c in name)
    # Factory arguments use packed 64-bit slots, including each long.
    # The Java 21 collector factory consumes only the name, ignoring its type argument.
    args = (' mov QWORD PTR [rsp+56],1\n mov QWORD PTR [rsp+64],-1\n mov QWORD PTR [rsp+72],-1'
            if index == 0 else ' mov QWORD PTR [rsp+56],rax')
    return f""".const
{label}_name WORD {words}
.code
PUBLIC {label}
{label} PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,88
 .allocstack 88
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz {label}_zero
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 lea rax,{M.POOL}
 cmp r8,rax
 jne {label}_bad
 cmp r9d,{index}
 jne {label}_bad
 cmp DWORD PTR [boom_management_epoch],2
 jne {label}_unloaded
 cmp DWORD PTR [boom_management_library_module+28],1
 jne {label}_unloaded
 cmp DWORD PTR [boom_management_library_module+12],0
 je {label}_unloaded
 cmp QWORD PTR [boom_management_library_module+16],0
 je {label}_unloaded
 cmp QWORD PTR [boom_management_library_module+48],rax
 jne {label}_unloaded
 cmp QWORD PTR [boom_heap_ptr],0
 je {label}_bad
 lea rdx,boom_java_platform_properties_pool
 lea r8,{label}_name
 mov r9d,{len(name)}
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 test rax,rax
 jz {label}_bad
 mov QWORD PTR [rsp+48],rax
{args}
 mov rcx,rbx
 lea rdx,[rsp+48]
 call boom_m{m['factory']}
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 test rax,rax
 jz {label}_bad
 mov rsi,rax
 mov rcx,rax
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{m['component']}
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 cmp eax,1
 jne {label}_bad
 ; The explicit quiescent collector cannot run inside the following allocation.
 mov QWORD PTR [rsp+40],1
 mov QWORD PTR [rsp+32],rbx
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[rsp+40]
 lea r8,boom_t{m['array']}
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 test rax,rax
 jz {label}_bad
 mov QWORD PTR [rax],rsi
 jmp {label}_done
{label}_unloaded:
 mov DWORD PTR [rbx],20
 jmp {label}_zero
{label}_bad:
 mov DWORD PTR [rbx],7
{label}_zero:
 xor eax,eax
{label}_done:
 add rsp,88
 pop rsi
 pop rbx
 ret
{label} ENDP
"""


def adapter_unit(proof):
    methods = checked(proof)
    cid = methods[0]['class_id']
    data = [f'boom_class{cid}', M.POOL, 'boom_management_library_module', 'boom_management_epoch',
            'boom_trace_pool', 'boom_runtime_type_map', 'boom_java_platform_properties_pool', 'boom_heap_ptr']
    procs = ['boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', 'boom_typed_multi_new',
             'boom_java_property_copy', 'boom_runtime_instanceof']
    code = []
    for m in methods:
        uid, index = m['method'], m['operation']
        data.extend([f'boom_trace_method{uid}', f"boom_t{m['component']}", f"boom_t{m['array']}"])
        procs.append(f"boom_m{m['factory']}")
        code.append(service(m))
        code.append(f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        code.append(M.R.native_adapter(uid, cid, M.POOL, KINDS[index][-1], index))
    return ('option casemap:none\n' + ''.join(f'EXTERN {k}:BYTE\n' for k in data)
            + ''.join(f'EXTERN {k}:PROC\n' for k in procs) + ''.join(code) + 'END\n')
