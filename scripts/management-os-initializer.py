"""Bind the Windows OperatingSystemImpl class initializer in a selected JDK 21 image."""
import hashlib
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'os_management_extension', Path(__file__).with_name('management-extension.py'))
X = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(X)
M = X.M
require = M.require
OWNER = 'com/sun/management/internal/OperatingSystemImpl'
SERVICE = 'boom_management_os_initialize'
STATE = 'boom_management_os_state'
CALLBACK = 'boom_management_os_once'


def original(cls, blob):
    raw = M.I.Source(blob)
    origin = cls['origin']
    require(raw.name == cls['name'] == OWNER and origin['loader'] == 'bootstrap'
            and origin['source_id'] == 'jdk:jdk.management' and origin['java_class_major'] == 65
            and not origin.get('generated') and hashlib.sha256(blob).hexdigest() == origin['sha256']
            and len(raw.methods) == len(cls['method_ids']) == len(set(cls['method_ids'])),
            'Expected the original Java 21 jdk.management operating system class')
    return raw


def qualify(cls, blob, selection, trace, calls, extension):
    """Bind only an actual selected invokestatic after the original psapiLock store."""
    X.checked(extension)
    raw = original(cls, blob)
    cid, digest = cls['id'], cls['origin']['sha256']
    uid, native = M.next_method(cls, raw, 'initialize0', '()V')
    caller, init = M.next_method(cls, raw, '<clinit>', '()V')
    label = f'boom_m{uid}'
    require(native['access'] == 0x10a and raw.code(native) is None and init['access'] == 8
            and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives']
            and label in selection['unprovided_diagnostic_symbols'], 'Expected pending private static native')
    code = raw.code(init)['bytes']
    code_hash = hashlib.sha256(code).hexdigest()
    owners = [c for c in selection['selected_classes'] if c['class_id'] == cid]
    require(len(owners) == 1 and owners[0]['name'] == OWNER and owners[0]['source_sha256'] == digest
            and owners[0]['initializer'] == dict(method=caller, code_sha256=code_hash, assembly_emitted=True)
            and selection['selected_methods'].get(str(caller)) == dict(class_id=cid, name='<clinit>',
                descriptor='()V', code_sha256=code_hash, source_sha256=digest),
            'Wrong original class initializer')
    fields = [f for f in owners[0]['fields'] if f['name'] == 'psapiLock']
    require(len(fields) == 1 and fields[0]['reference'] and fields[0]['declared_storage_bytes'] == 8
            and 0 <= fields[0]['index'] < len(raw.fields), 'Missing psapiLock root')
    field = raw.fields[fields[0]['index']]
    require(field['name'] == 'psapiLock' and field['access'] == fields[0]['access'] == 10
            and field['descriptor'] == fields[0]['descriptor'] == 'Ljava/lang/Object;',
            'Wrong psapiLock field')
    ops = list(M.I.stream(code))
    require([op['opcode'] for op in ops] == [187, 89, 183, 179, 184, 177],
            'Operating system initializer sequence changed')
    alloc, ctor, store, call = [ops[i]['operand']['Constant'] for i in (0, 2, 3, 4)]
    require(raw.class_name(alloc) == 'java/lang/Object' and raw.member(ctor) == dict(
                owner='java/lang/Object', name='<init>', descriptor='()V', interface=False)
            and raw.member(store) == dict(owner=OWNER, name='psapiLock', descriptor='Ljava/lang/Object;')
            and raw.member(call) == dict(owner=OWNER, name='initialize0', descriptor='()V', interface=False),
            'Operating system initializer references changed')
    sites = calls.get(label, [])
    require(len(sites) == 1 and sites[0][1] == [ops[4]['pc']], 'Missing unique selected native call')
    row = sites[0][0]
    require(row['class_id'] == cid and row['source_sha256'] == digest and row['symbol'] == label
            and row['method']['id'] == uid and row['method']['name'] == 'initialize0'
            and row['method']['descriptor'] == '()V' and row['method']['code_sha256'] is None
            and row['binding'] == dict(label=label, kind='native_declaration', caller_class=cid,
                caller_method=caller, constant=call, opcode=184, resolved_method=uid,
                descriptor='()V', implemented=False), 'Wrong native declaration or call binding')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong operating system trace record')
    method = dict(method=uid, class_id=cid, owner=OWNER, loader='bootstrap', source_id='jdk:jdk.management',
                  class_sha256=digest, name='initialize0', descriptor='()V', access=native['access'])
    return dict(verified=True, method=method, caller=caller, code_sha256=code_hash, constant=call,
                PC=ops[4]['pc'], lock_field=fields[0]['index'], extension=extension, full_game_ready=False)


def checked(proof):
    X.checked(proof['extension'])
    m = proof['method']
    require(proof['verified'] and m['owner'] == OWNER and m['access'] == 0x10a
            and m['name'] == 'initialize0' and m['descriptor'] == '()V'
            and m['loader'] == 'bootstrap' and m['source_id'] == 'jdk:jdk.management'
            and m['method'] != proof['caller'] and proof['PC'] == 10
            and all(type(i) is int and 0 < i < 2**32 for i in (m['class_id'], m['method'], proof['caller']))
            and 0 < proof['constant'] < 65536, 'Invalid operating system native method')
    return m['class_id'], m['method']


def install(selection, proof, source_ref):
    """No prior stop exists in the linked bank for a newly discovered callee."""
    cid, uid = checked(proof)
    m = proof['method']
    label = f'boom_m{uid}'
    pending = selection['unprovided_diagnostic_symbols']
    providers = selection['selected_runtime_provider_natives']
    require(pending.count(label) == 1 and str(uid) not in providers
            and str(uid) not in selection['selected_methods']
            and selection['selected_methods'].get(str(proof['caller'])) == dict(
                class_id=cid, name='<clinit>', descriptor='()V', source_sha256=m['class_sha256'],
                code_sha256=proof['code_sha256']), 'Stale operating system native selection')
    current = dict(selection, selected_runtime_provider_natives=dict(providers),
                   unprovided_diagnostic_symbols=[s for s in pending if s != label])
    current['selected_runtime_provider_natives'][str(uid)] = dict(
        m, family='VM_management_ext', qualified_Source=source_ref)
    return current


def service():
    # Process lifetime matches the built-in management_ext module. INIT_ONCE
    # publishes the pseudo handle and the 40-byte Win64 CRITICAL_SECTION together.
    # The final two zero DWORDs are the performance lock owner and recursion count.
    return f"""EXTERN GetCurrentProcess:PROC
EXTERN InitializeCriticalSection:PROC
EXTERN InitOnceExecuteOnce:PROC
EXTERN {X.MODULE}:BYTE
EXTERN boom_management_interface:BYTE
EXTERN boom_management_epoch:DWORD
.data
ALIGN 8
PUBLIC {STATE}
{STATE} QWORD 0,0
 BYTE 40 DUP(0)
 DWORD 0,0
.code
PUBLIC {CALLBACK}
{CALLBACK} PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentProcess
 mov QWORD PTR [{STATE}+8],rax
 lea rcx,{STATE}+16
 call InitializeCriticalSection
 mov eax,1
 add rsp,40
 ret
{CALLBACK} ENDP
PUBLIC {SERVICE}
{SERVICE} PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz mos_done
 cmp DWORD PTR [rbx],0
 jne mos_done
 cmp QWORD PTR [rbx+16],0
 jne mos_done
 lea rax,{X.MODULE}
 cmp r8,rax
 jne mos_bad
 test r9d,r9d
 jnz mos_bad
 cmp DWORD PTR [boom_management_epoch],2
 jne mos_unloaded
 cmp DWORD PTR [rax+28],1
 jne mos_unloaded
 cmp DWORD PTR [rax+12],0
 je mos_unloaded
 cmp QWORD PTR [rax+16],0
 je mos_unloaded
 lea rdx,boom_management_interface
 cmp QWORD PTR [rax+48],rdx
 jne mos_unloaded
 lea rcx,{STATE}
 lea rdx,{CALLBACK}
 xor r8d,r8d
 xor r9d,r9d
 call InitOnceExecuteOnce
 test eax,eax
 jnz mos_done
mos_unloaded:
 mov DWORD PTR [rbx],20
 jmp mos_done
mos_bad:
 mov DWORD PTR [rbx],7
mos_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
{SERVICE} ENDP
"""


def adapter_unit(proof):
    cid, uid = checked(proof)
    decl = ['option casemap:none', f'EXTERN boom_class{cid}:BYTE', 'EXTERN boom_class_ensure32:PROC',
            'EXTERN boom_trace_pool:BYTE', 'EXTERN boom_trace_enter:PROC', 'EXTERN boom_trace_leave:PROC',
            f'EXTERN boom_trace_method{uid}:BYTE', f'PUBLIC boom_m{uid}', f'PUBLIC boom_m{uid}_native']
    return '\n'.join(decl) + '\n' + service() + M.R.native_adapter(uid, cid, X.MODULE, SERVICE, 0) + 'END\n'
