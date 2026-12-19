"""Bind Thread.holdsLock to the platform thread owner in the managed heap's monitor list."""
import hashlib
import importlib.util
from pathlib import Path
import re
import struct


spec = importlib.util.spec_from_file_location('holds_delta', Path(__file__).with_name('original-source-delta.py'))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
I = A.module('verify-translation-ir')
Z = A.module('original-diagnostic-retirement-source')
R = A.module('verify-batch-frames')
require = A.require
OWNER = 'java/lang/Thread'
NAME = 'holdsLock'
DESC = '(Ljava/lang/Object;)Z'
SERVICE = 'boom_thread_holds_lock'
POOL = 'boom_heap_ptr'


def _original(cls, blob):
    raw = I.Source(blob)
    origin = cls['origin']
    require(not origin.get('generated') and raw.name == cls['name'] and raw.access == cls['access']
            and hashlib.sha256(blob).hexdigest() == origin['sha256']
            and len(raw.methods) == len(cls['method_ids']) == len(set(cls['method_ids'])),
            'Different original monitor query class')
    return raw


def qualify(declaration, caller, frontier, selection, trace, diagnostics):
    """Check the new caller's Methodref independently of the earlier diagnostic's constant pool."""
    cls, blob = declaration
    origin = cls['origin']
    require(cls['name'] == OWNER and origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
            and origin['java_class_major'] == 65, 'Expected original JDK 21 Thread')
    raw = _original(cls, blob)
    matches = [(uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)
               if (m['name'], m['descriptor']) == (NAME, DESC)]
    require(len(matches) == 1, 'Missing or duplicate holdsLock')
    uid, method = matches[0]
    cid = cls['id']
    label = f'boom_m{uid}'
    require(method['access'] == 0x109 and raw.code(method) is None and frontier['kind'] == 'method'
            and frontier['symbol'] == label and frontier['class_id'] == cid
            and frontier['source_sha256'] == origin['sha256'] and frontier['method'] == dict(
                id=uid, name=NAME, descriptor=DESC, code_sha256=None, stage='declaration',
                assembly_emitted=False, assembly_unit=None), 'Wrong Thread native declaration')
    bind = frontier['binding']
    host, source = caller
    target = _original(host, source)
    caller_uid = bind['caller_method']
    cp = bind['constant']
    require(caller_uid in host['method_ids'] and bind == dict(
        label=label, kind='native_declaration', caller_class=host['id'], caller_method=caller_uid,
        constant=cp, opcode=184, resolved_method=uid, descriptor=DESC, implemented=False),
        'Different holdsLock request')
    code = target.code(target.methods[host['method_ids'].index(caller_uid)])
    require(code and target.member(cp) == dict(owner=OWNER, name=NAME, descriptor=DESC, interface=False),
            'Wrong holdsLock member')
    pcs = [op['pc'] for op in I.stream(code['bytes'])
           if op['opcode'] == 184 and op['operand']['Constant'] == cp]
    require(pcs, 'No original invokestatic holdsLock')
    stubs = [int(s[2]) for s in Z.STUB.finditer(diagnostics) if s[1] == label]
    require(len(stubs) == 1 and selection['unprovided_diagnostic_symbols'].count(label) == 1
            and str(uid) not in selection['selected_runtime_provider_natives']
            and str(uid) not in selection['selected_methods'], 'Expected one unresolved Thread native')
    row = stubs[0]
    records = re.findall(rf'^boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},([1-9][0-9]*),184$',
                         diagnostics, re.M)
    require(len(records) == 1 and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n'
            f' QWORD OFFSET boom_t{cid}\n DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong Thread diagnostic or trace')
    result = dict(verified=True, method=uid, class_id=cid, class_sha256=origin['sha256'], owner=OWNER,
                  loader='bootstrap', source_id='jdk:java.base', name=NAME, descriptor=DESC, access=0x109,
                  caller=caller_uid, caller_class=host['id'], caller_sha256=host['origin']['sha256'],
                  caller_code_sha256=hashlib.sha256(code['bytes']).hexdigest(), PCs=pcs, constant=cp,
                  diagnostic_row=row, diagnostic_constant=int(records[0]), service=SERVICE, operation=0,
                  platform_threads_only=True, monitor_abi=1, execution_inferred=False, full_game_ready=False)
    checked(result)
    return result


def checked(proof):
    require(proof['verified'] and proof['owner'] == OWNER and proof['loader'] == 'bootstrap'
            and proof['source_id'] == 'jdk:java.base' and proof['name'] == NAME and proof['descriptor'] == DESC
            and proof['access'] == 0x109 and proof['operation'] == 0 and proof['service'] == SERVICE
            and proof['platform_threads_only'] and proof['monitor_abi'] == 1, 'Wrong monitor query contract')
    require(all(type(proof[k]) is int and 0 < proof[k] < 2**32
                for k in ('method', 'class_id', 'caller', 'diagnostic_row', 'constant', 'diagnostic_constant'))
            and proof['constant'] < 65536 and proof['diagnostic_constant'] < 65536
            and proof['method'] != proof['caller'] and proof['PCs'] == sorted(set(proof['PCs']))
            and proof['PCs'] and all(type(pc) is int and 0 <= pc < 65535 for pc in proof['PCs'])
            and all(re.fullmatch('[a-f0-9]{64}', proof[k]) for k in (
                'class_sha256', 'caller_sha256', 'caller_code_sha256')), 'Invalid monitor query identity')
    return proof['method'], proof['class_id']


def install(selection, diagnostics, proof, receipt):
    uid, _ = checked(proof)
    label = f'boom_m{uid}'
    pending = selection['unprovided_diagnostic_symbols']
    providers = selection['selected_runtime_provider_natives']
    require(pending.count(label) == 1 and str(uid) not in providers and str(uid) not in selection['selected_methods'],
            'Unexpected duplicate Thread native')
    after, undo = Z.retire(diagnostics, [label], factories=set(), allowed_missing=set())
    require(Z.restore(after, undo) == diagnostics and [(r['symbol'], r['row']) for r in undo['retired']]
            == [(label, proof['diagnostic_row'])], 'Wrong holdsLock diagnostic retirement')
    row = dict(proof, family='Thread_holdsLock', qualified_Source=receipt)
    current = dict(selection, selected_runtime_provider_natives={**providers, str(uid): row},
                   unprovided_diagnostic_symbols=[s for s in pending if s != label])
    delta = A.source_difference(selection, current)
    require(delta['source_map_added_counts']['selected_runtime_provider_natives'] == 1
            and not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['removed_diagnostic_symbols'] == [label], 'Changed unrelated method or class')
    return current, after, undo, delta


# Context, Java argument slots, address of the heap cell, operation number.
# Use the same registry lock and platform thread ID as boom_monitor_enter and
# boom_monitor_exit. The lock protects traversal even when another thread drops
# its last acquisition and immediately reuses the monitor node.
CODE = f""".code
PUBLIC {SERVICE}
{SERVICE} PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 xor eax,eax
 mov rdi,rcx
 test rcx,rcx
 jz thl_done
 cmp DWORD PTR [rcx],0
 jne thl_done
 test r9d,r9d
 jnz thl_invalid
 test rdx,rdx
 jz thl_invalid
 mov rsi,QWORD PTR [rdx]
 test rsi,rsi
 jz thl_null
 test r8,r8
 jz thl_invalid
 mov rbx,QWORD PTR [r8]
 mov rcx,rbx
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz thl_invalid
 cmp DWORD PTR [rbx+108],1
 jne thl_invalid
 call GetCurrentThreadId
 mov r8d,eax
thl_lock:
 mov eax,1
 xchg DWORD PTR [rbx+104],eax
 test eax,eax
 jz thl_locked
thl_spin:
 pause
 cmp DWORD PTR [rbx+104],0
 jne thl_spin
 jmp thl_lock
thl_locked:
 mov rdx,QWORD PTR [rbx+96]
thl_find:
 test rdx,rdx
 jz thl_unlock
 cmp QWORD PTR [rdx],rsi
 je thl_found
 mov rdx,QWORD PTR [rdx+8]
 jmp thl_find
thl_found:
 cmp DWORD PTR [rdx+16],r8d
 jne thl_unlock
 cmp DWORD PTR [rdx+20],0
 je thl_inconsistent
 mov eax,1
thl_unlock:
 mov DWORD PTR [rbx+104],0
 jmp thl_done
thl_inconsistent:
 mov DWORD PTR [rbx+104],0
thl_invalid:
 mov DWORD PTR [rdi],7
 xor eax,eax
 jmp thl_done
thl_null:
 mov DWORD PTR [rdi],4
thl_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
{SERVICE} ENDP
"""


def adapter_unit(proof):
    uid, cid = checked(proof)
    data = [f'boom_class{cid}', POOL, 'boom_trace_pool', f'boom_trace_method{uid}']
    procs = ['boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', 'boom_heap_contains', 'GetCurrentThreadId']
    return ('option casemap:none\n' + ''.join(f'EXTERN {key}:BYTE\n' for key in data)
            + ''.join(f'EXTERN {key}:PROC\n' for key in procs) + CODE
            + f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n'
            + R.native_adapter(uid, cid, POOL, SERVICE, 0) + 'END\n')


def symbols(proof):
    uid, cid = checked(proof)
    return {f'boom_m{uid}', f'boom_m{uid}_native', f'boom_class{cid}', f'boom_trace_method{uid}',
            POOL, SERVICE, 'GetCurrentThreadId', 'boom_heap_contains', 'boom_class_ensure32',
            'boom_trace_pool', 'boom_trace_enter', 'boom_trace_leave'}


def verify(image, addresses, proof):
    uid, _ = checked(proof)
    require(symbols(proof) <= addresses.keys(), 'Missing holdsLock imports')
    frames = {start: end for start, end, _ in image.frames}

    def target(at):
        return at + 4 + struct.unpack('<i', image.at(at, 4))[0]

    def call(name, callee):
        start = addresses[name]
        require(start in frames and image.virtual_section(start, frames[start] - start)['flags'] & 0xa0000000
                == 0x20000000, 'Expected executable monitor query frame')
        data = image.at(start, frames[start] - start)
        sites = [start + i for i in range(len(data) - 4)
                 if data[i] == 0xe8 and target(start + i + 1) == addresses[callee]]
        require(len(sites) == 1, 'Missing or repeated monitor service call')
        return sites[0]

    entry = f'boom_m{uid}'
    native = addresses[entry + '_native']
    code = image.at(native, 18)
    require(code[:3] == b'\x4c\x8d\x05' and target(native + 3) == addresses[POOL]
            and code[7:14] == b'\x41\xb9\0\0\0\0\xe9' and target(native + 14) == addresses[SERVICE],
            'Different monitor adapter or heap cell')
    calls = [call(entry, name) for name in ('boom_class_ensure32', 'boom_trace_enter', entry + '_native',
                                           'boom_trace_leave')]
    contains, thread = call(SERVICE, 'boom_heap_contains'), call(SERVICE, 'GetCurrentThreadId')
    require(calls == sorted(set(calls)) and contains < thread, 'Unexpected monitor query call order')
    return dict(verified=True, method=uid, adapter_calls=calls, heap_check=contains, thread_id=thread,
                execution_inferred=False)
