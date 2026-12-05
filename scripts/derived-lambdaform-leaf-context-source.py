"""Context32 boundary pass for source-emitted LF leaf methods.

Original bytecode, PC/reference maps and field instructions stay intact. Extra
frame tail space protects the first failure across trace cleanup. Incoming
errors and pending-only helper failures never reach a field dereference.
"""
import hashlib
import re


def require(value,message):
    if not value:raise ValueError(message)


def project(assembly,slot):
    text=assembly;edits=[];facts=[]
    def replace(before,after,role):
        nonlocal text
        require(text.count(before)==1,'Unique emitted leaf seam: '+role);at=text.index(before)
        edits.append(dict(offset=at,before=before,after=after,role=role));text=text[:at]+after+text[at+len(before):]
    for method in slot['methods']:
        uid=method['method_uid'];cid=slot['definition']['runtime_type_id'];name='boom_m'+str(uid);body=name+'_body'
        start=text.index(name+' PROC FRAME\n');end=text.index(name+' ENDP\n',start)+len(name+' ENDP\n');before=text[start:end]
        require('    sub rsp, 72\n'in before and 'call boom_class_ensure32\n'in before and 'call '+body+'\n'in before,'Normal original entry envelope required')
        def guards(label):return f'    mov r10, QWORD PTR [rsp+48]\n    cmp DWORD PTR [r10], 0\n    jne {label}\n    cmp QWORD PTR [r10+16], 0\n    jne {label}\n'
        after=f'''{name} PROC FRAME
    sub rsp, 72
    .allocstack 72
    .endprolog
    mov QWORD PTR [rsp+48], rcx
    mov QWORD PTR [rsp+56], rdx
    test rcx, rcx
    jz {name}_zero
'''+guards(name+'_zero')+f'''    lea rcx, boom_class{cid}
    mov rdx, QWORD PTR [rsp+48]
    call boom_class_ensure32
'''+guards(name+'_zero')+f'''    test eax, eax
    jnz {name}_zero
    mov rcx, QWORD PTR [rsp+48]
    mov rdx, QWORD PTR [rsp+56]
    call {body}
'''+guards(name+'_zero')+f'''    jmp {name}_exit
{name}_zero:
    xor eax, eax
{name}_exit:
    add rsp, 72
    ret
{name} ENDP
'''
        replace(before,after,'normal_entry_'+str(uid))
        start=text.index(body+' PROC FRAME\n');end=text.index(body+' ENDP\n',start)+len(body+' ENDP\n');before=text[start:end];after=before
        frames=re.findall(r'^    sub rsp, (\d+)$',before,re.M);require(len(frames)==1,'One original method frame required');frame=int(frames[0]);newframe=frame+48
        trace=re.findall(r'^    lea rdx, \[rsp\+(\d+)\]\n    lea r8, boom_trace_method'+str(uid)+r'$',before,re.M);require(len(trace)==1,'One source trace frame required');trace=int(trace[0])
        argv_offsets=re.findall(r'^    mov QWORD PTR \[rsp\+(\d+)\], rdx$',before,re.M)
        result_offsets=re.findall(r'^    mov QWORD PTR \[rsp\+(\d+)\], rax\n    lea rcx, boom_trace_pool$',before,re.M)
        require(len(argv_offsets)==len(result_offsets)==1,'Unique original argv/result slots required')
        arguments=int(argv_offsets[0]);result=int(result_offsets[0]);snapshot=frame;flag=frame+32
        anchor=f'    mov QWORD PTR [rsp+{arguments}], rdx\n';require(after.count(anchor)==1,'One original argv save')
        incoming=f'''    test rcx, rcx
    jz {body}_incoming_zero
    cmp DWORD PTR [rcx], 0
    jne {body}_incoming_zero
    cmp QWORD PTR [rcx+16], 0
    jne {body}_incoming_zero
'''
        if method['descriptor']!='()V':incoming+=f'    test rdx, rdx\n    jz {body}_bad_argv\n'
        after=after.replace(anchor,anchor+incoming,1)
        # Pending Throwable already has its original provenance; bypass VM-kind
        # materialization. Existing non-pending kind/PC handling remains intact.
        lines=[];helper_calls=[]
        for line in after.splitlines(keepends=True):
            lines.append(line);match=re.fullmatch(r'    call (boom_(?:trace_enter|runtime_cast|object_check|derived_class_literal\d+|m\d+))\n',line)
            if match:
                helper_calls.append(match[1]);lines.append(f'    mov r10, QWORD PTR [rsp+48]\n    cmp QWORD PTR [r10+16], 0\n    jne {body}_pending\n')
                if match[1]=='boom_trace_enter':
                    lines.append(f'    cmp DWORD PTR [r10], 0\n    je {body}_trace_status\n    mov eax, 1\n{body}_trace_status:\n')
        after=''.join(lines)
        anchor='    call boom_exception_materialize\n    xor eax, eax\n';require(after.count(anchor)==1,'One original exception materializer')
        after=after.replace(anchor,'    call boom_exception_materialize\n'+body+'_pending:\n    xor eax, eax\n',1)
        cleanup=f'''    mov QWORD PTR [rsp+{result}], rax
    lea rcx, boom_trace_pool
    lea rdx, [rsp+{trace}]
    mov r8, QWORD PTR [rsp+48]
    call boom_trace_leave
    mov rax, QWORD PTR [rsp+{result}]
    mov r10, QWORD PTR [rsp+48]
    dec DWORD PTR [r10+12]
    jmp {body}_exit
'''
        require(after.count(cleanup)==1,'Whole original trace cleanup required')
        save=''.join(f'    mov r11, QWORD PTR [r10+{off}]\n    mov QWORD PTR [rsp+{snapshot+off}], r11\n'for off in(0,8,16,24))
        restore=''.join(f'    mov r11, QWORD PTR [rsp+{snapshot+off}]\n    mov QWORD PTR [r10+{off}], r11\n'for off in(0,8,16,24))
        replacement=f'''    mov QWORD PTR [rsp+{result}], rax
    mov DWORD PTR [rsp+{flag}], 0
    mov r10, QWORD PTR [rsp+48]
    cmp DWORD PTR [r10], 0
    jne {body}_save_first
    cmp QWORD PTR [r10+16], 0
    je {body}_leave_trace
{body}_save_first:
    mov DWORD PTR [rsp+{flag}], 1
'''+save+f'''{body}_leave_trace:
    lea rcx, boom_trace_pool
    lea rdx, [rsp+{trace}]
    mov r8, QWORD PTR [rsp+48]
    call boom_trace_leave
    mov r10, QWORD PTR [rsp+48]
    cmp DWORD PTR [rsp+{flag}], 0
    je {body}_leave_checked
'''+restore+f'''{body}_leave_checked:
    dec DWORD PTR [r10+12]
    cmp DWORD PTR [r10], 0
    jne {body}_leave_failed
    cmp QWORD PTR [r10+16], 0
    jne {body}_leave_failed
    mov rax, QWORD PTR [rsp+{result}]
    jmp {body}_exit
{body}_leave_failed:
    xor eax, eax
    jmp {body}_exit
'''
        after=after.replace(cleanup,replacement,1)
        anchor=body+'_exit:\n';require(after.count(anchor)==1,'One original physical exit')
        bad=(f'{body}_bad_argv:\n    mov DWORD PTR [rcx], 7\n'if method['descriptor']!='()V'else'')
        after=after.replace(anchor,f'    jmp {body}_exit\n'+bad+f'{body}_incoming_zero:\n    xor eax, eax\n'+anchor,1)
        for op in('sub rsp, ','.allocstack ','add rsp, '):
            anchor='    '+op+str(frame)+'\n';require(after.count(anchor)==1,'One original frame dimension');after=after.replace(anchor,'    '+op+str(newframe)+'\n',1)
        replace(before,after,'body_Context_and_cleanup_'+str(uid))
        facts.append(dict(method_uid=uid,old_frame_bytes=frame,frame_bytes=newframe,first_failure_snapshot_offset=snapshot,snapshot_bytes=32,
            trace_frame_offset=trace,original_argv_offset=arguments,helper_calls=helper_calls,original_PC_reference_maps_unchanged=True))
    inverse=text
    for edit in reversed(edits):
        at=edit['offset'];require(inverse[at:at+len(edit['after'])]==edit['after'],'Complete Context-pass inverse offset')
        inverse=inverse[:at]+edit['before']+inverse[at+len(edit['after']):]
    require(inverse==assembly,'Complete original typed emitter source inverse')
    return text,dict(verified=True,methods=facts,edits=edits,original_assembly_SHA256=hashlib.sha256(assembly.encode()).hexdigest(),
        complete_original_Source_inverse=True,original_bytecode_and_GC_maps_unchanged=True,new_external_helpers=[],Native_executed=False,full_game_ready=False)
