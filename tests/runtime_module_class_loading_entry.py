"""Real VM service cases after the unchanged original game call.

No Java callback, Class root, PD, loading dictionary or transaction is replaced.
The fixture owns only its separate Context and binary report. Pending markers
test the incoming-error short circuit; they are not thrown Java exceptions.
"""


def need(value, message):
    if not value: raise ValueError(message)


def cases(name_id, name_capacity, other_name_id):
    need(type(name_id) is int and 0 <= name_id < name_capacity and
        type(other_name_id) is int and 0 <= other_name_id < name_capacity and other_name_id != name_id,
        'Actual target and different canonical names required')
    # loader, name, incoming kind, pending-marker flag, null-Core flag, expected kind, positive
    return [(1,name_id,0,0,0,0,1),(1,name_id,0,0,0,0,1),
        (0,name_id,0,0,0,20,0),(2,name_id,0,0,0,20,0),
        (1,other_name_id,0,0,0,20,0),(1,name_id,0,0,1,7,0),
        (1,name_capacity,0,0,0,7,0),(1,0xffffffff,0,0,0,7,0),
        (1,name_id,7,0,0,7,0),(1,name_id,0,1,0,0,0),
        (1,name_id,20,1,0,20,0),(1,name_id,0,0,0,0,1)]


def project_entry(previous):
    directives=[line for line in previous.splitlines(keepends=True)if line.lower()=='option casemap:none\n']
    before=' call boom_vm_call_game_main\n'
    after=before+' mov QWORD PTR [boom_jrt_fixture_main_result],rax\n call boom_jrt_fixture\n mov rax,QWORD PTR [boom_jrt_fixture_main_result]\n'
    declaration='EXTERN boom_jrt_fixture_main_result:QWORD\nEXTERN boom_jrt_fixture:PROC\n'
    need(len(directives)==1 and previous.count(before)==1 and 'boom_jrt_fixture'not in previous,
        'Exact unchanged original game-call boundary required')
    text=previous.replace(directives[0],directives[0]+declaration,1).replace(before,after,1)
    need(text.replace(after,before,1).replace(declaration,'',1)==previous,'Whole entry inverse required')
    return text,dict(verified=True,before=before,after=after,declaration=declaration,
        whole_Source_inverse=True,original_game_call_and_return_preserved=True,original_Context_writes=False)


def assembly(record, *, name_capacity, other_name_id):
    cid,nid=record['class_id'],record['name_id'];specs=cases(nid,name_capacity,other_name_id)
    need(record['defining_loader']==1 and record['module']>0 and record['policy']==1,
        'Actual qualified JRT definition required')
    total=80+96*len(specs);cell=name_capacity+nid
    text='''OPTION CASEMAP:NONE
EXTERN boom_vm_entry_context:BYTE
EXTERN boom_class_loading_pool:BYTE
EXTERN boom_runtime_module_class_find:PROC
EXTERN boom_class_definition_rows:BYTE
EXTERN boom_class_loading_entries:BYTE
EXTERN boom_java_class_roots:BYTE
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
.data?
ALIGN 8
PUBLIC boom_jrt_fixture_main_result
boom_jrt_fixture_main_result QWORD ?
jrt_fixture_context QWORD 4 DUP(?)
'''
    text+=f'jrt_fixture_report BYTE {total} DUP(?)\nEXTERN boom_class{cid}:BYTE\n.const\nALIGN 8\njrt_fixture_cases LABEL DWORD\n'
    text+=''.join(' DWORD '+','.join(map(str,row)) + ',0\n'for row in specs)
    text+='jrt_fixture_name WORD '+','.join(str(ord(ch))for ch in 'runtime-module-definitions.bin')+',0\n'
    text+='''.code
PUBLIC boom_jrt_fixture
boom_jrt_fixture PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,80
 .allocstack 80
 .endprolog
 lea rbx,jrt_fixture_report
 mov DWORD PTR [rbx],046444D52h
 mov DWORD PTR [rbx+4],1
'''
    text+=f' mov DWORD PTR [rbx+8],{total}\n mov DWORD PTR [rbx+12],{len(specs)}\n'
    text+=''' lea r10,boom_vm_entry_context
 xor ecx,ecx
jrt_fixture_original_before:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+16],rax
 add ecx,8
 cmp ecx,32
 jb jrt_fixture_original_before
 xor r12d,r12d
 lea r13,[rbx+80]
jrt_fixture_loop:
 lea rdi,jrt_fixture_cases
 mov eax,r12d
 shl rax,5
 add rdi,rax
 mov DWORD PTR [r13],r12d
 mov eax,DWORD PTR [rdi+20]
 mov DWORD PTR [r13+4],eax
 lea rdx,boom_class_definition_rows
'''
    text+=f' mov rax,QWORD PTR [rdx+{cell*32}]\n mov QWORD PTR [r13+8],rax\n'
    text+=f' mov eax,DWORD PTR [rdx+{cell*32+20}]\n mov DWORD PTR [r13+16],eax\n'
    text+=f' lea rdx,boom_class_loading_entries\n mov eax,DWORD PTR [rdx+{cell*4}]\n mov DWORD PTR [r13+24],eax\n'
    text+=f' mov eax,DWORD PTR [boom_class{cid}+8]\n mov DWORD PTR [r13+88],eax\n'
    text+=''' mov eax,DWORD PTR [rdi+8]
 mov DWORD PTR [jrt_fixture_context],eax
 mov DWORD PTR [jrt_fixture_context+4],1234
 mov DWORD PTR [jrt_fixture_context+8],5678
 mov DWORD PTR [jrt_fixture_context+12],9
 mov eax,DWORD PTR [rdi+12]
 mov QWORD PTR [jrt_fixture_context+16],rax
 mov rax,QWORD PTR [boom_vm_entry_context+24]
 mov QWORD PTR [jrt_fixture_context+24],rax
 lea rcx,jrt_fixture_context
 lea rdx,boom_class_loading_pool
 cmp DWORD PTR [rdi+16],0
 je jrt_fixture_Core_ready
 xor edx,edx
jrt_fixture_Core_ready:
 mov r8d,DWORD PTR [rdi]
 mov r9d,DWORD PTR [rdi+4]
 call boom_runtime_module_class_find
 mov QWORD PTR [r13+32],rax
 lea rdx,boom_java_class_roots
'''
    text+=f' mov rax,QWORD PTR [rdx+{cid*8}]\n mov QWORD PTR [r13+40],rax\n'
    text+=f' lea rdx,boom_class_definition_rows\n mov rax,QWORD PTR [rdx+{cell*32}]\n mov QWORD PTR [r13+48],rax\n'
    text+=f' mov eax,DWORD PTR [rdx+{cell*32+20}]\n mov DWORD PTR [r13+20],eax\n'
    text+=f' lea rdx,boom_class_loading_entries\n mov eax,DWORD PTR [rdx+{cell*4}]\n mov DWORD PTR [r13+28],eax\n'
    text+=f' mov eax,DWORD PTR [boom_class{cid}+8]\n mov DWORD PTR [r13+92],eax\n'
    text+=''' lea r10,jrt_fixture_context
 xor ecx,ecx
jrt_fixture_Context_after:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [r13+rcx+56],rax
 add ecx,8
 cmp ecx,32
 jb jrt_fixture_Context_after
 add r13,96
 inc r12d
'''
    text+=f' cmp r12d,{len(specs)}\n jb jrt_fixture_loop\n'
    text+=''' lea r10,boom_vm_entry_context
 xor ecx,ecx
jrt_fixture_original_after:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+48],rax
 add ecx,8
 cmp ecx,32
 jb jrt_fixture_original_after
 lea rcx,jrt_fixture_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je jrt_fixture_done
 mov rsi,rax
 mov rcx,rax
 mov rdx,rbx
'''
    text+=f' mov r8d,{total}\n'
    text+=''' lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,rsi
 call CloseHandle
jrt_fixture_done:
 add rsp,80
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jrt_fixture ENDP
END
'''
    return text
