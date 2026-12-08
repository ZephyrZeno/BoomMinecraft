"""ASM fixture using a separate Context after the original game call returns.

Every helper is the real VM definition service. No test transaction, Java
callback, loaded entry, PD, mirror or initialization state is substituted.
"""
from pathlib import Path


def need(value,message):
    if not value:raise ValueError(message)


def project_entry(previous):
    directives=[line for line in previous.splitlines(keepends=True)if line.lower()=='option casemap:none\n']
    marker=' call boom_vm_call_game_main\n test eax,eax\n'
    hook=' call boom_vm_call_game_main\n mov QWORD PTR [boom_boot_def_main_result],rax\n call boom_boot_def_fixture\n mov rax,QWORD PTR [boom_boot_def_main_result]\n test eax,eax\n'
    need(previous.count(marker)==1 and len(directives)==1,'Exact actual game call boundary required')
    imports='EXTERN boom_boot_def_main_result:QWORD\nEXTERN boom_boot_def_fixture:PROC\n'
    text=previous.replace(directives[0],directives[0]+imports,1).replace(marker,hook)
    need(text.replace(hook,marker,1).replace(imports,'',1)==previous,'Whole actual entry Source inverse')
    return text,dict(verified=True,complete_Source_inverse=True,previous_game_call_retained=True,
        return_value_preserved=True,separate_fixture_Context=True,original_Main_Context_writes=False,before=marker,after=hook,imports=imports)


def assembly(rows):
    need(len(rows)==6 and [r['class_id']for r in rows]==[4591,4434,5222,4761,4770,5222],
        'Original Object, Serializable, Proxy, Annotation, Retention and repeat Proxy required')
    text='''OPTION CASEMAP:NONE
EXTERN boom_vm_entry_context:BYTE
EXTERN boom_class_define_builtin_pool:BYTE
EXTERN boom_class_define_bootstrap_acquire:PROC
EXTERN boom_class_definition_rows:BYTE
EXTERN boom_class_loading_entries:BYTE
EXTERN boom_java_class_roots:BYTE
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
.data?
ALIGN 8
PUBLIC boom_boot_def_main_result
boom_boot_def_main_result QWORD ?
boot_def_context QWORD 4 DUP(?)
boot_def_report BYTE 512 DUP(?)
.const
ALIGN 8
boot_def_cases LABEL DWORD
'''
    text+=''.join(f' DWORD {r["class_id"]},{r["name_id"]}\n'for r in rows)
    text+='boot_def_name WORD '+','.join(str(ord(c))for c in 'bootstrap-definitions.bin')+',0\n'
    text+='''.code
PUBLIC boom_boot_def_fixture
boom_boot_def_fixture PROC FRAME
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
 lea rbx,boot_def_report
 mov DWORD PTR [rbx],042434446h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],512
 mov DWORD PTR [rbx+12],6
 lea r10,boom_vm_entry_context
 xor ecx,ecx
boot_def_before:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+16],rax
 add ecx,8
 cmp ecx,32
 jb boot_def_before
 xor r12d,r12d
 lea r13,[rbx+80]
boot_def_loop:
 lea rdi,boot_def_cases
 lea rdi,[rdi+r12*8]
 mov rax,QWORD PTR [rdi]
 mov QWORD PTR [r13],rax
 mov esi,DWORD PTR [rdi+4]
 mov eax,esi
 shl rax,5
 lea rdx,boom_class_definition_rows
 mov ecx,DWORD PTR [rdx+rax+20]
 mov DWORD PTR [r13+8],ecx
 lea rdx,boom_class_loading_entries
 mov ecx,DWORD PTR [rdx+rsi*4]
 mov DWORD PTR [r13+16],ecx
 mov rax,01234567800000000h
 mov QWORD PTR [boot_def_context],rax
 mov QWORD PTR [boot_def_context+8],033334444h
 mov QWORD PTR [boot_def_context+16],0
 mov rax,QWORD PTR [boom_vm_entry_context+24]
 mov QWORD PTR [boot_def_context+24],rax
 lea rcx,boot_def_context
 lea rdx,boom_class_define_builtin_pool
 mov r8d,DWORD PTR [rdi]
 xor r9d,r9d
 call boom_class_define_bootstrap_acquire
 mov QWORD PTR [r13+24],rax
 mov eax,DWORD PTR [rdi]
 lea rdx,boom_java_class_roots
 mov rax,QWORD PTR [rdx+rax*8]
 mov QWORD PTR [r13+32],rax
 mov eax,esi
 shl rax,5
 lea rdx,boom_class_definition_rows
 mov ecx,DWORD PTR [rdx+rax+20]
 mov DWORD PTR [r13+12],ecx
 lea rdx,boom_class_loading_entries
 mov ecx,DWORD PTR [rdx+rsi*4]
 mov DWORD PTR [r13+20],ecx
 mov rax,QWORD PTR [boot_def_context]
 mov QWORD PTR [r13+40],rax
 mov rax,QWORD PTR [boot_def_context+8]
 mov QWORD PTR [r13+48],rax
 mov rax,QWORD PTR [boot_def_context+16]
 mov QWORD PTR [r13+56],rax
 add r13,64
 inc r12d
 cmp r12d,6
 jb boot_def_loop
 lea r10,boom_vm_entry_context
 xor ecx,ecx
boot_def_after:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+48],rax
 add ecx,8
 cmp ecx,32
 jb boot_def_after
 lea rcx,boot_def_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je boot_def_done
 mov rsi,rax
 mov rcx,rax
 mov rdx,rbx
 mov r8d,512
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,rsi
 call CloseHandle
boot_def_done:
 add rsp,80
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_boot_def_fixture ENDP
END
'''
    return text
