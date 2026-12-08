"""Read actual definition state after the unchanged original game call returns."""


def need(value, message):
    if not value: raise ValueError(message)


def project_entry(previous):
    before = ' call boom_vm_call_game_main\n test eax,eax\n'
    after = (' call boom_vm_call_game_main\n mov QWORD PTR [boom_named_structure_main_result],rax\n'
             ' call boom_named_structure_observe\n mov rax,QWORD PTR [boom_named_structure_main_result]\n test eax,eax\n')
    imports = 'EXTERN boom_named_structure_main_result:QWORD\nEXTERN boom_named_structure_observe:PROC\n'
    need(previous.count(before) == previous.count('option casemap:none\n') == 1, 'Exact original game call boundary required')
    text = previous.replace('option casemap:none\n', 'option casemap:none\n' + imports, 1).replace(before, after, 1)
    need(text.replace(after, before, 1).replace(imports, '', 1) == previous, 'Complete actual entry Source inverse')
    return text, dict(verified=True, before=before, after=after, imports=imports, original_game_call_preserved=True,
                      original_game_return_preserved=True, original_Context_writes=False, definition_helper_calls=0)


def assembly(rows):
    need([r['class_id'] for r in rows] == [116048, 5222, 4761, 4770], 'Exact generated and original parent rows')
    text = '''option casemap:none
EXTERN boom_vm_entry_context:BYTE
EXTERN boom_java_class_roots:BYTE
EXTERN boom_class_loading_pool:BYTE
EXTERN boom_class_loading_entries:BYTE
EXTERN boom_class_definition_rows:BYTE
EXTERN boom_class116048:BYTE
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
.data?
ALIGN 8
PUBLIC boom_named_structure_main_result
boom_named_structure_main_result QWORD ?
named_structure_report BYTE 192 DUP(?)
.const
named_structure_name WORD ''' + ','.join(str(ord(c)) for c in 'named-structure-definition.bin') + ',0\n'
    text += '''.code
PUBLIC boom_named_structure_observe
boom_named_structure_observe PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,72
 .allocstack 72
 .endprolog
 lea rbx,named_structure_report
 mov DWORD PTR [rbx],04644534Eh
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],192
 mov DWORD PTR [rbx+12],1
 lea r10,boom_vm_entry_context
 xor ecx,ecx
nsd_before:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+16],rax
 add ecx,8
 cmp ecx,32
 jb nsd_before
 lea r10,boom_java_class_roots
 mov rax,QWORD PTR [r10+116048*8]
 mov QWORD PTR [rbx+80],rax
 lea r10,boom_class_loading_entries
'''
    for i, row in enumerate(rows):
        text += f' mov eax,DWORD PTR [r10+{row["name_id"]}*4]\n mov DWORD PTR [rbx+{88+i*8}],eax\n'
        text += f' lea r11,boom_class_definition_rows\n mov eax,DWORD PTR [r11+{row["name_id"]}*32+20]\n mov DWORD PTR [rbx+{92+i*8}],eax\n'
    text += ''' lea r10,boom_class116048
 mov eax,DWORD PTR [r10+8]
 mov DWORD PTR [rbx+120],eax
 lea r10,boom_class_loading_pool
 mov eax,DWORD PTR [r10+8]
 mov DWORD PTR [rbx+124],eax
 mov eax,DWORD PTR [r10+12]
 mov DWORD PTR [rbx+128],eax
 mov eax,DWORD PTR [r10+16]
 mov DWORD PTR [rbx+132],eax
 mov rax,QWORD PTR [r10+24]
 mov QWORD PTR [rbx+136],rax
 mov rax,QWORD PTR [boom_named_structure_main_result]
 mov QWORD PTR [rbx+144],rax
 lea r10,boom_vm_entry_context
 xor ecx,ecx
nsd_after:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+48],rax
 add ecx,8
 cmp ecx,32
 jb nsd_after
 lea rcx,named_structure_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je nsd_done
 mov rsi,rax
 mov rcx,rax
 mov rdx,rbx
 mov r8d,192
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,rsi
 call CloseHandle
nsd_done:
 add rsp,72
 pop rsi
 pop rbx
 ret
boom_named_structure_observe ENDP
END
'''
    return text
