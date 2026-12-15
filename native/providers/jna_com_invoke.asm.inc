; Extend the existing Native.invokeInt adapter. Function, library, flags
; and peer have passed the common checks. Select one exact Ole32 symbol
; before the original shared module handle and reader checks.
.const
jco_symbol BYTE "CoInitializeEx",0
JCO_LENGTH EQU ($ - jco_symbol - 1)
.code
JCO_SELECT MACRO
 LOCAL other_library, next_char
 cmp eax,JCO_OLE_INDEX
 jne other_library
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 cmp edx,JCO_LENGTH
 jne jii_unknown
 lea rdi,jco_symbol
 xor ecx,ecx
next_char:
 movzx edx,BYTE PTR [rdi+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JCO_LENGTH
 jb next_char
 mov rsi,[rsi+24]
 lea rcx,[jsl_names+8+48*(JCO_OLE_INDEX-1)]
 jmp jii_check_module
other_library:
ENDM

JCO_DISPATCH MACRO
 LOCAL other_symbol
 lea rax,jco_symbol
 cmp rdi,rax
 jne other_symbol
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call jco_invoke
 jmp jii_done
other_symbol:
ENDM

; Enter holding jsl_lock and a reader on the verified module slot.
; Only the owning thread may call COM. Release the SRW lock first.
jco_invoke PROC PRIVATE FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov [rsp+32],r9
 mov r13,[rsp+128]
 mov DWORD PTR [rsp+40],0
 inc jco_requests
 mov edi,20
 cmp jco_active,0
 jne jco_release
 mov jco_active,1
 mov jco_peak,1
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,[rsp+32]
 lea rdx,jco_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r12
 jne jco_finish
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jco_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jco_finish
 mov edi,20
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jco_finish
 cmp DWORD PTR [rsi-20],2
 jne jco_finish
 mov edi,7
 cmp QWORD PTR [rsi-16],16
 jne jco_finish
 cmp QWORD PTR [rsi],0
 jne jco_finish
 mov rcx,[rsi+8]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jco_finish
 mov ecx,[rax+JII_I32]
 call jco_initialize
 mov edi,edx
 mov [rsp+40],eax
jco_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jco_active,0
jco_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jco_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jco_record:
 test edi,edi
 jz jco_return
 cmp edi,7
 jne jco_unsupported_call
 inc jco_invalid
 jmp jco_publish
jco_unsupported_call:
 inc jco_unsupported
jco_publish:
 cmp DWORD PTR [rbx],0
 jne jco_return
 cmp QWORD PTR [rbx+16],0
 jne jco_return
 mov [rbx],edi
jco_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+40]
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jco_invoke ENDP
