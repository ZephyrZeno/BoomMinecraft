; Extend the checked Ole32 branch before CoInitializeSecurity selection.
.const
jwl_symbol BYTE "CoCreateInstance",0
JWL_LENGTH EQU ($ - jwl_symbol - 1)
.code
JWL_SELECT MACRO
 LOCAL other_name, next_unit
 cmp edx,JWL_LENGTH
 jne other_name
 lea rdi,jwl_symbol
 xor ecx,ecx
next_unit:
 movzx edx,BYTE PTR [rdi+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JWL_LENGTH
 jb next_unit
 mov rsi,[rsi+24]
 lea rcx,[jsl_names+8+48*(JCO_OLE_INDEX-1)]
 jmp jii_check_module
other_name:
ENDM

JWL_DISPATCH MACRO
 LOCAL other_symbol
 lea rax,jwl_symbol
 cmp rdi,rax
 jne other_symbol
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call jwl_invoke
 jmp jii_done
other_symbol:
ENDM

JWL_ARGUMENT MACRO slot, layout, nbytes, dest
 mov rcx,[rsi+slot*8]
 lea rdx,layout
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwl_finish
 cmp QWORD PTR [rax+JII_BYTES],nbytes
 jne jwl_other_shape
 mov rax,[rax+JII_ADDRESS]
 test rax,rax
 jz jwl_finish
 mov [rsp+dest],rax
ENDM

; The caller has acquired the library lock and a reader on this module.
; The reader remains registered while COM runs without the SRW lock.
jwl_invoke PROC PRIVATE FRAME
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
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov [rsp+32],r9
 mov r13,[rsp+160]
 mov DWORD PTR [rsp+64],0
 inc jwl_requests
 mov edi,20
 cmp jco_active,0
 jne jwl_release
 mov jco_active,1
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,[rsp+32]
 lea rdx,jwl_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r12
 jne jwl_finish
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jwl_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jwl_finish
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jwl_other_shape
 cmp DWORD PTR [rsi-20],5
 jne jwl_other_shape
 cmp QWORD PTR [rsi-16],40
 jne jwl_finish
 cmp QWORD PTR [rsi+8],0
 jne jwl_other_shape
 mov rcx,[rsi+16]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwl_finish
 cmp DWORD PTR [rax+JII_I32],1
 jne jwl_other_shape
 JWL_ARGUMENT 0,JII_STRUCTURE,16,40
 JWL_ARGUMENT 3,JII_STRUCTURE,16,48
 JWL_ARGUMENT 4,JWL_MEMORY,8,56
 mov rcx,[rsp+40]
 mov rdx,[rsp+48]
 mov r8,[rsp+56]
 call jwl_create
 mov [rsp+64],eax
 mov edi,edx
 jmp jwl_finish
jwl_other_shape:
 mov edi,20
jwl_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jco_active,0
jwl_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jwl_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jwl_record:
 test edi,edi
 jnz jwl_reject
 inc jwl_completed
 jmp jwl_return
jwl_reject:
 cmp edi,7
 jne jwl_not_supported
 inc jwl_invalid
 jmp jwl_publish_error
jwl_not_supported:
 inc jwl_unsupported
jwl_publish_error:
 cmp DWORD PTR [rbx],0
 jne jwl_return
 cmp QWORD PTR [rbx+16],0
 jne jwl_return
 mov [rbx],edi
jwl_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+64]
 add rsp,80
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jwl_invoke ENDP
