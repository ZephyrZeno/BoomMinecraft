; The shared Native.invokeInt owner has already checked Function, peer,
; calling convention, the Java library name and exact Ole32 identity.
.const
jcs_symbol BYTE "CoInitializeSecurity",0
JCS_LENGTH EQU ($ - jcs_symbol - 1)
.data
ALIGN 8
PUBLIC boom_jna_com_process_report
boom_jna_com_process_report DWORD 050434E4Ah,1,64,1
jcs_requests DWORD 0
jcs_completed DWORD 0
jcs_invalid DWORD 0
jcs_unsupported DWORD 0
jcs_thread DWORD 0
jcs_last_hresult DWORD 0
jcs_count DWORD 0
jcs_level DWORD 0
jcs_impersonation DWORD 0
jcs_capabilities DWORD 0
jcs_failed DWORD 0
jcs_too_late DWORD 0
.code

; RAX is the checked UTF-16 function name. Preserve both operands for
; CoInitializeEx when the length belongs to that branch.
JCS_SELECT MACRO
 LOCAL other_name, next_unit
 cmp edx,JCS_LENGTH
 jne other_name
 lea rdi,jcs_symbol
 xor ecx,ecx
next_unit:
 movzx edx,BYTE PTR [rdi+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JCS_LENGTH
 jb next_unit
 mov rsi,[rsi+24]
 lea rcx,[jsl_names+8+48*(JCO_OLE_INDEX-1)]
 jmp jii_check_module
other_name:
ENDM

JCS_DISPATCH MACRO
 LOCAL other_symbol
 lea rax,jcs_symbol
 cmp rdi,rax
 jne other_symbol
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call jcs_invoke
 jmp jii_done
other_symbol:
ENDM

; Read a boxed Java int only after checking its exact runtime class.
JCS_INTEGER MACRO slot, value, dest
 mov rcx,[rsi+slot*8]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jcs_finish
 mov eax,[rax+JII_I32]
 cmp eax,value
 jne jcs_different
 mov DWORD PTR [rsp+dest],eax
ENDM

; The registered reader lives across the Win64 call. Never hold the SRW
; lock while calling COM. Re-entrancy shares the apartment admission flag.
jcs_invoke PROC PRIVATE FRAME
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
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov [rsp+72],r9
 mov r13,[rsp+192]
 mov DWORD PTR [rsp+80],0
 inc jcs_requests
 mov edi,20
 cmp jco_active,0
 jne jcs_release
 mov jco_active,1
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jcs_finish
 cmp jco_closed,0
 jne jcs_finish
 cmp jco_outstanding,0
 je jcs_finish
 mov [rsp+100],eax
 mov rcx,[rsp+72]
 lea rdx,jcs_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r12
 jne jcs_finish
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jcs_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jcs_finish
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jcs_different
 cmp DWORD PTR [rsi-20],9
 jne jcs_different
 cmp QWORD PTR [rsi-16],72
 jne jcs_finish
 mov rax,[rsi]
 or rax,[rsi+16]
 or rax,[rsi+24]
 or rax,[rsi+48]
 or rax,[rsi+64]
 jnz jcs_different
 JCS_INTEGER 1,-1,84
 JCS_INTEGER 4,0,88
 JCS_INTEGER 5,3,92
 JCS_INTEGER 7,0,96
 ; Win64 stack arguments 5 through 9. No Java pointers cross the ABI.
 mov eax,[rsp+88]
 mov [rsp+32],rax
 mov eax,[rsp+92]
 mov [rsp+40],rax
 mov QWORD PTR [rsp+48],0
 mov eax,[rsp+96]
 mov [rsp+56],rax
 mov QWORD PTR [rsp+64],0
 xor ecx,ecx
 mov edx,[rsp+84]
 xor r8d,r8d
 xor r9d,r9d
 call CoInitializeSecurity
 mov [rsp+80],eax
 xor edi,edi
 jmp jcs_finish
jcs_different:
 mov edi,20
jcs_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jco_active,0
jcs_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jcs_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jcs_record:
 test edi,edi
 jnz jcs_rejection
 inc jcs_completed
 mov eax,[rsp+100]
 mov jcs_thread,eax
 mov eax,[rsp+84]
 mov jcs_count,eax
 mov eax,[rsp+88]
 mov jcs_level,eax
 mov eax,[rsp+92]
 mov jcs_impersonation,eax
 mov eax,[rsp+96]
 mov jcs_capabilities,eax
 mov eax,[rsp+80]
 mov jcs_last_hresult,eax
 test eax,eax
 jns jcs_return
 inc jcs_failed
 cmp eax,80010119h
 jne jcs_return
 inc jcs_too_late
 jmp jcs_return
jcs_rejection:
 cmp edi,7
 jne jcs_other
 inc jcs_invalid
 jmp jcs_publish
jcs_other:
 inc jcs_unsupported
jcs_publish:
 cmp DWORD PTR [rbx],0
 jne jcs_return
 cmp QWORD PTR [rbx+16],0
 jne jcs_return
 mov [rbx],edi
jcs_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+80]
 add rsp,112
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jcs_invoke ENDP
