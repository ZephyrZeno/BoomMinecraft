; Share the named Win64 void-call gate up to the checked library slot.
; Only Ole32.CoUninitialize with the original no-argument signature enters.
.const
jcu_symbol BYTE "CoUninitialize",0
JCU_LENGTH EQU ($-jcu_symbol-1)
JCU_SELECT MACRO
 LOCAL other,compare
 mov DWORD PTR [rsp+40],0
 cmp eax,JCO_OLE_INDEX
 jne other
 mov rcx,rbx
 mov rdx,[rdi+JIL_NAME]
 call jna_text
 test rax,rax
 jz jbv_bad
 cmp edx,JCU_LENGTH
 jne jbv_unknown
 lea r8,jcu_symbol
 xor ecx,ecx
compare:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jbv_unknown
 inc ecx
 cmp ecx,JCU_LENGTH
 jb compare
 mov DWORD PTR [rsp+40],1
 lea rcx,[jsl_names+8+48*(JCO_OLE_INDEX-1)]
 jmp jcu_check_module
other:
ENDM

JCU_DISPATCH MACRO
 LOCAL other
 cmp DWORD PTR [rsp+40],0
 je other
 lock dec jbv_requests
 mov rcx,rbx
 mov rdx,[rsi+24]
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call boom_jna_com_uninitialize
 jmp jbv_done
other:
ENDM

.data
ALIGN 8
PUBLIC boom_jna_com_uninitialize_report
boom_jna_com_uninitialize_report DWORD 055434E4Ah,1,64,1
jcu_requests DWORD 0
jcu_completed DWORD 0
jcu_invalid DWORD 0
jcu_unsupported DWORD 0
jcu_resolved DWORD 0
jcu_noargs DWORD 0
jcu_calls DWORD 0
jcu_thread DWORD 0
jcu_wrong_thread DWORD 0
jcu_inactive DWORD 0
jcu_busy DWORD 0
jcu_live DWORD 0
.code

; The caller has reserved jco_active under jsl_lock. No library lock is
; held while COM dispatches callbacks. Close only the requested level,
; leaving later CoInitializeEx calls and the final exit drain available.
jcu_balance PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 test eax,eax
 jz jcu_foreign
 cmp eax,jco_owner
 jne jcu_foreign
 cmp jco_active,1
 jne jcu_not_reserved
 cmp jco_closed,0
 jne jcu_not_open
 cmp jco_outstanding,0
 je jcu_not_open
 cmp jco_outstanding,1
 jne jcu_balance_one
 ; Never tear down the last apartment reference under a live owner.
 mov rdx,jwg_head
 or rdx,jwn_head
 or rdx,jqx_head
 or rdx,jwc_head
 or rdx,jwl_head
 jnz jcu_in_use
 mov edx,jwg_live
 or edx,jwn_live
 or edx,jqx_live
 or edx,jwc_live
 or edx,jwl_live
 jnz jcu_in_use
jcu_balance_one:
 mov jcu_thread,eax
 dec jco_outstanding
 call CoUninitialize
 inc jco_uninitialized
 inc jcu_calls
 xor eax,eax
 jmp jcu_balanced
jcu_foreign:
 inc jcu_wrong_thread
 jmp jcu_refuse
jcu_not_reserved:
 inc jcu_busy
 jmp jcu_refuse
jcu_not_open:
 inc jcu_inactive
 jmp jcu_refuse
jcu_in_use:
 inc jcu_live
jcu_refuse:
 mov eax,20
jcu_balanced:
 add rsp,40
 ret
jcu_balance ENDP

IFNDEF JCU_OWNER_TEST
; RCX Context32, RDX Object[], R8 checked peer, R9 slot handle, fifth
; argument the pinned reader counter. Arrive with jsl_lock exclusive.
PUBLIC boom_jna_com_uninitialize
boom_jna_com_uninitialize PROC FRAME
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
 mov r13,[rsp+128]
 mov [rsp+32],r9
 inc jcu_requests
 mov edi,20
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jcu_wrong_owner
 cmp jco_active,0
 jne jcu_reentry
 mov jco_active,1
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,[rsp+32]
 lea rdx,jcu_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r12
 jne jcu_retire
 inc jcu_resolved
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jcu_retire
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jcu_retire
 lea rcx,JIL_ARGS
 cmp rax,rcx
 jne jcu_retire
 cmp DWORD PTR [rsi-20],0
 jne jcu_retire
 cmp QWORD PTR [rsi-16],0
 jne jcu_retire
 inc jcu_noargs
 call jcu_balance
 mov edi,eax
jcu_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jco_active,0
 jmp jcu_release
jcu_wrong_owner:
 inc jcu_wrong_thread
 jmp jcu_release
jcu_reentry:
 inc jcu_busy
jcu_release:
 dec jsl_busy
 dec QWORD PTR [r13]
 jnz jcu_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jcu_record:
 test edi,edi
 jnz jcu_error
 inc jcu_completed
 jmp jcu_unlock
jcu_error:
 cmp edi,7
 jne jcu_unsupported_call
 inc jcu_invalid
 jmp jcu_fault
jcu_unsupported_call:
 inc jcu_unsupported
jcu_fault:
 cmp DWORD PTR [rbx],0
 jne jcu_unlock
 cmp QWORD PTR [rbx+16],0
 jne jcu_unlock
 mov DWORD PTR [rbx],edi
jcu_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 xor eax,eax
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_com_uninitialize ENDP
ENDIF
