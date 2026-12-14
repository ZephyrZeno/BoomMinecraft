; Win64 JNA Native.findSymbol. Only references owned by jsl_slots
; participate. The OS function address is returned to Java unchanged.
.data
ALIGN 8
PUBLIC boom_jna_symbol_report
boom_jna_symbol_report DWORD 04D59534Ah,1,64,64
jsym_requests DWORD 0
jsym_hits DWORD 0
jsym_misses DWORD 0
jsym_active DWORD 0
jsym_peak DWORD 0
jsym_rejected DWORD 0
jsym_last_error DWORD 0
jsym_waits DWORD 0
jsym_wait_errors DWORD 0
jsym_empty DWORD 0
jsym_last_length DWORD 0
jsym_reserved DWORD 0
jsym_idle QWORD 0
jsym_readers QWORD 64 DUP(0)
.const
jsym_not_found WORD 74,78,65,32,115,121,109,98,111,108,32,110,111,116,32,102,111,117,110,100
.code

; RCX is a reserved slot in the closing path. Both caller and return
; own jsl_lock. No new lookup can borrow a slot marked as closing.
jsym_wait PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rax,jsl_slots
 sub rcx,rax
 lea rbx,jsym_readers
 add rbx,rcx
jsw_test:
 cmp QWORD PTR [rbx],0
 je jsw_ready
 inc jsym_waits
 lea rcx,jsym_idle
 lea rdx,jsl_lock
 mov r8d,-1
 xor r9d,r9d
 call SleepConditionVariableSRW
 test eax,eax
 jnz jsw_test
 call GetLastError
 mov jsym_last_error,eax
 inc jsym_wait_errors
 xor eax,eax
 jmp jsw_done
jsw_ready:
 mov eax,1
jsw_done:
 add rsp,32
 pop rbx
 ret
jsym_wait ENDP

; RCX Context32, RDX packed Java arguments [HMODULE, String],
; R8 registered JNA module, R9D operation 8.
PUBLIC boom_jna_symbol_service
boom_jna_symbol_service PROC FRAME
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
 sub rsp,1056
 .allocstack 1056
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jsy_zero
 cmp DWORD PTR [rbx],0
 jne jsy_zero
 cmp QWORD PTR [rbx+16],0
 jne jsy_zero
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jsy_invalid
 cmp r9d,8
 jne jsy_invalid
 cmp DWORD PTR [rax],2
 jne jsy_unsupported
 cmp DWORD PTR [rax+4],10004h
 jne jsy_unsupported
 cmp QWORD PTR [rax+8],0
 je jsy_unsupported
 cmp DWORD PTR [rax+44],1
 jne jsy_unsupported
 test rdx,rdx
 jz jsy_invalid
 mov rdi,[rdx]
 mov rdx,[rdx+8]
 call jna_text
 test rax,rax
 jz jsy_zero
 ; Windows export names in the original system calls are ASCII, with
 ; exact spelling. Never truncate or interpret an ordinal as a pointer.
 cmp edx,1023
 ja jsy_unsupported
 mov r12d,edx
 xor ecx,ecx
jsy_copy:
 cmp ecx,r12d
 jae jsy_complete
 movzx edx,WORD PTR [rax+rcx*2]
 cmp edx,127
 ja jsy_unsupported
 mov BYTE PTR [rsp+rcx+32],dl
 inc ecx
 jmp jsy_copy
jsy_complete:
 mov BYTE PTR [rsp+rcx+32],0
 ; An open(null) lookup requires JNA process-wide semantics. Keep
 ; it explicitly unsupported until module enumeration is implemented.
 xor ecx,ecx
 call GetModuleHandleW
 test rax,rax
 jz jsy_unsupported
 cmp rax,rdi
 je jsy_unsupported
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jsy_stopping
 test rdi,rdi
 jz jsy_foreign
 cmp rdi,-1
 je jsy_foreign
 lea rsi,jsl_slots
 xor ecx,ecx
jsy_find:
 cmp QWORD PTR [rsi+rcx*8],rdi
 je jsy_borrow
 inc ecx
 cmp ecx,64
 jb jsy_find
jsy_foreign:
 inc jsym_rejected
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jsy_invalid
jsy_stopping:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jsy_unsupported
jsy_borrow:
 lea rsi,jsym_readers
 lea rsi,[rsi+rcx*8]
 inc QWORD PTR [rsi]
 inc jsl_busy
 inc jsym_requests
 inc jsym_active
 mov eax,jsym_active
 cmp eax,jsym_peak
 jbe jsy_unlock
 mov jsym_peak,eax
jsy_unlock:
 mov jsym_last_length,r12d
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Loading a forwarded export must not run under the bookkeeping lock.
 xor r13d,r13d
 test r12d,r12d
 jz jsy_blank
 mov rcx,rdi
 lea rdx,[rsp+32]
 call GetProcAddress
 mov rdi,rax
 test rdi,rdi
 jnz jsy_release
 call GetLastError
 mov r13d,eax
 jmp jsy_release
jsy_blank:
 xor edi,edi
 mov r13d,127
jsy_release:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jsym_active
 dec QWORD PTR [rsi]
 jnz jsy_result
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jsy_result:
 test rdi,rdi
 jz jsy_miss
 inc jsym_hits
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rax,rdi
 jmp jsy_done
jsy_miss:
 inc jsym_misses
 mov jsym_last_error,r13d
 test r12d,r12d
 jnz jsy_throw
 inc jsym_empty
jsy_throw:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,rbx
 lea rdx,jsym_not_found
 mov r8d,20
 mov r9d,1
 call lib_throw
 jmp jsy_zero
jsy_invalid:
 mov DWORD PTR [rbx],7
 jmp jsy_zero
jsy_unsupported:
 mov DWORD PTR [rbx],20
jsy_zero:
 xor eax,eax
jsy_done:
 add rsp,1056
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_symbol_service ENDP
