; Win64. The generated constant records contain the original JNA Platform
; module names. Each is {stem units, filename units, WCHAR filename[20]}.
; Keep one OS reference per successful open, even for duplicate HMODULEs.
; No Java references are stored in the table. -1 is a reserved slot.
.data
ALIGN 8
jsl_lock QWORD 0
PUBLIC boom_jna_system_report
boom_jna_system_report DWORD 0424C4E4Ah,1,96,64
jsl_attempt DWORD 0
jsl_opened DWORD 0
jsl_closed DWORD 0
jsl_drained DWORD 0
jsl_rejected DWORD 0
jsl_load_errors DWORD 0
jsl_close_errors DWORD 0
jsl_live DWORD 0
jsl_peak DWORD 0
jsl_first_id DWORD 0
jsl_first_flags DWORD 0
jsl_last_id DWORD 0
jsl_last_flags DWORD 0
jsl_bad_flags DWORD 0
jsl_last_error DWORD 0
jsl_stopping DWORD 0
jsl_busy DWORD 0
jsl_drain_status DWORD 0
jsl_length DWORD 0
jsl_invalid_close DWORD 0
jsl_slots QWORD 64 DUP(0)
.const
jsl_failure WORD 74,78,65,32,108,105,98,114,97,114,121,32,110,111,116,32,102,111,117,110,100
.code
; RCX = checked UTF-16, EDX = units. Return the 1-based table index
; and the matching filename record in RDX. No prefix or suffix matching.
jsl_match PROC PRIVATE
 xor eax,eax
 lea r8,jsl_names
jsl_next:
 inc eax
 cmp edx,[r8]
 je jsl_length_ok
 cmp edx,[r8+4]
 jne jsl_skip
jsl_length_ok:
 xor r9d,r9d
jsl_compare:
 movzx r10d,WORD PTR [rcx+r9*2]
 lea r11d,[r10-65]
 cmp r11d,25
 ja jsl_folded
 add r10d,32
jsl_folded:
 cmp r10w,WORD PTR [r8+r9*2+8]
 jne jsl_skip
 inc r9d
 cmp r9d,edx
 jb jsl_compare
 mov rdx,r8
 ret
jsl_skip:
 add r8,48
 cmp eax,JSL_COUNT
 jb jsl_next
 xor eax,eax
 ret
jsl_match ENDP

; RCX Context32, RDX packed Java arguments, R8 source-bound module,
; R9D = 6 open(String, int) or 7 close(long).
PUBLIC boom_jna_system_service
boom_jna_system_service PROC FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,1152
 .allocstack 1152
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jsl_zero
 cmp DWORD PTR [rbx],0
 jne jsl_zero
 cmp QWORD PTR [rbx+16],0
 jne jsl_zero
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jsl_invalid
 cmp DWORD PTR [rax],2
 jne jsl_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jsl_unavailable
 cmp QWORD PTR [rax+8],0
 je jsl_unavailable
 cmp DWORD PTR [rax+44],1
 jne jsl_unavailable
 test rdx,rdx
 jz jsl_invalid
 mov r12,[rdx]
 cmp r9d,7
 je jsl_close
 cmp r9d,6
 jne jsl_invalid
 mov r13d,[rdx+8]
 mov r14d,-1
 xor r15d,r15d
 test r12,r12
 jz jsl_reserve
 mov rcx,rbx
 mov rdx,r12
 call jna_text
 test rax,rax
 jz jsl_zero
 mov r15d,edx
 mov rcx,rax
 call jsl_match
 mov r14d,eax
 mov r12,rdx
jsl_reserve:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jsl_busy_exit
 inc jsl_attempt
 mov jsl_last_flags,r13d
 mov jsl_last_id,r14d
 mov jsl_length,r15d
 cmp jsl_attempt,1
 jne jsl_flags
 mov jsl_first_id,r14d
 mov jsl_first_flags,r13d
jsl_flags:
 cmp r13d,-1
 je jsl_name
 test r13d,r13d
 jz jsl_name
 cmp r13d,8
 je jsl_name
 cmp r13d,800h
 je jsl_name
 inc jsl_bad_flags
 jmp jsl_busy_exit
jsl_name:
 test r14d,r14d
 jz jsl_unknown
 lea rsi,jsl_slots
 mov ecx,64
jsl_find_empty:
 cmp QWORD PTR [rsi],0
 je jsl_begin
 add rsi,8
 dec ecx
 jnz jsl_find_empty
 jmp jsl_busy_exit
jsl_begin:
 mov QWORD PTR [rsi],-1
 inc jsl_busy
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Run Windows loader callbacks without holding the table lock.
 cmp r14d,-1
 je jsl_current
 lea rcx,[rsp+64]
 mov edx,512
 call GetSystemDirectoryW
 test eax,eax
 jz jsl_load_failed
 cmp eax,512
 jae jsl_path_long
 lea rdi,[rsp+rax*2+64]
 cmp WORD PTR [rdi-2],92
 je jsl_append
 mov WORD PTR [rdi],92
 add rdi,2
jsl_append:
 mov ecx,[r12+4]
 inc ecx
 xor edx,edx
jsl_copy:
 mov ax,WORD PTR [r12+rdx*2+8]
 mov WORD PTR [rdi+rdx*2],ax
 inc edx
 cmp edx,ecx
 jb jsl_copy
 lea rcx,[rsp+64]
 xor edx,edx
 mov r8d,800h
 call LoadLibraryExW
 test rax,rax
 jz jsl_load_failed
 mov r12,rax
 jmp jsl_publish
jsl_current:
 ; Take a balanced reference to the current executable for open(null).
 xor ecx,ecx
 xor edx,edx
 lea r8,[rsp+48]
 call GetModuleHandleExW
 test eax,eax
 jz jsl_load_failed
 mov r12,[rsp+48]
jsl_publish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov [rsi],r12
 dec jsl_busy
 inc jsl_opened
 inc jsl_live
 mov eax,jsl_live
 cmp eax,jsl_peak
 jbe jsl_open_return
 mov jsl_peak,eax
jsl_open_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rax,r12
 jmp jsl_return
jsl_load_failed:
 call GetLastError
 mov r13d,eax
 jmp jsl_rollback
jsl_path_long:
 mov r13d,206
jsl_rollback:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jsl_last_error,r13d
 inc jsl_load_errors
 mov QWORD PTR [rsi],0
 dec jsl_busy
 jmp jsl_throw
jsl_unknown:
 inc jsl_rejected
jsl_throw:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,rbx
 lea rdx,jsl_failure
 mov r8d,21
 mov r9d,1
 call lib_throw
 jmp jsl_zero
jsl_close:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jsl_busy_exit
 test r12,r12
 jz jsl_missing
 cmp r12,-1
 je jsl_missing
 lea rsi,jsl_slots
 mov ecx,64
jsl_find_ref:
 cmp [rsi],r12
 je jsl_release
 add rsi,8
 dec ecx
 jnz jsl_find_ref
jsl_missing:
 inc jsl_invalid_close
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jsl_invalid
jsl_release:
 mov QWORD PTR [rsi],-1
 inc jsl_busy
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,r12
 call FreeLibrary
 test eax,eax
 jz jsl_release_failed
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov QWORD PTR [rsi],0
 dec jsl_busy
 dec jsl_live
 inc jsl_closed
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jsl_zero
jsl_release_failed:
 call GetLastError
 mov r13d,eax
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov [rsi],r12
 dec jsl_busy
 mov jsl_last_error,r13d
 inc jsl_close_errors
jsl_busy_exit:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jsl_unavailable:
 mov DWORD PTR [rbx],20
 jmp jsl_zero
jsl_invalid:
 mov DWORD PTR [rbx],7
jsl_zero:
 xor eax,eax
jsl_return:
 add rsp,1152
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_system_service ENDP

; VM shutdown runs after the thread join. A failed unload keeps its
; reference, so a later drain can retry without calling FreeLibrary twice.
PUBLIC boom_jna_system_drain
boom_jna_system_drain PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,2
 je jsl_drain_busy
 mov jsl_stopping,1
 cmp jsl_busy,0
 jne jsl_drain_busy
 mov jsl_stopping,2
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 lea rsi,jsl_slots
 mov edi,64
 xor ebx,ebx
jsl_drain_loop:
 mov rcx,[rsi]
 test rcx,rcx
 jz jsl_drain_next
 call FreeLibrary
 test eax,eax
 jz jsl_drain_error
 mov QWORD PTR [rsi],0
 inc jsl_drained
 dec jsl_live
 jmp jsl_drain_next
jsl_drain_error:
 call GetLastError
 test eax,eax
 jnz jsl_have_error
 mov eax,31
jsl_have_error:
 mov ebx,eax
 mov jsl_last_error,eax
 inc jsl_close_errors
jsl_drain_next:
 add rsi,8
 dec edi
 jnz jsl_drain_loop
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov jsl_stopping,1
 jmp jsl_drain_done
jsl_drain_busy:
 mov ebx,170
jsl_drain_done:
 mov jsl_drain_status,ebx
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,ebx
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_system_drain ENDP
