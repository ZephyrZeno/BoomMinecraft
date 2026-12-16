; Windows x64 Kernel32.GetNativeSystemInfo, via JNA Native.invokeVoid.
; JCU_SELECT clears the operation slot first. Only the full Kernel32
; name and exact export opt into this path. Other calls keep their policy.
.const
jsi_name BYTE "GetNativeSystemInfo",0
JSI_NAME_LENGTH EQU ($-jsi_name-1)
JSI_BYTES EQU 48

JSI_SELECT MACRO
 LOCAL other,compare
 cmp eax,JII_KERNEL_INDEX
 jne other
 mov rcx,rbx
 mov rdx,[rdi+JIL_NAME]
 call jna_text
 test rax,rax
 jz jbv_bad
 cmp edx,JSI_NAME_LENGTH
 jne jbv_unknown
 lea r8,jsi_name
 xor ecx,ecx
compare:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jbv_unknown
 inc ecx
 cmp ecx,JSI_NAME_LENGTH
 jb compare
 mov DWORD PTR [rsp+40],2
 lea rcx,[jsl_names+8+48*(JII_KERNEL_INDEX-1)]
 jmp jcu_check_module
other:
ENDM

JSI_DISPATCH MACRO
 LOCAL other
 cmp DWORD PTR [rsp+40],2
 jne other
 lock dec jbv_requests
 mov rcx,rbx
 mov rdx,[rsi+24]
 mov r8,r14
 mov r9,r13
 mov [rsp+32],r15
 call boom_jna_system_info
 jmp jbv_done
other:
ENDM

.data
ALIGN 8
PUBLIC boom_jna_system_info_report
boom_jna_system_info_report DWORD 049534A42h,1,64,JSI_BYTES
jsi_requests DWORD 0
jsi_completed DWORD 0
jsi_invalid DWORD 0
jsi_unsupported DWORD 0
jsi_resolved DWORD 0
jsi_acquired DWORD 0
jsi_retired DWORD 0
jsi_borrowed DWORD 0
jsi_released DWORD 0
jsi_calls DWORD 0
jsi_span_errors DWORD 0
jsi_release_errors DWORD 0

.code
; Context32, Object[], peer, module, pinned reader counter. Enter with
; jsl_lock exclusive. Retire the reader on every exit, including failures.
PUBLIC boom_jna_system_info
boom_jna_system_info PROC FRAME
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
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13,r8
 mov r12,r9
 mov r15,[rsp+256]
 inc jsi_requests
 inc jsi_acquired
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov r14d,7
 test r13,r13
 jz jsi_retire
 mov rcx,r12
 lea rdx,jsi_name
 call GetProcAddress
 cmp rax,r13
 jne jsi_retire
 lock inc jsi_resolved

 ; Verify both the actual argument vector and Structure$AutoAllocated
 ; before accessing its inherited Pointer.peer and Memory.size.
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jsi_retire
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rdx,JIL_ARGS
 cmp rax,rdx
 jne jsi_retire
 cmp DWORD PTR [rsi-20],1
 jne jsi_retire
 cmp QWORD PTR [rsi-16],8
 jne jsi_retire
 mov rcx,[rsi]
 lea rdx,JII_STRUCTURE
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jsi_retire
 mov r12,[rax+JII_ADDRESS]
 test r12,r12
 jz jsi_retire
 test r12b,7
 jnz jsi_retire
 mov r14d,20
 cmp QWORD PTR [rax+JII_BYTES],JSI_BYTES
 jne jsi_span_error

 ; A writable lease is mandatory. Check the owner-issued address,
 ; length and allocation identity before the fixed Win64 call.
 lea rdi,[rsp+32]
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rcx,[rsp+32]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],r12
 mov QWORD PTR [rcx+16],JSI_BYTES
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jsi_span_error
 lock inc jsi_borrowed
 test eax,eax
 jnz jsi_bad_lease
 cmp [rsp+72],r12
 jne jsi_bad_lease
 cmp QWORD PTR [rsp+120],JSI_BYTES
 jne jsi_bad_lease
 cmp QWORD PTR [rsp+88],0
 je jsi_bad_lease
 mov rcx,r12
 call GetNativeSystemInfo
 lock inc jsi_calls
 xor r14d,r14d
 jmp jsi_release
jsi_bad_lease:
 lock inc jsi_span_errors
jsi_release:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jsi_release_failed
 lock inc jsi_released
 jmp jsi_retire
jsi_release_failed:
 lock inc jsi_release_errors
 mov r14d,20
 jmp jsi_retire
jsi_span_error:
 lock inc jsi_span_errors
jsi_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jsi_retired
 dec jsl_busy
 dec QWORD PTR [r15]
 jnz jsi_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jsi_record:
 test r14d,r14d
 jnz jsi_error
 inc jsi_completed
 jmp jsi_unlock
jsi_error:
 cmp r14d,7
 jne jsi_refused
 inc jsi_invalid
 jmp jsi_fault
jsi_refused:
 inc jsi_unsupported
jsi_fault:
 cmp DWORD PTR [rbx],0
 jne jsi_unlock
 cmp QWORD PTR [rbx+16],0
 jne jsi_unlock
 mov DWORD PTR [rbx],r14d
jsi_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 xor eax,eax
 add rsp,160
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_system_info ENDP
