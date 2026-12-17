; Win64 Psapi.GetPerformanceInfo(PERFORMANCE_INFORMATION*, DWORD).
; JNA has checked Function, peer, call flags and the NativeLibrary object.
; The OS import below is fixed. A Java address is never a call target.
EXTERN GetPerformanceInfo:PROC
JPI_INDEX EQU 14
JPI_SIZE EQU 104

.const
jpi_name BYTE "GetPerformanceInfo",0
JPI_LENGTH EQU ($-jpi_name-1)

JPI_SELECT MACRO
 LOCAL other,compare
 cmp eax,JPI_INDEX
 jne other
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 cmp edx,JPI_LENGTH
 jne jii_unknown
 lea r8,jpi_name
 xor ecx,ecx
compare:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JPI_LENGTH
 jb compare
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,[rsi+24]
 mov r8,r14
 mov r9,r13
 call boom_jna_performance_info
 jmp jii_done
other:
ENDM

.data
ALIGN 8
PUBLIC boom_jna_performance_info_report
boom_jna_performance_info_report DWORD 049504A42h,1,80,JPI_SIZE
jpi_requests DWORD 0
jpi_completed DWORD 0
jpi_invalid DWORD 0
jpi_unsupported DWORD 0
jpi_resolved DWORD 0
jpi_acquired DWORD 0
jpi_retired DWORD 0
jpi_borrowed DWORD 0
jpi_released DWORD 0
jpi_calls DWORD 0
jpi_span_errors DWORD 0
jpi_release_errors DWORD 0
jpi_successes DWORD 0
jpi_failures DWORD 0
jpi_tls_errors DWORD 0
jpi_confirmed DWORD 0

.code
; Context32, Object[], Function.peer, NativeLibrary.handle.
; The module reader also protects the shared JNA error TLS slot from shutdown.
PUBLIC boom_jna_performance_info
boom_jna_performance_info PROC FRAME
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
 mov r14,r8
 mov r13,r9
 mov edi,7
 lock inc jpi_requests
 test r14,r14
 jz jpi_fault
 lea rcx,[jsl_names+8+48*(JPI_INDEX-1)]
 call GetModuleHandleW
 test rax,rax
 jz jpi_fault
 cmp rax,r13
 jne jpi_fault
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jpi_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jpi_find:
 cmp [rdx+rcx*8],r13
 je jpi_pin
 inc ecx
 cmp ecx,64
 jb jpi_find
 jmp jpi_unlock
jpi_stopping:
 mov edi,20
 jmp jpi_unlock
jpi_pin:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jpi_acquired
 cmp jpq_index,-1
 jne jpi_lookup
 call TlsAlloc
 cmp eax,-1
 je jpi_no_tls
 mov jpq_index,eax
 inc jpq_tls_created
jpi_lookup:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,r13
 lea rdx,jpi_name
 call GetProcAddress
 cmp rax,r14
 jne jpi_retire
 lock inc jpi_resolved

 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jpi_retire
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rdx,JII_ARGS
 cmp rax,rdx
 jne jpi_retire
 cmp DWORD PTR [rsi-20],2
 jne jpi_retire
 cmp QWORD PTR [rsi-16],16
 jne jpi_retire
 mov rcx,[rsi+8]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpi_retire
 cmp DWORD PTR [rax+JII_I32],JPI_SIZE
 jne jpi_span_error
 mov rcx,[rsi]
 lea rdx,JII_STRUCTURE
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpi_retire
 mov r12,[rax+JII_ADDRESS]
 test r12,r12
 jz jpi_retire
 test r12b,7
 jnz jpi_retire
 cmp QWORD PTR [rax+JII_BYTES],JPI_SIZE
 jne jpi_span_error

 ; Acquire a writable Job128 span. Return any token, even on validation errors.
 lea rdi,[rsp+32]
 xor eax,eax
 mov ecx,16
 rep stosq
 mov edi,20
 lea rcx,[rsp+32]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],r12
 mov QWORD PTR [rcx+16],JPI_SIZE
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jpi_span_error
 lock inc jpi_borrowed
 test eax,eax
 jnz jpi_bad_lease
 cmp [rsp+72],r12
 jne jpi_bad_lease
 cmp QWORD PTR [rsp+120],JPI_SIZE
 jne jpi_bad_lease
 cmp QWORD PTR [rsp+88],0
 je jpi_bad_lease

 mov rcx,r12
 mov edx,JPI_SIZE
 call GetPerformanceInfo
 mov r14d,eax
 test eax,eax
 jz jpi_os_failure
 lock inc jpi_successes
 ; Observe structure size and PageSize while the output is still leased.
 cmp DWORD PTR [r12],JPI_SIZE
 jne jpi_ok
 cmp QWORD PTR [r12+80],0
 je jpi_ok
 lock inc jpi_confirmed
jpi_ok:
 xor edx,edx
 jmp jpi_save
jpi_os_failure:
 call GetLastError
 mov edx,eax
 inc rdx
 lock inc jpi_failures
jpi_save:
 lock inc jpi_calls
 mov ecx,jpq_index
 call TlsSetValue
 test eax,eax
 jz jpi_tls_failure
 xor edi,edi
 jmp jpi_release
jpi_tls_failure:
 lock inc jpi_tls_errors
 jmp jpi_release
jpi_bad_lease:
 lock inc jpi_span_errors
jpi_release:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jpi_release_failed
 lock inc jpi_released
 jmp jpi_retire
jpi_release_failed:
 lock inc jpi_release_errors
 mov edi,20
 jmp jpi_retire
jpi_span_error:
 lock inc jpi_span_errors
 mov edi,20
jpi_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 jmp jpi_drop
jpi_no_tls:
 inc jpi_tls_errors
 mov edi,20
jpi_drop:
 inc jpi_retired
 dec jsl_busy
 dec QWORD PTR [r15]
 jnz jpi_unlock
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jpi_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 test edi,edi
 jnz jpi_fault
 lock inc jpi_completed
 mov eax,r14d
 jmp jpi_done
jpi_fault:
 cmp edi,7
 jne jpi_other
 lock inc jpi_invalid
 jmp jpi_context
jpi_other:
 lock inc jpi_unsupported
jpi_context:
 cmp DWORD PTR [rbx],0
 jne jpi_zero
 cmp QWORD PTR [rbx+16],0
 jne jpi_zero
 mov DWORD PTR [rbx],edi
jpi_zero:
 xor eax,eax
jpi_done:
 add rsp,160
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_performance_info ENDP
