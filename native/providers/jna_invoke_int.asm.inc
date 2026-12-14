; JNA Native.invokeInt(Function, peer, flags, Object[]) in the shared library owner.
; Only the observed Kernel32.VerifyVersionInfoW(OSVERSIONINFOEXW*,DWORD,DWORDLONG)
; ABI is supported. jil_object is the shared checked Java heap accessor.
JII_OS_SIZE EQU 284
JII_OLD_WIN_VERSION EQU 1150
.data
ALIGN 8
PUBLIC boom_jna_invoke_int_report
boom_jna_invoke_int_report DWORD 049494E4Ah,1,96,1
jii_requests DWORD 0
jii_completed DWORD 0
jii_invalid DWORD 0
jii_unsupported DWORD 0
jii_active DWORD 0
jii_peak DWORD 0
jii_true DWORD 0
jii_false DWORD 0
jii_size DWORD 0
jii_major DWORD 0
jii_minor DWORD 0
jii_sp DWORD 0
jii_conditions QWORD 0
jii_type DWORD 0
jii_result DWORD 0
jii_error DWORD 0
jii_failures DWORD 0
jii_failure_code DWORD 0
jii_reserved DWORD 0
.const
jii_symbol BYTE "VerifyVersionInfoW",0
JII_LENGTH EQU ($ - jii_symbol - 1)
.code

PUBLIC boom_jna_invoke_int_service
boom_jna_invoke_int_service PROC FRAME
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
 sub rsp,208
 .allocstack 208
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jii_zero
 cmp DWORD PTR [rbx],0
 jne jii_zero
 cmp QWORD PTR [rbx+16],0
 jne jii_zero
 lock inc jii_requests
 lea rax,boom_jna_dispatch_module
 cmp rax,r8
 jne jii_bad
 cmp r9d,10
 jne jii_bad
 cmp DWORD PTR [rax],2
 jne jii_unknown
 cmp DWORD PTR [rax+4],10004h
 jne jii_unknown
 cmp QWORD PTR [rax+8],0
 je jii_unknown
 cmp DWORD PTR [rax+44],1
 jne jii_unknown
 test rdx,rdx
 jz jii_bad
 mov rsi,rdx
 mov rcx,[rsi]
 lea rdx,JII_FUNCTION
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jii_bad
 mov rdi,rax
 mov r14,[rsi+8]
 test r14,r14
 jz jii_bad
 cmp r14,[rdi+JII_PEER]
 jne jii_bad
 mov eax,[rsi+16]
 cmp eax,[rdi+JII_FLAGS]
 jne jii_bad
 cmp eax,63
 jne jii_unknown
 mov rcx,[rdi+JII_LIBRARY]
 lea rdx,JII_NATIVE_LIBRARY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jii_bad
 mov r12,rax
 mov r13,[r12+JII_HANDLE]
 test r13,r13
 jz jii_bad
 cmp r13,-1
 je jii_bad
 mov rcx,rbx
 mov rdx,[r12+JII_LIBNAME]
 call jna_text
 test rax,rax
 jz jii_bad
 mov rcx,rax
 call jsl_match
 cmp eax,JII_KERNEL_INDEX
 jne jii_unknown
 ; Compare the complete Java name to the fixed ASCII export.
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 cmp edx,JII_LENGTH
 jne jii_unknown
 lea r8,jii_symbol
 xor ecx,ecx
jii_name_check:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,JII_LENGTH
 jb jii_name_check

 mov rsi,[rsi+24]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jii_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jii_bad
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jii_unknown
 cmp DWORD PTR [rsi-20],3
 jne jii_unknown
 cmp QWORD PTR [rsi-16],24
 jne jii_bad
 mov rcx,[rsi]
 lea rdx,JII_STRUCTURE
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jii_bad
 cmp QWORD PTR [rax+JII_BYTES],JII_OS_SIZE
 jne jii_unknown
 mov r12,[rax+JII_ADDRESS]
 test r12,r12
 jz jii_bad
 test r12b,3
 jnz jii_bad
 mov rcx,[rsi+8]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jii_bad
 mov eax,[rax+JII_I32]
 mov [rsp+160],eax
 mov rcx,[rsi+16]
 lea rdx,JII_LONG
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jii_bad
 mov rax,[rax+JII_I64]
 mov [rsp+168],rax

 ; Only borrow a live reference owned by this JNA library table.
 lea rcx,[jsl_names+8+48*(JII_KERNEL_INDEX-1)]
 call GetModuleHandleW
 cmp rax,r13
 jne jii_bad
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jii_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jii_find:
 cmp [rdx+rcx*8],r13
 je jii_borrow
 inc ecx
 cmp ecx,64
 jb jii_find
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jii_bad
jii_stopping:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jii_unknown
jii_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jii_active
 mov eax,jii_active
 cmp eax,jii_peak
 jbe jii_unlock
 mov jii_peak,eax
jii_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Never branch through a Java-supplied address. Check the peer against
 ; the OS export and use the named Win64 import with the verified ABI.
 mov rcx,r13
 lea rdx,jii_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r14
 jne jii_release

 ; Job128 lives at rsp+32. Hold both the module reader and the memory
 ; owner's read lease while the system consumes the caller's structure.
 lea rdi,[rsp+32]
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rcx,[rsp+32]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],r12
 mov QWORD PTR [rcx+16],JII_OS_SIZE
 mov DWORD PTR [rcx+68],1
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 mov edi,20
 cmp QWORD PTR [rsp+80],0
 je jii_release
 test eax,eax
 jnz jii_unpin
 cmp [rsp+72],r12
 jne jii_unpin
 cmp QWORD PTR [rsp+120],JII_OS_SIZE
 jne jii_unpin
 cmp QWORD PTR [rsp+88],0
 je jii_unpin
 mov edi,7
 cmp DWORD PTR [r12],JII_OS_SIZE
 jne jii_unpin
 mov eax,[r12+4]
 mov [rsp+176],eax
 mov eax,[r12+8]
 mov [rsp+180],eax
 movzx eax,WORD PTR [r12+276]
 mov [rsp+184],eax
 mov rcx,r12
 mov edx,[rsp+160]
 mov r8,[rsp+168]
 call VerifyVersionInfoW
 mov [rsp+188],eax
 mov DWORD PTR [rsp+192],0
 xor edi,edi
 test eax,eax
 jnz jii_unpin
 call GetLastError
 mov [rsp+192],eax
 cmp eax,JII_OLD_WIN_VERSION
 je jii_unpin
 mov edi,21
jii_unpin:
 ; Release even if the returned span was malformed or the OS call failed.
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jz jii_release
 mov edi,20
jii_release:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jii_active
 dec QWORD PTR [r15]
 jnz jii_finish
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jii_finish:
 test edi,edi
 jnz jii_reject
 inc jii_completed
 mov jii_size,JII_OS_SIZE
 mov eax,[rsp+176]
 mov jii_major,eax
 mov eax,[rsp+180]
 mov jii_minor,eax
 mov eax,[rsp+184]
 mov jii_sp,eax
 mov rax,[rsp+168]
 mov jii_conditions,rax
 mov eax,[rsp+160]
 mov jii_type,eax
 mov eax,[rsp+192]
 mov jii_error,eax
 mov eax,[rsp+188]
 mov jii_result,eax
 test eax,eax
 jz jii_no
 inc jii_true
 jmp jii_return
jii_no:
 inc jii_false
jii_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+188]
 jmp jii_done
jii_reject:
 cmp edi,21
 jne jii_reject_unlock
 inc jii_failures
 mov eax,[rsp+192]
 mov jii_failure_code,eax
jii_reject_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 cmp edi,20
 jae jii_unknown
jii_bad:
 lock inc jii_invalid
 cmp DWORD PTR [rbx],0
 jne jii_zero
 cmp QWORD PTR [rbx+16],0
 jne jii_zero
 mov DWORD PTR [rbx],7
 jmp jii_zero
jii_unknown:
 lock inc jii_unsupported
 mov DWORD PTR [rbx],20
jii_zero:
 xor eax,eax
jii_done:
 add rsp,208
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_invoke_int_service ENDP
