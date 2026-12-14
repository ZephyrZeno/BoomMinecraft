; JNA Native.invokeLong(Context32, [Function, peer, flags, Object[]]).
; The generated JIL_* aliases bind the exact source layouts and array type.
; Only Kernel32.VerSetConditionMask(JIB)J has a verified signature here.
.data
ALIGN 8
PUBLIC boom_jna_invoke_long_report
boom_jna_invoke_long_report DWORD 04C494E4Ah,1,64,1
jil_requests DWORD 0
jil_completed DWORD 0
jil_invalid DWORD 0
jil_unsupported DWORD 0
jil_active DWORD 0
jil_peak DWORD 0
jil_type DWORD 0
jil_condition DWORD 0
jil_previous QWORD 0
jil_result QWORD 0
.const
jil_symbol BYTE "VerSetConditionMask",0
JIL_LENGTH EQU ($ - jil_symbol - 1)
.code

; Check heap membership before reading a header. R8 is the Context32.
jil_object PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rbx
 call boom_heap_contains
 test eax,eax
 jz jil_obj_done
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 call boom_object_check
jil_obj_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
jil_object ENDP

PUBLIC boom_jna_invoke_long_service
boom_jna_invoke_long_service PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jil_zero
 cmp DWORD PTR [rbx],0
 jne jil_zero
 cmp QWORD PTR [rbx+16],0
 jne jil_zero
 lock inc jil_requests
 lea rax,boom_jna_dispatch_module
 cmp rax,r8
 jne jil_bad
 cmp r9d,9
 jne jil_bad
 cmp DWORD PTR [rax],2
 jne jil_unknown
 cmp DWORD PTR [rax+4],10004h
 jne jil_unknown
 cmp QWORD PTR [rax+8],0
 je jil_unknown
 cmp DWORD PTR [rax+44],1
 jne jil_unknown
 test rdx,rdx
 jz jil_bad
 mov rsi,rdx
 mov rcx,[rsi]
 lea rdx,JIL_FUNCTION
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jil_bad
 mov rdi,rax
 mov r14,[rsi+8]
 test r14,r14
 jz jil_bad
 cmp r14,[rdi+JIL_PEER]
 jne jil_bad
 mov eax,[rsi+16]
 cmp eax,[rdi+JIL_FLAGS]
 jne jil_bad
 cmp eax,63
 jne jil_unknown
 mov rcx,[rdi+JIL_LIBRARY]
 lea rdx,JIL_NATIVE_LIBRARY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jil_bad
 mov r12,rax
 mov r13,[r12+JIL_HANDLE]
 test r13,r13
 jz jil_bad
 cmp r13,-1
 je jil_bad
 mov rcx,rbx
 mov rdx,[r12+JIL_LIBNAME]
 call jna_text
 test rax,rax
 jz jil_bad
 mov rcx,rax
 call jsl_match
 cmp eax,JIL_KERNEL_INDEX
 jne jil_unknown
 ; Compare the complete Java name to the fixed ASCII export.
 mov rcx,rbx
 mov rdx,[rdi+JIL_NAME]
 call jna_text
 test rax,rax
 jz jil_bad
 cmp edx,JIL_LENGTH
 jne jil_unknown
 lea r8,jil_symbol
 xor ecx,ecx
jil_name_check:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jil_unknown
 inc ecx
 cmp ecx,JIL_LENGTH
 jb jil_name_check

 mov rsi,[rsi+24]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jil_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jil_bad
 lea rcx,JIL_ARGS
 cmp rax,rcx
 jne jil_unknown
 cmp DWORD PTR [rsi-20],3
 jne jil_unknown
 cmp QWORD PTR [rsi-16],24
 jne jil_bad
 mov rcx,[rsi]
 lea rdx,JIL_LONG
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jil_bad
 mov rax,[rax]
 mov [rsp+32],rax
 mov rcx,[rsi+8]
 lea rdx,JIL_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jil_bad
 mov eax,[rax]
 mov [rsp+40],eax
 mov rcx,[rsi+16]
 lea rdx,JIL_BYTE
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jil_bad
 movzx eax,BYTE PTR [rax]
 mov [rsp+44],eax

 ; Only borrow a live reference owned by this JNA library table.
 lea rcx,[jsl_names+8+48*(JIL_KERNEL_INDEX-1)]
 call GetModuleHandleW
 cmp rax,r13
 jne jil_bad
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jil_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jil_find:
 cmp [rdx+rcx*8],r13
 je jil_borrow
 inc ecx
 cmp ecx,64
 jb jil_find
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jil_bad
jil_stopping:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jil_unknown
jil_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jil_active
 mov eax,jil_active
 cmp eax,jil_peak
 jbe jil_unlock
 mov jil_peak,eax
jil_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Never branch through a Java-supplied address. Check the peer against
 ; the OS export and use the named Win64 import with the verified ABI.
 mov rcx,r13
 lea rdx,jil_symbol
 call GetProcAddress
 xor edi,edi
 cmp rax,r14
 jne jil_release
 mov rcx,[rsp+32]
 mov edx,[rsp+40]
 mov r8d,[rsp+44]
 call VerSetConditionMask
 mov [rsp+48],rax
 inc edi
jil_release:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jil_active
 dec QWORD PTR [r15]
 jnz jil_finish
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jil_finish:
 test edi,edi
 jz jil_reject
 inc jil_completed
 mov eax,[rsp+40]
 mov jil_type,eax
 mov eax,[rsp+44]
 mov jil_condition,eax
 mov rax,[rsp+32]
 mov jil_previous,rax
 mov rax,[rsp+48]
 mov jil_result,rax
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rax,[rsp+48]
 jmp jil_done
jil_reject:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jil_bad:
 lock inc jil_invalid
 cmp DWORD PTR [rbx],0
 jne jil_zero
 cmp QWORD PTR [rbx+16],0
 jne jil_zero
 mov DWORD PTR [rbx],7
 jmp jil_zero
jil_unknown:
 lock inc jil_unsupported
 mov DWORD PTR [rbx],20
jil_zero:
 xor eax,eax
jil_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_invoke_long_service ENDP
