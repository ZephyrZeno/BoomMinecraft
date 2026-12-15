; OleAuto.SysFreeString for references currently owned by the BSTR ledger.
; The DLL has a read lease for the entire call. Only a detached live node
; can supply a non-null pointer to the fixed Windows import.
.data
ALIGN 8
PUBLIC boom_jna_invoke_void_report
boom_jna_invoke_void_report DWORD 056494E4Ah,1,64,1
jbv_requests DWORD 0
jbv_completed DWORD 0
jbv_invalid DWORD 0
jbv_unsupported DWORD 0
jbv_calls DWORD 0
jbv_nonnull DWORD 0
jbv_nulls DWORD 0
jbv_unknown_pointer DWORD 0
jbv_busy DWORD 0
jbv_heap_errors DWORD 0
jbv_active DWORD 0
jbv_peak DWORD 0
.code

; RCX is a lookup key. Zero is the documented no-op input.
; EAX returns adapter status. Draining and WMI must not use a freed BSTR.
jbv_free PROC PRIVATE FRAME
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
 xor edi,edi
 test rcx,rcx
 jz jbv_null
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jbp_active,0
 jne jbv_busy_path
 lea rdx,jbp_head
 mov ecx,jbp_live
jbv_find_node:
 test ecx,ecx
 jz jbv_missing
 mov rsi,[rdx]
 test rsi,rsi
 jz jbv_missing
 cmp rbx,[rsi+8]
 je jbv_detach
 mov rdx,rsi
 dec ecx
 jmp jbv_find_node
jbv_detach:
 mov rax,[rsi]
 mov [rdx],rax
 dec jbp_live
 mov rbx,[rsi+8]
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,rbx
 call SysFreeString
 lock inc jbp_freed
 lock inc jbv_nonnull
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rsi
 call HeapFree
 test eax,eax
 jnz jbv_called
 lock inc jbv_heap_errors
 lock inc jbp_cleanup_errors
 mov edi,20
 jmp jbv_called
jbv_null:
 xor ecx,ecx
 call SysFreeString
 lock inc jbv_nulls
jbv_called:
 lock inc jbv_calls
 jmp jbv_free_done
jbv_busy_path:
 inc jbv_busy
 mov edi,20
 jmp jbv_rejected
jbv_missing:
 inc jbv_unknown_pointer
 mov edi,7
jbv_rejected:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jbv_free_done:
 mov eax,edi
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
jbv_free ENDP

IFNDEF JBV_OWNER_TEST
.const
jbv_symbol BYTE "SysFreeString",0
JBV_LENGTH EQU ($-jbv_symbol-1)
.code
; Context32 + [Function, peer, flags, Object[]]. No indirect native call
; is made through the Java-supplied pointer, even after the export matches.
PUBLIC boom_jna_invoke_void_service
boom_jna_invoke_void_service PROC FRAME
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
 jz jbv_zero
 cmp DWORD PTR [rbx],0
 jne jbv_zero
 cmp QWORD PTR [rbx+16],0
 jne jbv_zero
 lock inc jbv_requests
 lea rax,boom_jna_dispatch_module
 cmp rax,r8
 jne jbv_bad
 cmp r9d,13
 jne jbv_bad
 cmp DWORD PTR [rax],2
 jne jbv_unknown
 cmp DWORD PTR [rax+4],10004h
 jne jbv_unknown
 cmp QWORD PTR [rax+8],0
 je jbv_unknown
 cmp DWORD PTR [rax+44],1
 jne jbv_unknown
 test rdx,rdx
 jz jbv_bad
 mov rsi,rdx
 mov rcx,[rsi]
 lea rdx,JIL_FUNCTION
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbv_bad
 mov rdi,rax
 mov r14,[rsi+8]
 test r14,r14
 jz jbv_bad
 cmp r14,[rdi+JIL_PEER]
 jne jbv_bad
 mov eax,[rsi+16]
 cmp eax,[rdi+JIL_FLAGS]
 jne jbv_bad
 cmp eax,63
 jne jbv_unknown
 mov rcx,[rdi+JIL_LIBRARY]
 lea rdx,JIL_NATIVE_LIBRARY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbv_bad
 mov r12,rax
 mov r13,[r12+JIL_HANDLE]
 test r13,r13
 jz jbv_bad
 cmp r13,-1
 je jbv_bad
 mov rcx,rbx
 mov rdx,[r12+JIL_LIBNAME]
 call jna_text
 test rax,rax
 jz jbv_bad
 mov rcx,rax
 call jsl_match
 cmp eax,JBP_OLEAUT_INDEX
 jne jbv_unknown
 ; Compare the complete Java name to the fixed ASCII export.
 mov rcx,rbx
 mov rdx,[rdi+JIL_NAME]
 call jna_text
 test rax,rax
 jz jbv_bad
 cmp edx,JBV_LENGTH
 jne jbv_unknown
 lea r8,jbv_symbol
 xor ecx,ecx
jbv_name_check:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jbv_unknown
 inc ecx
 cmp ecx,JBV_LENGTH
 jb jbv_name_check

 mov rsi,[rsi+24]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jbv_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jbv_bad
 lea rcx,JIL_ARGS
 cmp rax,rcx
 jne jbv_unknown
 cmp DWORD PTR [rsi-20],1
 jne jbv_unknown
 cmp QWORD PTR [rsi-16],8
 jne jbv_bad
 mov rcx,[rsi]
 xor eax,eax
 mov [rsp+32],rax
 test rcx,rcx
 jz jbv_check_module
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbv_bad
 mov rax,[rax+JWC_PEER]
 mov [rsp+32],rax
jbv_check_module:
 ; Only borrow a live reference owned by this JNA library table.
 lea rcx,[jsl_names+8+48*(JBP_OLEAUT_INDEX-1)]
 call GetModuleHandleW
 cmp rax,r13
 jne jbv_bad
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jbv_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jbv_find:
 cmp [rdx+rcx*8],r13
 je jbv_borrow
 inc ecx
 cmp ecx,64
 jb jbv_find
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jbv_bad
jbv_stopping:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jbv_unknown
jbv_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jbv_active
 mov eax,jbv_active
 cmp eax,jbv_peak
 jbe jbv_unlock
 mov jbv_peak,eax
jbv_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Never branch through a Java-supplied address. Check the peer against
 ; the OS export and use the named Win64 import with the verified ABI.
 mov rcx,r13
 lea rdx,jbv_symbol
 call GetProcAddress
 mov edi,7
 cmp rax,r14
 jne jbv_release
 mov rcx,[rsp+32]
 call jbv_free
 mov edi,eax
jbv_release:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jbv_active
 dec QWORD PTR [r15]
 jnz jbv_finish
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jbv_finish:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 cmp edi,20
 je jbv_unknown
 test edi,edi
 jnz jbv_bad
 lock inc jbv_completed
 xor eax,eax
 jmp jbv_done
jbv_bad:
 lock inc jbv_invalid
 mov eax,7
 jmp jbv_fault
jbv_unknown:
 lock inc jbv_unsupported
 mov eax,20
jbv_fault:
 cmp DWORD PTR [rbx],0
 jne jbv_zero
 cmp QWORD PTR [rbx+16],0
 jne jbv_zero
 mov DWORD PTR [rbx],eax
jbv_zero:
 xor eax,eax
jbv_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_invoke_void_service ENDP
ENDIF
