; Win64 BSTRs owned by the linked JNA runtime. The output remains alive
; after the input lease ends. No application text or addresses are logged.
.data
ALIGN 8
PUBLIC boom_jna_invoke_pointer_report
boom_jna_invoke_pointer_report DWORD 050494E4Ah,1,96,1
jbp_requests DWORD 0
jbp_completed DWORD 0
jbp_invalid DWORD 0
jbp_unsupported DWORD 0
jbp_calls DWORD 0
jbp_nonnull DWORD 0
jbp_nulls DWORD 0
jbp_created DWORD 0
jbp_freed DWORD 0
jbp_live DWORD 0
jbp_borrowed DWORD 0
jbp_returned DWORD 0
jbp_span_errors DWORD 0
jbp_cleanup_errors DWORD 0
jbp_length_errors DWORD 0
jbp_active DWORD 0
jbp_peak DWORD 0
jbp_units DWORD 0
jbp_null_inputs DWORD 0
jbp_reserved DWORD 0
jbp_head QWORD 0
.code

; RCX = owned WCHAR input, RDX = size including space for a terminator.
; RAX = actual BSTR, EDX = Context kind. A Java null is the pair (0,0).
jbp_copy PROC PRIVATE FRAME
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
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rsi,rcx
 mov rdi,rdx
 xor ebx,ebx
 xor r12d,r12d
 test rsi,rsi
 jnz jbp_input
 test rdi,rdi
 jnz jbp_bad_span
 lock inc jbp_null_inputs
 xor ecx,ecx
 call SysAllocString
 lock inc jbp_calls
 test rax,rax
 jnz jbp_null_error
 jmp jbp_null_output
jbp_null_error:
 mov rbx,rax
 jmp jbp_bad_length
jbp_input:
 test rsi,1
 jnz jbp_bad_span
 test rdi,1
 jnz jbp_bad_span
 cmp rdi,2
 jb jbp_bad_span
 mov eax,0FFFFFFFEh
 cmp rdi,rax
 ja jbp_bad_span
 lea rdi,[rsp+32]
 mov ecx,16
 xor eax,eax
 rep stosq
 lea rcx,[rsp+32]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],rsi
 mov [rcx+16],rdx
 mov DWORD PTR [rcx+68],1
 mov DWORD PTR [rcx+72],8
 mov r13,rdx
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jbp_bad_span
 lock inc jbp_borrowed
 mov r12d,7
 test eax,eax
 jnz jbp_unpin
 cmp [rsp+72],rsi
 jne jbp_unpin
 cmp [rsp+120],r13
 jne jbp_unpin
 cmp QWORD PTR [rsp+88],0
 je jbp_unpin
 ; SysAllocString stops at the first NUL. Bound the scan to the lease.
 mov rcx,r13
 shr rcx,1
 mov rdi,rsi
 xor eax,eax
 repne scasw
 jne jbp_unpin
 sub rdi,rsi
 shr rdi,1
 dec edi
 mov rcx,rsi
 call SysAllocString
 mov rbx,rax
 lock inc jbp_calls
 xor r12d,r12d
jbp_unpin:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jbp_lost_pin
 lock inc jbp_returned
 test r12d,r12d
 jnz jbp_bad_span
 test rbx,rbx
 jz jbp_null_output
 mov rcx,rbx
 call SysStringLen
 cmp eax,edi
 jne jbp_bad_length
 ; One heap node owns one non-null BSTR. Do not publish it before
 ; bookkeeping succeeds. No Java references are retained by this list.
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8d,16
 call HeapAlloc
 test rax,rax
 jz jbp_no_node
 mov rsi,rax
 mov [rsi+8],rbx
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov rax,jbp_head
 mov [rsi],rax
 mov jbp_head,rsi
 inc jbp_created
 inc jbp_nonnull
 inc jbp_live
 add jbp_units,edi
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jbp_copy_done
jbp_bad_length:
 lock inc jbp_length_errors
 jmp jbp_no_node
jbp_lost_pin:
 lock inc jbp_cleanup_errors
jbp_no_node:
 mov r12d,20
 test rbx,rbx
 jz jbp_copy_done
 mov rcx,rbx
 call SysFreeString
 xor ebx,ebx
 jmp jbp_copy_done
jbp_null_output:
 lock inc jbp_nulls
 jmp jbp_copy_done
jbp_bad_span:
 lock inc jbp_span_errors
 mov r12d,7
jbp_copy_done:
 mov rax,rbx
 mov edx,r12d
 add rsp,160
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jbp_copy ENDP

; Called only after the VM joins its workers. Refuse an in-flight borrow.
PUBLIC boom_jna_bstr_drain
boom_jna_bstr_drain PROC FRAME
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
 cmp jbp_active,0
 jne jbp_drain_busy
 mov rbx,jbp_head
 mov jbp_head,0
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 call GetProcessHeap
 mov rdi,rax
jbp_next:
 test rbx,rbx
 jz jbp_drained
 mov rsi,[rbx]
 mov rcx,[rbx+8]
 call SysFreeString
 lock inc jbp_freed
 lock dec jbp_live
 mov rcx,rdi
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jbp_node_freed
 lock inc jbp_cleanup_errors
jbp_node_freed:
 mov rbx,rsi
 jmp jbp_next
jbp_drain_busy:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,170
 jmp jbp_drain_done
jbp_drained:
 mov eax,jbp_cleanup_errors
 or eax,jbp_live
jbp_drain_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_bstr_drain ENDP

IFNDEF JBP_OWNER_TEST
.const
jbp_symbol BYTE "SysAllocString",0
JBP_LENGTH EQU ($-jbp_symbol-1)
.code
; Context32 + [Function, peer, flags, Object[]]. No indirect native call
; is made through the Java-supplied pointer, even after the export matches.
PUBLIC boom_jna_invoke_pointer_service
boom_jna_invoke_pointer_service PROC FRAME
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
 jz jbp_zero
 cmp DWORD PTR [rbx],0
 jne jbp_zero
 cmp QWORD PTR [rbx+16],0
 jne jbp_zero
 lock inc jbp_requests
 lea rax,boom_jna_dispatch_module
 cmp rax,r8
 jne jbp_bad
 cmp r9d,12
 jne jbp_bad
 cmp DWORD PTR [rax],2
 jne jbp_unknown
 cmp DWORD PTR [rax+4],10004h
 jne jbp_unknown
 cmp QWORD PTR [rax+8],0
 je jbp_unknown
 cmp DWORD PTR [rax+44],1
 jne jbp_unknown
 test rdx,rdx
 jz jbp_bad
 mov rsi,rdx
 mov rcx,[rsi]
 lea rdx,JIL_FUNCTION
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbp_bad
 mov rdi,rax
 mov r14,[rsi+8]
 test r14,r14
 jz jbp_bad
 cmp r14,[rdi+JIL_PEER]
 jne jbp_bad
 mov eax,[rsi+16]
 cmp eax,[rdi+JIL_FLAGS]
 jne jbp_bad
 cmp eax,63
 jne jbp_unknown
 mov rcx,[rdi+JIL_LIBRARY]
 lea rdx,JIL_NATIVE_LIBRARY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbp_bad
 mov r12,rax
 mov r13,[r12+JIL_HANDLE]
 test r13,r13
 jz jbp_bad
 cmp r13,-1
 je jbp_bad
 mov rcx,rbx
 mov rdx,[r12+JIL_LIBNAME]
 call jna_text
 test rax,rax
 jz jbp_bad
 mov rcx,rax
 call jsl_match
 cmp eax,JBP_OLEAUT_INDEX
 jne jbp_unknown
 ; Compare the complete Java name to the fixed ASCII export.
 mov rcx,rbx
 mov rdx,[rdi+JIL_NAME]
 call jna_text
 test rax,rax
 jz jbp_bad
 cmp edx,JBP_LENGTH
 jne jbp_unknown
 lea r8,jbp_symbol
 xor ecx,ecx
jbp_name_check:
 movzx edx,BYTE PTR [r8+rcx]
 cmp dx,WORD PTR [rax+rcx*2]
 jne jbp_unknown
 inc ecx
 cmp ecx,JBP_LENGTH
 jb jbp_name_check

 mov rsi,[rsi+24]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jbp_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jbp_bad
 lea rcx,JIL_ARGS
 cmp rax,rcx
 jne jbp_unknown
 cmp DWORD PTR [rsi-20],1
 jne jbp_unknown
 cmp QWORD PTR [rsi-16],8
 jne jbp_bad
 mov rcx,[rsi]
 xor eax,eax
 mov [rsp+32],rax
 mov [rsp+40],rax
 test rcx,rcx
 jz jbp_check_module
 lea rdx,JBP_STRING_MEMORY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jbp_bad
 mov rcx,[rax+JBP_ADDRESS]
 test rcx,rcx
 jz jbp_bad
 mov [rsp+32],rcx
 mov rax,[rax+JBP_SIZE]
 mov [rsp+40],rax
jbp_check_module:
 ; Only borrow a live reference owned by this JNA library table.
 lea rcx,[jsl_names+8+48*(JBP_OLEAUT_INDEX-1)]
 call GetModuleHandleW
 cmp rax,r13
 jne jbp_bad
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jbp_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jbp_find:
 cmp [rdx+rcx*8],r13
 je jbp_borrow
 inc ecx
 cmp ecx,64
 jb jbp_find
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jbp_bad
jbp_stopping:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jbp_unknown
jbp_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jbp_active
 mov eax,jbp_active
 cmp eax,jbp_peak
 jbe jbp_unlock
 mov jbp_peak,eax
jbp_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 ; Never branch through a Java-supplied address. Check the peer against
 ; the OS export and use the named Win64 import with the verified ABI.
 mov rcx,r13
 lea rdx,jbp_symbol
 call GetProcAddress
 mov edi,7
 mov QWORD PTR [rsp+48],0
 cmp rax,r14
 jne jbp_release
 mov rcx,[rsp+32]
 mov rdx,[rsp+40]
 call jbp_copy
 mov [rsp+48],rax
 mov edi,edx
jbp_release:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jbp_active
 dec QWORD PTR [r15]
 jnz jbp_finish
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jbp_finish:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 cmp edi,20
 je jbp_unknown
 test edi,edi
 jnz jbp_bad
 lock inc jbp_completed
 mov rax,[rsp+48]
 jmp jbp_done
jbp_bad:
 lock inc jbp_invalid
 mov eax,7
 jmp jbp_fault
jbp_unknown:
 lock inc jbp_unsupported
 mov eax,20
jbp_fault:
 cmp DWORD PTR [rbx],0
 jne jbp_zero
 cmp QWORD PTR [rbx+16],0
 jne jbp_zero
 mov DWORD PTR [rbx],eax
jbp_zero:
 xor eax,eax
jbp_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_invoke_pointer_service ENDP
ENDIF
