; Extension for a qualified Native.invokeInt owner. The common entry has
; checked the module, Kernel32 name, Function, calling convention and peer.
.const
jpq_query BYTE "GetLogicalProcessorInformationEx",0
JPQ_QUERY_LEN EQU ($ - jpq_query - 1)
jpq_error BYTE "GetLastError",0
JPQ_ERROR_LEN EQU ($ - jpq_error - 1)

; RAX is the checked UTF-16 string and EDX is its explicit length.
JPQ_SELECT MACRO
 LOCAL is_error, compare_name, check_char, version
 cmp edx,JPQ_QUERY_LEN
 jne is_error
 lea rdi,jpq_query
 jmp compare_name
is_error:
 cmp edx,JPQ_ERROR_LEN
 jne version
 lea rdi,jpq_error
compare_name:
 xor ecx,ecx
check_char:
 movzx r8d,BYTE PTR [rdi+rcx]
 cmp r8w,WORD PTR [rax+rcx*2]
 jne jii_unknown
 inc ecx
 cmp ecx,edx
 jb check_char
 mov rsi,[rsi+24]
 jmp jii_library
version:
ENDM

; Both paths borrow the same registered module slot. Only charge calls
; that reached this adapter to its own counters.
JPQ_DISPATCH MACRO
 LOCAL version
 lea rax,jii_symbol
 cmp rdi,rax
 je version
 lock dec jii_requests
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rdi
 mov r9,r13
 mov [rsp+32],r14
 mov [rsp+40],r15
 call jpq_invoke
 jmp jii_done
version:
ENDM

.data
ALIGN 8
PUBLIC boom_jna_processor_query_report
boom_jna_processor_query_report DWORD 051504E4Ah,1,96,2
jpq_requests DWORD 0
jpq_completed DWORD 0
jpq_invalid DWORD 0
jpq_unsupported DWORD 0
jpq_active DWORD 0
jpq_peak DWORD 0
jpq_success DWORD 0
jpq_small DWORD 0
jpq_failed DWORD 0
jpq_reads DWORD 0
jpq_first_length DWORD 0
jpq_required DWORD 0
jpq_last_input DWORD 0
jpq_last_output DWORD 0
jpq_last_result DWORD 0
jpq_last_error DWORD 0
jpq_returned_error DWORD 0
jpq_tls_created DWORD 0
jpq_tls_freed DWORD 0
jpq_reserved DWORD 0
jpq_index DWORD -1

.code
; Called under jsl_lock only after the last reader has left. A failed
; release is reported to the existing shutdown path and can be retried.
jpq_drain PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ecx,jpq_index
 cmp ecx,-1
 je jpq_drained
 call TlsFree
 test eax,eax
 jnz jpq_freed
 call GetLastError
 test eax,eax
 jnz jpq_drain_done
 mov eax,31
 jmp jpq_drain_done
jpq_freed:
 mov jpq_index,-1
 inc jpq_tls_freed
jpq_drained:
 xor eax,eax
jpq_drain_done:
 add rsp,40
 ret
jpq_drain ENDP

; Claim an exclusive span. The caller provides a zeroed Job128 and
; releases any returned token even if an output check fails.
jpq_pin PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rax,boom_main_native_memory_owner
 mov [rbx],rax
 mov [rbx+8],rdx
 mov [rbx+16],r8
 mov DWORD PTR [rbx+68],3
 mov DWORD PTR [rbx+72],8
 call boom_native_memory_service
 test eax,eax
 jnz jpq_pin_done
 mov eax,20
 cmp QWORD PTR [rbx+48],0
 je jpq_pin_done
 cmp QWORD PTR [rbx+56],0
 je jpq_pin_done
 mov rdx,[rbx+8]
 cmp [rbx+40],rdx
 jne jpq_pin_done
 mov rdx,[rbx+16]
 cmp [rbx+88],rdx
 jne jpq_pin_done
 xor eax,eax
jpq_pin_done:
 add rsp,32
 pop rbx
 ret
jpq_pin ENDP

jpq_release PROC PRIVATE
 xor eax,eax
 cmp QWORD PTR [rcx+48],0
 je jpq_release_done
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 jmp boom_native_memory_service
jpq_release_done:
 ret
jpq_release ENDP

; Context32, Object[], fixed export name, HMODULE, peer, reader slot.
; Enter with jsl_lock held, leave with both the reader and lock released.
; Locals at 32/160 are the two jobs. 288..300 hold input, output, BOOL,
; and the immediately captured error. No native addresses escape the call.
jpq_invoke PROC PRIVATE FRAME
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
 sub rsp,304
 .allocstack 304
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12,r8
 mov r13,r9
 mov r14,[rsp+400]
 mov r15,[rsp+408]
 inc jpq_requests
 inc jpq_active
 mov eax,jpq_active
 cmp eax,jpq_peak
 jbe jpq_tls
 mov jpq_peak,eax
jpq_tls:
 cmp jpq_index,-1
 jne jpq_unlock
 call TlsAlloc
 cmp eax,-1
 je jpq_unlock
 mov jpq_index,eax
 inc jpq_tls_created
jpq_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov edi,20
 cmp jpq_index,-1
 je jpq_finish
 mov rcx,r13
 mov rdx,r12
 call GetProcAddress
 mov edi,7
 cmp rax,r14
 jne jpq_finish

 ; JNA may represent no arguments as null or a zero-length Object[].
 lea rax,jpq_error
 cmp r12,rax
 jne jpq_array
 test rsi,rsi
 jz jpq_read
jpq_array:
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jpq_finish
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz jpq_finish
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jpq_finish
 lea rax,jpq_query
 cmp r12,rax
 je jpq_args
 cmp DWORD PTR [rsi-20],0
 jne jpq_finish
 cmp QWORD PTR [rsi-16],0
 jne jpq_finish
jpq_read:
 ; Only a failing query on this thread authorizes one error read.
 mov edi,20
 mov ecx,jpq_index
 call TlsGetValue
 test rax,rax
 jz jpq_finish
 dec rax
 mov [rsp+296],eax
 mov ecx,jpq_index
 xor edx,edx
 call TlsSetValue
 test eax,eax
 jz jpq_finish
 xor edi,edi
 jmp jpq_finish

jpq_args:
 cmp DWORD PTR [rsi-20],3
 jne jpq_finish
 cmp QWORD PTR [rsi-16],24
 jne jpq_finish
 mov rcx,[rsi]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpq_finish
 cmp DWORD PTR [rax+JII_I32],0ffffh
 jne jpq_unknown
 mov rcx,[rsi+8]
 lea rdx,JPQ_MEMORY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpq_finish
 mov r13,[rax+JII_ADDRESS]
 mov r14,[rax+JII_BYTES]
 test r13,r13
 jz jpq_finish
 test r13b,7
 jnz jpq_finish
 mov eax,r14d
 test eax,eax
 jz jpq_finish
 cmp rax,r14
 jne jpq_finish
 add rax,r13
 jc jpq_finish
 mov rcx,[rsi+16]
 lea rdx,JPQ_MEMORY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpq_finish
 cmp QWORD PTR [rax+JII_BYTES],4
 jne jpq_finish
 mov rsi,[rax+JII_ADDRESS]
 test rsi,rsi
 jz jpq_finish
 test sil,3
 jnz jpq_finish
 mov rax,rsi
 add rax,4
 jc jpq_finish
 cmp rax,r13
 jbe jpq_pin_both
 lea rax,[r13+r14]
 cmp rsi,rax
 jb jpq_finish

jpq_pin_both:
 lea rdi,[rsp+32]
 mov ecx,34
 xor eax,eax
 rep stosq
 mov edi,20
 lea rcx,[rsp+160]
 mov rdx,rsi
 mov r8d,4
 call jpq_pin
 test eax,eax
 jnz jpq_unpin
 mov eax,[rsi]
 mov [rsp+288],eax
 mov edi,7
 cmp rax,r14
 ja jpq_unpin
 mov edi,20
 lea rcx,[rsp+32]
 mov rdx,r13
 mov r8,r14
 call jpq_pin
 test eax,eax
 jnz jpq_unpin
 mov ecx,0ffffh
 mov rdx,r13
 mov r8,rsi
 call GetLogicalProcessorInformationEx
 mov [rsp+296],eax
 test eax,eax
 jnz jpq_ok
 call GetLastError
 mov [rsp+300],eax
 mov edx,eax
 inc rdx
 cmp eax,122
 jne jpq_save
 mov eax,[rsi]
 cmp eax,[rsp+288]
 jbe jpq_unpin
 mov [rsp+292],eax
 jmp jpq_save
jpq_ok:
 mov eax,[rsi]
 cmp eax,[rsp+288]
 ja jpq_unpin
 mov [rsp+292],eax
 xor edx,edx
jpq_save:
 mov ecx,jpq_index
 call TlsSetValue
 test eax,eax
 jz jpq_unpin
 xor edi,edi
jpq_unpin:
 lea rcx,[rsp+32]
 call jpq_release
 test eax,eax
 jz jpq_unpin_cell
 mov edi,20
jpq_unpin_cell:
 lea rcx,[rsp+160]
 call jpq_release
 test eax,eax
 jz jpq_finish
jpq_unknown:
 mov edi,20
jpq_finish:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jsl_busy
 dec jpq_active
 dec QWORD PTR [r15]
 jnz jpq_record
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jpq_record:
 test edi,edi
 jnz jpq_rejected
 inc jpq_completed
 lea rax,jpq_error
 cmp r12,rax
 jne jpq_record_call
 inc jpq_reads
 mov eax,[rsp+296]
 mov jpq_returned_error,eax
 jmp jpq_return
jpq_record_call:
 mov eax,[rsp+288]
 mov jpq_last_input,eax
 mov eax,[rsp+292]
 mov jpq_last_output,eax
 mov eax,[rsp+300]
 mov jpq_last_error,eax
 mov eax,[rsp+296]
 mov jpq_last_result,eax
 test eax,eax
 jz jpq_failure
 inc jpq_success
 jmp jpq_return
jpq_failure:
 cmp jpq_last_error,122
 jne jpq_other
 inc jpq_small
 cmp jpq_small,1
 jne jpq_return
 mov eax,[rsp+288]
 mov jpq_first_length,eax
 mov eax,[rsp+292]
 mov jpq_required,eax
 jmp jpq_return
jpq_other:
 inc jpq_failed
 jmp jpq_return
jpq_rejected:
 cmp edi,7
 jne jpq_not_supported
 inc jpq_invalid
 jmp jpq_context
jpq_not_supported:
 inc jpq_unsupported
jpq_context:
 mov DWORD PTR [rsp+296],0
 cmp DWORD PTR [rbx],0
 jne jpq_return
 cmp QWORD PTR [rbx+16],0
 jne jpq_return
 mov [rbx],edi
jpq_return:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+296]
 add rsp,304
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jpq_invoke ENDP
