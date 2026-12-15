; Only the local WMI service and the exact OSHI processor request.
; Both BSTRs must remain live until COM returns. The enumerator has a
; separate lifetime and must be drained before its IWbemServices.
.const
ALIGN 2
jqx_language WORD 'W','Q','L',0
jqx_query WORD 'S','E','L','E','C','T',' ','P','R','O','C','E','S','S','O','R','I','D',' ','F','R','O','M',' ','W','i','n','3','2','_','P','r','o','c','e','s','s','o','r',0
.data
ALIGN 8
PUBLIC boom_jna_wbem_query_report
boom_jna_wbem_query_report DWORD 058514E4Ah,1,112,JQR_QUERY_SLOT
jqx_requests DWORD 0
jqx_completed DWORD 0
jqx_invalid DWORD 0
jqx_unsupported DWORD 0
jqx_calls DWORD 0
jqx_created DWORD 0
jqx_failed DWORD 0
jqx_released DWORD 0
jqx_live DWORD 0
jqx_peak DWORD 0
jqx_thread DWORD 0
jqx_drain_thread DWORD 0
jqx_hresult DWORD 0
jqx_published DWORD 0
jqx_borrowed DWORD 0
jqx_returned DWORD 0
jqx_span_errors DWORD 0
jqx_cleanup_errors DWORD 0
jqx_acquired DWORD 0
jqx_retired DWORD 0
jqx_targets DWORD 0
jqx_policies DWORD 0
jqx_flags DWORD 0
jqx_stage DWORD 0
jqx_head QWORD 0
.code

; RCX service key, RDX method key, R8 language, R9 query, stack output key.
; The Java adapter has verified flags and the null IWbemContext.
; Return the actual HRESULT in EAX and a separate adapter status in EDX.
; Only the apartment owner may manipulate either COM reference list.
jqx_exec PROC PRIVATE FRAME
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
 mov r12,rcx
 mov r13,rdx
 mov r14,r8
 mov [rsp+64],r9
 mov r15,[rsp+304]
 mov ebx,20
 xor esi,esi
 mov jqx_stage,7
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jqx_done
 cmp eax,jwc_thread
 jne jqx_done
 cmp jco_closed,0
 jne jqx_done
 cmp jco_outstanding,0
 je jqx_done
 cmp jco_active,0
 jne jqx_done
 cmp jqx_live,-1
 je jqx_done
 mov ecx,jwc_live
 mov rdx,jwc_head
jqx_find_service:
 test ecx,ecx
 jz jqx_done
 test rdx,rdx
 jz jqx_done
 cmp r12,[rdx+8]
 je jqx_found_service
 mov rdx,[rdx]
 dec ecx
 jmp jqx_find_service
jqx_found_service:
 mov r12,[rdx+8]
 test r12,r12
 jz jqx_done
 mov rdx,[r12]
 test rdx,rdx
 jz jqx_done
 test r13,r13
 jz jqx_done
 cmp r13,[rdx+8*JQR_QUERY_SLOT]
 jne jqx_done
 inc jqx_targets
 mov jqx_stage,8
 cmp QWORD PTR [rsp+64],0
 je jqx_done
 test r14,r14
 jz jqx_done
 test r15,r15
 jz jqx_done
 test r15b,7
 jnz jqx_done

 ; Pin both matching BSTRs against the existing drain. Do not hold the
 ; library lock across memory management, COM or any callback.
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jqx_unlock
 cmp jco_active,0
 jne jqx_unlock
 cmp jbp_active,-1
 je jqx_unlock
 mov r10,r14
 xor r11d,r11d
jqx_lookup:
 mov ecx,jbp_live
 mov rdx,jbp_head
jqx_find_string:
 test ecx,ecx
 jz jqx_unlock
 test rdx,rdx
 jz jqx_unlock
 cmp r10,[rdx+8]
 je jqx_string
 mov rdx,[rdx]
 dec ecx
 jmp jqx_find_string
jqx_string:
 test r11d,r11d
 jnz jqx_acquire
 mov r14,[rdx+8]
 mov r10,[rsp+64]
 inc r11d
 jmp jqx_lookup
jqx_acquire:
 mov rax,[rdx+8]
 mov [rsp+64],rax
 mov jco_active,1
 inc jbp_active
 mov eax,jbp_active
 cmp eax,jbp_peak
 jbe jqx_acquired_ok
 mov jbp_peak,eax
jqx_acquired_ok:
 inc jqx_acquired
 mov eax,jco_owner
 mov jqx_thread,eax
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov jqx_stage,9
 mov rcx,r14
 call SysStringLen
 cmp eax,3
 jne jqx_retire
 mov eax,DWORD PTR [r14]
 cmp eax,DWORD PTR [jqx_language]
 jne jqx_retire
 mov ax,WORD PTR [r14+4]
 cmp ax,WORD PTR [jqx_language+4]
 jne jqx_retire
 mov jqx_stage,10
 mov rcx,[rsp+64]
 call SysStringLen
 cmp eax,39
 jne jqx_retire
 mov r8,[rsp+64]
 lea rdx,jqx_query
 xor ecx,ecx
jqx_check_unit:
 movzx eax,WORD PTR [rdx+rcx*2]
 cmp ax,WORD PTR [r8+rcx*2]
 jne jqx_retire
 inc ecx
 cmp ecx,39
 jb jqx_check_unit
 inc jqx_policies
 mov jqx_stage,11

 ; Job128 at rsp+80. The writable lease is held through publication.
 lea rdi,[rsp+80]
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rcx,[rsp+80]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],r15
 mov QWORD PTR [rcx+16],8
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+128],0
 je jqx_no_span
 inc jqx_borrowed
 test eax,eax
 jnz jqx_bad_span
 cmp [rsp+120],r15
 jne jqx_bad_span
 cmp QWORD PTR [rsp+168],8
 jne jqx_bad_span
 cmp QWORD PTR [rsp+136],0
 je jqx_bad_span
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,16
 call HeapAlloc
 test rax,rax
 jz jqx_unpin
 mov rdi,rax

 ; Recheck slot 20 on the owned object. Use a private output slot and
 ; publish only after recording the returned enumerator in the owner.
 mov jqx_stage,12
 mov rax,[r12]
 test rax,rax
 jz jqx_discard
 cmp [rax+8*JQR_QUERY_SLOT],r13
 jne jqx_discard
 mov rcx,r12
 mov rdx,r14
 mov r8,[rsp+64]
 mov r9d,48
 mov jqx_flags,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+72],0
 lea r10,[rsp+72]
 mov [rsp+40],r10
 inc jqx_calls
 call QWORD PTR [rax+8*JQR_QUERY_SLOT]
 mov esi,eax
 mov jqx_hresult,eax
 test eax,eax
 js jqx_failed_call
 mov rax,[rsp+72]
 test rax,rax
 jz jqx_missing
 mov [rdi+8],rax
 mov rcx,jqx_head
 mov [rdi],rcx
 mov jqx_head,rdi
 inc jqx_created
 inc jqx_live
 mov ecx,jqx_live
 cmp ecx,jqx_peak
 jbe jqx_publish
 mov jqx_peak,ecx
jqx_publish:
 mov [r15],rax
 inc jqx_published
 xor ebx,ebx
 jmp jqx_unpin
jqx_failed_call:
 ; A real COM failure is a Java-visible result, not adapter failure.
 xor ebx,ebx
jqx_missing:
 inc jqx_failed
 mov QWORD PTR [r15],0
jqx_discard:
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rdi
 call HeapFree
 test eax,eax
 jnz jqx_unpin
 inc jqx_cleanup_errors
 mov ebx,20
 jmp jqx_unpin
jqx_bad_span:
 inc jqx_span_errors
jqx_unpin:
 lea rcx,[rsp+80]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jqx_return_error
 inc jqx_returned
 jmp jqx_retire
jqx_return_error:
 inc jqx_cleanup_errors
 mov ebx,20
 jmp jqx_retire
jqx_no_span:
 inc jqx_span_errors
jqx_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jbp_active
 inc jqx_retired
 mov jco_active,0
jqx_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jqx_done:
 test ebx,ebx
 jnz jqx_return_status
 mov jqx_stage,0
jqx_return_status:
 mov edx,ebx
 mov eax,esi
 add rsp,208
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jqx_exec ENDP

; The apartment owner has closed admission. Detach before Release,
; drain enumerators before services, and only then uninitialize COM.
PUBLIC boom_jna_enumerators_drain
boom_jna_enumerators_drain PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp jqx_head,0
 je jqx_empty
 mov jco_active,1
 mov eax,jco_drain_thread
 mov jqx_drain_thread,eax
jqx_pop:
 mov rbx,jqx_head
 mov rax,[rbx]
 mov jqx_head,rax
 dec jqx_live
 mov rcx,[rbx+8]
 mov rax,[rcx]
 call QWORD PTR [rax+16]
 inc jqx_released
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jqx_next
 inc jqx_cleanup_errors
jqx_next:
 cmp jqx_head,0
 jne jqx_pop
 mov jco_active,0
jqx_empty:
 add rsp,32
 pop rbx
 ret
boom_jna_enumerators_drain ENDP

; Enter only from the validated direct Function path after the exact
; Object[] class and six-element length have been checked.
IFNDEF JQX_ABI_TEST
JQX_POINTER MACRO slot, step, dest
 mov jqx_stage,step
 mov rcx,[rsi+8*slot]
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jqx_invalid_args
 mov rax,[rax+JWC_PEER]
 mov [rsp+dest],rax
ENDM

PUBLIC boom_jna_wbem_query
boom_jna_wbem_query PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 lock inc jqx_requests
 mov jqx_stage,1
 cmp QWORD PTR [rsi-16],48
 jne jqx_invalid_args
 cmp QWORD PTR [rsi+32],0
 jne jqx_other
 mov jqx_stage,2
 mov rcx,[rsi+24]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jqx_invalid_args
 cmp DWORD PTR [rax+JII_I32],48
 jne jqx_other
 JQX_POINTER 0,3,40
 JQX_POINTER 1,4,48
 JQX_POINTER 2,5,56
 mov jqx_stage,6
 mov rcx,[rsi+40]
 lea rdx,JWL_MEMORY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jqx_invalid_args
 cmp QWORD PTR [rax+JII_BYTES],8
 jne jqx_other
 mov rax,[rax+JII_ADDRESS]
 mov [rsp+32],rax
 mov rcx,[rsp+40]
 mov rdx,rdi
 mov r8,[rsp+48]
 mov r9,[rsp+56]
 call jqx_exec
 test edx,edx
 jnz jqx_other
 lock inc jqx_completed
 jmp jqx_return
jqx_invalid_args:
 lock inc jqx_invalid
 mov edx,7
 jmp jqx_error
jqx_other:
 lock inc jqx_unsupported
 mov edx,20
jqx_error:
 cmp DWORD PTR [rbx],0
 jne jqx_zero
 cmp QWORD PTR [rbx+16],0
 jne jqx_zero
 mov [rbx],edx
jqx_zero:
 xor eax,eax
jqx_return:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_query ENDP
ENDIF
