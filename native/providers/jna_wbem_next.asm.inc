; Single-object IEnumWbemClassObject.Next as used by the original WmiQuery.
; The enumerator belongs to the apartment. A returned IWbemClassObject
; carries its own reference, independent of the enumerator and Java array.
.data
ALIGN 8
PUBLIC boom_jna_wbem_next_report
boom_jna_wbem_next_report DWORD 04E574E4Ah,1,128,JER_NEXT_SLOT
jwn_requests DWORD 0
jwn_completed DWORD 0
jwn_invalid DWORD 0
jwn_unsupported DWORD 0
jwn_calls DWORD 0
jwn_created DWORD 0
jwn_failed DWORD 0
jwn_released DWORD 0
jwn_live DWORD 0
jwn_peak DWORD 0
jwn_thread DWORD 0
jwn_drain_thread DWORD 0
jwn_hresult DWORD 0
jwn_published DWORD 0
jwn_borrowed DWORD 0
jwn_returned DWORD 0
jwn_span_errors DWORD 0
jwn_cleanup_errors DWORD 0
jwn_acquired DWORD 0
jwn_retired DWORD 0
jwn_targets DWORD 0
jwn_arguments DWORD 0
jwn_empty DWORD 0
jwn_readbacks DWORD 0
jwn_stage DWORD 0
jwn_last_count DWORD 0
jwn_timeouts DWORD 0
jwn_inconsistent DWORD 0
jwn_head QWORD 0
.code

; Two zeroed Job128 records. A partial acquisition still returns its token.
JWN_BORROW MACRO pos, addr, width
 lea rcx,[rsp+pos]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],addr
 mov QWORD PTR [rcx+16],width
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+pos+48],0
 je jwn_bad_span
 inc jwn_borrowed
 test eax,eax
 jnz jwn_bad_span
 cmp QWORD PTR [rsp+pos+40],addr
 jne jwn_bad_span
 cmp QWORD PTR [rsp+pos+88],width
 jne jwn_bad_span
 cmp QWORD PTR [rsp+pos+56],0
 je jwn_bad_span
ENDM

JWN_RETURN MACRO pos
 LOCAL released, done
 lea rcx,[rsp+pos]
 cmp QWORD PTR [rcx+48],0
 je done
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jz released
 inc jwn_cleanup_errors
 mov ebx,20
 jmp done
released:
 inc jwn_returned
done:
ENDM

; RCX interface key, RDX expected method, R8D timeout, R9 PointerArray
; data, stack argument 5 count storage. EAX HRESULT, EDX adapter status.
jwn_fetch PROC PRIVATE FRAME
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
 sub rsp,320
 .allocstack 320
 .endprolog
 mov r12,rcx
 mov r13,rdx
 mov [rsp+60],r8d
 mov r14,r9
 mov r15,[rsp+416]
 mov ebx,20
 xor esi,esi
 mov jwn_stage,7
 test r12,r12
 jz jwn_done
 test r13,r13
 jz jwn_done
 cmp r8d,-1
 jl jwn_done
 test r14,r14
 jz jwn_done
 test r14b,7
 jnz jwn_done
 test r15,r15
 jz jwn_done
 test r15b,3
 jnz jwn_done
 call GetCurrentThreadId
 test eax,eax
 jz jwn_done
 cmp eax,jco_owner
 jne jwn_done
 cmp eax,jqx_thread
 jne jwn_done
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jwn_unlock
 cmp jco_active,0
 jne jwn_unlock
 cmp jco_closed,0
 jne jwn_unlock
 cmp jco_outstanding,0
 je jwn_unlock
 cmp jqx_drain_thread,0
 jne jwn_unlock
 cmp jqx_stage,0
 jne jwn_unlock
 cmp jwn_live,-1
 je jwn_unlock
 mov ecx,jqx_live
 cmp ecx,jqx_published
 ja jwn_unlock
 mov rdx,jqx_head
jwn_find:
 test ecx,ecx
 jz jwn_unlock
 test rdx,rdx
 jz jwn_unlock
 cmp [rdx+8],r12
 je jwn_match
 mov rdx,[rdx]
 dec ecx
 jmp jwn_find
jwn_match:
 mov r12,[rdx+8]
 mov rax,[r12]
 test rax,rax
 jz jwn_unlock
 cmp [rax+8*JER_NEXT_SLOT],r13
 jne jwn_unlock
 inc jwn_targets
 mov jco_active,1
 inc jwn_acquired
 mov eax,jco_owner
 mov jwn_thread,eax
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive

 ; Lease the complete one-element array including its trailing NULL.
 ; The second lease cannot overlap the first or share its allocation.
 mov jwn_stage,8
 lea rdi,[rsp+64]
 xor eax,eax
 mov ecx,32
 rep stosq
 JWN_BORROW 64,r14,16
 mov jwn_stage,9
 JWN_BORROW 192,r15,4
 cmp QWORD PTR [r14+8],0
 jne jwn_bad_span
 mov jwn_stage,10
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,24
 call HeapAlloc
 test rax,rax
 jz jwn_unpin
 mov rdi,rax
 mov rax,[r12]
 test rax,rax
 jz jwn_discard
 cmp [rax+8*JER_NEXT_SLOT],r13
 jne jwn_discard

 ; COM sees private outputs. Keep the original timeout and request one
 ; result. No library or native memory lock is held across the call.
 mov jwn_stage,11
 mov QWORD PTR [rsp+48],0
 mov DWORD PTR [rsp+56],0
 lea r10,[rsp+56]
 mov [rsp+32],r10
 mov rcx,r12
 mov edx,[rsp+60]
 mov r8d,1
 lea r9,[rsp+48]
 inc jwn_calls
 call QWORD PTR [rax+8*JER_NEXT_SLOT]
 mov esi,eax
 mov jwn_hresult,eax
 mov jwn_last_count,0
 test eax,eax
 js jwn_failure
 cmp eax,40004h
 jne jwn_count
 inc jwn_timeouts
jwn_count:
 mov ecx,[rsp+56]
 mov rax,[rsp+48]
 test ecx,ecx
 jz jwn_no_row
 cmp ecx,1
 jne jwn_invalid_result
 test rax,rax
 jz jwn_invalid_result
 ; Node: next link, owned row, pending readback address. Publish only
 ; after recording the reference. The terminator is never overwritten.
 mov [rdi+8],rax
 mov [rdi+16],r14
 mov rcx,jwn_head
 mov [rdi],rcx
 mov jwn_head,rdi
 inc jwn_created
 inc jwn_live
 mov ecx,jwn_live
 cmp ecx,jwn_peak
 jbe jwn_publish
 mov jwn_peak,ecx
jwn_publish:
 mov [r14],rax
 mov DWORD PTR [r15],1
 mov jwn_last_count,1
 inc jwn_published
 xor ebx,ebx
 jmp jwn_unpin
jwn_no_row:
 test esi,esi
 jz jwn_invalid_result
 test rax,rax
 jnz jwn_invalid_result
 mov QWORD PTR [r14],0
 mov DWORD PTR [r15],0
 inc jwn_empty
 xor ebx,ebx
 jmp jwn_discard
jwn_failure:
 ; A real failed HRESULT goes to the Java caller. Its outputs are undefined.
 inc jwn_failed
 xor ebx,ebx
 jmp jwn_discard
jwn_invalid_result:
 inc jwn_inconsistent
jwn_discard:
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rdi
 call HeapFree
 test eax,eax
 jnz jwn_unpin
 inc jwn_cleanup_errors
 mov ebx,20
 jmp jwn_unpin
jwn_bad_span:
 inc jwn_span_errors
jwn_unpin:
 JWN_RETURN 192
 JWN_RETURN 64
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jwn_retired
 mov jco_active,0
jwn_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jwn_done:
 test ebx,ebx
 jnz jwn_status
 mov jwn_stage,0
jwn_status:
 mov eax,esi
 mov edx,ebx
 add rsp,320
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jwn_fetch ENDP

; The apartment closes admission before this hook. Release outstanding
; rows before their enumerator, services and CoUninitialize.
PUBLIC boom_jna_wbem_rows_drain
boom_jna_wbem_rows_drain PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp jwn_head,0
 je jwn_drained
 mov jco_active,1
 mov eax,jco_drain_thread
 mov jwn_drain_thread,eax
jwn_pop:
 mov rbx,jwn_head
 mov rax,[rbx]
 mov jwn_head,rax
 dec jwn_live
 mov rcx,[rbx+8]
 mov rax,[rcx]
 call QWORD PTR [rax+16]
 inc jwn_released
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jwn_continue
 inc jwn_cleanup_errors
jwn_continue:
 cmp jwn_head,0
 jne jwn_pop
 mov jco_active,0
jwn_drained:
 add rsp,32
 pop rbx
 ret
boom_jna_wbem_rows_drain ENDP

; Observe only the first read of the just-published result. Neither the
; address nor the returned bits are dereferenced or written to a report.
; RCX = source address, RDX = ordinary memory load result. Preserve value.
PUBLIC boom_jna_wbem_readback
boom_jna_wbem_readback PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov [rsp+32],rcx
 mov [rsp+40],rdx
 call GetCurrentThreadId
 cmp eax,jwn_thread
 jne jwn_observed
 cmp jco_active,0
 jne jwn_observed
 cmp jco_closed,0
 jne jwn_observed
 mov rcx,jwn_head
 test rcx,rcx
 jz jwn_observed
 mov rdx,[rsp+32]
 test rdx,rdx
 jz jwn_observed
 cmp [rcx+16],rdx
 jne jwn_observed
 mov rax,[rsp+40]
 cmp [rcx+8],rax
 jne jwn_observed
 mov QWORD PTR [rcx+16],0
 inc jwn_readbacks
jwn_observed:
 mov rax,[rsp+40]
 add rsp,56
 ret
boom_jna_wbem_readback ENDP

IFNDEF JWN_ABI_TEST
; Called after the direct Function peer and exact Object[5] check.
; PointerArray adds a reference ahead of the inherited scalar fields.
JWN_ARG MACRO index, layout, step
 mov jwn_stage,step
 mov rcx,[rsi+8*index]
 lea rdx,layout
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwn_invalid_args
ENDM
PUBLIC boom_jna_wbem_next
boom_jna_wbem_next PROC FRAME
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
 lock inc jwn_requests
 mov jwn_stage,1
 cmp QWORD PTR [rsi-16],40
 jne jwn_invalid_args
 JWN_ARG 0,JWC_POINTER,2
 mov rax,[rax+JWC_PEER]
 mov [rsp+40],rax
 JWN_ARG 1,JII_INTEGER,3
 mov eax,[rax+JII_I32]
 mov [rsp+48],eax
 JWN_ARG 2,JII_INTEGER,4
 cmp DWORD PTR [rax+JII_I32],1
 jne jwn_other
 JWN_ARG 3,JWN_POINTER_ARRAY,5
 cmp QWORD PTR [rax+JWN_ARRAY_SIZE],16
 jne jwn_other
 mov rax,[rax+JWN_ARRAY_PEER]
 mov [rsp+56],rax
 JWN_ARG 4,JWL_MEMORY,6
 cmp QWORD PTR [rax+JII_BYTES],4
 jne jwn_other
 mov rax,[rax+JII_ADDRESS]
 mov [rsp+32],rax
 mov rcx,[rsp+40]
 mov rdx,rdi
 mov r8d,[rsp+48]
 mov r9,[rsp+56]
 inc jwn_arguments
 call jwn_fetch
 test edx,edx
 jnz jwn_other
 lock inc jwn_completed
 jmp jwn_return
jwn_invalid_args:
 lock inc jwn_invalid
 mov edx,7
 jmp jwn_error
jwn_other:
 lock inc jwn_unsupported
 mov edx,20
jwn_error:
 cmp DWORD PTR [rbx],0
 jne jwn_zero
 cmp QWORD PTR [rbx+16],0
 jne jwn_zero
 mov [rbx],edx
jwn_zero:
 xor eax,eax
jwn_return:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_next ENDP
ENDIF
