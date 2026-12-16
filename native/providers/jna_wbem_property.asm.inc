; IWbemClassObject::Get for the original flags=0, non-null VARIANT
; and CIMTYPE, null flavor call. No property data is copied to reports.
EXTERN VariantClear:PROC
.data
ALIGN 8
PUBLIC boom_jna_wbem_property_report
boom_jna_wbem_property_report DWORD 047574E4Ah,1,128,JWR_GET_SLOT
jwg_requests DWORD 0
jwg_completed DWORD 0
jwg_invalid DWORD 0
jwg_unsupported DWORD 0
jwg_calls DWORD 0
jwg_created DWORD 0
jwg_failed DWORD 0
jwg_cleared DWORD 0
jwg_live DWORD 0
jwg_peak DWORD 0
jwg_thread DWORD 0
jwg_drain_thread DWORD 0
jwg_hresult DWORD 0
jwg_published DWORD 0
jwg_borrowed DWORD 0
jwg_returned DWORD 0
jwg_span_errors DWORD 0
jwg_cleanup_errors DWORD 0
jwg_acquired DWORD 0
jwg_retired DWORD 0
jwg_targets DWORD 0
jwg_arguments DWORD 0
jwg_names DWORD 0
jwg_stage DWORD 0
jwg_vartype DWORD 0
jwg_cimtype DWORD 0
jwg_clear_status DWORD 0
jwg_discarded DWORD 0
jwg_head QWORD 0
.code

; The owner checks the full range and returns a token for each lease.
JWG_BORROW MACRO pos, addr, width, mode
 lea rcx,[rsp+pos]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],addr
 mov QWORD PTR [rcx+16],width
 mov DWORD PTR [rcx+68],mode
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+pos+48],0
 je jwg_bad_span
 inc jwg_borrowed
 test eax,eax
 jnz jwg_bad_span
 cmp QWORD PTR [rsp+pos+40],addr
 jne jwg_bad_span
 cmp QWORD PTR [rsp+pos+88],width
 jne jwg_bad_span
 cmp QWORD PTR [rsp+pos+56],0
 je jwg_bad_span
ENDM

JWG_RETURN MACRO pos
 LOCAL released, done
 lea rcx,[rsp+pos]
 cmp QWORD PTR [rcx+48],0
 je done
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jz released
 inc jwg_cleanup_errors
 mov ebx,20
 jmp done
released:
 inc jwg_returned
done:
ENDM

; RCX = interface key, RDX = Function peer, R8 = name, R9 = name bytes,
; arguments 5 and 6 are output pointers. EAX = HRESULT, EDX = status.
jwg_fetch PROC PRIVATE FRAME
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
 sub rsp,464
 .allocstack 464
 .endprolog
 mov r12,rcx
 mov r13,rdx
 mov r14,r8
 mov r15,r9
 mov rsi,[rsp+560]
 mov rdi,[rsp+568]
 mov ebx,20
 mov DWORD PTR [rsp+56],0
 mov jwg_stage,8
 test r12,r12
 jz jwg_done
 test r13,r13
 jz jwg_done
 test r14,r14
 jz jwg_done
 test r14b,1
 jnz jwg_done
 test r15b,1
 jnz jwg_done
 cmp r15,4
 jb jwg_done
 cmp r15,131072
 ja jwg_done
 test rsi,rsi
 jz jwg_done
 test sil,7
 jnz jwg_done
 test rdi,rdi
 jz jwg_done
 test dil,3
 jnz jwg_done
 call GetCurrentThreadId
 test eax,eax
 jz jwg_done
 cmp eax,jco_owner
 jne jwg_done
 cmp eax,jwn_thread
 jne jwg_done
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jwg_unlock
 cmp jco_active,0
 jne jwg_unlock
 cmp jco_outstanding,0
 je jwg_unlock
 cmp jco_closed,0
 jne jwg_unlock
 cmp jwn_drain_thread,0
 jne jwg_unlock
 cmp jwn_stage,0
 jne jwg_unlock
 cmp jwg_live,-1
 je jwg_unlock
 mov ecx,jwn_live
 cmp ecx,jwn_published
 ja jwg_unlock
 mov rdx,jwn_head
jwg_find:
 test ecx,ecx
 jz jwg_unlock
 test rdx,rdx
 jz jwg_unlock
 cmp [rdx+8],r12
 je jwg_match
 mov rdx,[rdx]
 dec ecx
 jmp jwg_find
jwg_match:
 cmp QWORD PTR [rdx+16],0
 jne jwg_unlock
 mov r12,[rdx+8]
 mov rax,[r12]
 test rax,rax
 jz jwg_unlock
 cmp [rax+8*JWR_GET_SLOT],r13
 jne jwg_unlock
 inc jwg_targets
 mov jco_active,1
 inc jwg_acquired
 mov eax,jco_owner
 mov jwg_thread,eax
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive

 ; Job128 records at 80, 208 and 336. Writer leases must be exclusive.
 mov jwg_stage,9
 mov [rsp+64],rdi
 lea rdi,[rsp+80]
 xor eax,eax
 mov ecx,48
 rep stosq
 mov rdi,[rsp+64]
 JWG_BORROW 80,r14,r15,1
 mov jwg_stage,10
 JWG_BORROW 208,rsi,24,2
 mov jwg_stage,11
 JWG_BORROW 336,rdi,4,2
 mov jwg_stage,12
 mov rcx,r15
 sub rcx,2
 cmp WORD PTR [r14+rcx],0
 jne jwg_bad_span
jwg_name_loop:
 sub rcx,2
 cmp WORD PTR [r14+rcx],0
 je jwg_bad_span
 test rcx,rcx
 jnz jwg_name_loop
 inc jwg_names
 ; Accept only an empty VARIANT so that an existing value is not leaked.
 cmp WORD PTR [rsi],0
 jne jwg_bad_span
 mov jwg_stage,13
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,40
 call HeapAlloc
 test rax,rax
 jz jwg_unpin
 mov [rsp+48],rax
 mov r10,[r12]
 test r10,r10
 jz jwg_discard
 cmp [r10+8*JWR_GET_SLOT],r13
 jne jwg_discard

 ; Private VARIANT and CIMTYPE outputs. No lock is held across COM.
 ; Node holds a link, a 24-byte VARIANT and the 32-bit CIMTYPE.
 mov jwg_stage,14
 lea rcx,[rax+32]
 mov [rsp+32],rcx
 mov QWORD PTR [rsp+40],0
 mov rcx,r12
 mov rdx,r14
 xor r8d,r8d
 lea r9,[rax+8]
 inc jwg_calls
 call QWORD PTR [r10+8*JWR_GET_SLOT]
 mov [rsp+56],eax
 mov jwg_hresult,eax
 test eax,eax
 js jwg_failure
 mov rdx,[rsp+48]
 mov rax,jwg_head
 mov [rdx],rax
 mov jwg_head,rdx
 inc jwg_created
 inc jwg_live
 mov eax,jwg_live
 cmp eax,jwg_peak
 jbe jwg_copy
 mov jwg_peak,eax
jwg_copy:
 movzx eax,WORD PTR [rdx+8]
 mov jwg_vartype,eax
 movdqu xmm0,XMMWORD PTR [rdx+8]
 movdqu XMMWORD PTR [rsi],xmm0
 mov rcx,[rdx+24]
 mov [rsi+16],rcx
 mov eax,[rdx+32]
 mov jwg_cimtype,eax
 mov [rdi],eax
 inc jwg_published
 xor ebx,ebx
 jmp jwg_unpin

 ; On failed HRESULT pVal is not a valid result. Leave Java outputs
 ; untouched and propagate the signed HRESULT through Native.invokeInt.
jwg_failure:
 inc jwg_failed
 xor ebx,ebx
jwg_discard:
 inc jwg_discarded
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,[rsp+48]
 call HeapFree
 test eax,eax
 jnz jwg_unpin
 inc jwg_cleanup_errors
 mov ebx,20
 jmp jwg_unpin
jwg_bad_span:
 inc jwg_span_errors
jwg_unpin:
 JWG_RETURN 336
 JWG_RETURN 208
 JWG_RETURN 80
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jwg_retired
 mov jco_active,0
jwg_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jwg_done:
 test ebx,ebx
 jnz jwg_status
 mov jwg_stage,0
jwg_status:
 mov eax,[rsp+56]
 mov edx,ebx
 add rsp,464
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jwg_fetch ENDP

; Last-resort cleanup of result ownership before releasing the rows.
; Do not inspect or dereference any Java or borrowed buffer during drain.
PUBLIC boom_jna_wbem_properties_drain
boom_jna_wbem_properties_drain PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp jwg_head,0
 je jwg_drained
 mov eax,jwn_drain_thread
 mov jwg_drain_thread,eax
jwg_pop:
 mov rbx,jwg_head
 mov rax,[rbx]
 mov jwg_head,rax
 dec jwg_live
 lea rcx,[rbx+8]
 call VariantClear
 mov jwg_clear_status,eax
 test eax,eax
 js jwg_lost
 inc jwg_cleared
 jmp jwg_free
jwg_lost:
 inc jwg_cleanup_errors
jwg_free:
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jwg_repeat
 inc jwg_cleanup_errors
jwg_repeat:
 cmp jwg_head,0
 jne jwg_pop
jwg_drained:
 add rsp,32
 pop rbx
 ret
boom_jna_wbem_properties_drain ENDP

IFNDEF JWG_ABI_TEST
; The initial dispatch has already checked Object[6] and the Function
; wrapper. Check the converted object layouts before using any fields.
JWG_ARG MACRO index, layout, step
 mov jwg_stage,step
 mov rcx,[rsi+8*index]
 lea rdx,layout
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwg_invalid_args
ENDM

PUBLIC boom_jna_wbem_property
boom_jna_wbem_property PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,80
 .allocstack 80
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 lock inc jwg_requests
 mov jwg_stage,1
 cmp QWORD PTR [rsi-16],48
 jne jwg_invalid_args
 cmp QWORD PTR [rsi+40],0
 jne jwg_other
 JWG_ARG 0,JWC_POINTER,2
 mov rax,[rax+JWC_PEER]
 mov [rsp+48],rax
 JWG_ARG 1,boom_layout26963,3
 mov rcx,[rax+JBP_ADDRESS]
 mov [rsp+56],rcx
 mov rcx,[rax+JBP_SIZE]
 mov [rsp+64],rcx
 JWG_ARG 2,JII_INTEGER,4
 cmp DWORD PTR [rax+JII_I32],0
 jne jwg_other
 JWG_ARG 3,boom_layout26974,5
 cmp QWORD PTR [rax+JII_BYTES],24
 jne jwg_other
 mov rax,[rax+JII_ADDRESS]
 mov [rsp+32],rax
 JWG_ARG 4,JWL_MEMORY,6
 cmp QWORD PTR [rax+JII_BYTES],4
 jne jwg_other
 mov rax,[rax+JII_ADDRESS]
 mov [rsp+40],rax
 mov rcx,[rsp+48]
 mov rdx,rdi
 mov r8,[rsp+56]
 mov r9,[rsp+64]
 inc jwg_arguments
 call jwg_fetch
 test edx,edx
 jnz jwg_other
 lock inc jwg_completed
 jmp jwg_return
jwg_invalid_args:
 lock inc jwg_invalid
 mov edx,7
 jmp jwg_error
jwg_other:
 lock inc jwg_unsupported
 mov edx,20
jwg_error:
 cmp DWORD PTR [rbx],0
 jne jwg_zero
 cmp QWORD PTR [rbx+16],0
 jne jwg_zero
 mov [rbx],edx
jwg_zero:
 xor eax,eax
jwg_return:
 add rsp,80
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_property ENDP
ENDIF
