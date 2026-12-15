; Local IWbemLocator::ConnectServer. Match both inputs against live owners
; before using their contents. Keep a distinct list of IWbemServices refs.
.const
ALIGN 2
jwc_local WORD 'R','O','O','T',92,'C','I','M','V','2'
.data
ALIGN 8
PUBLIC boom_jna_wbem_connect_report
boom_jna_wbem_connect_report DWORD 043574E4Ah,1,96,3
jwc_requests DWORD 0
jwc_completed DWORD 0
jwc_invalid DWORD 0
jwc_unsupported DWORD 0
jwc_calls DWORD 0
jwc_created DWORD 0
jwc_failed DWORD 0
jwc_released DWORD 0
jwc_live DWORD 0
jwc_peak DWORD 0
jwc_thread DWORD 0
jwc_drain_thread DWORD 0
jwc_hresult DWORD 0
jwc_published DWORD 0
jwc_borrowed DWORD 0
jwc_returned DWORD 0
jwc_span_errors DWORD 0
jwc_cleanup_errors DWORD 0
jwc_acquired DWORD 0
jwc_retired DWORD 0
jwc_head QWORD 0
.code

; RCX locator key, RDX method key, R8 BSTR key, R9 output address.
; Return the actual HRESULT in EAX and a separate adapter status in EDX.
; Only the apartment owner may manipulate either COM reference list.
jwc_connect PROC PRIVATE FRAME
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
 mov r15,r9
 mov ebx,20
 xor esi,esi
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jwc_done
 cmp eax,jwl_thread
 jne jwc_done
 cmp jco_closed,0
 jne jwc_done
 cmp jco_outstanding,0
 je jwc_done
 cmp jco_active,0
 jne jwc_done
 cmp jwc_live,-1
 je jwc_done
 mov ecx,jwl_live
 mov rdx,jwl_head
jwc_find_locator:
 test ecx,ecx
 jz jwc_done
 test rdx,rdx
 jz jwc_done
 cmp r12,[rdx+8]
 je jwc_found_locator
 mov rdx,[rdx]
 dec ecx
 jmp jwc_find_locator
jwc_found_locator:
 mov r12,[rdx+8]
 test r12,r12
 jz jwc_done
 mov rdx,[r12]
 test rdx,rdx
 jz jwc_done
 test r13,r13
 jz jwc_done
 cmp r13,[rdx+8*JLR_CONNECT_SLOT]
 jne jwc_done
 test r14,r14
 jz jwc_done
 test r15,r15
 jz jwc_done
 test r15b,7
 jnz jwc_done

 ; Pin the matching BSTR against the existing drain. Do not hold the
 ; library lock across memory management, COM or any callback.
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jwc_unlock
 cmp jco_active,0
 jne jwc_unlock
 cmp jbp_active,-1
 je jwc_unlock
 mov ecx,jbp_live
 mov rdx,jbp_head
jwc_find_string:
 test ecx,ecx
 jz jwc_unlock
 test rdx,rdx
 jz jwc_unlock
 cmp r14,[rdx+8]
 je jwc_acquire
 mov rdx,[rdx]
 dec ecx
 jmp jwc_find_string
jwc_acquire:
 mov r14,[rdx+8]
 mov jco_active,1
 inc jbp_active
 mov eax,jbp_active
 cmp eax,jbp_peak
 jbe jwc_acquired_ok
 mov jbp_peak,eax
jwc_acquired_ok:
 inc jwc_acquired
 mov eax,jco_owner
 mov jwc_thread,eax
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,r14
 call SysStringLen
 cmp eax,10
 jne jwc_retire
 lea rdx,jwc_local
 xor ecx,ecx
jwc_check_unit:
 movzx eax,WORD PTR [rdx+rcx*2]
 cmp ax,WORD PTR [r14+rcx*2]
 jne jwc_retire
 inc ecx
 cmp ecx,10
 jb jwc_check_unit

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
 je jwc_no_span
 inc jwc_borrowed
 test eax,eax
 jnz jwc_bad_span
 cmp [rsp+120],r15
 jne jwc_bad_span
 cmp QWORD PTR [rsp+168],8
 jne jwc_bad_span
 cmp QWORD PTR [rsp+136],0
 je jwc_bad_span
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,16
 call HeapAlloc
 test rax,rax
 jz jwc_unpin
 mov rdi,rax

 ; Output goes to a private slot. Dispatch only through the live
 ; locator's SDK slot, never through the caller's function address.
 mov rax,[r12]
 cmp [rax+8*JLR_CONNECT_SLOT],r13
 jne jwc_discard
 mov rcx,r12
 mov rdx,r14
 xor r8d,r8d
 xor r9d,r9d
 mov [rsp+32],r8
 mov [rsp+40],r8
 mov [rsp+48],r8
 mov [rsp+56],r8
 mov [rsp+72],r8
 lea r10,[rsp+72]
 mov [rsp+64],r10
 inc jwc_calls
 call QWORD PTR [rax+8*JLR_CONNECT_SLOT]
 mov esi,eax
 mov jwc_hresult,eax
 test eax,eax
 js jwc_failed_call
 mov rax,[rsp+72]
 test rax,rax
 jz jwc_missing
 mov [rdi+8],rax
 mov rcx,jwc_head
 mov [rdi],rcx
 mov jwc_head,rdi
 inc jwc_created
 inc jwc_live
 mov ecx,jwc_live
 cmp ecx,jwc_peak
 jbe jwc_publish
 mov jwc_peak,ecx
jwc_publish:
 mov [r15],rax
 inc jwc_published
 xor ebx,ebx
 jmp jwc_unpin
jwc_failed_call:
 ; A real COM failure is a Java-visible result, not adapter failure.
 xor ebx,ebx
jwc_missing:
 inc jwc_failed
 mov QWORD PTR [r15],0
jwc_discard:
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rdi
 call HeapFree
 test eax,eax
 jnz jwc_unpin
 inc jwc_cleanup_errors
 mov ebx,20
 jmp jwc_unpin
jwc_bad_span:
 inc jwc_span_errors
jwc_unpin:
 lea rcx,[rsp+80]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jwc_return_error
 inc jwc_returned
 jmp jwc_retire
jwc_return_error:
 inc jwc_cleanup_errors
 mov ebx,20
 jmp jwc_retire
jwc_no_span:
 inc jwc_span_errors
jwc_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 dec jbp_active
 inc jwc_retired
 mov jco_active,0
jwc_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jwc_done:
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
jwc_connect ENDP

; The apartment owner has closed admission. Detach before Release,
; drain services before locators, and only then uninitialize COM.
PUBLIC boom_jna_services_drain
boom_jna_services_drain PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp jwc_head,0
 je jwc_empty
 mov jco_active,1
 mov eax,jco_drain_thread
 mov jwc_drain_thread,eax
jwc_pop:
 mov rbx,jwc_head
 mov rax,[rbx]
 mov jwc_head,rax
 dec jwc_live
 mov rcx,[rbx+8]
 mov rax,[rcx]
 call QWORD PTR [rax+16]
 inc jwc_released
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jwc_next
 inc jwc_cleanup_errors
jwc_next:
 cmp jwc_head,0
 jne jwc_pop
 mov jco_active,0
jwc_empty:
 add rsp,32
 pop rbx
 ret
boom_jna_services_drain ENDP
