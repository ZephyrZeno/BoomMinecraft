; The only direct Release target accepted here is slot 2 of a locator
; still held by the owning apartment. Never follow the argument as a VA.
.data
ALIGN 8
PUBLIC boom_jna_locator_release_report
boom_jna_locator_release_report DWORD 052574E4Ah,1,64,2
jrl_reads DWORD 0
jrl_requests DWORD 0
jrl_completed DWORD 0
jrl_invalid DWORD 0
jrl_unsupported DWORD 0
jrl_released DWORD 0
jrl_owner DWORD 0
jrl_result DWORD 0
jrl_heap_errors DWORD 0
jrl_wrong_thread DWORD 0
jrl_inactive DWORD 0
jrl_mismatch DWORD 0
.code

; RCX contains a function key. This discriminator keeps ConnectServer
; on its original path. The receiver is checked again before dispatch.
PUBLIC boom_jna_locator_release_target
boom_jna_locator_release_target PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jrl_no
 cmp eax,jwl_thread
 jne jrl_no
 cmp jco_active,0
 jne jrl_no
 cmp jco_closed,0
 jne jrl_no
 cmp jco_outstanding,0
 je jrl_no
 test rbx,rbx
 jz jrl_no
 mov rdx,jwl_head
 mov ecx,jwl_live
jrl_target_loop:
 test ecx,ecx
 jz jrl_no
 test rdx,rdx
 jz jrl_no
 mov rax,[rdx+8]
 test rax,rax
 jz jrl_no
 mov rax,[rax]
 test rax,rax
 jz jrl_no
 cmp rbx,[rax+8*JRL_RELEASE_SLOT]
 je jrl_yes
 mov rdx,[rdx]
 dec ecx
 jmp jrl_target_loop
jrl_yes:
 mov eax,1
 jmp jrl_test_done
jrl_no:
 xor eax,eax
jrl_test_done:
 add rsp,32
 pop rbx
 ret
boom_jna_locator_release_target ENDP

; RCX receiver key, RDX method key. EAX is ULONG, EDX is adapter status.
; Detach before calling out. A Release can destroy the receiver and can
; re-enter the apartment. Only free the private node after it returns.
jrl_release PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rsi,rcx
 mov rdi,rdx
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jrl_foreign
 cmp eax,jwl_thread
 jne jrl_foreign
 cmp jco_closed,0
 jne jrl_closed
 cmp jco_outstanding,0
 je jrl_closed
 cmp jco_active,0
 jne jrl_closed
 test rsi,rsi
 jz jrl_missing
 test rdi,rdi
 jz jrl_missing
 lea rdx,jwl_head
 mov ecx,jwl_live
jrl_find:
 test ecx,ecx
 jz jrl_missing
 mov rbx,[rdx]
 test rbx,rbx
 jz jrl_missing
 cmp rsi,[rbx+8]
 je jrl_match
 mov rdx,rbx
 dec ecx
 jmp jrl_find
jrl_match:
 mov rcx,[rbx+8]
 mov rax,[rcx]
 test rax,rax
 jz jrl_missing
 cmp rdi,[rax+8*JRL_RELEASE_SLOT]
 jne jrl_missing
 mov jco_active,1
 mov r8,[rbx]
 mov [rdx],r8
 dec jwl_live
 mov r8d,jco_owner
 mov jrl_owner,r8d
 call QWORD PTR [rax+8*JRL_RELEASE_SLOT]
 mov esi,eax
 mov jrl_result,eax
 inc jrl_released
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 mov jco_active,0
 test eax,eax
 jz jrl_heap_failed
 mov eax,esi
 xor edx,edx
 jmp jrl_done
jrl_heap_failed:
 inc jrl_heap_errors
 jmp jrl_refuse
jrl_foreign:
 lock inc jrl_wrong_thread
 jmp jrl_refuse
jrl_closed:
 lock inc jrl_inactive
 jmp jrl_refuse
jrl_missing:
 lock inc jrl_mismatch
jrl_refuse:
 xor eax,eax
 mov edx,20
jrl_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
jrl_release ENDP

IFNDEF JRL_OWNER_TEST
; RCX Context32, RDX Object[], R8 previously checked Function peer.
PUBLIC boom_jna_locator_release
boom_jna_locator_release PROC FRAME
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
 lock inc jrl_requests
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz jrl_bad
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jrl_other
 cmp DWORD PTR [rsi-20],1
 jne jrl_other
 cmp QWORD PTR [rsi-16],8
 jne jrl_bad
 mov rcx,[rsi]
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jrl_bad
 mov rcx,[rax+JWC_PEER]
 mov rdx,rdi
 call jrl_release
 test edx,edx
 jnz jrl_other
 lock inc jrl_completed
 jmp jrl_return
jrl_bad:
 lock inc jrl_invalid
 mov edx,7
 jmp jrl_error
jrl_other:
 lock inc jrl_unsupported
 mov edx,20
jrl_error:
 cmp DWORD PTR [rbx],0
 jne jrl_zero
 cmp QWORD PTR [rbx+16],0
 jne jrl_zero
 mov [rbx],edx
jrl_zero:
 xor eax,eax
jrl_return:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_locator_release ENDP
ENDIF
