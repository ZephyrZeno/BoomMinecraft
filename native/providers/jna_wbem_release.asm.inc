; Only the apartment owns these private list nodes. Java supplies a key,
; never an address to dereference. Slot 2 has the same ABI on all three
; IWbem interfaces, and proxies can share both vtables and function peers.
.data
ALIGN 8
PUBLIC boom_jna_wbem_release_report
boom_jna_wbem_release_report DWORD 052494E4Ah,1,64,2
jir_reads DWORD 0
jir_requests DWORD 0
jir_completed DWORD 0
jir_refused DWORD 0
jir_rows DWORD 0
jir_enumerators DWORD 0
jir_services DWORD 0
jir_thread DWORD 0
jir_result DWORD 0
jir_heap_errors DWORD 0
jir_wrong_peer DWORD 0
jir_busy DWORD 0
.code

; RAX walks the address of the link, not just the current node. Continue
; to the end before accepting a match, even for a key at the head.
JIR_SCAN MACRO prefix,kind
 LOCAL again,skip,test_slot,found,advance,finish
 mov r9d,prefix&_live
 test r9d,r9d
 jz finish
 cmp r8d,prefix&_thread
 jne jir_missing
 cmp prefix&_drain_thread,0
 jne jir_missing
 cmp r9d,prefix&_published
 ja jir_missing
 lea rax,prefix&_head
again:
 mov r10,[rax]
 test r10,r10
 jz jir_missing
 mov r11,[r10+8]
 test r11,r11
 jz jir_missing
 IF kind EQ 1
  ; A newly published PointerArray result is not visible to Java yet.
  cmp QWORD PTR [r10+16],0
  jne advance
 ENDIF
 test edx,edx
 jz test_slot
 cmp rcx,r11
 jne advance
 mov r11,[r11]
 test r11,r11
 jz jir_missing
 jmp found
test_slot:
 mov r11,[r11]
 test r11,r11
 jz jir_missing
 add r11,8*JRL_RELEASE_SLOT
 cmp rcx,r11
 jne advance
 sub r11,8*JRL_RELEASE_SLOT
found:
 mov r11,[r11+8*JRL_RELEASE_SLOT]
 test r11,r11
 jz jir_missing
 test rbx,rbx
 jnz skip
 mov rbx,rax
 mov rsi,r11
 mov edi,kind
skip:
 cmp rsi,r11
 jne jir_missing
advance:
 mov rax,r10
 dec r9d
 jnz again
 cmp QWORD PTR [rax],0
 jne jir_missing
 test rbx,rbx
 jnz jir_found
finish:
ENDM

; RCX key, EDX 0 for slot read or 1 for receiver, R8D current thread.
; RAX private link, RDX method from owned table, R8D interface kind.
jir_find PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 .endprolog
 test rcx,rcx
 jz jir_missing
 test cl,7
 jnz jir_missing
 test r8d,r8d
 jz jir_missing
 cmp r8d,jco_owner
 jne jir_missing
 cmp jco_outstanding,0
 je jir_missing
 cmp jco_active,0
 jne jir_missing
 cmp jco_closed,0
 jne jir_missing
 xor ebx,ebx
 JIR_SCAN jwn,1
 JIR_SCAN jqx,2
 JIR_SCAN jwc,3
jir_missing:
 xor ebx,ebx
 xor esi,esi
 xor edi,edi
jir_found:
 mov rax,rbx
 mov rdx,rsi
 mov r8d,edi
 pop rdi
 pop rsi
 pop rbx
 ret
jir_find ENDP

PUBLIC boom_jna_wbem_release_read
boom_jna_wbem_release_read PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov [rsp+32],rcx
 call GetCurrentThreadId
 mov r8d,eax
 mov rcx,[rsp+32]
 xor edx,edx
 call jir_find
 mov rax,rdx
 test rax,rax
 jz jir_read_done
 mov edx,jco_owner
 mov jir_thread,edx
 inc jir_reads
jir_read_done:
 add rsp,40
 ret
boom_jna_wbem_release_read ENDP

; RCX receiver, RDX previously checked Function.peer. EDX=1 lets the
; independent locator list check a different receiver. A matched receiver
; with a wrong peer must not fall through to another provider.
PUBLIC boom_jna_wbem_release
boom_jna_wbem_release PROC FRAME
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
 call GetCurrentThreadId
 mov r8d,eax
 mov rcx,rbx
 mov edx,1
 call jir_find
 test rax,rax
 jz jir_other
 inc jir_requests
 mov ecx,jco_owner
 mov jir_thread,ecx
 cmp rdx,rsi
 jne jir_mismatch
 mov edi,r8d
 cmp edi,1
 jne jir_detach
 ; The row drain owns the fallback for outstanding VARIANTs.
 cmp jwg_live,0
 jne jir_pending
 cmp jwg_head,0
 jne jir_pending
jir_detach:
 mov jco_active,1
 mov rbx,[rax]
 mov rcx,[rbx+8]
 mov r9,[rbx]
 mov [rax],r9
 cmp edi,1
 jne jir_not_row
 dec jwn_live
 inc jwn_released
 inc jir_rows
 jmp jir_call
jir_not_row:
 cmp edi,2
 jne jir_service
 dec jqx_live
 inc jqx_released
 inc jir_enumerators
 jmp jir_call
jir_service:
 dec jwc_live
 inc jwc_released
 inc jir_services
jir_call:
 ; Native code can destroy the receiver or re-enter the apartment here.
 ; Only the detached private node is used after the call.
 call rdx
 mov esi,eax
 mov jir_result,eax
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 mov jco_active,0
 test eax,eax
 jz jir_leaked
 inc jir_completed
 mov eax,esi
 xor edx,edx
 jmp jir_return
jir_mismatch:
 inc jir_wrong_peer
 jmp jir_refuse
jir_pending:
 inc jir_busy
 jmp jir_refuse
jir_leaked:
 inc jir_heap_errors
jir_refuse:
 inc jir_refused
 xor eax,eax
 mov edx,20
 jmp jir_return
jir_other:
 xor eax,eax
 mov edx,1
jir_return:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_release ENDP
