; IWbemClassObject returned by IEnumWbemClassObject.Next. The caller's
; address is only a lookup key. Read the owned interface or its Get slot
; on its apartment thread, after the Java PointerArray readback.
JWR_GET_SLOT EQU 4
.data
ALIGN 8
PUBLIC boom_jna_wbem_row_read_report
boom_jna_wbem_row_read_report DWORD 052574E4Ah,1,64,JWR_GET_SLOT
jwr_requests DWORD 0
jwr_tables DWORD 0
jwr_get_slots DWORD 0
jwr_rejected DWORD 0
jwr_thread DWORD 0
jwr_wrong_thread DWORD 0
jwr_inactive DWORD 0
jwr_unmatched DWORD 0
jwr_broken DWORD 0
jwr_bad_key DWORD 0
jwr_pending DWORD 0
jwr_reserved DWORD 0
.code

PUBLIC boom_jna_wbem_row_read
boom_jna_wbem_row_read PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lock inc jwr_requests
 test rbx,rbx
 jz jwr_bad
 test bl,7
 jnz jwr_bad
 call GetCurrentThreadId
 test eax,eax
 jz jwr_wrong
 cmp eax,jco_owner
 jne jwr_wrong
 cmp eax,jwn_thread
 jne jwr_wrong
 cmp jco_outstanding,0
 je jwr_closed
 cmp jco_closed,0
 jne jwr_closed
 cmp jco_active,0
 jne jwr_closed
 cmp jwn_stage,0
 jne jwr_closed
 cmp jwn_drain_thread,0
 jne jwr_closed
 mov r9d,jwn_live
 test r9d,r9d
 jz jwr_closed
 cmp r9d,jwn_published
 ja jwr_invalid
 mov edx,jwn_readbacks
 cmp edx,jwn_published
 ja jwr_invalid
 test edx,edx
 jz jwr_wait
 ; No calls or callbacks until return. The apartment thread alone owns
 ; and retires these nodes. Bound traversal even on a corrupt list.
 mov r8,jwn_head
 xor r11d,r11d
 xor edx,edx
jwr_next:
 test r8,r8
 jz jwr_invalid
 mov rcx,[r8+8]
 test rcx,rcx
 jz jwr_invalid
 cmp QWORD PTR [r8+16],0
 jne jwr_not_ready
 mov r10,[rcx]
 test r10,r10
 jz jwr_invalid
 cmp rbx,rcx
 je jwr_table
 lea rax,[r10+8*JWR_GET_SLOT]
 cmp rbx,rax
 jne jwr_advance
 mov r11,[r10+8*JWR_GET_SLOT]
 test r11,r11
 jz jwr_invalid
 mov edx,2
 jmp jwr_advance
jwr_table:
 mov r11,r10
 mov edx,1
 jmp jwr_advance
jwr_not_ready:
 cmp rbx,rcx
 je jwr_wait
jwr_advance:
 mov r8,[r8]
 dec r9d
 jnz jwr_next
 test r8,r8
 jnz jwr_invalid
 test edx,edx
 jz jwr_unknown
 mov ecx,jwn_thread
 mov jwr_thread,ecx
 mov rax,r11
 cmp edx,1
 jne jwr_slot
 inc jwr_tables
 jmp jwr_done
jwr_slot:
 inc jwr_get_slots
 jmp jwr_done
jwr_unknown:
 lock inc jwr_unmatched
 jmp jwr_miss
jwr_wait:
 lock inc jwr_pending
 jmp jwr_miss
jwr_bad:
 lock inc jwr_bad_key
 jmp jwr_miss
jwr_wrong:
 lock inc jwr_wrong_thread
 jmp jwr_miss
jwr_closed:
 lock inc jwr_inactive
 jmp jwr_miss
jwr_invalid:
 lock inc jwr_broken
jwr_miss:
 lock inc jwr_rejected
 xor eax,eax
jwr_done:
 add rsp,32
 pop rbx
 ret
boom_jna_wbem_row_read ENDP
