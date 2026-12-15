; Match only owned IWbemServices and its ExecQuery function slot.
; RCX is an opaque key. Dereference only a matched live service or
; its own vtable, on the apartment thread, without calling out.
JQR_QUERY_SLOT EQU 20
.data
ALIGN 8
PUBLIC boom_jna_services_read_report
boom_jna_services_read_report DWORD 052534E4Ah,1,64,JQR_QUERY_SLOT
jqr_requests DWORD 0
jqr_tables DWORD 0
jqr_queries DWORD 0
jqr_rejected DWORD 0
jqr_thread DWORD 0
jqr_wrong_thread DWORD 0
jqr_inactive DWORD 0
jqr_unmatched DWORD 0
jqr_broken DWORD 0
jqr_bad_key DWORD 0
jqr_reserved QWORD 0
.code
PUBLIC boom_jna_services_read
boom_jna_services_read PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lock inc jqr_requests
 test rbx,rbx
 jz jqr_bad
 test bl,7
 jnz jqr_bad
 call GetCurrentThreadId
 test eax,eax
 jz jqr_wrong
 cmp eax,jco_owner
 jne jqr_wrong
 cmp eax,jwc_thread
 jne jqr_wrong
 cmp jco_outstanding,0
 je jqr_closed
 cmp jco_closed,0
 jne jqr_closed
 cmp jco_active,0
 jne jqr_closed
 mov r9d,jwc_live
 test r9d,r9d
 jz jqr_closed
 mov edx,eax
 mov r8,jwc_head
jqr_next:
 test r8,r8
 jz jqr_invalid
 mov rcx,[r8+8]
 test rcx,rcx
 jz jqr_invalid
 mov r10,[rcx]
 test r10,r10
 jz jqr_invalid
 cmp rbx,rcx
 je jqr_table
 lea rax,[r10+8*JQR_QUERY_SLOT]
 cmp rbx,rax
 je jqr_query
 mov r8,[r8]
 dec r9d
 jnz jqr_next
 test r8,r8
 jnz jqr_invalid
 lock inc jqr_unmatched
 jmp jqr_miss
jqr_table:
 mov rax,r10
 inc jqr_tables
 jmp jqr_found
jqr_query:
 mov rax,[r10+8*JQR_QUERY_SLOT]
 test rax,rax
 jz jqr_invalid
 inc jqr_queries
jqr_found:
 mov jqr_thread,edx
 jmp jqr_done
jqr_bad:
 lock inc jqr_bad_key
 jmp jqr_miss
jqr_wrong:
 lock inc jqr_wrong_thread
 jmp jqr_miss
jqr_closed:
 lock inc jqr_inactive
 jmp jqr_miss
jqr_invalid:
 lock inc jqr_broken
jqr_miss:
 lock inc jqr_rejected
 xor eax,eax
jqr_done:
 add rsp,32
 pop rbx
 ret
boom_jna_services_read ENDP
