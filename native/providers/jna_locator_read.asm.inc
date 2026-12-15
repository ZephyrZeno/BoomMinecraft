; Read the two pointer values needed by COMInvoker for IWbemLocator.
; RCX is a lookup key only. Dereferences start from the apartment's live
; references. The caller can neither name another slot nor invoke a target.
.data
ALIGN 8
PUBLIC boom_jna_locator_read_report
boom_jna_locator_read_report DWORD 0524C4E4Ah,1,48,3
jlr_requests DWORD 0
jlr_tables DWORD 0
jlr_methods DWORD 0
jlr_rejected DWORD 0
jlr_wrong_owner DWORD 0
jlr_inactive DWORD 0
jlr_inconsistent DWORD 0
jlr_unknown DWORD 0
.code
PUBLIC boom_jna_locator_read
boom_jna_locator_read PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lock inc jlr_requests
 test rbx,rbx
 jz jlr_unmatched
 test bl,7
 jnz jlr_unmatched
 call GetCurrentThreadId
 test eax,eax
 jz jlr_wrong_thread
 cmp eax,jco_owner
 jne jlr_wrong_thread
 cmp jco_closed,0
 jne jlr_closed
 cmp jco_outstanding,0
 je jlr_closed
 cmp jco_active,0
 jne jlr_closed
 mov r9d,jwl_live
 test r9d,r9d
 jz jlr_closed
 cmp eax,jwl_thread
 jne jlr_wrong_thread
 ; Only the owner creates and releases these nodes. No external calls
 ; occur while walking the list. Bound the walk to the live count.
 mov r8,jwl_head
jlr_next:
 test r8,r8
 jz jlr_broken
 mov rcx,[r8+8]
 test rcx,rcx
 jz jlr_broken
 mov r10,[rcx]
 test r10,r10
 jz jlr_broken
 cmp rbx,rcx
 je jlr_table
 lea rax,[r10+8*JLR_CONNECT_SLOT]
 cmp rbx,rax
 je jlr_method
 mov r8,[r8]
 dec r9d
 jnz jlr_next
 test r8,r8
 jnz jlr_broken
jlr_unmatched:
 lock inc jlr_unknown
 jmp jlr_reject
jlr_table:
 mov rax,r10
 lock inc jlr_tables
 jmp jlr_done
jlr_method:
 mov rax,[r10+8*JLR_CONNECT_SLOT]
 test rax,rax
 jz jlr_broken
 lock inc jlr_methods
 jmp jlr_done
jlr_wrong_thread:
 lock inc jlr_wrong_owner
 jmp jlr_reject
jlr_closed:
 lock inc jlr_inactive
 jmp jlr_reject
jlr_broken:
 lock inc jlr_inconsistent
jlr_reject:
 lock inc jlr_rejected
 xor eax,eax
jlr_done:
 add rsp,32
 pop rbx
 ret
boom_jna_locator_read ENDP
