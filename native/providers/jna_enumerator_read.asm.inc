; Match only owned IEnumWbemClassObject and its Next function slot.
; RCX is an opaque key. Dereference only a matched live enumerator or
; its own vtable, on the apartment thread, without calling out.
JER_NEXT_SLOT EQU 4
.data
ALIGN 8
PUBLIC boom_jna_enumerator_read_report
boom_jna_enumerator_read_report DWORD 052454E4Ah,1,64,JER_NEXT_SLOT
jer_requests DWORD 0
jer_tables DWORD 0
jer_next_slots DWORD 0
jer_rejected DWORD 0
jer_thread DWORD 0
jer_wrong_thread DWORD 0
jer_inactive DWORD 0
jer_unmatched DWORD 0
jer_broken DWORD 0
jer_bad_key DWORD 0
jer_reserved QWORD 0
.code
PUBLIC boom_jna_enumerator_read
boom_jna_enumerator_read PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lock inc jer_requests
 test rbx,rbx
 jz jer_bad
 test bl,7
 jnz jer_bad
 call GetCurrentThreadId
 test eax,eax
 jz jer_wrong
 cmp eax,jco_owner
 jne jer_wrong
 cmp eax,jqx_thread
 jne jer_wrong
 cmp jco_outstanding,0
 je jer_closed
 cmp jco_closed,0
 jne jer_closed
 cmp jco_active,0
 jne jer_closed
 cmp jqx_stage,0
 jne jer_closed
 cmp jqx_drain_thread,0
 jne jer_closed
 mov r9d,jqx_live
 test r9d,r9d
 jz jer_closed
 cmp r9d,jqx_published
 ja jer_invalid
 mov edx,eax
 mov r8,jqx_head
jer_next:
 test r8,r8
 jz jer_invalid
 mov rcx,[r8+8]
 test rcx,rcx
 jz jer_invalid
 mov r10,[rcx]
 test r10,r10
 jz jer_invalid
 cmp rbx,rcx
 je jer_table
 lea rax,[r10+8*JER_NEXT_SLOT]
 cmp rbx,rax
 je jer_method
 mov r8,[r8]
 dec r9d
 jnz jer_next
 test r8,r8
 jnz jer_invalid
 lock inc jer_unmatched
 jmp jer_miss
jer_table:
 mov rax,r10
 inc jer_tables
 jmp jer_found
jer_method:
 mov rax,[r10+8*JER_NEXT_SLOT]
 test rax,rax
 jz jer_invalid
 inc jer_next_slots
jer_found:
 mov jer_thread,edx
 jmp jer_done
jer_bad:
 lock inc jer_bad_key
 jmp jer_miss
jer_wrong:
 lock inc jer_wrong_thread
 jmp jer_miss
jer_closed:
 lock inc jer_inactive
 jmp jer_miss
jer_invalid:
 lock inc jer_broken
jer_miss:
 lock inc jer_rejected
 xor eax,eax
jer_done:
 add rsp,32
 pop rbx
 ret
boom_jna_enumerator_read ENDP
