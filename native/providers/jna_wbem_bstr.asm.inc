; Read only a live, direct VT_BSTR in a private WMI result. RCX is the
; unadjusted BSTR, RDX is null for length or a heap-checked byte destination,
; R8 is the requested byte count. Return EAX byte count and EDX status.
EXTERN SysStringByteLen:PROC
.data
ALIGN 8
PUBLIC boom_jna_wbem_bstr_report
boom_jna_wbem_bstr_report DWORD 042574E4Ah,1,32,8
jbs_attempts DWORD 0
jbs_lengths DWORD 0
jbs_copies DWORD 0
jbs_rejected DWORD 0
.code

PUBLIC boom_jna_wbem_bstr
boom_jna_wbem_bstr PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rsi,rcx
 mov rdi,rdx
 mov rbx,r8
 lock inc jbs_attempts
 test rsi,rsi
 jz jbs_reject
 call GetCurrentThreadId
 test eax,eax
 jz jbs_reject
 mov [rsp+32],eax
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 mov eax,[rsp+32]
 cmp eax,jco_owner
 jne jbs_miss
 cmp eax,jwg_thread
 jne jbs_miss
 cmp jsl_stopping,0
 jne jbs_miss
 cmp jco_closed,0
 jne jbs_miss
 cmp jco_active,0
 jne jbs_miss
 cmp jco_outstanding,0
 je jbs_miss
 cmp jwn_drain_thread,0
 jne jbs_miss
 cmp jwg_drain_thread,0
 jne jbs_miss
 cmp jwg_stage,0
 jne jbs_miss
 mov ecx,jwg_live
 cmp ecx,jwg_published
 ja jbs_miss
 mov rdx,jwg_head
jbs_scan:
 test ecx,ecx
 jz jbs_miss
 test rdx,rdx
 jz jbs_miss
 cmp WORD PTR [rdx+8],8
 jne jbs_next
 cmp [rdx+16],rsi
 je jbs_found
jbs_next:
 mov rdx,[rdx]
 dec ecx
 jmp jbs_scan
jbs_found:
 ; No Java-supplied address is dereferenced. Use only the owned value
 ; and keep the owner's lock until the read or copy is complete.
 mov rsi,[rdx+16]
 mov rcx,rsi
 call SysStringByteLen
 test eax,eax
 js jbs_miss
 mov [rsp+36],eax
 test rdi,rdi
 jnz jbs_copy
 test rbx,rbx
 jnz jbs_miss
 inc jbs_lengths
 jmp jbs_success
jbs_copy:
 cmp rbx,rax
 jne jbs_miss
 mov ecx,eax
 rep movsb
 inc jbs_copies
jbs_success:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov eax,[rsp+36]
 xor edx,edx
 jmp jbs_done
jbs_miss:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
jbs_reject:
 lock inc jbs_rejected
 xor eax,eax
 mov edx,20
jbs_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_bstr ENDP
