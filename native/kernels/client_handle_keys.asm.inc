; One write-once canonical key per signature in this process image. Only
; the parallel token array contains heap references. The key bytes include
; the operation and both image identities, never a Java or machine code ptr.
.data?
ALIGN 8
mh_key_lock QWORD ?
mh_key_count DWORD ?
ALIGN 8
mh_signature_tokens QWORD 4096 DUP(?)
mh_signature_keys BYTE 4456448 DUP(?)

.code
; RCX = request locals of mh_service (base at operation), EDX = may insert.
; Return the canonical root cell in RAX and the VM's method flags in EDX.
; Allocate and initialize the real ResolvedMethodName outside the lock.
mh_intrinsic_slot PROC PRIVATE FRAME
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
 sub rsp,1184
 .allocstack 1184
 .endprolog
 mov rbx,rcx
 mov r12d,edx
 lea r13,mh_link_names
 mov esi,DWORD PTR [rbx+32]
 mov rdi,QWORD PTR [rbx+24]
mis_name:
 cmp DWORD PTR [r13],0
 je mis_bad
 cmp esi,DWORD PTR [r13+8]
 jne mis_next
 mov r10,QWORD PTR [r13+16]
 xor ecx,ecx
mis_char:
 movzx eax,BYTE PTR [r10+rcx]
 cmp DWORD PTR [rbx+36],0
 jne mis_wide
 cmp BYTE PTR [rdi+rcx],al
 jne mis_next
 jmp mis_advance
mis_wide:
 cmp WORD PTR [rdi+rcx*2],ax
 jne mis_next
mis_advance:
 inc ecx
 cmp ecx,esi
 jb mis_char
 mov eax,DWORD PTR [rbx+4]
 and eax,0F0F0000h
 mov edx,DWORD PTR [r13]
 mov ecx,1
 cmp edx,6
 je mis_basic
 cmp eax,06010000h
 jne mis_bad
 jmp mis_signature
mis_next:
 add r13,24
 jmp mis_name
mis_basic:
 cmp eax,05010000h
 je mis_basic_key
 cmp eax,07010000h
 jne mis_bad
mis_basic_key:
 inc ecx
mis_signature:
 ; Construct a bounded BSIN64 with the exact Class identities from the
 ; caller's MethodType. Both canonicalizers check JVM category-2 slots.
 mov DWORD PTR [rsp+32],04E495342h
 mov DWORD PTR [rsp+36],ecx
 mov DWORD PTR [rsp+40],64
 mov DWORD PTR [rsp+44],edx
 mov eax,DWORD PTR [rbx+20]
 mov DWORD PTR [rsp+48],eax
 mov ecx,DWORD PTR [rbx+16]
 mov DWORD PTR [rsp+52],ecx
 lea rcx,mh_signature_pool
 mov rdx,QWORD PTR [rcx+16]
 mov QWORD PTR [rsp+56],rdx
 mov rdx,QWORD PTR [rcx+24]
 mov QWORD PTR [rsp+64],rdx
 lea rdx,[rbx+112]
 mov QWORD PTR [rsp+72],rdx
 shl eax,2
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],0
 lea rdx,[rsp+32]
 lea r8,[rsp+96]
 mov r9d,1088
 cmp DWORD PTR [r13],6
 je mis_invoke_basic
 call boom_mhn_basic_signature
 jmp mis_normalized
mis_invoke_basic:
 call boom_mhn_basic_signature_invoke_basic
mis_normalized:
 test eax,eax
 jnz mis_bad
 lea rcx,mh_key_lock
 call AcquireSRWLockExclusive
 xor ebx,ebx
 lea rdi,mh_signature_keys
mis_search:
 cmp ebx,DWORD PTR [mh_key_count]
 je mis_new
 mov r10,rdi
 lea rsi,[rsp+96]
 mov ecx,DWORD PTR [rsp+108]
 repe cmpsb
 mov rdi,r10
 je mis_match
 inc ebx
 add rdi,1088
 jmp mis_search
mis_new:
 test r12d,r12d
 jz mis_fail_locked
 cmp ebx,4096
 jae mis_fail_locked
 lea rsi,[rsp+96]
 mov ecx,DWORD PTR [rsp+108]
 rep movsb
 inc DWORD PTR [mh_key_count]
mis_match:
 lea r12,mh_signature_tokens
 lea r12,[r12+rbx*8]
 jmp mis_unlock
mis_fail_locked:
 xor r12d,r12d
mis_unlock:
 lea rcx,mh_key_lock
 call ReleaseSRWLockExclusive
 mov edx,DWORD PTR [r13+4]
 mov rax,r12
 jmp mis_return
mis_bad:
 xor eax,eax
mis_return:
 add rsp,1184
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mh_intrinsic_slot ENDP
