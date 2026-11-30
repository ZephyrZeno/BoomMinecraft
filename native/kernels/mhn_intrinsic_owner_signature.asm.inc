; Read-only canonical-key query. Caller holds an MHIO lease for the returned
; record's entire use. No managed root, cache record, or RMN is allocated.
; (original owner RCX, complete canonical BSGN RDX) -> record RAX / NULL.
PUBLIC boom_mhn_intrinsic_owner_find_signature
boom_mhn_intrinsic_owner_find_signature PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 xor edi,edi
 lea rax,boom_mhn_intrinsic_owner
 cmp rbx,rax
 jne mhis_find_done
 test rsi,rsi
 jz mhis_find_done
 lea r13,boom_mhn_intrinsic_owner_pool
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhi_header_valid
 test eax,eax
 jz mhis_find_unlock
 cmp DWORD PTR [rbx+64],0
 je mhis_find_unlock
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhis_find_unlock
 mov rcx,rsi
 mov rdx,r13
 call mhi_signature_valid
 test eax,eax
 jz mhis_find_unlock
 call mhi_root_array_locked
 test rax,rax
 jz mhis_find_unlock
 mov r14,rax
 xor r15d,r15d
mhis_find_scan:
 imul r12,r15,1152
 add r12,QWORD PTR [rbx+32]
 cmp DWORD PTR [r12],0
 je mhis_find_next
 mov rcx,r12
 mov rdx,r15
 mov r8,r14
 call mhi_record_valid_locked
 test eax,eax
 jz mhis_find_unlock
 mov ecx,DWORD PTR [rsi+12]
 cmp DWORD PTR [r12+16],ecx
 jne mhis_find_next
 xor edx,edx
mhis_find_compare:
 mov eax,DWORD PTR [r12+rdx+64]
 cmp eax,DWORD PTR [rsi+rdx]
 jne mhis_find_next
 add edx,4
 cmp edx,ecx
 jb mhis_find_compare
 mov rdi,r12
 jmp mhis_find_unlock
mhis_find_next:
 inc r15d
 cmp r15d,DWORD PTR [rbx+24]
 jb mhis_find_scan
mhis_find_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
mhis_find_done:
 mov rax,rdi
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_owner_find_signature ENDP
