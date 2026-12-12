; Lookup.defineClass, bootstrap/java.base, STRONG_LOADER_LINK.
; RCX Context32, RDX original defineClass0 argv10, R8 CBDF192, R9D lookup TypeID.
; The caller holds its normal owner lease and scratch roots. Policy 8 is
; private to this entry. This path never allocates a hidden definition slot.
.code
PUBLIC boom_class_define_lookup_named
boom_class_define_lookup_named PROC FRAME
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
 sub rsp,128
 .allocstack 128
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 mov r13d,r9d
 test rbx,rbx
 jz cdb_lk_zero
 cmp DWORD PTR [rbx],0
 jne cdb_lk_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_lk_zero
 test rdi,rdi
 jz cdb_lk_bad
 test dil,7
 jnz cdb_lk_bad
 mov rdx,rsi
 call cdb_pool_valid
 test eax,eax
 jz cdb_lk_bad
 mov rcx,rbx
 mov r8,QWORD PTR [rsi+72]
 call cdbmeta_pool_valid
 test eax,eax
 jz cdb_lk_bad
 cmp QWORD PTR [rdi+64],4
 jne cdb_lk_gap
 mov rax,QWORD PTR [rdi]
 or rax,QWORD PTR [rdi+32]
 or rax,QWORD PTR [rdi+48]
 or rax,QWORD PTR [rdi+56]
 or rax,QWORD PTR [rdi+72]
 jnz cdb_lk_gap
 cmp QWORD PTR [rdi+16],0
 je cdb_lk_gap
 mov r14,QWORD PTR [rdi+8]
 test r14,r14
 jz cdb_lk_gap
 cmp r13d,DWORD PTR [rsi+16]
 jae cdb_lk_bad
 mov r10,QWORD PTR [rsi+56]
 cmp DWORD PTR [r10+84],0
 je cdb_lk_bad
 cmp DWORD PTR [r10+88],0
 je cdb_lk_bad
 mov rax,QWORD PTR [r10+16]
 test rax,rax
 jz cdb_lk_bad
 cmp r14,QWORD PTR [rax+r13*8]
 jne cdb_lk_gap
 mov rax,QWORD PTR [r10+56]
 test rax,rax
 jz cdb_lk_bad
 cmp QWORD PTR [rax],0
 jne cdb_lk_bad
 mov ecx,DWORD PTR [r10+96]
 lea rdx,[rcx+8]
 cmp rdx,QWORD PTR [r14-16]
 ja cdb_lk_bad
 cmp QWORD PTR [r14+rcx],0
 jne cdb_lk_gap
 mov rax,QWORD PTR [r10+64]
 test rax,rax
 jz cdb_lk_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdb_lk_gap
 mov ecx,DWORD PTR [r10+100]
 lea rdx,[rcx+8]
 cmp rdx,QWORD PTR [r14-16]
 ja cdb_lk_bad
 cmp QWORD PTR [r14+rcx],rax
 jne cdb_lk_gap
 cmp QWORD PTR [r10+24],0
 je cdb_lk_bad
 mov eax,r13d
 imul rax,48
 add rax,QWORD PTR [r10+24]
 cmp QWORD PTR [rax+16],0
 jne cdb_lk_gap
 cmp DWORD PTR [rax+24],1
 jne cdb_lk_gap
 ; A private matcher request preserves the original arguments for the caller.
 mov rax,QWORD PTR [rdi+40]
 cmp rax,7FFFFFFFh
 ja cdb_lk_gap
 mov DWORD PTR [rsp+44],eax
 mov DWORD PTR [rsp+40],0
 mov rax,QWORD PTR [rdi+24]
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov rcx,rbx
 lea rdx,[rsp+32]
 mov r8,QWORD PTR [rsi+32]
 xor r9d,r9d
 call boom_class_bytes_match
 cmp DWORD PTR [rbx],0
 jne cdb_lk_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_lk_zero
 test rax,rax
 jz cdb_lk_gap
 mov r15,rax
 mov r10,QWORD PTR [rdi+24]
 mov rax,QWORD PTR [rdi+40]
 cmp rax,QWORD PTR [r10-16]
 jne cdb_lk_gap
 mov r8d,DWORD PTR [r15]
 mov rdx,rsi
 call cdb_row_lookup
 test rax,rax
 jz cdb_lk_gap
 mov r12,rax
 cmp DWORD PTR [r12+16],8
 jne cdb_lk_gap
 cmp DWORD PTR [r12+20],r13d
 jne cdb_lk_gap
 cmp QWORD PTR [r12+8],0
 jne cdb_lk_bad
 mov eax,DWORD PTR [r12]
 cmp eax,r13d
 je cdb_lk_bad
 cmp eax,DWORD PTR [rsi+16]
 jae cdb_lk_bad
 cmp eax,DWORD PTR [r12+36]
 jne cdb_lk_bad
 imul rax,48
 mov r10,QWORD PTR [rsi+56]
 add rax,QWORD PTR [r10+24]
 cmp DWORD PTR [rax+24],1
 jne cdb_lk_bad
 mov ecx,DWORD PTR [rax+28]
 and ecx,0610h
 cmp ecx,10h
 jne cdb_lk_bad
 cmp DWORD PTR [rax+32],65
 jne cdb_lk_bad
 cmp DWORD PTR [r12+28],1
 jne cdb_lk_bad
 mov eax,DWORD PTR [r12+24]
 cmp eax,DWORD PTR [rsi+20]
 jae cdb_lk_bad
 mov r10,QWORD PTR [rsi+88]
 cmp DWORD PTR [r10+rax*4],r13d
 jne cdb_lk_bad
 mov eax,DWORD PTR [r12+32]
 mov r10,QWORD PTR [rsi+32]
 cmp eax,DWORD PTR [r10+12]
 jae cdb_lk_bad
 imul rax,40
 add rax,QWORD PTR [r10+40]
 cmp rax,r15
 jne cdb_lk_bad
 cmp DWORD PTR [r12+44],0
 jne cdb_lk_bad
 mov rax,QWORD PTR [r12+48]
 or rax,QWORD PTR [r12+56]
 jnz cdb_lk_bad
 mov r8d,r13d
 mov rdx,rsi
 call cdb_row_lookup
 test rax,rax
 jz cdb_lk_gap
 cmp DWORD PTR [rax+16],5
 jne cdb_lk_gap
 mov ecx,DWORD PTR [rax+40]
 cmp ecx,DWORD PTR [r12+40]
 jne cdb_lk_gap
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+16]
 mov r8,rsi
 mov r9,r12
 call cdb_name_matches
 test eax,eax
 jnz cdb_lk_zero
 ; Acquire the actual bootstrap definition, including the complete parent
 ; chain. A preexisting Class mirror alone does not prove a loaded entry.
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,r13d
 xor r9d,r9d
 call cdb_boot_acquire
 cmp DWORD PTR [rbx],0
 jne cdb_lk_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_lk_zero
 cmp rax,r14
 jne cdb_lk_gap
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_bind_loader_module
 test eax,eax
 jnz cdb_lk_zero
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 xor r9d,r9d
 call cdb_dependencies_and_module
 test eax,eax
 jnz cdb_lk_zero
 ; Reuse the existing owned transaction and its strict duplicate/abort path.
 ; argv7 is loader, name, bytes, offset, length, protection domain, source.
 mov QWORD PTR [rsp+64],0
 mov rax,QWORD PTR [rdi+16]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rdi+24]
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],0
 mov rax,QWORD PTR [rdi+40]
 mov QWORD PTR [rsp+96],rax
 mov QWORD PTR [rsp+104],0
 mov QWORD PTR [rsp+112],0
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 lea r9,[rsp+64]
 call cdb_define_transaction
 jmp cdb_lk_done
cdb_lk_bad:
 mov edx,7
 jmp cdb_lk_error
cdb_lk_gap:
 mov edx,20
cdb_lk_error:
 cmp DWORD PTR [rbx],0
 jne cdb_lk_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_lk_zero
 mov DWORD PTR [rbx],edx
cdb_lk_zero:
 xor eax,eax
cdb_lk_done:
 add rsp,128
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_lookup_named ENDP
