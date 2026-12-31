; Client ACCP192/2. Class.getProtectionDomain0 returns the raw VM domain.
; Only original libraries and the verified signed client have factory slots.
; The Java loader owns the canonical CodeSource -> ProtectionDomain cache.
; Do not hold the access stack lock while calling Java or allocating.
.code

; (Context32, source {UTF16*,length,loader,chain*}, canonical loader) -> ProtectionDomain
cd_from_source PROC PRIVATE FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r8,QWORD PTR [rsi]
 mov r9d,DWORD PTR [rsi+8]
 test r8,r8
 jz cd_factory_bad
 test r9d,r9d
 jz cd_factory_bad
 cmp r9d,65535
 ja cd_factory_bad
 lea rdx,boom_java_vm_properties_pool
 call boom_java_property_copy
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 test rax,rax
 jz cd_factory_bad
 mov r12,rax

 ; new URI(escapedFileURI).toURL()
 lea rcx,boom_class@CD_URI@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cd_factory_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CD_URI@
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 test rax,rax
 jz cd_factory_bad
 mov r13,rax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],r12
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CD_NEW_URI@
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_factory_zero
 mov QWORD PTR [rsp+32],r13
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CD_TO_URL@
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_factory_zero
 test rax,rax
 jz cd_factory_bad
 mov r12,rax

 ; A non-null chain requires a real, fully constructed CodeSigner[].
 mov rsi,QWORD PTR [rsi+16]
 test rsi,rsi
 jz cd_unsigned
 mov rcx,rbx
 mov rdx,rsi
 call cd_signers
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_factory_zero
 test rax,rax
 jz cd_factory_bad
 mov rsi,rax
cd_unsigned:
 lea rcx,boom_class@CD_SOURCE@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cd_factory_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CD_SOURCE@
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 test rax,rax
 jz cd_factory_bad
 mov r13,rax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],r12
 mov QWORD PTR [rsp+48],rsi
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CD_NEW_SOURCE@
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_factory_zero
 mov QWORD PTR [rsp+32],rdi
 mov QWORD PTR [rsp+40],r13
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CD_GET_DOMAIN@
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 test rax,rax
 jnz cd_factory_done
cd_factory_bad:
 cmp DWORD PTR [rbx],0
 jne cd_factory_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_factory_zero
 mov DWORD PTR [rbx],7
cd_factory_zero:
 xor eax,eax
cd_factory_done:
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cd_from_source ENDP

; (Context32, Class receiver slot, access pool, 0) -> raw domain or pending error
boom_client_class_domain PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rdi,r8
 test rbx,rbx
 jz cd_zero
 cmp DWORD PTR [rbx],0
 jne cd_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_zero
 test rdx,rdx
 jz cd_bad
 test r9d,r9d
 jnz cd_bad
 mov rsi,QWORD PTR [rdx]
 mov rcx,rdi
 call nac_pool_valid
 test eax,eax
 jz cd_bad
 mov r12,QWORD PTR [rdi+32]
 mov rcx,rbx
 mov rdx,r12
 mov r8,rsi
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cd_zero
 cmp eax,DWORD PTR [rdi+116]
 jae cd_bad
 mov r13d,eax
 mov edx,DWORD PTR [r12+12]
 cmp edx,DWORD PTR [rdi+116]
 jne cd_bad
 imul rax,r13,48
 add rax,QWORD PTR [r12+24]
 mov r14d,DWORD PTR [rax+16]
 mov rcx,QWORD PTR [rax]
 test rcx,rcx
 jz cd_bad
 cmp DWORD PTR [rcx],054595045h
 jne cd_bad
 cmp DWORD PTR [rcx+4],1
 jne cd_bad
 mov eax,DWORD PTR [rcx+8]
 test eax,eax
 jz cd_zero
 cmp eax,3
 je cd_zero
 cmp eax,2
 ja cd_bad
 cmp r14d,DWORD PTR [r12+84]
 jae cd_bad

 ; Bootstrap classes may have an explicitly bound null domain. An unbound
 ; or malformed application row must never trigger Class.Holder.allPermDomain.
 lea rcx,[rdi+160]
 call nac_acquire_shared
 mov rax,QWORD PTR [rdi+128]
 mov eax,DWORD PTR [rax+r13*4]
 mov DWORD PTR [rsp+32],eax
 mov rax,QWORD PTR [rdi+120]
 mov r15,QWORD PTR [rax+r13*8]
 lea rcx,[rdi+160]
 call nac_release_shared
 mov edx,DWORD PTR [rsp+32]
 cmp edx,1
 je cd_bound
 test edx,edx
 jnz cd_bad
 test r15,r15
 jnz cd_bad
 lea rax,boom_client_domain_table
 cmp r13d,DWORD PTR [rax]
 jae cd_bad
 lea rdx,boom_client_domain_slots
 mov ecx,DWORD PTR [rdx+r13*4]
 dec ecx
 cmp ecx,DWORD PTR [rax+4]
 jae cd_bad
 imul rcx,rcx,24
 add rcx,QWORD PTR [rax+8]
 mov r15,rcx
 cmp r14d,DWORD PTR [r15+12]
 jne cd_bad
 test r14d,r14d
 jz cd_bad
 mov rax,QWORD PTR [r12+56]
 mov r14,QWORD PTR [rax+r14*8]
 test r14,r14
 jz cd_bad
 mov eax,DWORD PTR [r12+96]
 cmp QWORD PTR [rsi+rax],r14
 jne cd_bad
 mov rcx,rbx
 mov rdx,r14
 mov r8,rdi
 lea r9,boom_t@CD_LOADER@
 call nac_object_type
 test eax,eax
 jz cd_zero
 mov rcx,rbx
 mov rdx,r15
 mov r8,r14
 call cd_from_source
 cmp DWORD PTR [rbx],0
 jne cd_zero
 cmp QWORD PTR [rbx+16],0
 jne cd_zero
 test rax,rax
 jz cd_bad
 mov r15,rax
 mov rcx,rbx
 mov rdx,r15
 mov r8,rdi
 mov r9,QWORD PTR [rdi+88]
 call nac_object_type
 test eax,eax
 jz cd_zero

 ; Publish to the same root bank the AccessController stack walk reads.
 ; Racing threads must have obtained the same oop from SecureClassLoader.
 lea rcx,[rdi+160]
 call nac_acquire_exclusive
 mov rax,QWORD PTR [rdi+128]
 mov rdx,QWORD PTR [rdi+120]
 cmp DWORD PTR [rax+r13*4],0
 jne cd_existing
 cmp QWORD PTR [rdx+r13*8],0
 jne cd_conflict
 mov QWORD PTR [rdx+r13*8],r15
 mov DWORD PTR [rax+r13*4],1
 jmp cd_unlock
cd_existing:
 cmp DWORD PTR [rax+r13*4],1
 jne cd_conflict
 cmp QWORD PTR [rdx+r13*8],r15
 jne cd_conflict
cd_unlock:
 lea rcx,[rdi+160]
 call nac_release_exclusive
 mov rax,r15
 jmp cd_done
cd_conflict:
 lea rcx,[rdi+160]
 call nac_release_exclusive
 jmp cd_bad

cd_bound:
 test r15,r15
 jnz cd_validate
 test r14d,r14d
 jz cd_zero
 jmp cd_bad
cd_validate:
 mov rcx,rbx
 mov rdx,r15
 mov r8,rdi
 mov r9,QWORD PTR [rdi+88]
 call nac_object_type
 test eax,eax
 jz cd_zero
 mov rax,r15
 jmp cd_done
cd_bad:
 mov DWORD PTR [rbx],7
cd_zero:
 xor eax,eax
cd_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_class_domain ENDP

; (Context32, validated ACCP192/2, frame class ID) -> canonical non-null
; ProtectionDomain. Use only the compiler-verified source for this class.
; Do not run the declaring class initializer just to obtain the Class mirror.
cd_stack_domain PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov esi,r8d
 cmp QWORD PTR [rbx+16],0
 jne cds_zero
 lea rax,boom_client_domain_table
 cmp esi,DWORD PTR [rax]
 jae cds_bad
 lea rdx,boom_client_domain_slots
 mov ecx,DWORD PTR [rdx+rsi*4]
 dec ecx
 cmp ecx,DWORD PTR [rax+4]
 jae cds_bad
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 mov r8d,esi
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne cds_zero
 cmp QWORD PTR [rbx+16],0
 jne cds_zero
 test rax,rax
 jz cds_bad
 mov QWORD PTR [rsp+32],rax
 mov r8,rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cds_zero
 cmp QWORD PTR [rbx+16],0
 jne cds_zero
 cmp eax,esi
 jne cds_bad
 mov rcx,rbx
 lea rdx,[rsp+32]
 mov r8,rdi
 xor r9d,r9d
 call boom_client_class_domain
 cmp DWORD PTR [rbx],0
 jne cds_zero
 cmp QWORD PTR [rbx+16],0
 jne cds_zero
 test rax,rax
 jz cds_bad
 mov rdx,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rdx
 jmp cds_done
cds_bad:
 mov DWORD PTR [rbx],7
cds_zero:
 xor eax,eax
cds_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
cd_stack_domain ENDP

; (ACCP192/2, lookup type ID, ProtectionDomain oop, proposed hidden type ID).
; -1 checks a request without changing the root bank. A publication also
; requires an exact compiler-verified (lookup, hidden class) pair. No Java
; code or allocation runs while the access stack lock is held.
boom_client_injected_domain PROC FRAME
 push rbx
 .pushreg rbx
 push rdi
 .pushreg rdi
 push rsi
 .pushreg rsi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rdi,rcx
 mov ebx,edx
 mov rsi,r8
 mov r12d,r9d
 test rsi,rsi
 jz cid_bad
 call nac_pool_valid
 test eax,eax
 jz cid_bad
 cmp ebx,DWORD PTR [rdi+116]
 jae cid_bad
 lea rax,boom_client_domain_table
 cmp ebx,DWORD PTR [rax]
 jae cid_bad
 lea rdx,boom_client_domain_slots
 mov ecx,DWORD PTR [rdx+rbx*4]
 dec ecx
 cmp ecx,DWORD PTR [rax+4]
 jae cid_bad
 cmp r12d,-1
 je cid_check
 cmp r12d,DWORD PTR [rdi+116]
 jae cid_bad
 lea rdx,cd_invoker_targets
 mov ecx,DWORD PTR [rdx]
 add rdx,4
cid_search:
 test ecx,ecx
 jz cid_bad
 cmp DWORD PTR [rdx+4],r12d
 je cid_found
 add rdx,8
 dec ecx
 jmp cid_search
cid_found:
 cmp DWORD PTR [rdx],ebx
 jne cid_bad
 mov rax,QWORD PTR [rdi+32]
 mov ecx,DWORD PTR [rdi+116]
 cmp DWORD PTR [rax+12],ecx
 jne cid_bad
 mov rdx,QWORD PTR [rax+24]
 imul rcx,rbx,48
 add rcx,rdx
 imul rax,r12,48
 add rax,rdx
 test DWORD PTR [rax+24],2
 jz cid_bad
 ; Defining loader and module occupy the same two DWORDs in both rows.
 mov rdx,QWORD PTR [rcx+16]
 cmp QWORD PTR [rax+16],rdx
 jne cid_bad
cid_check:
 lea rcx,[rdi+160]
 call nac_acquire_exclusive
 mov rdx,QWORD PTR [rdi+128]
 mov r8,QWORD PTR [rdi+120]
 xor eax,eax
 cmp DWORD PTR [rdx+rbx*4],1
 jne cid_unlock
 cmp QWORD PTR [r8+rbx*8],rsi
 jne cid_unlock
 cmp r12d,-1
 je cid_ok
 cmp DWORD PTR [rdx+r12*4],0
 jne cid_unlock
 cmp QWORD PTR [r8+r12*8],0
 jne cid_unlock
 mov QWORD PTR [r8+r12*8],rsi
 mov DWORD PTR [rdx+r12*4],1
cid_ok:
 mov eax,1
cid_unlock:
 mov ebx,eax
 lea rcx,[rdi+160]
 call nac_release_exclusive
 mov eax,ebx
 jmp cid_done
cid_bad:
 xor eax,eax
cid_done:
 add rsp,40
 pop r12
 pop rsi
 pop rdi
 pop rbx
 ret
boom_client_injected_domain ENDP
