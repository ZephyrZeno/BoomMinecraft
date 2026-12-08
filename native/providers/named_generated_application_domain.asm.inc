; Private CBDF policy7 nonnull built-in-loader publisher. (Pool192,Row64,owned Request96,native argv7)
; -> status0/7/20. No Context, Class state, E1 or definition-phase writes.
; Only the real nonnull built-in definer, canonical dynamic Module and live
; owned reservation may bind this ordinary Class's original raw NULL PD.
; Lock order is Core.Control.SRW -> Access.RW; no Java/allocation under either.
cdb_bind_generated_application_null PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push rbp
 .pushreg rbp
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,56
 .allocstack 56
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12,r9
 mov DWORD PTR [rsp+32],7
 test rsi,rsi
 jz cdbad_done
 test sil,7
 jnz cdbad_done
 test rdi,rdi
 jz cdbad_done
 test dil,7
 jnz cdbad_done
 test r12,r12
 jz cdbad_done
 test r12b,7
 jnz cdbad_done
 mov rdx,rbx
 call cdb_pool_valid
 test eax,eax
 jz cdbad_done
 cmp DWORD PTR [rsi+16],7
 jne cdbad_done
 mov eax,DWORD PTR [rsi+8]
 test eax,eax
 jz cdbad_done
 cmp eax,3
 jae cdbad_done
 cmp DWORD PTR [rsi+12],0
 je cdbad_done
 mov ebp,DWORD PTR [rsi]
 cmp ebp,DWORD PTR [rbx+16]
 jae cdbad_done
 cmp ebp,DWORD PTR [rsi+36]
 jne cdbad_done
 mov rdx,rbx
 mov r8d,ebp
 call cdb_row_lookup
 cmp rax,rsi
 jne cdbad_done
 cmp QWORD PTR [r12],0
 je cdbad_unsupported
 mov r10,QWORD PTR [rbx+56]
 mov eax,DWORD PTR [rsi+8]
 cmp eax,DWORD PTR [r10+84]
 jae cdbad_done
 mov r10,QWORD PTR [r10+56]
 mov rax,QWORD PTR [r10+rax*8]
 cmp rax,QWORD PTR [r12]
 jne cdbad_done
 cmp QWORD PTR [r12+40],0
 jne cdbad_unsupported
 cmp DWORD PTR [rdi],ebp
 jne cdbad_done
 mov eax,DWORD PTR [rsi+8]
 cmp eax,DWORD PTR [rdi+4]
 jne cdbad_done
 mov eax,DWORD PTR [rsi+4]
 cmp eax,DWORD PTR [rdi+8]
 jne cdbad_done
 cmp DWORD PTR [rdi+12],0
 jne cdbad_done
 cmp QWORD PTR [rdi+16],0
 je cdbad_done
 cmp QWORD PTR [rdi+24],0
 je cdbad_done
 mov rax,QWORD PTR [rbx+24]
 cmp rax,QWORD PTR [rdi+32]
 jne cdbad_done
 cmp QWORD PTR [rdi+40],0
 je cdbad_done
 cmp QWORD PTR [rdi+48],0
 je cdbad_done
 cmp QWORD PTR [rdi+56],0
 je cdbad_done
 mov rax,QWORD PTR [rdi+64]
 or rax,QWORD PTR [rdi+72]
 or rax,QWORD PTR [rdi+80]
 or rax,QWORD PTR [rdi+88]
 jnz cdbad_done
 mov r10,QWORD PTR [rbx+64]
 cmp DWORD PTR [r10],044504C43h
 jne cdbad_done
 cmp DWORD PTR [r10+4],1
 jne cdbad_done
 cmp DWORD PTR [r10+8],64
 jne cdbad_done
 cmp DWORD PTR [r10+12],0
 jne cdbad_done
 mov rax,QWORD PTR [r10+32]
 or rax,QWORD PTR [r10+40]
 or rax,QWORD PTR [r10+48]
 or rax,QWORD PTR [r10+56]
 jnz cdbad_done
 mov rax,QWORD PTR [rbx+56]
 cmp rax,QWORD PTR [r10+16]
 jne cdbad_done
 mov r13,QWORD PTR [r10+24]
 mov rcx,r13
 call cdbpd_pool_valid
 test eax,eax
 jz cdbad_done
 mov eax,DWORD PTR [rbx+16]
 cmp eax,DWORD PTR [r13+116]
 jne cdbad_done
 mov rax,QWORD PTR [rbx+96]
 cmp rax,QWORD PTR [r13+16]
 jne cdbad_done
 mov r10,QWORD PTR [rbx+56]
 cmp r10,QWORD PTR [r13+32]
 jne cdbad_done
 mov rax,QWORD PTR [r10+16]
 mov rax,QWORD PTR [rax+rbp*8]
 cmp rax,QWORD PTR [rdi+16]
 jne cdbad_done
 mov eax,ebp
 imul rax,48
 add rax,QWORD PTR [r10+24]
 mov edx,DWORD PTR [rsi+8]
 cmp DWORD PTR [rax+16],edx
 jne cdbad_done
 mov edx,DWORD PTR [rsi+12]
 cmp edx,DWORD PTR [rax+20]
 jne cdbad_done
 cmp DWORD PTR [rax+24],0
 jne cdbad_done
 ; Canonical module ownership and actual mirror fields, not cached rows alone.
 mov edx,DWORD PTR [rsi+8]
 mov ecx,DWORD PTR [rsi+12]
 cmp ecx,DWORD PTR [r10+88]
 jae cdbad_done
 mov rax,QWORD PTR [r10+128]
 cmp DWORD PTR [rax+rcx*4],edx
 jne cdbad_done
 mov rax,QWORD PTR [r10+64]
 mov rcx,QWORD PTR [rax+rcx*8]
 test rcx,rcx
 jz cdbad_done
 mov rax,QWORD PTR [rdi+16]
 mov rdx,QWORD PTR [r12]
 mov r8d,DWORD PTR [r10+96]
 cmp QWORD PTR [rax+r8],rdx
 jne cdbad_done
 mov r8d,DWORD PTR [r10+100]
 cmp QWORD PTR [rax+r8],rcx
 jne cdbad_done
 mov rax,QWORD PTR [r13+168]
 cmp DWORD PTR [rax+rbp*4],ebp
 jne cdbad_done
 mov r10,QWORD PTR [rbx+48]
 mov eax,DWORD PTR [rdi+8]
 cmp eax,DWORD PTR [r10+12]
 jae cdbad_done
 ; Core ledgers are loader-major: slot = loader*name_capacity + NameID.
 ; The original bootstrap helper's NameID-only index applies only to loader0.
 mov ecx,DWORD PTR [rsi+8]
 imul ecx,DWORD PTR [r10+12]
 add eax,ecx
 mov DWORD PTR [rsp+40],eax
 mov r14,QWORD PTR [r10+64]
 mov rcx,r14
 call AcquireSRWLockExclusive
 ; All following token, cookie, E1 and phase reads share the real Core lock.
 mov rax,QWORD PTR [r14+8]
 cmp rax,QWORD PTR [rdi+24]
 jne cdbad_core_done
 mov r10,QWORD PTR [rbx+96]
 cmp rax,QWORD PTR [r10]
 jne cdbad_core_done
 mov rax,QWORD PTR [r14+16]
 cmp rax,QWORD PTR [rdi+40]
 jne cdbad_core_done
 mov r10,QWORD PTR [rbx+40]
 mov r11,QWORD PTR [r10+32]
 mov rax,QWORD PTR [r11+8]
 cmp rax,QWORD PTR [r14+8]
 jne cdbad_core_done
 mov rax,QWORD PTR [r11+16]
 cmp rax,QWORD PTR [r14+16]
 jne cdbad_core_done
 mov eax,DWORD PTR [rsp+40]
 mov r15,QWORD PTR [r10+24]
 shl rax,5
 add r15,rax
 cmp DWORD PTR [r15+20],1
 jne cdbad_core_done
 mov rax,QWORD PTR [rdi+48]
 cmp rax,QWORD PTR [r15]
 jne cdbad_core_done
 mov rax,QWORD PTR [rdi+56]
 cmp rax,QWORD PTR [r15+8]
 jne cdbad_core_done
 cmp DWORD PTR [r15+16],ebp
 jne cdbad_core_done
 cmp QWORD PTR [r15+24],0
 jne cdbad_core_done
 mov r10,QWORD PTR [rbx+48]
 mov r10,QWORD PTR [r10+48]
 mov eax,DWORD PTR [rsp+40]
 cmp DWORD PTR [r10+rax*4],0
 jne cdbad_core_done
 lea rcx,[r13+160]
 call cdbpd_acquire_exclusive
 mov rax,QWORD PTR [r13+168]
 cmp DWORD PTR [rax+rbp*4],ebp
 jne cdbad_access_done
 mov r10,QWORD PTR [r13+120]
 mov r11,QWORD PTR [r13+128]
 cmp QWORD PTR [r10+rbp*8],0
 jne cdbad_access_done
 cmp DWORD PTR [r11+rbp*4],1
 je cdbad_bound
 cmp DWORD PTR [r11+rbp*4],0
 jne cdbad_access_done
 ; The real native request supplied NULL; no permissive fallback is invented.
 mov QWORD PTR [r10+rbp*8],0
 mov DWORD PTR [r11+rbp*4],1
cdbad_bound:
 mov DWORD PTR [rsp+32],0
cdbad_access_done:
 lea rcx,[r13+160]
 call cdbpd_release_exclusive
cdbad_core_done:
 mov rcx,r14
 call ReleaseSRWLockExclusive
 jmp cdbad_done
cdbad_unsupported:
 mov DWORD PTR [rsp+32],20
cdbad_done:
 mov eax,DWORD PTR [rsp+32]
 add rsp,56
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
cdb_bind_generated_application_null ENDP
