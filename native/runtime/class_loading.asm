; Source-bound named scalar loaded-class dictionary. Pool128 / Publication64.
; See native-config/class-loading-abi.json. No Java loading, allocation or clinit.
; Metadata pointers/array ownership are trusted Source-verified live inputs.
; The registry borrows JCLS roots/heap for one VM lifetime; it owns no heap lease.
option casemap:none
EXTERN AcquireSRWLockShared:PROC
EXTERN ReleaseSRWLockShared:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
PUBLIC boom_class_loading_attach
PUBLIC boom_class_loading_publish
PUBLIC boom_class_loading_find
.code

; Preserve argument registers. EAX1 valid /0 malformed metadata.
class_loading_pool_valid PROC PRIVATE
 test rdx,rdx
 jz clp_bad
 test dl,7
 jnz clp_bad
 cmp DWORD PTR [rdx],04A434C4Ch
 jne clp_bad
 cmp DWORD PTR [rdx+4],1
 jne clp_bad
 cmp DWORD PTR [rdx+20],0
 jne clp_bad
 cmp QWORD PTR [rdx+24],0
 je clp_bad
 cmp QWORD PTR [rdx+80],0
 jne clp_bad
 cmp QWORD PTR [rdx+88],0
 jne clp_bad
 cmp QWORD PTR [rdx+96],0
 jne clp_bad
 cmp QWORD PTR [rdx+104],0
 jne clp_bad
 cmp QWORD PTR [rdx+112],0
 jne clp_bad
 cmp QWORD PTR [rdx+120],0
 jne clp_bad
 mov eax,DWORD PTR [rdx+8]
 dec eax
 cmp eax,0FFFFFh
 ja clp_bad
 mov eax,DWORD PTR [rdx+12]
 test eax,eax
 jz clp_bad
 cmp eax,DWORD PTR [rdx+8]
 ja clp_bad
 mov r10d,DWORD PTR [rdx+16]
 dec r10d
 cmp r10d,65535
 ja clp_bad
 inc r10d
 imul rax,r10
 cmp rax,01000000h
 ja clp_bad
 mov r10,QWORD PTR [rdx+32]
 test r10,r10
 jz clp_bad
 test r10b,7
 jnz clp_bad
 mov r11,QWORD PTR [rdx+40]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 mov r11,QWORD PTR [rdx+48]
 test r11,r11
 jz clp_bad
 test r11b,3
 jnz clp_bad
 mov r11,QWORD PTR [rdx+56]
 test r11,r11
 jz clp_bad
 test r11b,3
 jnz clp_bad
 mov r11,QWORD PTR [rdx+64]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 cmp QWORD PTR [r11+24],0
 jne clp_bad
 mov r11,QWORD PTR [rdx+72]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 cmp DWORD PTR [r11],04A434C42h
 jne clp_bad
 cmp DWORD PTR [r11+4],1
 jne clp_bad
 mov rax,QWORD PTR [r11+8]
 cmp rax,QWORD PTR [rdx+24]
 jne clp_bad
 mov eax,DWORD PTR [r11+16]
 cmp eax,DWORD PTR [rdx+8]
 jne clp_bad
 mov eax,DWORD PTR [r11+20]
 cmp eax,DWORD PTR [rdx+12]
 jne clp_bad
 mov eax,DWORD PTR [r11+24]
 cmp eax,DWORD PTR [rdx+16]
 jne clp_bad
 cmp DWORD PTR [r11+28],0
 jne clp_bad
 cmp DWORD PTR [r10],04A434C53h
 jne clp_bad
 cmp DWORD PTR [r10+4],1
 jne clp_bad
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [rdx+8]
 jne clp_bad
 mov eax,DWORD PTR [r10+84]
 cmp eax,DWORD PTR [rdx+16]
 jne clp_bad
 mov r11,QWORD PTR [r10+16]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 mov r11,QWORD PTR [r10+24]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 mov r11,QWORD PTR [r10+48]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 mov r11,QWORD PTR [r10+56]
 test r11,r11
 jz clp_bad
 test r11b,7
 jnz clp_bad
 cmp QWORD PTR [r11],0
 jne clp_bad
 mov eax,1
 ret
clp_bad:
 xor eax,eax
 ret
class_loading_pool_valid ENDP

; Caller holds registry lock. Preserve arguments. EAX1 bound /2 unavailable /0 bad.
class_loading_binding_valid PROC PRIVATE
 mov r10,QWORD PTR [rdx+64]
 mov rax,QWORD PTR [r10+8]
 test rax,rax
 jz clb_no_heap
 cmp QWORD PTR [r10+16],0
 je clb_bad
 mov r11,QWORD PTR [rdx+32]
 mov r11,QWORD PTR [r11+48]
 mov r11,QWORD PTR [r11]
 test r11,r11
 jz clb_unprovided
 cmp r11,rax
 jne clb_bad
 mov eax,1
 ret
clb_no_heap:
 cmp QWORD PTR [r10+16],0
 jne clb_bad
clb_unprovided:
 mov eax,2
 ret
clb_bad:
 xor eax,eax
 ret
class_loading_binding_valid ENDP

; RDX Pool,R8D TYPE index. Preserve arguments. EAX1 named target /2 unavailable /0 bad.
class_loading_target_valid PROC PRIVATE
 cmp r8d,DWORD PTR [rdx+8]
 jae clt_bad
 mov eax,r8d
 shl rax,4
 add rax,QWORD PTR [rdx+40]
 cmp DWORD PTR [rax+12],0
 jne clt_bad
 cmp DWORD PTR [rax+8],1
 je clt_named
 cmp DWORD PTR [rax+8],0
 je clt_unprovided
 cmp DWORD PTR [rax+8],2
 je clt_unprovided
 cmp DWORD PTR [rax+8],4
 je clt_unprovided
 jmp clt_bad
clt_named:
 mov r10d,DWORD PTR [rax]
 cmp r10d,DWORD PTR [rdx+12]
 jae clt_bad
 mov r10d,DWORD PTR [rax+4]
 cmp r10d,DWORD PTR [rdx+16]
 jae clt_bad
 mov r11,QWORD PTR [rdx+32]
 mov eax,r8d
 imul rax,48
 add rax,QWORD PTR [r11+24]
 cmp DWORD PTR [rax+16],r10d
 jne clt_bad
 test DWORD PTR [rax+24],2
 jnz clt_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz clt_bad
 test al,7
 jnz clt_bad
 cmp DWORD PTR [rax],054595045h
 jne clt_bad
 cmp DWORD PTR [rax+4],1
 jne clt_bad
 mov eax,DWORD PTR [rax+8]
 dec eax
 cmp eax,1
 ja clt_bad
 mov rax,QWORD PTR [r11+16]
 cmp QWORD PTR [rax+r8*8],0
 je clt_unprovided
 test r10d,r10d
 jz clt_good
 mov rax,QWORD PTR [r11+56]
 cmp QWORD PTR [rax+r10*8],0
 je clt_unprovided
clt_good:
 mov eax,1
 ret
clt_unprovided:
 mov eax,2
 ret
clt_bad:
 xor eax,eax
 ret
class_loading_target_valid ENDP

; RCX Context,RDX kind. Never replace any existing kind or pending OOP.
class_loading_error PROC PRIVATE
 test rcx,rcx
 jz cle_done
 cmp DWORD PTR [rcx],0
 jne cle_done
 cmp QWORD PTR [rcx+16],0
 jne cle_done
 mov DWORD PTR [rcx],edx
cle_done:
 ret
class_loading_error ENDP

; attach(Context32*,Pool128*,current heap identity,unique VM heap cookie)->status0/1.
boom_class_loading_attach PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12,r9
 mov DWORD PTR [rsp+32],1
 test rbx,rbx
 jz cla_done
 cmp DWORD PTR [rbx],0
 jne cla_done
 cmp QWORD PTR [rbx+16],0
 jne cla_done
 call class_loading_pool_valid
 test eax,eax
 jz cla_bad
 test rdi,rdi
 jz cla_unprovided
 test r12,r12
 jz cla_bad
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+48]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cla_unprovided
 cmp rax,rdi
 jne cla_bad
 mov r13,QWORD PTR [rsi+64]
 mov rcx,r13
 call AcquireSRWLockExclusive
 mov rax,QWORD PTR [r13+8]
 test rax,rax
 jz cla_initial
 cmp QWORD PTR [r13+16],0
 je cla_locked_bad
 cmp rax,rdi
 jne cla_locked_bad
 cmp QWORD PTR [r13+16],r12
 jne cla_locked_bad
 jmp cla_success
cla_initial:
 cmp QWORD PTR [r13+16],0
 jne cla_locked_bad
 mov r14,QWORD PTR [rsi+48]
 mov r15d,DWORD PTR [rsi+12]
 mov eax,DWORD PTR [rsi+16]
 imul r15,rax
cla_zero_entries:
 cmp DWORD PTR [r14],0
 jne cla_locked_bad
 add r14,4
 dec r15
 jnz cla_zero_entries
 mov r14,QWORD PTR [rsi+56]
 mov r15d,DWORD PTR [rsi+16]
cla_coverage:
 cmp DWORD PTR [r14],1
 ja cla_locked_bad
 add r14,4
 dec r15
 jnz cla_coverage
 mov QWORD PTR [r13+8],rdi
 mov QWORD PTR [r13+16],r12
cla_success:
 mov DWORD PTR [rsp+32],0
 jmp cla_unlock
cla_locked_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
cla_unlock:
 mov rcx,r13
 call ReleaseSRWLockExclusive
 jmp cla_done
cla_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
 jmp cla_done
cla_unprovided:
 mov rcx,rbx
 mov edx,20
 call class_loading_error
cla_done:
 mov eax,DWORD PTR [rsp+32]
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_loading_attach ENDP

; publish(Context32*,Pool128*,Publication64*)->0 success /1 Context error /2 conflict.
; Only this procedure writes entry cells; a later initializer failure cannot unpublish.
boom_class_loading_publish PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov DWORD PTR [rsp+32],1
 test rbx,rbx
 jz clpub_done
 cmp DWORD PTR [rbx],0
 jne clpub_done
 cmp QWORD PTR [rbx+16],0
 jne clpub_done
 call class_loading_pool_valid
 test eax,eax
 jz clpub_bad
 test rdi,rdi
 jz clpub_bad
 test dil,7
 jnz clpub_bad
 cmp QWORD PTR [rdi+48],0
 jne clpub_bad
 cmp QWORD PTR [rdi+56],0
 jne clpub_bad
 mov rax,QWORD PTR [rdi+32]
 cmp rax,QWORD PTR [rsi+24]
 jne clpub_bad
 mov r13,QWORD PTR [rsi+64]
 mov rcx,r13
 call AcquireSRWLockExclusive
 mov rdx,rsi
 call class_loading_binding_valid
 cmp eax,2
 je clpub_locked_unprovided
 test eax,eax
 jz clpub_locked_bad
 mov rax,QWORD PTR [rdi+24]
 cmp rax,QWORD PTR [r13+8]
 jne clpub_locked_bad
 mov rax,QWORD PTR [rdi+40]
 cmp rax,QWORD PTR [r13+16]
 jne clpub_locked_bad
 mov r8d,DWORD PTR [rdi]
 mov rdx,rsi
 call class_loading_target_valid
 cmp eax,2
 je clpub_locked_unprovided
 test eax,eax
 jz clpub_locked_bad
 mov r12d,DWORD PTR [rdi]
 inc r12d
 mov eax,DWORD PTR [rdi]
 shl rax,4
 add rax,QWORD PTR [rsi+40]
 mov r14d,DWORD PTR [rax]
 mov edx,DWORD PTR [rax+4]
 cmp edx,DWORD PTR [rdi+4]
 jne clpub_locked_bad
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+16]
 mov r8d,DWORD PTR [rdi]
 mov rax,QWORD PTR [rax+r8*8]
 cmp rax,QWORD PTR [rdi+16]
 jne clpub_locked_bad
 mov r15d,DWORD PTR [rdi+8]
 cmp r15d,DWORD PTR [rsi+16]
 jae clpub_locked_bad
 test r15d,r15d
 jz clpub_loader_ready
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+56]
 cmp QWORD PTR [rax+r15*8],0
 je clpub_locked_unprovided
clpub_loader_ready:
 cmp DWORD PTR [rdi+12],1
 je clpub_definition
 cmp DWORD PTR [rdi+12],2
 jne clpub_locked_bad
 ; An initiating entry is impossible before the actual defining entry exists.
 mov eax,DWORD PTR [rdi+4]
 mov edx,DWORD PTR [rsi+12]
 imul rax,rdx
 add rax,r14
 mov rdx,QWORD PTR [rsi+48]
 mov eax,DWORD PTR [rdx+rax*4]
 test eax,eax
 jz clpub_locked_unprovided
 cmp eax,DWORD PTR [rsi+8]
 ja clpub_locked_bad
 cmp eax,r12d
 jne clpub_conflict
 jmp clpub_slot
clpub_definition:
 cmp r15d,DWORD PTR [rdi+4]
 jne clpub_locked_bad
clpub_slot:
 mov eax,r15d
 mov edx,DWORD PTR [rsi+12]
 imul rax,rdx
 add rax,r14
 mov rdx,QWORD PTR [rsi+48]
 lea rdx,[rdx+rax*4]
 mov eax,DWORD PTR [rdx]
 test eax,eax
 jz clpub_insert
 cmp eax,DWORD PTR [rsi+8]
 ja clpub_locked_bad
 cmp eax,r12d
 jne clpub_conflict
 jmp clpub_success
clpub_insert:
 mov DWORD PTR [rdx],r12d
clpub_success:
 mov DWORD PTR [rsp+32],0
 jmp clpub_unlock
clpub_conflict:
 ; Caller must construct the proper Java LinkageError or retain an explicit gap.
 ; No Context field and no previous dictionary entry is changed here.
 mov DWORD PTR [rsp+32],2
 jmp clpub_unlock
clpub_locked_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
 jmp clpub_unlock
clpub_locked_unprovided:
 mov rcx,rbx
 mov edx,20
 call class_loading_error
clpub_unlock:
 mov rcx,r13
 call ReleaseSRWLockExclusive
 jmp clpub_done
clpub_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
clpub_done:
 mov eax,DWORD PTR [rsp+32]
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_loading_publish ENDP

; find(Context32*,Pool128*,initiating loader key,canonical internal name ID)->Class oop/0.
; Caller has normalized/fully compared the name. FFFFFFFFh is the proved unknown ID.
boom_class_loading_find PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r8d
 mov r12d,r9d
 mov QWORD PTR [rsp+40],0
 test rbx,rbx
 jz clf_done
 cmp DWORD PTR [rbx],0
 jne clf_done
 cmp QWORD PTR [rbx+16],0
 jne clf_done
 call class_loading_pool_valid
 test eax,eax
 jz clf_bad
 cmp edi,DWORD PTR [rsi+16]
 jae clf_bad
 cmp r12d,0FFFFFFFFh
 je clf_name_ready
 cmp r12d,DWORD PTR [rsi+12]
 jae clf_bad
clf_name_ready:
 test edi,edi
 jz clf_loader_ready
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+56]
 cmp QWORD PTR [rax+rdi*8],0
 je clf_unprovided
clf_loader_ready:
 mov r13,QWORD PTR [rsi+64]
 mov rcx,r13
 call AcquireSRWLockShared
 mov rdx,rsi
 call class_loading_binding_valid
 cmp eax,2
 je clf_locked_unprovided
 test eax,eax
 jz clf_locked_bad
 mov rax,QWORD PTR [rsi+56]
 mov r14d,DWORD PTR [rax+rdi*4]
 cmp r14d,1
 ja clf_locked_bad
 cmp r12d,0FFFFFFFFh
 je clf_empty
 mov eax,edi
 mov edx,DWORD PTR [rsi+12]
 imul rax,rdx
 add rax,r12
 mov rdx,QWORD PTR [rsi+48]
 mov r15d,DWORD PTR [rdx+rax*4]
 test r15d,r15d
 jz clf_empty
 cmp r15d,DWORD PTR [rsi+8]
 ja clf_locked_bad
 lea r8d,[r15-1]
 mov rdx,rsi
 call class_loading_target_valid
 cmp eax,1
 jne clf_locked_bad
 lea eax,[r15-1]
 shl rax,4
 add rax,QWORD PTR [rsi+40]
 cmp DWORD PTR [rax],r12d
 jne clf_locked_bad
 ; Every hit must still have its original defining-loader/name entry.
 mov eax,DWORD PTR [rax+4]
 mov edx,DWORD PTR [rsi+12]
 imul rax,rdx
 add rax,r12
 mov rdx,QWORD PTR [rsi+48]
 cmp DWORD PTR [rdx+rax*4],r15d
 jne clf_locked_bad
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+16]
 lea edx,[r15-1]
 mov rax,QWORD PTR [rax+rdx*8]
 mov QWORD PTR [rsp+40],rax
 jmp clf_unlock
clf_empty:
 test r14d,r14d
 jz clf_locked_unprovided
 jmp clf_unlock
clf_locked_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
 jmp clf_unlock
clf_locked_unprovided:
 mov rcx,rbx
 mov edx,20
 call class_loading_error
clf_unlock:
 mov rcx,r13
 call ReleaseSRWLockShared
 jmp clf_done
clf_bad:
 mov rcx,rbx
 mov edx,7
 call class_loading_error
 jmp clf_done
clf_unprovided:
 mov rcx,rbx
 mov edx,20
 call class_loading_error
clf_done:
 mov rax,QWORD PTR [rsp+40]
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_loading_find ENDP
END
