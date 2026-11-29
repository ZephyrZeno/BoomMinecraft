; Class.getProtectionDomain0 only. Raw native semantics, not the public fallback.
; CLPD64/1: magic0 ABI4 bytes8 reserved12 JCLS16 actualACCP3*24 reserved32..63.
; (Context RCX,argv{canonical Class receiver} RDX,pool R8,operation0 R9D)->PD/null.
; primitive/void/ALL array mirrors return null. Ordinary/interface mirrors use
; the existing immutable Access alias owner, shared lock and bound/root state.
; Unbound/malformed VM metadata fails closed (builtin7); not a Java null domain.
; Actual Class oop ownership, normal layout, reverse index and canonical root
; identity are verified by the unchanged boom_java_class_typeid runtime service.
; No represented Class initialization, heap allocation, PD/Class-field write,
; new root or public allPermDomain fallback is implemented by this native.
; Trust existing source-proven bound states + nonnull-only immutable publishers.
EXTERN boom_java_class_typeid:PROC
PUBLIC boom_class_protection_domain_service
.code
boom_class_protection_domain_service PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz cpd_zero
 cmp DWORD PTR [rbx],0
 jne cpd_zero
 cmp QWORD PTR [rbx+16],0
 jne cpd_zero
 test rsi,rsi
 jz cpd_bad
 test r9d,r9d
 jnz cpd_bad
 test rdi,rdi
 jz cpd_bad
 test dil,7
 jnz cpd_bad
 cmp DWORD PTR [rdi],044504C43h
 jne cpd_bad
 cmp DWORD PTR [rdi+4],1
 jne cpd_bad
 cmp DWORD PTR [rdi+8],64
 jne cpd_bad
 cmp DWORD PTR [rdi+12],0
 jne cpd_bad
 cmp QWORD PTR [rdi+32],0
 jne cpd_bad
 cmp QWORD PTR [rdi+40],0
 jne cpd_bad
 cmp QWORD PTR [rdi+48],0
 jne cpd_bad
 cmp QWORD PTR [rdi+56],0
 jne cpd_bad
 cmp QWORD PTR [rdi+16],0
 je cpd_bad
 mov r12,QWORD PTR [rdi+24]
 mov rcx,r12
 call cpd_pool_valid
 test eax,eax
 jz cpd_bad
 mov rax,QWORD PTR [rdi+16]
 cmp DWORD PTR [rax],04A434C53h
 jne cpd_bad
 cmp DWORD PTR [rax+4],1
 jne cpd_bad
 mov edx,DWORD PTR [rax+12]
 cmp edx,DWORD PTR [r12+116]
 jne cpd_bad
 mov r8,QWORD PTR [rsi]
 mov rcx,rbx
 mov rdx,rax
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cpd_zero
 cmp eax,0FFFFFFFFh
 je cpd_bad
 mov r13d,eax
 mov rdx,QWORD PTR [rdi+16]
 cmp eax,DWORD PTR [rdx+12]
 jae cpd_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cpd_bad
 cmp DWORD PTR [rax],054595045h
 jne cpd_bad
 cmp DWORD PTR [rax+4],1
 jne cpd_bad
 mov eax,DWORD PTR [rax+8]
 test eax,eax
 jz cpd_zero
 cmp eax,3
 je cpd_zero
 cmp eax,1
 je cpd_ordinary
 cmp eax,2
 jne cpd_bad
cpd_ordinary:
 lea rcx,[r12+160]
 call cpd_acquire_shared
 mov rcx,r12
 mov edx,r13d
 call cpd_domain_type
 cmp eax,0FFFFFFFFh
 je cpd_locked_bad
 mov edx,eax
 mov rax,QWORD PTR [r12+168]
 cmp DWORD PTR [rax+rdx*4],edx
 jne cpd_locked_bad
 mov rax,QWORD PTR [r12+128]
 cmp DWORD PTR [rax+rdx*4],1
 jne cpd_locked_bad
 mov rax,QWORD PTR [r12+120]
 mov rax,QWORD PTR [rax+rdx*8]
 mov r13,rax
 lea rcx,[r12+160]
 call cpd_release_shared
 mov rax,r13
 jmp cpd_done
cpd_locked_bad:
 lea rcx,[r12+160]
 call cpd_release_shared
cpd_bad:
 mov DWORD PTR [rbx],7
cpd_zero:
 xor eax,eax
cpd_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_protection_domain_service ENDP
