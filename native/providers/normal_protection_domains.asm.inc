; Source-planned ProtectionDomain bootstrap, entirely MASM. Trusted/live inputs.
; initialize(Context32 RCX,PDOM80 RDX,PDST48 R8)->Win32 status. No Context writes.
; PDOM80/1: magic0 ABI4 bytes8 rowBytes12 domains16 bindings20 rows*24
; bindings*32 registeredRoots*40 actualAccessPool*48 rootCells56 reserved60/64/72.
; DomainRow32: factory*0 argv*8 loaderKey16 sourceKey20 reservedQ24.
; BindingRow8: classID0 domainIndex4; strictly increasing classID order.
; PDST48/1: magic0 ABI4 result8 stage12 domain16 row20 rootsWritten24
; rowsBound28 callbackKind32 bindStatus36 classID40 reserved44.
; Stages: 1 plan,2 roots,3 factory,4 quiescence,5 binding,6 complete.
; Status0 success,13 invalid factory result,31 pending factory error,87 bad plan,
; 170 nonquiescent/nonzero roots; original binding errors propagate unchanged.
; Invalid pointer/range aliases return87 without writing the untrusted status.
; Caller registers the domain root bank BEFORE entry and serializes startup/GC.
; All factories are source-bound original-Java AOT adapters, not host callbacks.
; Returned nonnull PD is rooted before any following call. A failed callback's
; Context/pending is retained; no binding starts until ALL factories returned.
; On partial failure roots and prior bindings remain live for normal teardown.
; No automatic-GC/stack-root claim; this is the explicit noncollecting VM phase.
EXTERN boom_provider_access_bind_domain:PROC
PUBLIC boom_normal_protection_domains_initialize

PDOM_DISJOINT MACRO left, leftBytes, right, rightBytes
    mov rcx,left
    mov rdx,leftBytes
    mov r8,right
    mov r9,rightBytes
    call pdom_disjoint
    test eax,eax
    jz pdom_unreported_invalid
ENDM

.code
; Validate two finite nonoverlapping ranges. No dereference, leaf Win64 ABI.
pdom_disjoint PROC PRIVATE
    test rcx,rcx
    jz pdom_range_bad
    test r8,r8
    jz pdom_range_bad
    test rdx,rdx
    jz pdom_range_bad
    test r9,r9
    jz pdom_range_bad
    add rdx,rcx
    jc pdom_range_bad
    add r9,r8
    jc pdom_range_bad
    cmp rcx,r9
    jae pdom_range_ok
    cmp r8,rdx
    jae pdom_range_ok
pdom_range_bad:
    xor eax,eax
    ret
pdom_range_ok:
    mov eax,1
    ret
pdom_disjoint ENDP

boom_normal_protection_domains_initialize PROC FRAME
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
    sub rsp,112
    .allocstack 112
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    test rbx,rbx
    jz pdom_unreported_invalid
    test rsi,rsi
    jz pdom_unreported_invalid
    test rdi,rdi
    jz pdom_unreported_invalid
    mov rax,rbx
    or rax,rsi
    or rax,rdi
    test al,7
    jnz pdom_unreported_invalid
    PDOM_DISJOINT rbx,32,rdi,48
    PDOM_DISJOINT rsi,80,rbx,32
    PDOM_DISJOINT rsi,80,rdi,48
    cmp DWORD PTR [rsi],04D4F4450h
    jne pdom_unreported_invalid
    cmp DWORD PTR [rsi+4],1
    jne pdom_unreported_invalid
    cmp DWORD PTR [rsi+8],80
    jne pdom_unreported_invalid
    cmp DWORD PTR [rsi+12],32
    jne pdom_unreported_invalid
    mov eax,DWORD PTR [rsi+16]
    test eax,eax
    jz pdom_unreported_invalid
    cmp eax,65536
    ja pdom_unreported_invalid
    cmp eax,DWORD PTR [rsi+56]
    jne pdom_unreported_invalid
    shl rax,5
    mov QWORD PTR [rsp+32],rax
    shr rax,2
    mov QWORD PTR [rsp+48],rax
    mov eax,DWORD PTR [rsi+20]
    test eax,eax
    jz pdom_unreported_invalid
    cmp eax,1048576
    ja pdom_unreported_invalid
    shl rax,3
    mov QWORD PTR [rsp+40],rax
    cmp DWORD PTR [rsi+60],0
    jne pdom_unreported_invalid
    cmp QWORD PTR [rsi+64],0
    jne pdom_unreported_invalid
    cmp QWORD PTR [rsi+72],0
    jne pdom_unreported_invalid
    mov r12,QWORD PTR [rsi+24]
    mov r13,QWORD PTR [rsi+32]
    mov r14,QWORD PTR [rsi+40]
    mov rax,QWORD PTR [rsi+48]
    mov QWORD PTR [rsp+56],rax
    test r12,r12
    jz pdom_unreported_invalid
    test r13,r13
    jz pdom_unreported_invalid
    test r14,r14
    jz pdom_unreported_invalid
    test rax,rax
    jz pdom_unreported_invalid
    or rax,r12
    or rax,r13
    or rax,r14
    test al,7
    jnz pdom_unreported_invalid
    ; No status/root write is permitted before output/input disjointness.
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],rbx,32
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],rdi,48
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],rsi,80
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],r12,QWORD PTR [rsp+32]
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],r13,QWORD PTR [rsp+40]
    PDOM_DISJOINT r14,QWORD PTR [rsp+48],QWORD PTR [rsp+56],192
    PDOM_DISJOINT rdi,48,r12,QWORD PTR [rsp+32]
    PDOM_DISJOINT rdi,48,r13,QWORD PTR [rsp+40]
    PDOM_DISJOINT rdi,48,QWORD PTR [rsp+56],192
    PDOM_DISJOINT rbx,32,r12,QWORD PTR [rsp+32]
    PDOM_DISJOINT rbx,32,r13,QWORD PTR [rsp+40]
    PDOM_DISJOINT rbx,32,QWORD PTR [rsp+56],192
    PDOM_DISJOINT r12,QWORD PTR [rsp+32],r13,QWORD PTR [rsp+40]
    PDOM_DISJOINT r12,QWORD PTR [rsp+32],rsi,80
    PDOM_DISJOINT r13,QWORD PTR [rsp+40],rsi,80
    xor eax,eax
    mov QWORD PTR [rdi],rax
    mov QWORD PTR [rdi+8],rax
    mov QWORD PTR [rdi+16],rax
    mov QWORD PTR [rdi+24],rax
    mov QWORD PTR [rdi+32],rax
    mov QWORD PTR [rdi+40],rax
    mov DWORD PTR [rdi],054534450h
    mov DWORD PTR [rdi+4],1
    mov DWORD PTR [rdi+12],1
    mov DWORD PTR [rdi+16],-1
    mov DWORD PTR [rdi+20],-1
    mov DWORD PTR [rdi+40],-1
    mov eax,DWORD PTR [rbx]
    mov DWORD PTR [rdi+32],eax
    test eax,eax
    jnz pdom_factory_error
    cmp QWORD PTR [rbx+16],0
    jne pdom_invalid_result
    cmp DWORD PTR [rbx+12],0
    jne pdom_not_quiescent
    mov rax,QWORD PTR [rsi+48]
    cmp DWORD PTR [rax],050434341h
    jne pdom_invalid
    cmp DWORD PTR [rax+4],2
    je pdom_access_header_ready
    cmp DWORD PTR [rax+4],3
    jne pdom_invalid
pdom_access_header_ready:
    mov eax,DWORD PTR [rax+116]
    test eax,eax
    jz pdom_invalid
    cmp eax,1048576
    ja pdom_invalid
    mov DWORD PTR [rsp+64],eax
    xor r15d,r15d
pdom_validate_domains:
    mov rax,r15
    shl rax,5
    add rax,r12
    cmp QWORD PTR [rax],0
    je pdom_bad_domain
    mov rdx,QWORD PTR [rax+8]
    test rdx,rdx
    jz pdom_bad_domain
    test dl,7
    jnz pdom_bad_domain
    cmp DWORD PTR [rax+16],-1
    je pdom_bad_domain
    cmp DWORD PTR [rax+20],-1
    je pdom_bad_domain
    cmp QWORD PTR [rax+24],0
    jne pdom_bad_domain
    inc r15d
    cmp r15d,DWORD PTR [rsi+16]
    jb pdom_validate_domains
    xor r15d,r15d
pdom_validate_bindings:
    mov edx,DWORD PTR [r13+r15*8]
    mov ecx,DWORD PTR [r13+r15*8+4]
    cmp edx,DWORD PTR [rsp+64]
    jae pdom_bad_binding
    cmp ecx,DWORD PTR [rsi+16]
    jae pdom_bad_binding
    test r15d,r15d
    jz pdom_binding_order_ready
    cmp edx,DWORD PTR [rsp+72]
    jbe pdom_bad_binding
pdom_binding_order_ready:
    mov DWORD PTR [rsp+72],edx
    inc r15d
    cmp r15d,DWORD PTR [rsi+20]
    jb pdom_validate_bindings
    mov DWORD PTR [rdi+12],2
    xor r15d,r15d
pdom_validate_roots:
    cmp QWORD PTR [r14+r15*8],0
    jne pdom_nonzero_root
    inc r15d
    cmp r15d,DWORD PTR [rsi+16]
    jb pdom_validate_roots
    mov DWORD PTR [rdi+12],3
    xor r15d,r15d
pdom_factory_loop:
    mov DWORD PTR [rdi+16],r15d
    mov rax,r15
    shl rax,5
    add rax,r12
    mov rdx,QWORD PTR [rax+8]
    mov rax,QWORD PTR [rax]
    mov rcx,rbx
    call rax
    mov r10d,DWORD PTR [rbx]
    mov DWORD PTR [rdi+32],r10d
    test r10d,r10d
    jnz pdom_factory_error
    cmp QWORD PTR [rbx+16],0
    jne pdom_invalid_result
    test rax,rax
    jz pdom_invalid_result
    ; First destination for the successful oop is its registered strong root.
    mov QWORD PTR [r14+r15*8],rax
    inc DWORD PTR [rdi+24]
    cmp DWORD PTR [rbx+12],0
    jne pdom_not_quiescent
    inc r15d
    cmp r15d,DWORD PTR [rsi+16]
    jb pdom_factory_loop
    mov DWORD PTR [rdi+12],4
    mov DWORD PTR [rdi+16],-1
    cmp DWORD PTR [rbx+12],0
    jne pdom_not_quiescent
    mov DWORD PTR [rdi+12],5
    xor r15d,r15d
pdom_bind_loop:
    mov DWORD PTR [rdi+20],r15d
    mov edx,DWORD PTR [r13+r15*8]
    mov eax,DWORD PTR [r13+r15*8+4]
    mov DWORD PTR [rdi+40],edx
    mov DWORD PTR [rdi+16],eax
    mov r8,QWORD PTR [r14+rax*8]
    test r8,r8
    jz pdom_invalid_result
    mov rcx,QWORD PTR [rsi+48]
    call boom_provider_access_bind_domain
    mov DWORD PTR [rdi+36],eax
    test eax,eax
    jnz pdom_result
    inc DWORD PTR [rdi+28]
    inc r15d
    cmp r15d,DWORD PTR [rsi+20]
    jb pdom_bind_loop
    mov DWORD PTR [rdi+12],6
    mov DWORD PTR [rdi+16],-1
    mov DWORD PTR [rdi+20],-1
    mov DWORD PTR [rdi+40],-1
    xor eax,eax
    jmp pdom_result
pdom_bad_domain:
    mov DWORD PTR [rdi+16],r15d
    jmp pdom_invalid
pdom_bad_binding:
    mov DWORD PTR [rdi+20],r15d
    mov DWORD PTR [rdi+16],ecx
    mov DWORD PTR [rdi+40],edx
pdom_invalid:
    mov eax,87
    jmp pdom_result
pdom_nonzero_root:
    mov DWORD PTR [rdi+16],r15d
    mov eax,170
    jmp pdom_result
pdom_not_quiescent:
    mov DWORD PTR [rdi+12],4
    mov eax,170
    jmp pdom_result
pdom_factory_error:
    mov eax,31
    jmp pdom_result
pdom_invalid_result:
    mov eax,13
pdom_result:
    mov DWORD PTR [rdi+8],eax
    jmp pdom_done
pdom_unreported_invalid:
    mov eax,87
pdom_done:
    add rsp,112
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
boom_normal_protection_domains_initialize ENDP

PURGE PDOM_DISJOINT
