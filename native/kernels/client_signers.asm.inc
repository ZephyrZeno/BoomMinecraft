; (Context32, verified single-signer chain) -> CodeSigner[1].
; Only the compiler supplies the four immutable DER slices, in CertPath order.
; All reference fields belong to the original translated JDK constructors.
.code
cd_signers PROC PRIVATE FRAME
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
 mov r12,rdx
 cmp QWORD PTR [r12],4
 jne cs_fail
 add r12,8

 ; Certificate[4]
 lea r8,boom_t@CS_CERT_ARRAY@
 mov QWORD PTR [rsp+48],4
 lea rdx,[rsp+48]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov r9d,1
 mov QWORD PTR [rsp+32],rbx
 call boom_typed_multi_new
 test rax,rax
 jz cs_fail
 mov r13,rax
 xor r14d,r14d
cs_cert_loop:
 mov rax,QWORD PTR [r12]
 test rax,rax
 jz cs_fail
 cmp rax,65535
 ja cs_fail
 cmp QWORD PTR [r12+8],0
 je cs_fail
 mov QWORD PTR [rsp+48],rax
 lea rdx,[rsp+48]
 lea r8,boom_t@CS_BYTES@
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov r9d,1
 mov QWORD PTR [rsp+32],rbx
 call boom_typed_multi_new
 test rax,rax
 jz cs_fail
 mov r15,rax
 mov rdi,rax
 mov rsi,QWORD PTR [r12+8]
 mov rcx,QWORD PTR [r12]
 rep movsb

 lea rcx,boom_class@CS_X509@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cs_fail
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CS_X509@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cs_fail
 mov rdi,rax
 mov QWORD PTR [rsp+32],rdi
 mov QWORD PTR [rsp+40],r15
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CS_NEW_X509@
 cmp DWORD PTR [rbx],0
 jne cs_zero
 cmp QWORD PTR [rbx+16],0
 jne cs_zero
 mov QWORD PTR [r13+r14*8],rdi
 add r12,16
 inc r14d
 cmp r14d,4
 jb cs_cert_loop

 ; new X509CertPath(Arrays.asList(certs))
 mov QWORD PTR [rsp+32],r13
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CS_LIST@
 cmp DWORD PTR [rbx],0
 jne cs_zero
 cmp QWORD PTR [rbx+16],0
 jne cs_zero
 test rax,rax
 jz cs_fail
 mov r15,rax
 lea rcx,boom_class@CS_PATH@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cs_fail
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CS_PATH@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cs_fail
 mov rdi,rax
 mov QWORD PTR [rsp+32],rdi
 mov QWORD PTR [rsp+40],r15
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CS_NEW_PATH@
 cmp DWORD PTR [rbx],0
 jne cs_zero
 cmp QWORD PTR [rbx+16],0
 jne cs_zero

 ; The verified client signer carries no Timestamp.
 lea rcx,boom_class@CS_SIGNER@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cs_fail
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CS_SIGNER@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cs_fail
 mov r15,rax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rdi
 mov QWORD PTR [rsp+48],0
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@CS_NEW_SIGNER@
 cmp DWORD PTR [rbx],0
 jne cs_zero
 cmp QWORD PTR [rbx+16],0
 jne cs_zero

 mov QWORD PTR [rsp+48],1
 lea rdx,[rsp+48]
 lea r8,boom_t@CS_SIGNER_ARRAY@
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov r9d,1
 mov QWORD PTR [rsp+32],rbx
 call boom_typed_multi_new
 test rax,rax
 jz cs_fail
 mov QWORD PTR [rax],r15
 jmp cs_done
cs_fail:
 cmp DWORD PTR [rbx],0
 jne cs_zero
 cmp QWORD PTR [rbx+16],0
 jne cs_zero
 mov DWORD PTR [rbx],7
cs_zero:
 xor eax,eax
cs_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cd_signers ENDP
