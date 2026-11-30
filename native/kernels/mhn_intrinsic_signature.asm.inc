; Compiler seam: complete readonly canonical BSGN replaces an unavailable
; intrinsic RMN argument. Only an already published, validated MHIO record may
; reach the existing typed dispatcher. (Context32 RCX, raw argv RDX, BSGN R8).
.code
PUBLIC boom_mhn_intrinsic_signature_invoke
boom_mhn_intrinsic_signature_invoke PROC FRAME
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
 mov rsi,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+32],0
 test rbx,rbx
 jz mhis_invoke_zero
 cmp DWORD PTR [rbx],0
 jne mhis_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mhis_invoke_zero
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mhis_invoke_unsupported
 lea rcx,boom_mhn_intrinsic_owner
 mov rdx,rdi
 call boom_mhn_intrinsic_owner_find_signature
 test rax,rax
 jz mhis_invoke_not_found
 mov r8,rax
 mov rcx,rbx
 mov rdx,rsi
 call QWORD PTR [rax+40]
 mov QWORD PTR [rsp+32],rax
 jmp mhis_invoke_leave
mhis_invoke_not_found:
 mov DWORD PTR [rbx],20
mhis_invoke_leave:
 lea rcx,boom_mhn_intrinsic_owner
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mhis_invoke_result
 cmp DWORD PTR [rbx],0
 jne mhis_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mhis_invoke_zero
mhis_invoke_unsupported:
 mov DWORD PTR [rbx],20
mhis_invoke_zero:
 xor eax,eax
 jmp mhis_invoke_done
mhis_invoke_result:
 cmp DWORD PTR [rbx],0
 jne mhis_invoke_zero
 cmp QWORD PTR [rbx+16],0
 jne mhis_invoke_zero
 mov rax,QWORD PTR [rsp+32]
mhis_invoke_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_signature_invoke ENDP
