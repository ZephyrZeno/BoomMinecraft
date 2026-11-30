; Controlled OS delegates and fault callbacks for the real ASM String factory.
; Host writes metadata only. No real environment characters are stored in logs.
option casemap:none
EXTERN GetEnvironmentStringsW:PROC
EXTERN FreeEnvironmentStringsW:PROC
EXTERN GetEnvironmentStringsA:PROC
EXTERN FreeEnvironmentStringsA:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_process_environment_block_service:PROC
.data
ALIGN 8
PUBLIC fixture_peb_state
fixture_peb_state BYTE 128 DUP(0)
.code
PUBLIC fixture_peb_get_w
fixture_peb_get_w PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [fixture_peb_state+16]
 cmp DWORD PTR [fixture_peb_state+36],1
 je fixture_peb_get_w_real
 cmp DWORD PTR [fixture_peb_state+36],2
 je fixture_peb_get_w_null
 mov rax,QWORD PTR [fixture_peb_state]
 jmp fixture_peb_get_w_done
fixture_peb_get_w_real:
 call GetEnvironmentStringsW
 jmp fixture_peb_get_w_done
fixture_peb_get_w_null:
 xor eax,eax
fixture_peb_get_w_done:
 add rsp,40
 ret
fixture_peb_get_w ENDP

PUBLIC fixture_peb_free_w
fixture_peb_free_w PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [fixture_peb_state+20]
 mov QWORD PTR [fixture_peb_state+40],rcx
 cmp DWORD PTR [fixture_peb_state+36],1
 je fixture_peb_free_w_real
 cmp rcx,QWORD PTR [fixture_peb_state]
 je fixture_peb_free_w_controlled
 mov DWORD PTR [fixture_peb_state+68],1
fixture_peb_free_w_controlled:
 mov eax,1
 cmp DWORD PTR [fixture_peb_state+60],0
 je fixture_peb_free_w_done
 xor eax,eax
 jmp fixture_peb_free_w_done
fixture_peb_free_w_real:
 call FreeEnvironmentStringsW
fixture_peb_free_w_done:
 add rsp,40
 ret
fixture_peb_free_w ENDP

PUBLIC fixture_peb_get_a
fixture_peb_get_a PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [fixture_peb_state+24]
 cmp DWORD PTR [fixture_peb_state+36],1
 je fixture_peb_get_a_real
 mov rax,QWORD PTR [fixture_peb_state+8]
 jmp fixture_peb_get_a_done
fixture_peb_get_a_real:
 call GetEnvironmentStringsA
fixture_peb_get_a_done:
 add rsp,40
 ret
fixture_peb_get_a ENDP

PUBLIC fixture_peb_free_a
fixture_peb_free_a PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [fixture_peb_state+28]
 mov QWORD PTR [fixture_peb_state+48],rcx
 cmp DWORD PTR [fixture_peb_state+36],1
 je fixture_peb_free_a_real
 cmp rcx,QWORD PTR [fixture_peb_state+8]
 je fixture_peb_free_a_controlled
 mov DWORD PTR [fixture_peb_state+68],1
fixture_peb_free_a_controlled:
 mov eax,1
 jmp fixture_peb_free_a_done
fixture_peb_free_a_real:
 call FreeEnvironmentStringsA
fixture_peb_free_a_done:
 add rsp,40
 ret
fixture_peb_free_a ENDP

PUBLIC fixture_peb_copy
fixture_peb_copy PROC
 lock inc DWORD PTR [fixture_peb_state+32]
 mov rax,rsp
 and eax,15
 cmp eax,8
 je fixture_peb_copy_aligned
 mov DWORD PTR [fixture_peb_state+72],1
fixture_peb_copy_aligned:
 mov eax,DWORD PTR [fixture_peb_state+56]
 test eax,eax
 jz fixture_peb_copy_normal
 cmp eax,1
 je fixture_peb_copy_pending
 cmp eax,2
 je fixture_peb_copy_oom
 cmp eax,4
 je fixture_peb_copy_pending_only
 cmp eax,5
 je fixture_peb_copy_pending_value
 xor eax,eax
 ret
fixture_peb_copy_pending:
 mov DWORD PTR [rcx],16
 mov DWORD PTR [rcx+4],076543210h
 mov DWORD PTR [rcx+8],012345678h
 mov DWORD PTR [rcx+12],99
 mov rax,01122334455667788h
 mov QWORD PTR [rcx+16],rax
 mov rax,08877665544332211h
 mov QWORD PTR [rcx+24],rax
 xor eax,eax
 ret
fixture_peb_copy_oom:
 mov DWORD PTR [rcx],3
 xor eax,eax
 ret
fixture_peb_copy_pending_only:
 mov rax,01122334455667788h
 mov QWORD PTR [rcx+16],rax
 xor eax,eax
 ret
fixture_peb_copy_pending_value:
 mov rax,01122334455667788h
 mov QWORD PTR [rcx+16],rax
 mov rax,0FEDCBA9876543210h
 ret
fixture_peb_copy_normal:
 jmp boom_java_property_copy
fixture_peb_copy ENDP

; Complete Win64 GPR preservation check around the production service.
; (ctx,pool,Output16*) -> result; Output16 stores result and preservation flag.
PUBLIC fixture_peb_check_abi
fixture_peb_check_abi PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov rbx,01122334455667788h
 mov rbp,02233445566778899h
 mov rsi,033445566778899AAh
 mov rdi,0445566778899AABBh
 mov r12,05566778899AABBCCh
 mov r13,066778899AABBCCDDh
 mov r14,0778899AABBCCDDEEh
 mov r15,08899AABBCCDDEEFFh
 mov r8,rdx
 xor edx,edx
 xor r9d,r9d
 call boom_process_environment_block_service
 mov QWORD PTR [rsp+56],rax
 mov r10,QWORD PTR [rsp+48]
 mov QWORD PTR [r10],rax
 mov DWORD PTR [r10+8],0
 mov rax,01122334455667788h
 cmp rbx,rax
 jne fixture_peb_abi_bad
 mov rax,02233445566778899h
 cmp rbp,rax
 jne fixture_peb_abi_bad
 mov rax,033445566778899AAh
 cmp rsi,rax
 jne fixture_peb_abi_bad
 mov rax,0445566778899AABBh
 cmp rdi,rax
 jne fixture_peb_abi_bad
 mov rax,05566778899AABBCCh
 cmp r12,rax
 jne fixture_peb_abi_bad
 mov rax,066778899AABBCCDDh
 cmp r13,rax
 jne fixture_peb_abi_bad
 mov rax,0778899AABBCCDDEEh
 cmp r14,rax
 jne fixture_peb_abi_bad
 mov rax,08899AABBCCDDEEFFh
 cmp r15,rax
 jne fixture_peb_abi_bad
 jmp fixture_peb_abi_done
fixture_peb_abi_bad:
 mov DWORD PTR [r10+8],1
fixture_peb_abi_done:
 mov rax,QWORD PTR [rsp+56]
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
fixture_peb_check_abi ENDP
END
