; Native protocol fixture only. This data replaces the readonly production ROM
; provider while linking the exact production service code object unchanged.
option casemap:none
EXTERN boom_stack_walk_mode_check_service:PROC
.data
ALIGN 16
PUBLIC boom_stack_walk_mode_check_pool
boom_stack_walk_mode_check_pool DWORD 0434D5753h,1,32,0,2,32,256,0
.code
PUBLIC fixture_swmc_reset
fixture_swmc_reset PROC
 lea rax,boom_stack_walk_mode_check_pool
 mov DWORD PTR [rax],0434D5753h
 mov DWORD PTR [rax+4],1
 mov DWORD PTR [rax+8],32
 mov DWORD PTR [rax+12],0
 mov DWORD PTR [rax+16],2
 mov DWORD PTR [rax+20],32
 mov DWORD PTR [rax+24],256
 mov DWORD PTR [rax+28],0
 ret
fixture_swmc_reset ENDP

; Controlled native metadata only: DWORD index0..7, value. No managed objects.
PUBLIC fixture_swmc_word
fixture_swmc_word PROC
 xor eax,eax
 cmp ecx,7
 ja fixture_swmc_word_done
 lea r10,boom_stack_walk_mode_check_pool
 mov DWORD PTR [r10+rcx*4],edx
 mov eax,1
fixture_swmc_word_done:
 ret
fixture_swmc_word ENDP

; Same first four arguments as the service; arg5 receives ABI fault bits.
; Eight saved nonvolatile GPRs and XMM6/XMM15 are exercised around the call.
PUBLIC fixture_swmc_check_abi
fixture_swmc_check_abi PROC FRAME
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
 sub rsp,104
 .allocstack 104
 movdqu XMMWORD PTR [rsp+64],xmm6
 .savexmm128 xmm6,64
 movdqu XMMWORD PTR [rsp+80],xmm15
 .savexmm128 xmm15,80
 .endprolog
 mov r10,QWORD PTR [rsp+208]
 mov QWORD PTR [rsp+32],r10
 mov rbx,01122334455667788h
 mov rbp,02233445566778899h
 mov rsi,033445566778899AAh
 mov rdi,0445566778899AABBh
 mov r12,05566778899AABBCCh
 mov r13,066778899AABBCCDDh
 mov r14,0778899AABBCCDDEEh
 mov r15,08899AABBCCDDEEFFh
 pcmpeqb xmm6,xmm6
 pcmpeqb xmm15,xmm15
 mov r10,rsp
 and r10d,15
 mov DWORD PTR [rsp+48],r10d
 call boom_stack_walk_mode_check_service
 mov QWORD PTR [rsp+40],rax
 xor r10d,r10d
 mov r11,01122334455667788h
 cmp rbx,r11
 jne fixture_swmc_bad_gpr
 mov r11,02233445566778899h
 cmp rbp,r11
 jne fixture_swmc_bad_gpr
 mov r11,033445566778899AAh
 cmp rsi,r11
 jne fixture_swmc_bad_gpr
 mov r11,0445566778899AABBh
 cmp rdi,r11
 jne fixture_swmc_bad_gpr
 mov r11,05566778899AABBCCh
 cmp r12,r11
 jne fixture_swmc_bad_gpr
 mov r11,066778899AABBCCDDh
 cmp r13,r11
 jne fixture_swmc_bad_gpr
 mov r11,0778899AABBCCDDEEh
 cmp r14,r11
 jne fixture_swmc_bad_gpr
 mov r11,08899AABBCCDDEEFFh
 cmp r15,r11
 je fixture_swmc_xmm
fixture_swmc_bad_gpr:
 or r10d,1
fixture_swmc_xmm:
 pcmpeqb xmm0,xmm0
 pcmpeqb xmm0,xmm6
 pmovmskb r11d,xmm0
 cmp r11d,65535
 jne fixture_swmc_bad_xmm
 pcmpeqb xmm0,xmm0
 pcmpeqb xmm0,xmm15
 pmovmskb r11d,xmm0
 cmp r11d,65535
 je fixture_swmc_alignment
fixture_swmc_bad_xmm:
 or r10d,2
fixture_swmc_alignment:
 cmp DWORD PTR [rsp+48],0
 je fixture_swmc_store
 or r10d,4
fixture_swmc_store:
 mov r11,QWORD PTR [rsp+32]
 test r11,r11
 jz fixture_swmc_finish
 mov DWORD PTR [r11],r10d
fixture_swmc_finish:
 mov rax,QWORD PTR [rsp+40]
 movdqu xmm6,XMMWORD PTR [rsp+64]
 movdqu xmm15,XMMWORD PTR [rsp+80]
 add rsp,104
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
fixture_swmc_check_abi ENDP
END
