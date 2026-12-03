; Strict named-class VM definition transactions. See class-definition-state-abi.json.
; The caller completes real verification/linking/PD/retention before commit.
; No Source eligibility flag, mirror existence or reservation means defined.
; All state and E1 entry writes use the existing Core.Control.SRW exclusively.
option casemap:none
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
PUBLIC boom_class_definition_reserve
PUBLIC boom_class_definition_commit
PUBLIC boom_class_definition_abort
.code

cd_core_pool_valid PROC PRIVATE
 test rdx,rdx
 jz cdcv_bad
 test dl,7
 jnz cdcv_bad
 cmp DWORD PTR [rdx],04A434C4Ch
 jne cdcv_bad
 cmp DWORD PTR [rdx+4],1
 jne cdcv_bad
 cmp DWORD PTR [rdx+20],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+24],0
 je cdcv_bad
 cmp QWORD PTR [rdx+80],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+88],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+96],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+104],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+112],0
 jne cdcv_bad
 cmp QWORD PTR [rdx+120],0
 jne cdcv_bad
 mov eax,DWORD PTR [rdx+8]
 dec eax
 cmp eax,0FFFFFh
 ja cdcv_bad
 mov eax,DWORD PTR [rdx+12]
 test eax,eax
 jz cdcv_bad
 cmp eax,DWORD PTR [rdx+8]
 ja cdcv_bad
 mov r10d,DWORD PTR [rdx+16]
 dec r10d
 cmp r10d,65535
 ja cdcv_bad
 inc r10d
 imul rax,r10
 cmp rax,01000000h
 ja cdcv_bad
 mov r10,QWORD PTR [rdx+32]
 test r10,r10
 jz cdcv_bad
 test r10b,7
 jnz cdcv_bad
 mov r11,QWORD PTR [rdx+40]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 mov r11,QWORD PTR [rdx+48]
 test r11,r11
 jz cdcv_bad
 test r11b,3
 jnz cdcv_bad
 mov r11,QWORD PTR [rdx+56]
 test r11,r11
 jz cdcv_bad
 test r11b,3
 jnz cdcv_bad
 mov r11,QWORD PTR [rdx+64]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 cmp QWORD PTR [r11+24],0
 jne cdcv_bad
 mov r11,QWORD PTR [rdx+72]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 cmp DWORD PTR [r11],04A434C42h
 jne cdcv_bad
 cmp DWORD PTR [r11+4],1
 jne cdcv_bad
 mov rax,QWORD PTR [r11+8]
 cmp rax,QWORD PTR [rdx+24]
 jne cdcv_bad
 mov eax,DWORD PTR [r11+16]
 cmp eax,DWORD PTR [rdx+8]
 jne cdcv_bad
 mov eax,DWORD PTR [r11+20]
 cmp eax,DWORD PTR [rdx+12]
 jne cdcv_bad
 mov eax,DWORD PTR [r11+24]
 cmp eax,DWORD PTR [rdx+16]
 jne cdcv_bad
 cmp DWORD PTR [r11+28],0
 jne cdcv_bad
 cmp DWORD PTR [r10],04A434C53h
 jne cdcv_bad
 cmp DWORD PTR [r10+4],1
 jne cdcv_bad
 mov eax,DWORD PTR [r10+12]
 cmp eax,DWORD PTR [rdx+8]
 jne cdcv_bad
 mov eax,DWORD PTR [r10+84]
 cmp eax,DWORD PTR [rdx+16]
 jne cdcv_bad
 mov r11,QWORD PTR [r10+16]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 mov r11,QWORD PTR [r10+24]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 mov r11,QWORD PTR [r10+48]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 mov r11,QWORD PTR [r10+56]
 test r11,r11
 jz cdcv_bad
 test r11b,7
 jnz cdcv_bad
 cmp QWORD PTR [r11],0
 jne cdcv_bad
 mov eax,1
 ret
cdcv_bad:
 xor eax,eax
 ret
cd_core_pool_valid ENDP
; Named Source identity/loader validation before a mirror exists. No loaded inference.
cd_named_target_valid PROC PRIVATE
 cmp r8d,DWORD PTR [rdx+8]
 jae cdnt_bad
 mov eax,r8d
 shl rax,4
 add rax,QWORD PTR [rdx+40]
 cmp DWORD PTR [rax+12],0
 jne cdnt_bad
 cmp DWORD PTR [rax+8],1
 je cdnt_named
 cmp DWORD PTR [rax+8],0
 je cdnt_unprovided
 cmp DWORD PTR [rax+8],2
 je cdnt_unprovided
 cmp DWORD PTR [rax+8],4
 je cdnt_unprovided
 jmp cdnt_bad
cdnt_named:
 mov r10d,DWORD PTR [rax]
 cmp r10d,DWORD PTR [rdx+12]
 jae cdnt_bad
 mov r10d,DWORD PTR [rax+4]
 cmp r10d,DWORD PTR [rdx+16]
 jae cdnt_bad
 mov r11,QWORD PTR [rdx+32]
 mov eax,r8d
 imul rax,48
 add rax,QWORD PTR [r11+24]
 cmp DWORD PTR [rax+16],r10d
 jne cdnt_bad
 test DWORD PTR [rax+24],2
 jnz cdnt_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cdnt_bad
 test al,7
 jnz cdnt_bad
 cmp DWORD PTR [rax],054595045h
 jne cdnt_bad
 cmp DWORD PTR [rax+4],1
 jne cdnt_bad
 mov eax,DWORD PTR [rax+8]
 dec eax
 cmp eax,1
 ja cdnt_bad
 test r10d,r10d
 jz cdnt_good
 mov rax,QWORD PTR [r11+56]
 cmp QWORD PTR [rax+r10*8],0
 je cdnt_unprovided
cdnt_good:
 mov eax,1
 ret
cdnt_unprovided:
 mov eax,2
 ret
cdnt_bad:
 xor eax,eax
 ret
cd_named_target_valid ENDP

; Public leaf dispatchers do not touch the stack. The shared body has unwind.
boom_class_definition_reserve PROC
 mov r9d,0
 jmp class_definition_call
boom_class_definition_reserve ENDP
boom_class_definition_commit PROC
 mov r9d,1
 jmp class_definition_call
boom_class_definition_commit ENDP
boom_class_definition_abort PROC
 mov r9d,2
 jmp class_definition_call
boom_class_definition_abort ENDP

class_definition_call PROC PRIVATE FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov DWORD PTR [rsp+32],r9d
 mov DWORD PTR [rsp+36],1
 mov DWORD PTR [rsp+40],0
 ; Abort is cleanup: it runs with a pending error and never changes Context.
 cmp r9d,2
 je cd_context_ready
 test rbx,rbx
 jz cd_done
 cmp DWORD PTR [rbx],0
 jne cd_done
 cmp QWORD PTR [rbx+16],0
 jne cd_done
cd_context_ready:
 test rsi,rsi
 jz cd_bad
 test sil,7
 jnz cd_bad
 cmp DWORD PTR [rsi],04A434446h
 jne cd_bad
 cmp DWORD PTR [rsi+4],1
 jne cd_bad
 cmp DWORD PTR [rsi+8],64
 jne cd_bad
 cmp QWORD PTR [rsi+48],0
 jne cd_bad
 cmp QWORD PTR [rsi+56],0
 jne cd_bad
 mov r12,QWORD PTR [rsi+16]
 mov rdx,r12
 call cd_core_pool_valid
 test eax,eax
 jz cd_bad
 mov eax,DWORD PTR [r12+12]
 mov r10d,DWORD PTR [r12+16]
 imul rax,r10
 cmp eax,DWORD PTR [rsi+12]
 jne cd_bad
 mov rax,QWORD PTR [rsi+40]
 cmp rax,QWORD PTR [r12+24]
 jne cd_bad
 mov r15,QWORD PTR [rsi+24]
 test r15,r15
 jz cd_bad
 test r15b,7
 jnz cd_bad
 mov r14,QWORD PTR [rsi+32]
 test r14,r14
 jz cd_bad
 test r14b,7
 jnz cd_bad
 cmp QWORD PTR [r14+24],0
 jne cd_bad
 test rdi,rdi
 jz cd_bad
 test dil,7
 jnz cd_bad
 cmp DWORD PTR [rdi+12],0
 jne cd_bad
 cmp QWORD PTR [rdi+56],0
 je cd_bad
 cmp QWORD PTR [rdi+64],0
 jne cd_bad
 cmp QWORD PTR [rdi+72],0
 jne cd_bad
 cmp QWORD PTR [rdi+80],0
 jne cd_bad
 cmp QWORD PTR [rdi+88],0
 jne cd_bad
 mov r8d,DWORD PTR [rdi]
 mov rdx,r12
 call cd_named_target_valid
 test eax,eax
 jz cd_bad
 cmp eax,2
 je cd_unprovided
 mov eax,DWORD PTR [rdi]
 shl rax,4
 add rax,QWORD PTR [r12+40]
 mov r10d,DWORD PTR [rdi+4]
 cmp r10d,DWORD PTR [rax+4]
 jne cd_bad
 mov r10d,DWORD PTR [rdi+8]
 cmp r10d,DWORD PTR [rax]
 jne cd_bad
 mov r13,QWORD PTR [r12+64]
 mov rcx,r13
 call AcquireSRWLockExclusive
 mov DWORD PTR [rsp+40],1
 cmp DWORD PTR [rsp+32],2
 je cd_locked_context_ready
 cmp DWORD PTR [rbx],0
 jne cd_done
 cmp QWORD PTR [rbx+16],0
 jne cd_done
cd_locked_context_ready:
 ; The real Core lifetime and current JCLS heap, never Source flags, bind us.
 mov rax,QWORD PTR [r13+8]
 test rax,rax
 jnz cd_core_bound
 cmp QWORD PTR [r13+16],0
 jne cd_bad
 jmp cd_unprovided
cd_core_bound:
 cmp QWORD PTR [r13+16],0
 je cd_bad
 mov r10,QWORD PTR [r12+32]
 mov r10,QWORD PTR [r10+48]
 mov r10,QWORD PTR [r10]
 test r10,r10
 jz cd_unprovided
 cmp rax,r10
 jne cd_bad
 cmp rax,QWORD PTR [rdi+24]
 jne cd_bad
 mov r10,QWORD PTR [r13+16]
 test r10,r10
 jz cd_bad
 cmp r10,QWORD PTR [rdi+40]
 jne cd_bad
 mov r10,QWORD PTR [r12+24]
 cmp r10,QWORD PTR [rdi+32]
 jne cd_bad
 mov eax,DWORD PTR [rdi+4]
 mov r10d,DWORD PTR [r12+12]
 imul rax,r10
 mov r10d,DWORD PTR [rdi+8]
 add rax,r10
 mov r11,QWORD PTR [r12+48]
 lea r11,[r11+rax*4]
 mov QWORD PTR [rsp+48],r11
 mov r10d,DWORD PTR [r11]
 mov DWORD PTR [rsp+56],r10d
 shl rax,5
 add r15,rax
 ; Validate any actual existing Core entry before treating it as a duplicate.
 test r10d,r10d
 jz cd_entry_ready
 lea r8d,[r10-1]
 mov rdx,r12
 call cd_named_target_valid
 test eax,eax
 jz cd_bad
 cmp eax,2
 je cd_unprovided
 mov rax,r8
 shl rax,4
 add rax,QWORD PTR [r12+40]
 mov r10d,DWORD PTR [rdi+8]
 cmp r10d,DWORD PTR [rax]
 jne cd_bad
 mov rax,QWORD PTR [r12+32]
 mov rax,QWORD PTR [rax+16]
 cmp QWORD PTR [rax+r8*8],0
 je cd_unprovided
cd_entry_ready:
cd_control:
 mov rax,QWORD PTR [r14+8]
 test rax,rax
 jz cd_initial
 cmp rax,QWORD PTR [r13+8]
 jne cd_bad
 mov rax,QWORD PTR [r14+16]
 test rax,rax
 jz cd_bad
 cmp rax,QWORD PTR [r13+16]
 jne cd_bad
 jmp cd_dispatch
cd_initial:
 cmp QWORD PTR [r14+16],0
 jne cd_bad
 cmp QWORD PTR [r14],0
 jne cd_bad
 cmp DWORD PTR [rsp+32],0
 jne cd_token
 cmp DWORD PTR [rsp+56],0
 jne cd_duplicate
 ; First binding requires the entire actual state bank zero, not a Source claim.
 mov r10,QWORD PTR [rsi+24]
 mov ecx,DWORD PTR [rsi+12]
 shl rcx,2
cd_zero_bank:
 cmp QWORD PTR [r10],0
 jne cd_bad
 add r10,8
 dec rcx
 jnz cd_zero_bank
 mov rax,QWORD PTR [r13+8]
 mov QWORD PTR [r14+8],rax
 mov rax,QWORD PTR [r13+16]
 mov QWORD PTR [r14+16],rax
cd_dispatch:
 cmp DWORD PTR [rsp+32],0
 jne cd_finish_request
 cmp DWORD PTR [rsp+56],0
 jne cd_duplicate
 jmp cd_reserve
cd_finish_request:
 cmp QWORD PTR [rdi+48],0
 je cd_token
 cmp DWORD PTR [r15+20],1
 jne cd_token
 mov rax,QWORD PTR [rdi+48]
 cmp rax,QWORD PTR [r15]
 jne cd_token
 mov rax,QWORD PTR [rdi+56]
 cmp rax,QWORD PTR [r15+8]
 jne cd_token
 mov eax,DWORD PTR [rdi]
 cmp eax,DWORD PTR [r15+16]
 jne cd_token
 cmp QWORD PTR [r15+24],0
 jne cd_bad
 cmp DWORD PTR [rsp+32],2
 je cd_abort
 ; Root reaches commit only after all real definition and addClass steps succeed.
 mov rax,QWORD PTR [rdi+16]
 test rax,rax
 jz cd_unprovided
 mov r10,QWORD PTR [r12+32]
 mov r10,QWORD PTR [r10+16]
 mov r11d,DWORD PTR [rdi]
 cmp rax,QWORD PTR [r10+r11*8]
 jne cd_bad
 cmp DWORD PTR [rsp+56],0
 jne cd_duplicate
 cmp DWORD PTR [rbx],0
 jne cd_done
 cmp QWORD PTR [rbx+16],0
 jne cd_done
 mov r10,QWORD PTR [rsp+48]
 inc r11d
 ; This single strict E1 write and phase2 transition are one locked commit.
 mov DWORD PTR [r10],r11d
 mov QWORD PTR [r15+24],rax
 mov DWORD PTR [r15+20],2
 jmp cd_success
cd_abort:
 ; No Core entry/mirror/retention undo, even if another publisher won the name.
 mov QWORD PTR [r15],0
 mov QWORD PTR [r15+8],0
 mov QWORD PTR [r15+16],0
 mov QWORD PTR [r15+24],0
 mov QWORD PTR [rdi+48],0
 jmp cd_success
cd_reserve:
 cmp QWORD PTR [rdi+16],0
 jne cd_bad
 cmp QWORD PTR [rdi+48],0
 jne cd_token
 cmp DWORD PTR [r15+20],0
 jne cd_occupied
 cmp QWORD PTR [r15],0
 jne cd_bad
 cmp QWORD PTR [r15+8],0
 jne cd_bad
 cmp DWORD PTR [r15+16],0
 jne cd_bad
 cmp QWORD PTR [r15+24],0
 jne cd_bad
 mov rax,QWORD PTR [r14]
 cmp rax,-1
 je cd_unprovided
 inc rax
 mov QWORD PTR [r14],rax
 mov QWORD PTR [r15],rax
 mov QWORD PTR [rdi+48],rax
 mov rax,QWORD PTR [rdi+56]
 mov QWORD PTR [r15+8],rax
 mov eax,DWORD PTR [rdi]
 mov DWORD PTR [r15+16],eax
 mov DWORD PTR [r15+20],1
 jmp cd_success
cd_occupied:
 cmp DWORD PTR [r15+20],1
 jne cd_bad
 cmp QWORD PTR [r15],0
 je cd_bad
 cmp QWORD PTR [r15+8],0
 je cd_bad
 cmp QWORD PTR [r15+24],0
 jne cd_bad
 mov r8d,DWORD PTR [r15+16]
 mov rdx,r12
 call cd_named_target_valid
 cmp eax,1
 jne cd_bad
 mov rax,r8
 shl rax,4
 add rax,QWORD PTR [r12+40]
 mov r10d,DWORD PTR [rdi+8]
 cmp DWORD PTR [rax],r10d
 jne cd_bad
 mov r10d,DWORD PTR [rdi+4]
 cmp DWORD PTR [rax+4],r10d
 jne cd_bad
 mov DWORD PTR [rsp+36],3
 jmp cd_done
cd_duplicate:
 mov DWORD PTR [rsp+36],2
 jmp cd_done
cd_token:
 mov DWORD PTR [rsp+36],4
 jmp cd_done
cd_success:
 mov DWORD PTR [rsp+36],0
 jmp cd_done
cd_unprovided:
 mov edx,20
 jmp cd_error
cd_bad:
 mov edx,7
cd_error:
 cmp DWORD PTR [rsp+32],2
 je cd_done
 test rbx,rbx
 jz cd_done
 cmp DWORD PTR [rbx],0
 jne cd_done
 cmp QWORD PTR [rbx+16],0
 jne cd_done
 mov DWORD PTR [rbx],edx
cd_done:
 cmp DWORD PTR [rsp+40],0
 je cd_return
 mov rcx,r13
 call ReleaseSRWLockExclusive
cd_return:
 mov eax,DWORD PTR [rsp+36]
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
class_definition_call ENDP
END
