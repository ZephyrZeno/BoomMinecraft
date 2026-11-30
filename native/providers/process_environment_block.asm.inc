; ProcessEnvironment.environmentBlock: finite Win64 Unicode snapshot service.
; PEBP128/1 supplies the source PROP112/JSLP80 normal String factory and OS APIs.
; Context32 RCX, unused zero-argument rawargv RDX, pool R8, operation 0 R9D.
; No process environment mutation, Java initialization, or callbacks after copy.
option casemap:none
.code
PUBLIC boom_process_environment_block_service
boom_process_environment_block_service PROC FRAME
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
 xor esi,esi
 test rbx,rbx
 jz peb_zero
 cmp DWORD PTR [rbx],0
 jne peb_zero
 cmp QWORD PTR [rbx+16],0
 jne peb_zero
 test r9d,r9d
 jnz peb_bad
 mov r12,r8
 test r12,r12
 jz peb_bad
 cmp DWORD PTR [r12],050424550h
 jne peb_bad
 cmp DWORD PTR [r12+4],1
 jne peb_bad
 cmp DWORD PTR [r12+8],128
 jne peb_bad
 cmp DWORD PTR [r12+12],65535
 jne peb_bad
 cmp DWORD PTR [r12+88],4680
 jne peb_bad
 cmp DWORD PTR [r12+92],0
 jne peb_bad
 cmp QWORD PTR [r12+112],0
 jne peb_bad
 cmp QWORD PTR [r12+120],0
 jne peb_bad
 cmp QWORD PTR [r12+96],0
 je peb_bad
 cmp QWORD PTR [r12+104],0
 je peb_bad
 cmp QWORD PTR [r12+24],0
 je peb_bad
 cmp QWORD PTR [r12+32],0
 je peb_bad
 cmp QWORD PTR [r12+40],0
 je peb_bad
 cmp QWORD PTR [r12+48],0
 je peb_bad
 mov rax,QWORD PTR [r12+16]
 test rax,rax
 jz peb_bad
 cmp DWORD PTR [rax],050524F50h
 jne peb_bad
 cmp DWORD PTR [rax+4],2
 jne peb_bad
 mov rdx,QWORD PTR [r12+56]
 test rdx,rdx
 jz peb_bad
 cmp rdx,QWORD PTR [rax+88]
 jne peb_bad
 cmp QWORD PTR [rax+104],0
 je peb_bad
 mov rdx,QWORD PTR [r12+64]
 test rdx,rdx
 jz peb_bad
 cmp rdx,QWORD PTR [rax+16]
 jne peb_bad
 cmp QWORD PTR [rdx],0
 je peb_unsupported
 mov rdx,QWORD PTR [r12+72]
 test rdx,rdx
 jz peb_bad
 cmp rdx,QWORD PTR [rax+24]
 jne peb_bad
 cmp DWORD PTR [rdx],04A534C50h
 jne peb_bad
 cmp DWORD PTR [rdx+4],1
 jne peb_bad
 cmp DWORD PTR [rdx+12],1
 ja peb_bad
 cmp DWORD PTR [rdx+48],0
 jne peb_bad
 cmp DWORD PTR [rdx+52],12
 jne peb_bad
 cmp DWORD PTR [rdx+56],8
 jne peb_bad
 cmp DWORD PTR [rdx+60],13
 jne peb_bad
 mov rax,QWORD PTR [r12+80]
 test rax,rax
 jz peb_bad
 cmp rax,QWORD PTR [rdx+40]
 jne peb_bad
 cmp DWORD PTR [rax],04F424A43h
 jne peb_bad
 cmp DWORD PTR [rax+4],2
 jne peb_bad
 cmp QWORD PTR [rax+8],14
 jne peb_bad
 cmp DWORD PTR [rax+16],1
 jne peb_bad
 cmp DWORD PTR [rax+20],4
 jne peb_bad
 call QWORD PTR [r12+24]
 test rax,rax
 jz peb_ansi
 mov rdi,rax
 xor r13d,r13d
 ; i is the first code unit of the next entry. Reading a single NUL here
 ; terminates an empty block without touching the following address.
peb_entry:
 cmp WORD PTR [rdi+r13*2],0
 je peb_copy
peb_entry_unit:
 cmp r13d,65535
 jae peb_long
 movzx eax,WORD PTR [rdi+r13*2]
 inc r13d
 test ax,ax
 jnz peb_entry_unit
 jmp peb_entry
peb_copy:
 mov rcx,rbx
 mov rdx,QWORD PTR [r12+16]
 mov r8,rdi
 mov r9d,r13d
 call QWORD PTR [r12+56]
 mov rsi,rax
 cmp DWORD PTR [rbx],0
 jne peb_free_w
 cmp QWORD PTR [rbx+16],0
 jne peb_free_w
 test rsi,rsi
 jnz peb_free_w
 mov DWORD PTR [rbx],20
 jmp peb_free_w
peb_long:
 mov DWORD PTR [rbx],20
peb_free_w:
 mov rcx,rdi
 call QWORD PTR [r12+32]
 test eax,eax
 jnz peb_after_free
 cmp DWORD PTR [rbx],0
 jne peb_zero
 cmp QWORD PTR [rbx+16],0
 jne peb_zero
 mov DWORD PTR [rbx],20
peb_after_free:
 cmp DWORD PTR [rbx],0
 jne peb_zero
 cmp QWORD PTR [rbx+16],0
 jne peb_zero
 mov rax,rsi
 jmp peb_done
peb_ansi:
 ; The original 9x path invokes String(byte[]) using Java's default charset.
 ; CP_ACP conversion would change that contract. This ABI probes and frees A
 ; but explicitly defers its decode; it never fabricates a successful String.
 call QWORD PTR [r12+40]
 test rax,rax
 jz peb_oom
 mov rcx,rax
 call QWORD PTR [r12+48]
 jmp peb_unsupported
peb_oom:
 mov DWORD PTR [rbx],3
 jmp peb_zero
peb_unsupported:
 mov DWORD PTR [rbx],20
 jmp peb_zero
peb_bad:
 mov DWORD PTR [rbx],7
peb_zero:
 xor eax,eax
peb_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_process_environment_block_service ENDP
